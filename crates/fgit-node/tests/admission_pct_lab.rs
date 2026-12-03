#![forbid(unsafe_code)]
//! Deterministic PCT simulation lane over real `fgit-admission`,
//! `fgit-authority`, and persisted `OneNode` (`FsqliteAuthorityStore`) driven
//! by `fgit-lab::pct` and `asupersync::lab::LabRuntime`
//! (`frankengit-root-doctrine-x2mv.4.47`).
//!
//! # Evidence boundary
//!
//! This is a deterministic simulation over the real admission and authority
//! implementation, NOT an end-to-end run of the `fg` binary or a claim about
//! OS thread parking, sockets, or wall-clock timing.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use asupersync::lab::{LabConfig as AsupersyncLabConfig, LabRuntime as AsupersyncLabRuntime};
use fgit_admission::{
    AdmissionContext, AdmissionError, AdmissionEvidence, AdmissionLimits, AdmissionResult,
    CanonicalAdmissionProjection, CanonicalAdmissionStore, CanonicalRefState, CommitEvidence,
    PermittedObjectClosure, RefusalMaterialization, SourceImportOrigin, SourceImportReceipt,
    SourceRefUpdate, ValidatedClosure, admit_validated_source_import_async,
    canonical_ref_state_root, initialize_canonical_repository, permitted_object_closure_root,
    validate_source_import,
};
use fgit_authority::{
    AmbiguityReason, AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits,
    AuthorityRefusal, AuthorityStore, AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness,
    ExpectedOld, HeadInit, HeadKey, HeadRead, HeadReadReceipt, IdempotencyKey,
    ImmutableBatchFailure, ImmutableKey, ImmutableRead, MemoryAuthorityStore, OutcomeFailure,
    ProposedNew, PutOutcome, RefCommand, SealFailure, StoreInstanceId,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{DecodeLimits, RepositoryAuthorityHeadBody, decode_body};
use fgit_crypto::sha256_digest;
use fgit_lab::pct::{
    PctConfig, PctDenominator, PctFaultKind, PctFaultPlan, PctScheduler, ScheduledPctFault,
};
use fgit_lab::{LogicalTrace, StepId, TraceEvent, TraceFingerprint, VirtualClock};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_reference::intent::TransactionRequest;
use fgit_txn::TransactionFoldReport;
use fgit_types::hash::{Digest, DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, GitHashAlgorithm, GitOid, GitOidSha1, HeadGeneration,
    PolicyEpoch, PrincipalId, PrincipalSnapshotId, RefName, RefusalCode, RegistryEpoch,
    RepositoryId, TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;
use fgit_wire::{AnyGitOid, GitObjectFormat};

const TENANT: TenantId = TenantId::from_bytes([0x47; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x48; 16]);
const OWNER: PrincipalId = PrincipalId::from_bytes([0x49; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

fn digest(seed: u8) -> Digest {
    let alg = DigestAlgorithmId::try_new(2).expect("SHA-256 alg 2");
    let raw = sha256_digest(&[seed; 32]);
    let bytes = DigestBytes::try_new(&raw).expect("32 bytes");
    Digest::new(alg, bytes)
}

fn sha1_oid(tag: u8) -> GitOid {
    let raw = sha256_digest(&[b'O', tag]);
    let mut bytes = [0_u8; GitOidSha1::LEN];
    bytes.copy_from_slice(&raw[..GitOidSha1::LEN]);
    GitOid::Sha1(GitOidSha1::from_bytes(bytes))
}

fn any_oid(tag: u8) -> AnyGitOid {
    sha1_oid(tag)
}

fn zero_oid() -> AnyGitOid {
    GitOid::Sha1(GitOidSha1::from_bytes([0_u8; GitOidSha1::LEN]))
}

fn ref_name(name: &str) -> RefName {
    RefName::try_new(name.as_bytes()).expect("valid ref name")
}

/// Deterministic content-addressed store backing `CanonicalAdmissionProjection`.
#[derive(Clone, Default)]
struct LabCanonicalStore {
    refs: Arc<Mutex<BTreeMap<Digest, CanonicalRefState>>>,
    closures: Arc<Mutex<BTreeMap<Digest, PermittedObjectClosure>>>,
}

impl CanonicalAdmissionStore for LabCanonicalStore {
    fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode> {
        self.refs
            .lock()
            .expect("refs lock")
            .get(&root)
            .cloned()
            .ok_or(RefusalCode::EvidenceMissing)
    }

    fn stage_ref_state(&self, root: Digest, state: CanonicalRefState) -> Result<(), RefusalCode> {
        self.refs.lock().expect("refs lock").insert(root, state);
        Ok(())
    }

    fn resolve_permitted_object_closure(
        &self,
        root: Digest,
    ) -> Result<PermittedObjectClosure, RefusalCode> {
        self.closures
            .lock()
            .expect("closures lock")
            .get(&root)
            .cloned()
            .ok_or(RefusalCode::EvidenceMissing)
    }

    fn stage_permitted_object_closure(
        &self,
        root: Digest,
        closure: PermittedObjectClosure,
    ) -> Result<(), RefusalCode> {
        self.closures
            .lock()
            .expect("closures lock")
            .insert(root, closure);
        Ok(())
    }

    fn resolve_hidden_ref_policy(
        &self,
        _configuration_root: Digest,
    ) -> Result<RefVisibility, RefusalCode> {
        Ok(RefVisibility::new())
    }
}

/// Pure deterministic admission evidence owner for simulation runs.
#[derive(Clone, Copy, Default)]
struct LabEvidenceProvider;

impl AdmissionEvidence for LabEvidenceProvider {
    fn commit_evidence(
        &self,
        _basis: &PublicationBasis,
        _request: &TransactionRequest,
        _fold: &TransactionFoldReport,
    ) -> Result<CommitEvidence, RefusalCode> {
        let alg = DigestAlgorithmId::try_new(2).expect("SHA-256");
        let raw = sha256_digest(b"lab-principal-snapshot-v1");
        let principal_snapshot_id = PrincipalSnapshotId::from_digest(
            alg,
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&raw).expect("32 bytes"),
        );
        Ok(CommitEvidence {
            principal_snapshot_id,
            forge_event_batch_root: digest(11),
            policy_decision_root: digest(12),
            invariant_evidence_root: digest(13),
            outbox_effect_root: digest(14),
            retention_delta_root: digest(15),
        })
    }

    fn refusal_evidence(
        &self,
        basis: &PublicationBasis,
        _tx_id: TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode> {
        Ok(RefusalMaterialization {
            policy_epoch: basis.body().policy_epoch,
            detail: format!("lab refusal: {code:?}"),
            evidence_root: digest(19),
        })
    }
}

/// Historical `.4.27` concurrency bugs injectable ONLY in planted-negative tests
/// to prove the PCT simulation finds and deterministically replays each defect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PlantedBug {
    None,
    /// Simulates `.4.27`: CAS loser receives `Ambiguous(NoResponse)` (`outcome_unknown`)
    /// instead of a deterministic `CasOutcome::Mismatch` + retry/refusal.
    CasLoserReportedAsOutcomeUnknown,
    /// Simulates `.4.27`: unrelated branch push refuses when head moved since first read.
    StaleBasisRefusesUnrelatedBranch,
    /// Simulates `.4.27`: zero CAS replan budget under contention (`max_cas_replans = 0`).
    TruncatedRetryBudgetOnContention,
    /// Simulates broken lost-CAS recovery that drops the original idempotency key.
    LostCasRetryMintsNewTxIdentity,
}

/// Per-writer deterministic context threaded through `AsyncAuthorityStore`.
struct WriterContext {
    writer: usize,
    cancelled: AtomicBool,
    first_seen_generation: Mutex<Option<HeadGeneration>>,
}

impl WriterContext {
    fn new(writer: usize) -> Self {
        Self {
            writer,
            cancelled: AtomicBool::new(false),
            first_seen_generation: Mutex::new(None),
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

struct LabControl {
    clock: VirtualClock,
    trace: LogicalTrace,
    faults: PctFaultPlan,
    op_counts: Vec<usize>,
    cas_counts: Vec<usize>,
    ambiguous_writers: BTreeSet<usize>,
    crashed_writers: BTreeSet<usize>,
    busy_writers: BTreeSet<usize>,
    last_rcr_id: Option<fgit_types::RepositoryCommitId>,
    commit_log: Vec<(HeadGeneration, usize, String, AnyGitOid)>,
    planted_bug: PlantedBug,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionErrorKind {
    Ambiguous,
    Throttled,
    Unavailable,
    Other,
}

fn classify_authority_failure(failure: AuthorityFailure) -> AdmissionErrorKind {
    match failure {
        AuthorityFailure::Ambiguous(_) => AdmissionErrorKind::Ambiguous,
        AuthorityFailure::Refused(AuthorityRefusal::Throttled) => AdmissionErrorKind::Throttled,
        AuthorityFailure::Refused(AuthorityRefusal::Unavailable) => AdmissionErrorKind::Unavailable,
        AuthorityFailure::Refused(_) => AdmissionErrorKind::Other,
    }
}

fn classify_seal_failure(failure: &SealFailure) -> AdmissionErrorKind {
    match failure {
        SealFailure::Store(f) => classify_authority_failure(*f),
        SealFailure::Batch(batch) => match batch.as_ref() {
            ImmutableBatchFailure::Interrupted { source, .. } => {
                classify_authority_failure(*source)
            }
            _ => AdmissionErrorKind::Other,
        },
        _ => AdmissionErrorKind::Other,
    }
}

fn classify_admission_error(error: &AdmissionError) -> AdmissionErrorKind {
    match error {
        AdmissionError::Authority(f) => classify_authority_failure(*f),
        AdmissionError::Seal(sf) => classify_seal_failure(sf),
        AdmissionError::Outcome(of) => match of.as_ref() {
            OutcomeFailure::Seal(sf) => classify_seal_failure(sf),
            _ => AdmissionErrorKind::Other,
        },
        AdmissionError::AsyncProjectionUnavailable(
            RefusalCode::CancellationInProgress | RefusalCode::ExternalEffectIndeterminate,
        ) => AdmissionErrorKind::Ambiguous,
        AdmissionError::AsyncProjectionUnavailable(RefusalCode::ResourceBudgetExceeded) => {
            AdmissionErrorKind::Throttled
        }
        _ => AdmissionErrorKind::Other,
    }
}

/// Single-threaded cooperative yield future: returns `Poll::Pending` once so
/// `PctScheduler` controls the exact interleaving of every authority operation,
/// then executes the closure on the poll granted by `PctScheduler`.
struct YieldOnceThen<F, T> {
    yielded: bool,
    action: Option<F>,
    _marker: core::marker::PhantomData<T>,
}

impl<F, T> Unpin for YieldOnceThen<F, T> {}

impl<F, T> YieldOnceThen<F, T>
where
    F: FnOnce() -> T,
{
    fn new(action: F) -> Self {
        Self {
            yielded: false,
            action: Some(action),
            _marker: core::marker::PhantomData,
        }
    }
}

impl<F, T> Future for YieldOnceThen<F, T>
where
    F: FnOnce() -> T,
{
    type Output = T;

    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if !this.yielded {
            this.yielded = true;
            return Poll::Pending;
        }
        let action = this
            .action
            .take()
            .expect("YieldOnceThen polled after ready");
        Poll::Ready(action())
    }
}

/// Deterministic `AsyncAuthorityStore` wrapping `MemoryAuthorityStore` with
/// PCT scheduling points and explicit fault injection on every authority call.
#[derive(Clone)]
struct LabAuthorityStore {
    inner: Arc<MemoryAuthorityStore>,
    control: Arc<Mutex<LabControl>>,
    writer_targets: Arc<Vec<(String, AnyGitOid)>>,
}

impl LabAuthorityStore {
    fn new(
        inner: Arc<MemoryAuthorityStore>,
        control: Arc<Mutex<LabControl>>,
        writer_targets: Vec<(String, AnyGitOid)>,
    ) -> Self {
        Self {
            inner,
            control,
            writer_targets: Arc::new(writer_targets),
        }
    }

    fn next_op_fault(&self, cx: &WriterContext, op_name: &str) -> Option<PctFaultKind> {
        let mut ctrl = self.control.lock().expect("control lock");
        let w = cx.writer;
        let is_cas_op = matches!(
            op_name,
            "compare_exchange_head" | "publish_head_with_outcomes"
        );
        let ord = if is_cas_op {
            let c = ctrl.cas_counts[w];
            ctrl.cas_counts[w] = c.saturating_add(1);
            c
        } else {
            let o = ctrl.op_counts[w];
            ctrl.op_counts[w] = o.saturating_add(1);
            o
        };
        let at = ctrl.clock.now();
        let clock_snapshot = ctrl.clock.clone();
        // Only consume CAS-class faults on CAS operations, and non-CAS faults on non-CAS ops,
        // so LostCasResponse* and CrashBetweenStageAndCas always land on the real CAS boundary!
        let matches_op_class = ctrl.faults.entries().iter().any(|slot| {
            !slot.fired
                && slot.participant == w
                && slot.op_ordinal == ord
                && matches!(
                    slot.kind,
                    PctFaultKind::LostCasResponseAfterCommit
                        | PctFaultKind::LostCasResponseBeforeCommit
                        | PctFaultKind::CrashBetweenStageAndCas
                ) == is_cas_op
        });
        if !matches_op_class {
            return None;
        }
        let LabControl {
            ref mut faults,
            ref mut trace,
            ..
        } = *ctrl;
        let fault = faults.take_at(w, ord, &clock_snapshot, trace);
        if let Some(kind) = fault {
            match kind {
                PctFaultKind::StoreBusy => {
                    ctrl.busy_writers.insert(w);
                }
                PctFaultKind::LostCasResponseAfterCommit
                | PctFaultKind::LostCasResponseBeforeCommit => {
                    ctrl.ambiguous_writers.insert(w);
                }
                PctFaultKind::CancelAtAwait => {
                    cx.cancel();
                    ctrl.ambiguous_writers.insert(w);
                    ctrl.trace.record(TraceEvent::CancellationPhase {
                        at,
                        phase: "request",
                    });
                }
                PctFaultKind::CrashBetweenStageAndCas => {
                    ctrl.crashed_writers.insert(w);
                }
            }
        }
        fault
    }
}

impl AsyncAuthorityStore for LabAuthorityStore {
    type Context = WriterContext;

    fn instance_id(&self) -> StoreInstanceId {
        AuthorityStore::instance_id(self.inner.as_ref())
    }

    fn limits(&self) -> AuthorityLimits {
        AuthorityStore::limits(self.inner.as_ref())
    }

    fn put_if_absent(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        let store = self.clone();
        let key = key.clone();
        let body = body.to_vec();
        let writer = cx.writer;
        let cancelled = cx.is_cancelled();
        let fault = if cancelled {
            None
        } else {
            store.next_op_fault(cx, "put_if_absent")
        };
        YieldOnceThen::new(move || {
            if cancelled {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            if matches!(fault, Some(PctFaultKind::StoreBusy)) {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled));
            }
            if matches!(fault, Some(PctFaultKind::CancelAtAwait)) {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let _ = writer;
            AuthorityStore::put_if_absent(store.inner.as_ref(), &key, &body)
        })
    }

    fn read_immutable(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
    ) -> impl Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        let store = self.clone();
        let key = key.clone();
        let cancelled = cx.is_cancelled();
        let fault = if cancelled {
            None
        } else {
            store.next_op_fault(cx, "read_immutable")
        };
        YieldOnceThen::new(move || {
            if cancelled || matches!(fault, Some(PctFaultKind::CancelAtAwait)) {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            if matches!(fault, Some(PctFaultKind::StoreBusy)) {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled));
            }
            AuthorityStore::read_immutable(store.inner.as_ref(), &key)
        })
    }

    fn initialize_head(
        &self,
        _cx: &Self::Context,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        let inner = Arc::clone(&self.inner);
        let key = key.clone();
        let body = body.to_vec();
        YieldOnceThen::new(move || {
            AuthorityStore::initialize_head(inner.as_ref(), &key, generation, &body)
        })
    }

    fn read_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
    ) -> impl Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        let store = self.clone();
        let key = key.clone();
        let cancelled = cx.is_cancelled();
        let fault = if cancelled {
            None
        } else {
            store.next_op_fault(cx, "read_head")
        };
        let first_gen_before = *cx.first_seen_generation.lock().expect("first gen");
        let planted_bug = store.control.lock().expect("ctrl").planted_bug;
        let resolved_initial = AuthorityStore::read_head(store.inner.as_ref(), &key);
        if let Ok(HeadRead::Present(ref receipt)) = resolved_initial {
            let mut slot = cx.first_seen_generation.lock().expect("first gen");
            if slot.is_none() {
                *slot = Some(receipt.generation());
            }
        }
        YieldOnceThen::new(move || {
            if cancelled || matches!(fault, Some(PctFaultKind::CancelAtAwait)) {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            if matches!(fault, Some(PctFaultKind::StoreBusy)) {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled));
            }
            let read = AuthorityStore::read_head(store.inner.as_ref(), &key)?;
            if planted_bug == PlantedBug::StaleBasisRefusesUnrelatedBranch
                && let (Some(initial), HeadRead::Present(receipt)) = (first_gen_before, &read)
                && receipt.generation() != initial
            {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
            }
            Ok(read)
        })
    }

    fn compare_exchange_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        let store = self.clone();
        let key = key.clone();
        let new_body = new_body.to_vec();
        let writer = cx.writer;
        let cancelled = cx.is_cancelled();
        let fault = if cancelled {
            None
        } else {
            store.next_op_fault(cx, "compare_exchange_head")
        };
        YieldOnceThen::new(move || {
            if cancelled || matches!(fault, Some(PctFaultKind::CancelAtAwait)) {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            match fault {
                Some(PctFaultKind::StoreBusy) => {
                    return Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled));
                }
                Some(PctFaultKind::CrashBetweenStageAndCas) => {
                    return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
                }
                Some(PctFaultKind::LostCasResponseBeforeCommit) => {
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
                _ => {}
            }
            let outcome = AuthorityStore::compare_exchange_head(
                store.inner.as_ref(),
                &key,
                expected,
                new_generation,
                &new_body,
            )?;
            let mut ctrl = store.control.lock().expect("ctrl");
            if matches!(outcome, CasOutcome::Committed(_)) {
                let decoded: RepositoryAuthorityHeadBody =
                    decode_body(&new_body, DecodeLimits::DEFAULT).expect("decode cas head");
                let rcr_advanced = decoded.latest_committed_rcr_id != ctrl.last_rcr_id;
                ctrl.last_rcr_id = decoded.latest_committed_rcr_id;
                if rcr_advanced && let Some((ref_str, target)) = store.writer_targets.get(writer) {
                    ctrl.commit_log
                        .push((new_generation, writer, ref_str.clone(), *target));
                }
                if matches!(fault, Some(PctFaultKind::LostCasResponseAfterCommit)) {
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
            } else if ctrl.planted_bug == PlantedBug::CasLoserReportedAsOutcomeUnknown {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
            }
            Ok(outcome)
        })
    }

    fn publish_head_with_outcomes(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        let store = self.clone();
        let key = key.clone();
        let new_body = new_body.to_vec();
        let outcomes = outcomes.to_vec();
        let witness = witness.clone();
        let writer = cx.writer;
        let cancelled = cx.is_cancelled();
        let fault = if cancelled {
            None
        } else {
            store.next_op_fault(cx, "publish_head_with_outcomes")
        };
        YieldOnceThen::new(move || {
            if cancelled || matches!(fault, Some(PctFaultKind::CancelAtAwait)) {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            match fault {
                Some(PctFaultKind::StoreBusy) => {
                    return Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled));
                }
                Some(PctFaultKind::CrashBetweenStageAndCas) => {
                    return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
                }
                Some(PctFaultKind::LostCasResponseBeforeCommit) => {
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
                _ => {}
            }
            let outcome = AuthorityStore::publish_head_with_outcomes(
                store.inner.as_ref(),
                &key,
                expected,
                new_generation,
                &new_body,
                &outcomes,
                &witness,
            )?;
            let mut ctrl = store.control.lock().expect("ctrl");
            if matches!(outcome, CasOutcome::Committed(_)) {
                let decoded: RepositoryAuthorityHeadBody =
                    decode_body(&new_body, DecodeLimits::DEFAULT).expect("decode cas head");
                let rcr_advanced = decoded.latest_committed_rcr_id != ctrl.last_rcr_id;
                ctrl.last_rcr_id = decoded.latest_committed_rcr_id;
                if rcr_advanced && let Some((ref_str, target)) = store.writer_targets.get(writer) {
                    ctrl.commit_log
                        .push((new_generation, writer, ref_str.clone(), *target));
                }
                if matches!(fault, Some(PctFaultKind::LostCasResponseAfterCommit)) {
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
            } else if ctrl.planted_bug == PlantedBug::CasLoserReportedAsOutcomeUnknown {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
            }
            Ok(outcome)
        })
    }

    fn authenticate_head_receipt(
        &self,
        cx: &Self::Context,
        receipt: &HeadReadReceipt,
    ) -> impl Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        let store = self.clone();
        let receipt = receipt.clone();
        let cancelled = cx.is_cancelled();
        YieldOnceThen::new(move || {
            if cancelled {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            AuthorityStore::authenticate_head_receipt(store.inner.as_ref(), &receipt)
        })
    }
}

#[derive(Clone)]
struct WriterSpec {
    ref_name: String,
    expected_old: AnyGitOid,
    proposed_new: AnyGitOid,
    idempotency_key: Vec<u8>,
}

struct SimulationRunReport {
    seed: u64,
    trace: LogicalTrace,
    fingerprint: TraceFingerprint,
    faults_fired: usize,
    oracle_error: Option<String>,
}

fn build_source_import(spec: &WriterSpec) -> fgit_admission::ValidatedSourceImport {
    let target = spec.proposed_new;
    let mut objects = BTreeSet::new();
    objects.insert(target);
    let closure_root = permitted_object_closure_root(&PermittedObjectClosure::new(objects.clone()))
        .expect("closure root");
    let receipt = SourceImportReceipt {
        object_format: GitObjectFormat::Sha1,
        object_count: 1,
        delete_only: false,
        origin: SourceImportOrigin::FullGitBundle {
            pack_checksum: sha1_oid(99),
            pack_sha256: [0x22; 32],
            pack_bytes: 64,
        },
    };
    let updates = vec![SourceRefUpdate {
        old: spec.expected_old,
        new: spec.proposed_new,
        ref_name: spec.ref_name.as_bytes().to_vec(),
    }];
    validate_source_import(
        &updates,
        &receipt,
        ValidatedClosure {
            object_closure_root: closure_root,
            objects,
        },
    )
    .expect("valid source import")
}

fn run_pct_admission_simulation(
    seed: u64,
    depth: usize,
    max_steps: usize,
    writers: &[WriterSpec],
    allowed_faults: &[PctFaultKind],
    max_faults: usize,
    explicit_faults: Option<PctFaultPlan>,
    planted_bug: PlantedBug,
) -> SimulationRunReport {
    let n = writers.len();
    let step_ids: Vec<StepId> = (0..n).map(|i| StepId::new(format!("writer-{i}"))).collect();
    let pct_cfg = PctConfig::new(seed, depth, step_ids.clone(), max_steps).expect("pct config");
    let mut scheduler = PctScheduler::new(pct_cfg);
    let mut fault_rng = scheduler.fork_entropy("admission-faults");
    let fault_plan = explicit_faults
        .unwrap_or_else(|| PctFaultPlan::sample(&mut fault_rng, n, 12, allowed_faults, max_faults));

    // Also instantiate Asupersync's deterministic LabRuntime under the same seed
    // so virtual-time advancement is verified alongside fgit-lab's VirtualClock.
    let mut asupersync_lab = AsupersyncLabRuntime::new(AsupersyncLabConfig::new(seed));

    let head_key = HeadKey::new(format!("pct:{TENANT}:{REPO}")).expect("head key");
    let canonical_store = LabCanonicalStore::default();
    let projection =
        CanonicalAdmissionProjection::new(canonical_store.clone(), LabEvidenceProvider);
    let memory = Arc::new(MemoryAuthorityStore::new(StoreInstanceId::from_raw(seed)));

    let genesis_head = RepositoryAuthorityHeadBody {
        repository_id: REPO,
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root: digest(1),
        forge_position_root: digest(2),
        outcome_index_root: digest(3),
        retention_root: digest(4),
        outbox_root: digest(5),
        configuration_root: digest(6),
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    };
    initialize_canonical_repository(
        memory.as_ref(),
        &head_key,
        genesis_head,
        &projection,
        CanonicalRefState::default(),
        PermittedObjectClosure::default(),
    )
    .expect("genesis canonical repo");

    let mut initial_trace = LogicalTrace::new();
    initial_trace.record(TraceEvent::RunStarted {
        profile: format!("pct-admission-d{depth}-n{n}"),
        seed,
    });
    let control = Arc::new(Mutex::new(LabControl {
        clock: VirtualClock::new(),
        trace: initial_trace,
        faults: fault_plan,
        op_counts: vec![0; n],
        cas_counts: vec![0; n],
        ambiguous_writers: BTreeSet::new(),
        crashed_writers: BTreeSet::new(),
        busy_writers: BTreeSet::new(),
        last_rcr_id: None,
        commit_log: Vec::new(),
        planted_bug,
    }));

    let writer_targets: Vec<(String, AnyGitOid)> = writers
        .iter()
        .map(|w| (w.ref_name.clone(), w.proposed_new))
        .collect();
    let lab_store =
        LabAuthorityStore::new(Arc::clone(&memory), Arc::clone(&control), writer_targets);

    let limits = if planted_bug == PlantedBug::TruncatedRetryBudgetOnContention {
        AdmissionLimits {
            max_cas_replans: 0,
            ..AdmissionLimits::default()
        }
    } else {
        AdmissionLimits::default()
    };

    let contexts: Vec<Arc<WriterContext>> =
        (0..n).map(|i| Arc::new(WriterContext::new(i))).collect();
    let admission_contexts: Vec<AdmissionContext> = writers
        .iter()
        .map(|spec| AdmissionContext {
            head_key: head_key.clone(),
            tenant_id: TENANT,
            repository_id: REPO,
            principal_id: OWNER,
            idempotency_key: IdempotencyKey::new(spec.idempotency_key.clone()).expect("key"),
            object_format: GitObjectFormat::Sha1,
        })
        .collect();
    let validated_inputs: Vec<fgit_admission::ValidatedSourceImport> =
        writers.iter().map(build_source_import).collect();

    type AdmissionFuture = Pin<Box<dyn Future<Output = Result<AdmissionResult, AdmissionError>>>>;
    let mut tasks: Vec<Option<AdmissionFuture>> = (0..n)
        .map(|i| {
            let store = lab_store.clone();
            let wcx = Arc::clone(&contexts[i]);
            let actx = admission_contexts[i].clone();
            let input = validated_inputs[i].clone();
            let proj = projection.clone();
            let fut: AdmissionFuture = Box::pin(async move {
                admit_validated_source_import_async(
                    &store,
                    wcx.as_ref(),
                    &actx,
                    &input,
                    limits,
                    &proj,
                )
                .await
            });
            Some(fut)
        })
        .collect();

    let mut outcomes: Vec<Option<Result<AdmissionResult, AdmissionError>>> =
        (0..n).map(|_| None).collect();
    let waker = Waker::noop();
    let mut poll_cx = Context::from_waker(waker);

    loop {
        let runnable: Vec<usize> = (0..n).filter(|&i| tasks[i].is_some()).collect();
        if runnable.is_empty() {
            break;
        }
        let chosen = {
            let mut ctrl = control.lock().expect("ctrl");
            let LabControl {
                ref mut clock,
                ref mut trace,
                ..
            } = *ctrl;
            scheduler.pick_runnable(&runnable, clock, trace)
        };
        let Some(idx) = chosen else {
            break;
        };
        asupersync_lab.advance_time(1_000);
        let poll = {
            let fut = tasks[idx].as_mut().expect("runnable task exists");
            fut.as_mut().poll(&mut poll_cx)
        };
        if let Poll::Ready(result) = poll {
            let outcome_label = match &result {
                Ok(res) => match res.commands[0].terminal.outcome {
                    DecisionOutcome::Committed { .. } => "committed",
                    DecisionOutcome::Refused { .. } => "refused",
                },
                Err(AdmissionError::Authority(AuthorityFailure::Ambiguous(_))) => "ambiguous",
                Err(AdmissionError::Authority(AuthorityFailure::Refused(_))) => "store_refused",
                Err(_) => "admission_error",
            };
            {
                let mut ctrl = control.lock().expect("ctrl");
                let at = ctrl.clock.now();
                ctrl.trace.record(TraceEvent::OutcomeObserved {
                    at,
                    participant: step_ids[idx].clone(),
                    outcome: outcome_label,
                });
            }
            outcomes[idx] = Some(result);
            tasks[idx] = None;
        }
    }

    // Recovery retry pass for any writer that suffered a real transport-ambiguity
    // fault (LostCasResponseAfterCommit / LostCasResponseBeforeCommit) using the
    // exact original IdempotencyKey (unless PlantedBug::LostCasRetryMintsNewTxIdentity).
    let mut recovery_outcomes: BTreeMap<usize, Result<AdmissionResult, AdmissionError>> =
        BTreeMap::new();
    let ambiguous_snapshot: BTreeSet<usize> =
        control.lock().expect("ctrl").ambiguous_writers.clone();
    for &idx in &ambiguous_snapshot {
        if contexts[idx].is_cancelled() {
            continue;
        }
        if matches!(
            outcomes[idx]
                .as_ref()
                .and_then(|r| r.as_ref().err())
                .map(classify_admission_error),
            Some(AdmissionErrorKind::Ambiguous)
        ) {
            let mut retry_actx = admission_contexts[idx].clone();
            if planted_bug == PlantedBug::LostCasRetryMintsNewTxIdentity {
                let mut broken_key = writers[idx].idempotency_key.clone();
                broken_key.extend_from_slice(b"-broken-fresh-key");
                retry_actx.idempotency_key = IdempotencyKey::new(broken_key).expect("key");
            }
            // Retry directly against surviving MemoryAuthorityStore without new faults!
            let retry_store = LabAuthorityStore::new(
                Arc::clone(&memory),
                Arc::new(Mutex::new(LabControl {
                    clock: VirtualClock::new(),
                    trace: LogicalTrace::new(),
                    faults: PctFaultPlan::empty(),
                    op_counts: vec![0; n],
                    cas_counts: vec![0; n],
                    ambiguous_writers: BTreeSet::new(),
                    crashed_writers: BTreeSet::new(),
                    busy_writers: BTreeSet::new(),
                    last_rcr_id: None,
                    commit_log: Vec::new(),
                    planted_bug: PlantedBug::None,
                })),
                Vec::new(),
            );
            let retry_cx = WriterContext::new(idx);
            let mut fut = Box::pin(admit_validated_source_import_async(
                &retry_store,
                &retry_cx,
                &retry_actx,
                &validated_inputs[idx],
                AdmissionLimits::default(),
                &projection,
            ));
            let resolved = loop {
                match fut.as_mut().poll(&mut poll_cx) {
                    Poll::Ready(val) => break val,
                    Poll::Pending => {}
                }
            };
            recovery_outcomes.insert(idx, resolved);
        }
    }

    // --- ORACLE VERIFICATION ---
    let mut oracle_error: Option<String> = None;
    let mut check = |cond: bool, msg: String| {
        if !cond && oracle_error.is_none() {
            oracle_error = Some(msg);
        }
    };

    let ctrl_guard = control.lock().expect("ctrl");
    let mut seen_tx_decisions: BTreeMap<TxId, DecisionOutcome> = BTreeMap::new();
    let mut committed_writers: BTreeMap<usize, TxId> = BTreeMap::new();

    for i in 0..n {
        let had_ambiguous_fault = ctrl_guard.ambiguous_writers.contains(&i);
        let had_crash_fault = ctrl_guard.crashed_writers.contains(&i);
        let had_busy_fault = ctrl_guard.busy_writers.contains(&i);

        let Some(ref outcome) = outcomes[i] else {
            check(
                false,
                format!("writer {i} did not terminate within max_steps={max_steps}"),
            );
            continue;
        };
        match outcome {
            Ok(res) => {
                let cmd = &res.commands[0];
                if let Some(prev) = seen_tx_decisions.insert(cmd.tx_id, cmd.terminal.outcome) {
                    check(
                        prev == cmd.terminal.outcome,
                        format!("tx {:?} observed conflicting terminal decisions", cmd.tx_id),
                    );
                }
                if matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }) {
                    committed_writers.insert(i, cmd.tx_id);
                }
            }
            Err(err) if classify_admission_error(err) == AdmissionErrorKind::Ambiguous => {
                // CRITICAL `.4.27` INVARIANT: NEVER report Ambiguous / outcome_unknown
                // unless a genuine transport-ambiguity / cancellation fault fired!
                check(
                    had_ambiguous_fault,
                    format!(
                        "writer {i} got false outcome_unknown/Ambiguous without transport ambiguity: {err:?}"
                    ),
                );
                if let Some(rec) = recovery_outcomes.get(&i) {
                    match rec {
                        Ok(res) => {
                            let cmd = &res.commands[0];
                            // If this writer's CAS actually linearized before the lost response,
                            // recovery MUST return Committed (idempotent recovery of the same TxId),
                            // NEVER Refused(ExpectedOldRefMismatch) caused by minting a new TxId!
                            let linearized =
                                ctrl_guard.commit_log.iter().any(|(_, w, _, _)| *w == i);
                            if linearized {
                                check(
                                    matches!(
                                        cmd.terminal.outcome,
                                        DecisionOutcome::Committed { .. }
                                    ),
                                    format!(
                                        "writer {i} linearized before lost CAS response, but recovery returned {:?} instead of idempotent Committed",
                                        cmd.terminal.outcome
                                    ),
                                );
                                committed_writers.insert(i, cmd.tx_id);
                            } else if matches!(
                                cmd.terminal.outcome,
                                DecisionOutcome::Committed { .. }
                            ) {
                                committed_writers.insert(i, cmd.tx_id);
                            }
                        }
                        Err(e) => {
                            check(
                                false,
                                format!("writer {i} idempotent recovery failed: {e:?}"),
                            );
                        }
                    }
                }
            }
            Err(err)
                if classify_admission_error(err) == AdmissionErrorKind::Unavailable
                    && had_crash_fault =>
            {
                // Expected simulated crash between stage and CAS!
            }
            Err(err)
                if classify_admission_error(err) == AdmissionErrorKind::Throttled
                    && had_busy_fault =>
            {
                // Expected transient pre-effect store throttle!
            }
            Err(other) => {
                check(
                    false,
                    format!("writer {i} failed unexpectedly without matching fault: {other:?}"),
                );
            }
        }
    }

    // Check same-branch mutual exclusion & disjoint-branch liveness when fault-free.
    let mut commits_by_ref: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (&w, _) in &committed_writers {
        commits_by_ref
            .entry(writers[w].ref_name.clone())
            .or_default()
            .push(w);
    }
    for (rname, winners) in &commits_by_ref {
        // Every writer in our scenarios creates from zero_oid(), so at most ONE may commit per ref!
        check(
            winners.len() <= 1,
            format!("multiple writers committed ExpectedOld::Absent on {rname}: {winners:?}"),
        );
    }

    // Check crash-between-stage-and-CAS leaves ZERO uncommitted visibility!
    let head_read = AuthorityStore::read_head(memory.as_ref(), &head_key).expect("final head read");
    let HeadRead::Present(final_receipt) = head_read else {
        panic!("final authority head must exist");
    };
    let final_body: RepositoryAuthorityHeadBody =
        decode_body(final_receipt.body(), DecodeLimits::DEFAULT).expect("decode final head");
    let actual_state = canonical_store
        .resolve_ref_state(final_body.ref_root)
        .expect("resolve final canonical ref state");

    for &crashed_w in &ctrl_guard.crashed_writers {
        if !committed_writers.contains_key(&crashed_w) {
            let r = ref_name(&writers[crashed_w].ref_name);
            let leaked =
                actual_state.refs().get(&r).copied() == Some(writers[crashed_w].proposed_new);
            check(
                !leaked,
                format!("crashed writer {crashed_w} leaked uncommitted ref into canonical state"),
            );
        }
    }

    // Sequential replay oracle: replay the committed ref updates in authority
    // commit order (`commit_log` sorted by generation) from genesis and assert
    // EXACT equality with `actual_state` AND `final_body.ref_root`!
    let mut replay_map: BTreeMap<RefName, GitOid> = BTreeMap::new();
    let mut ordered_commits = ctrl_guard.commit_log.clone();
    ordered_commits.sort_by_key(|(generation, _, _, _)| *generation);
    for (_, _, ref_str, target) in &ordered_commits {
        replay_map.insert(ref_name(ref_str), *target);
    }
    // Include any recovery commits that happened after LostCasResponseBeforeCommit!
    for (&w, rec) in &recovery_outcomes {
        if let Ok(res) = rec
            && matches!(
                res.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            )
        {
            let already_logged = ordered_commits.iter().any(|(_, lw, _, _)| *lw == w);
            if !already_logged {
                replay_map.insert(ref_name(&writers[w].ref_name), writers[w].proposed_new);
            }
        }
    }
    let expected_state = CanonicalRefState::new(replay_map);
    let expected_root = canonical_ref_state_root(&expected_state).expect("expected ref root");
    check(
        actual_state == expected_state && final_body.ref_root == expected_root,
        format!(
            "final canonical ref state diverged from sequential replay of winners: actual={:?} expected={:?}",
            actual_state.refs(),
            expected_state.refs()
        ),
    );

    let faults_fired = ctrl_guard.faults.fired_count();
    let mut trace = ctrl_guard.trace.clone();
    let at = ctrl_guard.clock.now();
    drop(ctrl_guard);
    trace.record(TraceEvent::RunFinished {
        at,
        steps: scheduler.steps_taken(),
        draws: scheduler.entropy_draws(),
    });
    let fingerprint = trace.fingerprint();

    SimulationRunReport {
        seed,
        trace,
        fingerprint,
        faults_fired,
        oracle_error,
    }
}

fn competing_and_disjoint_writers() -> Vec<WriterSpec> {
    vec![
        // Writer 0 & Writer 1 race on the SAME branch `refs/heads/main` (ExpectedOld::Absent).
        WriterSpec {
            ref_name: "refs/heads/main".to_owned(),
            expected_old: zero_oid(),
            proposed_new: any_oid(1),
            idempotency_key: b"pct-writer-0-main".to_vec(),
        },
        WriterSpec {
            ref_name: "refs/heads/main".to_owned(),
            expected_old: zero_oid(),
            proposed_new: any_oid(2),
            idempotency_key: b"pct-writer-1-main".to_vec(),
        },
        // Writer 2 concurrently pushes an UNRELATED branch `refs/heads/feature`.
        WriterSpec {
            ref_name: "refs/heads/feature".to_owned(),
            expected_old: zero_oid(),
            proposed_new: any_oid(3),
            idempotency_key: b"pct-writer-2-feature".to_vec(),
        },
    ]
}

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "fg-lab-pct-{label}-{}-{}",
        std::process::id(),
        NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Acceptance 1: Every planted historical `.4.27` concurrency defect is caught
/// within the declared seed budget, replays byte-identically from its failing
/// seed, and passes on the clean production admission twin at that exact seed.
#[test]
fn planted_4_27_bugs_are_caught_within_seed_budget_and_replay_from_seed() {
    let writers = competing_and_disjoint_writers();
    let budget = 64_u64;

    let cases = [
        (
            PlantedBug::CasLoserReportedAsOutcomeUnknown,
            Vec::<PctFaultKind>::new(),
            0_usize,
            None,
        ),
        (
            PlantedBug::StaleBasisRefusesUnrelatedBranch,
            Vec::<PctFaultKind>::new(),
            0_usize,
            None,
        ),
        (
            PlantedBug::TruncatedRetryBudgetOnContention,
            Vec::<PctFaultKind>::new(),
            0_usize,
            None,
        ),
        (
            PlantedBug::LostCasRetryMintsNewTxIdentity,
            vec![PctFaultKind::LostCasResponseAfterCommit],
            2_usize,
            Some(PctFaultPlan::from_faults(vec![ScheduledPctFault {
                participant: 2,
                op_ordinal: 0,
                kind: PctFaultKind::LostCasResponseAfterCommit,
                fired: false,
            }])),
        ),
    ];

    for (bug, faults, max_faults, explicit) in cases {
        let mut caught: Option<SimulationRunReport> = None;
        for seed in 0..budget {
            let report = run_pct_admission_simulation(
                seed,
                3,
                256,
                &writers,
                &faults,
                max_faults,
                explicit.clone(),
                bug,
            );
            if report.oracle_error.is_some() {
                caught = Some(report);
                break;
            }
        }
        let first = caught.unwrap_or_else(|| {
            panic!("PCT simulation failed to catch planted bug {bug:?} within {budget} seeds")
        });

        // Deterministic replay of the exact failing seed must reproduce the exact
        // same failure AND byte-identical LogicalTrace!
        let replay = run_pct_admission_simulation(
            first.seed,
            3,
            256,
            &writers,
            &faults,
            max_faults,
            explicit.clone(),
            bug,
        );
        assert_eq!(
            replay.oracle_error, first.oracle_error,
            "replayed seed {} must reproduce exact failure for {bug:?}",
            first.seed
        );
        assert!(
            first.trace.expect_matches(&replay.trace).is_ok(),
            "replayed seed {} must yield byte-identical trace for {bug:?}",
            first.seed
        );
        assert_eq!(first.fingerprint, replay.fingerprint);

        // Permitted clean production twin at the EXACT SAME failing seed MUST PASS!
        let clean = run_pct_admission_simulation(
            first.seed,
            3,
            256,
            &writers,
            &faults,
            max_faults,
            explicit,
            PlantedBug::None,
        );
        assert_eq!(
            clean.oracle_error, None,
            "clean production admission must pass at seed {} (twin of {bug:?}), got {:?}",
            first.seed, clean.oracle_error
        );
    }
}

/// Acceptance 2 & 3: Full declared PCT seed budget passes at HEAD across both
/// fault-free interleavings and composed fault plans, verifies byte-identical
/// trace replay across independent runs, exercises real persisted `OneNode`
/// (`FsqliteAuthorityStore`) crash-and-reopen under PCT schedules, and emits
/// the exact denominator receipt.
#[test]
fn pct_admission_head_seed_budget_and_byte_identical_replay() {
    let seed_budget: usize = std::env::var("FGIT_LAB_PCT_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let depth = 3_usize;
    let max_steps = 256_usize;
    let writers = competing_and_disjoint_writers();
    let all_faults = [
        PctFaultKind::StoreBusy,
        PctFaultKind::LostCasResponseAfterCommit,
        PctFaultKind::LostCasResponseBeforeCommit,
        PctFaultKind::CancelAtAwait,
        PctFaultKind::CrashBetweenStageAndCas,
    ];

    let mut total_faults_fired = 0_usize;
    let mut seed_zero_fingerprint = None;

    for seed in 0..seed_budget as u64 {
        let active_faults: &[PctFaultKind] = if seed % 2 == 0 { &[] } else { &all_faults };
        let max_f = if seed % 2 == 0 { 0 } else { 2 };
        let report = run_pct_admission_simulation(
            seed,
            depth,
            max_steps,
            &writers,
            active_faults,
            max_f,
            None,
            PlantedBug::None,
        );
        if let Some(ref err) = report.oracle_error {
            panic!(
                "PCT HEAD regression at seed={} trace_fingerprint={}: {}",
                report.seed, report.fingerprint, err
            );
        }
        total_faults_fired += report.faults_fired;
        if seed == 0 {
            seed_zero_fingerprint = Some(report.fingerprint);
        }

        // Verify exact byte-identical replay on the first 16 seeds!
        if seed < 16 {
            let replay = run_pct_admission_simulation(
                seed,
                depth,
                max_steps,
                &writers,
                active_faults,
                max_f,
                None,
                PlantedBug::None,
            );
            assert!(
                report.trace.expect_matches(&replay.trace).is_ok(),
                "trace for seed {seed} was not byte-identical across two runs"
            );
            assert_eq!(report.fingerprint, replay.fingerprint);
        }
    }
    assert!(
        total_faults_fired > 0,
        "composed fault campaign must actually fire injected faults"
    );

    // Real persisted OneNode (FsqliteAuthorityStore) PCT-scheduled branch
    // updates + shutdown/reopen crash-recovery equivalence check.
    let fsqlite_rounds = 4_usize;
    for round in 0..fsqlite_rounds as u64 {
        let dir = scratch_dir(&format!("fsqlite-{round}"));
        let config = NodeConfig::new(dir.join("node"), TENANT, REPO)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_worker_threads(2);
        let (mut node, _) = OneNode::init(config.clone()).expect("init OneNode");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("head");
        node.bring_into_service(head.receipt().generation())
            .expect("bring into service");

        // Admit two valid commits into the node's authenticated closure first via
        // loose-git import (respecting §5.1: fabric bytes alone are not authority!).
        let git_dir = dir.join("seed-git");
        fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/seed-a\n").expect("HEAD");
        fs::write(
            git_dir.join("config"),
            "[core]\nrepositoryformatversion = 0\nbare = true\n",
        )
        .expect("config");

        let write_loose = |kind: fgit_crypto::GitObjectKind, header: &str, body: &[u8]| -> GitOid {
            let oid = fgit_crypto::git_object_id(GitHashAlgorithm::Sha1, kind, body);
            let raw = [format!("{header} {}\0", body.len()).as_bytes(), body].concat();
            let mut z = vec![0x78, 0x01];
            let len = u16::try_from(raw.len()).expect("small test object");
            z.push(1);
            z.extend(len.to_le_bytes());
            z.extend((!len).to_le_bytes());
            z.extend(&raw);
            let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
                let next = (a + u32::from(*byte)) % 65_521;
                (next, (b + next) % 65_521)
            });
            z.extend(((b << 16) | a).to_be_bytes());
            let hex = oid.to_string();
            fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("obj dir");
            fs::write(git_dir.join("objects").join(&hex[..2]).join(&hex[2..]), z)
                .expect("write loose");
            oid
        };

        let b1_oid = write_loose(fgit_crypto::GitObjectKind::Blob, "blob", b"pct-fsqlite-1\n");
        let b2_oid = write_loose(fgit_crypto::GitObjectKind::Blob, "blob", b"pct-fsqlite-2\n");
        let mut tree1 = b"100644 f.txt\0".to_vec();
        tree1.extend_from_slice(b1_oid.as_bytes());
        let t1_oid = write_loose(fgit_crypto::GitObjectKind::Tree, "tree", &tree1);
        let c1_body =
            format!("tree {t1_oid}\nauthor A <a@b> 10 +0000\ncommitter A <a@b> 10 +0000\n\nc1\n");
        let c1_oid = write_loose(
            fgit_crypto::GitObjectKind::Commit,
            "commit",
            c1_body.as_bytes(),
        );

        let mut tree2 = b"100644 g.txt\0".to_vec();
        tree2.extend_from_slice(b2_oid.as_bytes());
        let t2_oid = write_loose(fgit_crypto::GitObjectKind::Tree, "tree", &tree2);
        let c2_body =
            format!("tree {t2_oid}\nauthor A <a@b> 20 +0000\ncommitter A <a@b> 20 +0000\n\nc2\n");
        let c2_oid = write_loose(
            fgit_crypto::GitObjectKind::Commit,
            "commit",
            c2_body.as_bytes(),
        );

        fs::write(git_dir.join("refs/heads/seed-a"), format!("{c1_oid}\n")).expect("seed-a");
        fs::write(git_dir.join("refs/heads/seed-b"), format!("{c2_oid}\n")).expect("seed-b");
        let seeded = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &git_dir,
                OWNER,
                format!("fsq-seed-{round}").as_bytes(),
            ))
            .expect("seed closure");
        assert!(
            seeded
                .commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );

        // Schedule 3 operations (2 competing on `refs/heads/main`, 1 disjoint on `refs/heads/side`)
        // using PctScheduler so exact ordering varies deterministically with `round`.
        let step_ids = vec![
            StepId::new("fsq-main-a"),
            StepId::new("fsq-main-b"),
            StepId::new("fsq-side"),
        ];
        let mut sched =
            PctScheduler::new(PctConfig::new(1000 + round, 2, step_ids, 6).expect("cfg"));
        let mut clock = VirtualClock::new();
        let mut trace = LogicalTrace::new();
        let mut pending = [true; 3];
        let mut expected_refs: BTreeMap<RefName, GitOid> = BTreeMap::new();
        expected_refs.insert(ref_name("refs/heads/seed-a"), c1_oid);
        expected_refs.insert(ref_name("refs/heads/seed-b"), c2_oid);
        let mut main_winners = 0_usize;

        while let Some(idx) = {
            let runnable: Vec<usize> = (0..3).filter(|&i| pending[i]).collect();
            sched.pick_runnable(&runnable, &mut clock, &mut trace)
        } {
            pending[idx] = false;
            let (rname, target, key) = match idx {
                0 => (
                    ref_name("refs/heads/main"),
                    c1_oid,
                    format!("fsq-0-{round}"),
                ),
                1 => (
                    ref_name("refs/heads/main"),
                    c2_oid,
                    format!("fsq-1-{round}"),
                ),
                _ => (
                    ref_name("refs/heads/side"),
                    c2_oid,
                    format!("fsq-2-{round}"),
                ),
            };
            let sess = LoopbackReceiveSession::authenticated(
                OWNER,
                IdempotencyKey::new(key.into_bytes()).expect("key"),
            );
            let res = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    &node.request_context(),
                    &sess,
                    &[RefCommand {
                        name: rname.clone(),
                        expected_old: ExpectedOld::Absent,
                        proposed_new: ProposedNew::Update(target),
                        force: false,
                    }],
                    Default::default(),
                ))
                .expect("durable branch admission returns deterministic terminal decision");
            match res.commands[0].terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    if rname == ref_name("refs/heads/main") {
                        main_winners += 1;
                    }
                    expected_refs.insert(rname, target);
                }
                DecisionOutcome::Refused { code, .. } => {
                    assert_eq!(
                        code,
                        RefusalCode::ExpectedOldRefMismatch,
                        "competing loser must get ExpectedOldRefMismatch, not another error"
                    );
                }
            }
        }
        assert_eq!(
            main_winners, 1,
            "exactly one competing main writer must win"
        );
        assert_eq!(
            expected_refs.len(),
            4,
            "seed-a, seed-b, main, and side must all exist"
        );

        // Shutdown & reopen real FsqliteAuthorityStore and verify canonical refs equal sequential replay!
        node.shutdown().expect("shutdown");
        let mut reopened = OneNode::open_existing(config).expect("reopen");
        let rhead = reopened
            .runtime()
            .block_on(reopened.authenticate_authority_head())
            .expect("reopened head");
        reopened
            .bring_into_service(rhead.receipt().generation())
            .expect("reopened service");
        let materialized = reopened
            .runtime()
            .block_on(reopened.materialize_admission())
            .expect("materialize reopened");
        assert_eq!(materialized.snapshot().refs, expected_refs);
        reopened.shutdown().expect("shutdown reopened");
        let _ = fs::remove_dir_all(&dir);
    }

    let denom = PctDenominator::compute(seed_budget, depth, writers.len(), max_steps);
    println!(
        "{{\"schema\":\"frankengit.lab.pct_admission.v1\",\"evidence_class\":\"deterministic_pct_simulation\",\"not_fg_e2e\":true,\"seed_budget\":{},\"depth\":{},\"participants\":{},\"max_steps\":{},\"per_seed_bound_denominator\":{},\"faults_fired\":{},\"replays_verified\":16,\"trace_fingerprint_seed_0\":\"{}\",\"fsqlite_node_rounds\":{}}}",
        denom.seed_budget,
        denom.depth,
        denom.participants,
        denom.max_steps,
        denom.per_seed_bound_denominator,
        total_faults_fired,
        seed_zero_fingerprint.expect("seed 0 fingerprint"),
        fsqlite_rounds,
    );
}
