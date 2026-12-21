#![forbid(unsafe_code)]
//! FG-083b: Merge-queue invalidation, deterministic Lab schedule race matrix,
//! reply-loss recovery, and flat-combiner queue-head contention campaign
//! (`frankengit-fg083b-merge-queue-races-ipfh`).
//!
//! Drives the production `fgit-admission` native merge-queue admission path
//! (`admit_queue_async`, `admit_queue_head_refresh_async`, `admit_landing_async`,
//! `admit_candidate_landing_async`, `protection::admit_async`, `read_queue_at`),
//! `fgit-forge` speculative batch/receipt freshness & deterministic queue replay,
//! `fgit-lab` deterministic schedules, and `fgit-txn::combiner::FlatCombiner`
//! over `MemoryAuthorityStore` + `CanonicalAdmissionProjection`.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::sync::{Arc, Mutex};

use fgit_admission::evidence::{
    DecisionEvidenceBodies, RefusalEvidenceBodies, evidence_root, principal_snapshot_id,
};
use fgit_admission::merge::NativeMergeBasis;
use fgit_admission::merge::native::objects::{
    MergeObjectLimits, validate_fast_forward_objects, validate_merge_objects,
};
use fgit_admission::merge::native::protection::{self};
use fgit_admission::merge::native::pull_request::{
    PullRequestProjection, admit_pull_request_async,
};
use fgit_admission::merge::native::queue::{
    QueueCandidateLandingCommand, QueueHeadRefreshCommand, QueueLandingCommand,
    admit_candidate_landing_async, admit_landing_async, admit_queue_async,
    admit_queue_head_refresh_async, read_queue_at,
};
use fgit_admission::merge::native::{
    NativeMergeIntent, NativeMergeProjection, delivery, legacy_genesis_root,
};
use fgit_admission::{
    AdmissionContext, AdmissionError, AdmissionEvidence, AdmissionLimits, AdmissionProjection,
    AdmissionSnapshot, AdmissionSnapshotProjection, AsyncAdmissionProjection,
    CanonicalAdmissionProjection, CanonicalAdmissionStore, CanonicalRefState, CommitEvidence,
    CommitMaterialization, PermittedObjectClosure, ProjectionFailure, RefusalMaterialization,
    ValidatedClosure, canonical_ref_state_root,
};
use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityStore,
    AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness, HeadInit, HeadKey, HeadRead,
    HeadReadReceipt, IdempotencyKey, ImmutableKey, ImmutableRead, MemoryAuthorityStore, PutOutcome,
    StoreInstanceId, TerminalOutcome, initialize_repository,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{
    CanonicalBody, CryptoBodyIdentity, DecodeLimits, RepositoryAuthorityHeadBody,
    RepositoryConfigurationBody, body_id, decode_body, encode_body,
};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::aggregate::{AggregateVersion, ExpectedVersion, PullRequestNumber, QueueNumber};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::{ForgeEvent, ForgeEventPayload, NativeMerge};
use fgit_forge::merge::MergedTree;
use fgit_forge::merge_queue::{
    BatchStatus, DequeueReason, MergeQueueSnapshot, QueueAction, QueueBatchEntry, QueueBatchId,
    QueueBatchReceipt, QueueCommand, QueueCommandAction, SpeculativeBatchPlan,
    SpeculativeMergeStep, assemble_batch_landing_package,
};
use fgit_forge::{ForgeRefusal, MergeSide, WorkspaceEpoch};
use fgit_git_object::ObjectType;
use fgit_lab::{LabSchedule, StepId};
use fgit_pack::{CanonicalObjectSource, CanonicalPackObject, PackWriteError};
use fgit_reference::intent::TransactionRequest;
use fgit_resource::kinds::{LaneSlot, PreparedTxnSlot};
use fgit_resource::{
    Grade, LeakDisposition, ObligationLedger, RegionId, ReservedObligation, ResourceVector,
};
use fgit_txn::combiner::{BatchBounds, FlatCombiner};
use fgit_txn::lanes::{
    ConflictWitness, LaneCapacity, LaneId, PreparedAttemptOutcome, PreparedCapsule, PriorityClass,
    WitnessDomain, WritableLane,
};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::identity::{PreparedTxnCapsuleId, TxId as IdentityTxId};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, Digest, GitHashAlgorithm, GitOid, HeadGeneration,
    PolicyEpoch, PrincipalId, RefName, RefusalCode, RegistryEpoch, RepositoryAuthorityHeadId,
    RepositoryId, RootLayoutVersion, TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;

const REF_NAMESPACE: &[u8] = b"frankengit/admission/ref-state/v1/";
const CLOSURE_NAMESPACE: &[u8] = b"frankengit/admission/object-closure/v1/";
const EVENT_NAMESPACE: &[u8] = b"frankengit/admission/forge-event-batch/v1/";
const FIXTURE_ALGO: u16 = 0xfff1;

fn ref_name(bytes: &[u8]) -> RefName {
    RefName::try_new(bytes).expect("valid ref name")
}

fn digest(byte: u8) -> Digest {
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("sha256 algorithm id"),
        DigestBytes::try_new(&[byte; 32]).expect("32-byte digest"),
    )
}

fn immutable_key(namespace: &[u8], repository: RepositoryId, root: Digest) -> ImmutableKey {
    ImmutableKey::new(
        [
            namespace,
            repository.as_bytes(),
            &root.algorithm().code_point().to_be_bytes(),
            root.bytes().as_bytes(),
        ]
        .concat(),
    )
    .expect("bounded immutable key")
}

const fn is_committed(out: &TerminalOutcome) -> bool {
    matches!(out.outcome, DecisionOutcome::Committed { .. })
}

const fn refusal_code(out: &TerminalOutcome) -> Option<RefusalCode> {
    match out.outcome {
        DecisionOutcome::Refused { code, .. } => Some(code),
        DecisionOutcome::Committed { .. } => None,
    }
}

fn poll_ready<F: Future>(future: F) -> F::Output {
    let mut future = Box::pin(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(result) => result,
        std::task::Poll::Pending => panic!("model authority unexpectedly suspended"),
    }
}

struct RaceModel {
    backend: MemoryAuthorityStore,
    before_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    cas_attempts: Mutex<Vec<(AuthorityVersionToken, CasOutcome)>>,
}

impl RaceModel {
    fn new(instance: u64) -> Self {
        Self {
            backend: MemoryAuthorityStore::new(StoreInstanceId::from_raw(instance)),
            before_publish: Mutex::new(None),
            cas_attempts: Mutex::new(Vec::new()),
        }
    }

    fn arm_before_publish(&self, hook: impl FnOnce() + Send + 'static) {
        *self.before_publish.lock().expect("before_publish lock") = Some(Box::new(hook));
    }

    fn stage<B: CanonicalBody>(
        &self,
        repo: RepositoryId,
        namespace: &[u8],
        body: &B,
    ) -> Result<Digest, RefusalCode> {
        let root = evidence_root(body)?;
        let frame = encode_body(body).map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        match self
            .backend
            .put_if_absent(&immutable_key(namespace, repo, root), &frame)
            .map_err(|_| RefusalCode::DurabilityProfileUnavailable)?
        {
            PutOutcome::Created | PutOutcome::IdenticalRetry => Ok(root),
            PutOutcome::Conflict => Err(RefusalCode::EvidenceInvalid),
        }
    }

    fn stage_principal_snapshot(
        &self,
        repo: RepositoryId,
        snapshot: &fgit_admission::evidence::PrincipalSnapshotRecord,
    ) -> Result<Digest, RefusalCode> {
        let namespace = b"frankengit/admission/principal-snapshot/v1/";
        match snapshot {
            fgit_admission::evidence::PrincipalSnapshotRecord::Legacy(body) => {
                self.stage(repo, namespace, body)
            }
            fgit_admission::evidence::PrincipalSnapshotRecord::Authenticated(body) => {
                self.stage(repo, namespace, body)
            }
            fgit_admission::evidence::PrincipalSnapshotRecord::Agent(body) => {
                self.stage(repo, namespace, body)
            }
        }
    }

    fn read<B: CanonicalBody>(
        &self,
        repo: RepositoryId,
        namespace: &[u8],
        root: Digest,
    ) -> Result<B, RefusalCode> {
        let ImmutableRead::Present(frame) = self
            .backend
            .read_immutable(&immutable_key(namespace, repo, root))
            .map_err(|_| RefusalCode::DurabilityProfileUnavailable)?
        else {
            return Err(RefusalCode::EvidenceMissing);
        };
        let body = decode_body::<B>(&frame, DecodeLimits::DEFAULT)
            .map_err(|_| RefusalCode::EvidenceInvalid)?;
        if evidence_root(&body)? != root {
            return Err(RefusalCode::EvidenceInvalid);
        }
        Ok(body)
    }

    fn configuration(&self, root: Digest) -> Result<RepositoryConfigurationBody, RefusalCode> {
        let body = fgit_authority::read_repository_configuration(&self.backend, &root).map_err(
            |error| match error {
                fgit_authority::OutcomeFailure::ConfigurationUnresolvable => {
                    RefusalCode::EvidenceMissing
                }
                _ => RefusalCode::EvidenceInvalid,
            },
        )?;
        if evidence_root(&body)? != root {
            return Err(RefusalCode::EvidenceInvalid);
        }
        Ok(body)
    }

    fn publish(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        let hook = self
            .before_publish
            .lock()
            .expect("before_publish lock")
            .take();
        if let Some(hook) = hook {
            hook();
        }
        let result = self
            .backend
            .publish_head_with_outcomes(key, expected, generation, body, outcomes, witness);
        if let Ok(outcome) = &result {
            self.cas_attempts
                .lock()
                .expect("cas_attempts lock")
                .push((expected, outcome.clone()));
        }
        result
    }
}

impl AsyncAuthorityStore for RaceModel {
    type Context = ();
    fn instance_id(&self) -> StoreInstanceId {
        self.backend.instance_id()
    }
    fn limits(&self) -> AuthorityLimits {
        self.backend.limits()
    }
    fn put_if_absent(
        &self,
        (): &(),
        key: &ImmutableKey,
        body: &[u8],
    ) -> impl Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        std::future::ready(self.backend.put_if_absent(key, body))
    }
    fn read_immutable(
        &self,
        (): &(),
        key: &ImmutableKey,
    ) -> impl Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        std::future::ready(self.backend.read_immutable(key))
    }
    fn initialize_head(
        &self,
        (): &(),
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        std::future::ready(self.backend.initialize_head(key, generation, body))
    }
    fn read_head(
        &self,
        (): &(),
        key: &HeadKey,
    ) -> impl Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        std::future::ready(self.backend.read_head(key))
    }
    fn compare_exchange_head(
        &self,
        (): &(),
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        std::future::ready(
            self.backend
                .compare_exchange_head(key, expected, generation, body),
        )
    }
    fn publish_head_with_outcomes(
        &self,
        (): &(),
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> impl Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        std::future::ready(self.publish(key, expected, generation, body, outcomes, witness))
    }
    fn authenticate_head_receipt(
        &self,
        (): &(),
        receipt: &HeadReadReceipt,
    ) -> impl Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        std::future::ready(self.backend.authenticate_head_receipt(receipt))
    }
}

struct Commitments {
    store: Arc<RaceModel>,
    repository: RepositoryId,
}

impl CanonicalAdmissionStore for Commitments {
    fn resolve_ref_state(&self, root: Digest) -> Result<CanonicalRefState, RefusalCode> {
        self.store.read(self.repository, REF_NAMESPACE, root)
    }
    fn stage_ref_state(&self, root: Digest, state: CanonicalRefState) -> Result<(), RefusalCode> {
        if self.store.stage(self.repository, REF_NAMESPACE, &state)? != root {
            return Err(RefusalCode::EvidenceInvalid);
        }
        Ok(())
    }
    fn resolve_permitted_object_closure(
        &self,
        root: Digest,
    ) -> Result<PermittedObjectClosure, RefusalCode> {
        self.store.read(self.repository, CLOSURE_NAMESPACE, root)
    }
    fn stage_permitted_object_closure(
        &self,
        root: Digest,
        closure: PermittedObjectClosure,
    ) -> Result<(), RefusalCode> {
        if self
            .store
            .stage(self.repository, CLOSURE_NAMESPACE, &closure)?
            != root
        {
            return Err(RefusalCode::EvidenceInvalid);
        }
        Ok(())
    }
    fn resolve_hidden_ref_policy(&self, root: Digest) -> Result<RefVisibility, RefusalCode> {
        let configuration = self.store.configuration(root)?;
        let mut policy = RefVisibility::new();
        for rule in &configuration.hidden_ref_rules {
            policy
                .push_rule(rule, &fgit_wire::WireLimits::default())
                .map_err(|_| RefusalCode::EvidenceInvalid)?;
        }
        Ok(policy)
    }
}

struct DerivedEvidence {
    store: Arc<RaceModel>,
    context: AdmissionContext,
}

impl AdmissionEvidence for DerivedEvidence {
    fn commit_evidence(
        &self,
        basis: &PublicationBasis,
        request: &TransactionRequest,
        fold: &fgit_txn::TransactionFoldReport,
    ) -> Result<CommitEvidence, RefusalCode> {
        let bodies = DecisionEvidenceBodies::derive(&self.context, basis, request, fold)?;
        let repo = self.context.repository_id;
        self.store
            .stage_principal_snapshot(repo, bodies.principal_snapshot())?;
        Ok(CommitEvidence {
            principal_snapshot_id: principal_snapshot_id(bodies.principal_snapshot())?,
            forge_event_batch_root: self.store.stage(
                repo,
                EVENT_NAMESPACE,
                bodies.forge_event_batch(),
            )?,
            policy_decision_root: self.store.stage(
                repo,
                b"frankengit/admission/policy-decision/v1/",
                bodies.policy_decision().base(),
            )?,
            invariant_evidence_root: self.store.stage(
                repo,
                b"frankengit/admission/invariant-evidence/v1/",
                bodies.invariant_evidence(),
            )?,
            outbox_effect_root: self.store.stage(
                repo,
                b"frankengit/admission/outbox-effect-batch/v1/",
                bodies.outbox_effect_batch(),
            )?,
            retention_delta_root: self.store.stage(
                repo,
                b"frankengit/admission/retention-delta/v1/",
                bodies.retention_delta(),
            )?,
        })
    }
    fn refusal_evidence(
        &self,
        basis: &PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> Result<RefusalMaterialization, RefusalCode> {
        let bodies = RefusalEvidenceBodies::derive(&self.context, basis, tx_id, code)?;
        self.store
            .stage_principal_snapshot(self.context.repository_id, bodies.principal_snapshot())?;
        Ok(RefusalMaterialization {
            policy_epoch: basis.body().policy_epoch,
            detail: format!("merge queue race campaign: {code:?}"),
            evidence_root: self.store.stage(
                self.context.repository_id,
                b"frankengit/admission/refusal-evidence/v1/",
                bodies.refusal_evidence(),
            )?,
        })
    }
}

#[derive(Default)]
struct ObjectBag(BTreeMap<GitOid, CanonicalPackObject>);

impl CanonicalObjectSource for ObjectBag {
    fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
        self.0
            .get(id)
            .cloned()
            .ok_or(PackWriteError::MissingCanonicalObject(*id))
    }
}

impl ObjectBag {
    fn insert(&mut self, format: GitHashAlgorithm, kind: GitObjectKind, body: Vec<u8>) -> GitOid {
        let id = git_object_id(format, kind, &body);
        let obj_type = match kind {
            GitObjectKind::Blob => ObjectType::Blob,
            GitObjectKind::Tree => ObjectType::Tree,
            GitObjectKind::Commit => ObjectType::Commit,
            GitObjectKind::Tag => ObjectType::Tag,
        };
        self.0.insert(
            id,
            CanonicalPackObject::new(id, obj_type, body, Vec::new(), 0, 0),
        );
        id
    }

    fn tree(&mut self, format: GitHashAlgorithm, entries: &[(&str, &str, GitOid)]) -> GitOid {
        let body: Vec<u8> = entries
            .iter()
            .flat_map(|(mode, name, id)| {
                [
                    format!("{mode} {name}\0").into_bytes(),
                    id.as_bytes().to_vec(),
                ]
                .concat()
            })
            .collect();
        self.insert(format, GitObjectKind::Tree, body)
    }

    fn commit(&mut self, tree: GitOid, parents: &[GitOid], label: &str) -> GitOid {
        let parents: String = parents.iter().map(|p| format!("parent {p}\n")).collect();
        let body = format!(
            "tree {tree}\n{parents}author QueueRace <queue@example.invalid> 1700000000 +0000\n\
             committer QueueRace <queue@example.invalid> 1700000000 +0000\n\n{label}\n"
        );
        self.insert(tree.algorithm(), GitObjectKind::Commit, body.into_bytes())
    }
}

struct QueueRaceProjection {
    canonical: CanonicalAdmissionProjection<Commitments, DerivedEvidence>,
    store: Arc<RaceModel>,
    objects: Arc<ObjectBag>,
    selected_objects: BTreeSet<GitOid>,
    object_format: GitHashAlgorithm,
}

impl QueueRaceProjection {
    fn resolved_basis(
        &self,
        basis: &PublicationBasis,
        authenticated: &AuthenticatedHead,
    ) -> Result<NativeMergeBasis, ProjectionFailure> {
        let snapshot = self
            .canonical
            .snapshot(basis, authenticated)
            .map_err(ProjectionFailure::Unavailable)?;
        let configuration = self
            .store
            .configuration(basis.body().configuration_root)
            .map_err(ProjectionFailure::Unavailable)?;
        let refs: CanonicalRefState = self
            .store
            .read(
                basis.body().repository_id,
                REF_NAMESPACE,
                basis.body().ref_root,
            )
            .map_err(ProjectionFailure::Unavailable)?;
        if refs.refs() != &snapshot.refs
            || configuration.object_format != self.object_format
            || fgit_admission::ref_state_root(configuration.root_layout, &refs)
                .map_err(ProjectionFailure::Unavailable)?
                != basis.body().ref_root
        {
            return Err(ProjectionFailure::Unavailable(
                RefusalCode::AuthorityReceiptStale,
            ));
        }
        let delivery_state =
            poll_ready(delivery::read_in(self.store.as_ref(), &(), basis, &|| {
                false
            }))
            .map_err(|error| {
                ProjectionFailure::Unavailable(match error {
                    AdmissionError::AsyncProjectionUnavailable(code) => code,
                    _ => RefusalCode::EvidenceInvalid,
                })
            })?;
        let (selected_closure, _) = poll_ready(
            fgit_admission::merge::native::read_carried_object_closure_in(
                self.store.as_ref(),
                &(),
                basis,
                configuration.root_layout,
            ),
        )
        .map_err(|error| {
            ProjectionFailure::Unavailable(match error {
                AdmissionError::AsyncProjectionUnavailable(code) => code,
                _ => RefusalCode::EvidenceInvalid,
            })
        })?;
        Ok(NativeMergeBasis {
            refs,
            selected_closure,
            root_layout: configuration.root_layout,
            forge: delivery_state.forge,
            outbox: delivery_state.outbox,
        })
    }
}

impl AsyncAdmissionProjection<RaceModel> for QueueRaceProjection {
    fn snapshot_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<AdmissionSnapshot, ProjectionFailure>> + Send + 'a {
        std::future::ready(
            self.canonical
                .snapshot(basis, authenticated)
                .map_err(ProjectionFailure::Unavailable),
        )
    }
    fn materialize_commit_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        basis: &'a PublicationBasis,
        request: &'a TransactionRequest,
        fold: &'a fgit_txn::TransactionFoldReport,
        closure: &'a ValidatedClosure,
    ) -> impl Future<Output = Result<CommitMaterialization, ProjectionFailure>> + Send + 'a {
        std::future::ready(
            self.canonical
                .materialize_commit(basis, request, fold, closure),
        )
    }
    fn materialize_refusal_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        basis: &'a PublicationBasis,
        tx_id: TxId,
        code: RefusalCode,
    ) -> impl Future<Output = Result<RefusalMaterialization, ProjectionFailure>> + Send + 'a {
        std::future::ready(
            self.canonical
                .materialize_refusal(basis, tx_id, code)
                .map_err(ProjectionFailure::Unavailable),
        )
    }
}

impl NativeMergeProjection<RaceModel> for QueueRaceProjection {
    fn merge_checkpoint(&self, (): &()) -> Result<(), RefusalCode> {
        Ok(())
    }
    fn resolve_merge_basis_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
    ) -> impl Future<Output = Result<NativeMergeBasis, ProjectionFailure>> + Send + 'a {
        std::future::ready(self.resolved_basis(basis, authenticated))
    }
    fn validate_merge_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        _: &'a PublicationBasis,
        _: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        std::future::ready(validate_merge_objects(
            self.objects.as_ref(),
            intent.merge().expect("valid native merge intent"),
            MergeObjectLimits::default(),
            &mut || true,
        ))
    }

    fn validate_fast_forward_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        _: &'a PublicationBasis,
        _: &'a AuthenticatedHead,
        intent: &'a NativeMergeIntent,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        // The object bag also holds staged candidates. A fast-forward may
        // reach only the objects selected before those candidates were built.
        let result = validate_fast_forward_objects(
            self.objects.as_ref(),
            intent.merge().expect("valid fast-forward intent"),
            MergeObjectLimits::default(),
            &mut || true,
        )
        .and_then(|closure| {
            if closure.objects.is_subset(&self.selected_objects) {
                Ok(closure)
            } else {
                Err(ProjectionFailure::Refuse(
                    RefusalCode::ObjectClosureIncomplete,
                ))
            }
        });
        std::future::ready(result)
    }
}

impl PullRequestProjection<RaceModel> for QueueRaceProjection {
    fn validate_pull_request_async<'a>(
        &'a self,
        _: &'a RaceModel,
        (): &'a (),
        basis: &'a PublicationBasis,
        authenticated: &'a AuthenticatedHead,
        command: &'a PullRequestCommand,
    ) -> impl Future<Output = Result<ValidatedClosure, ProjectionFailure>> + Send + 'a {
        std::future::ready((|| {
            let selected = self.resolved_basis(basis, authenticated)?;
            if selected.refs.refs().get(&command.data.source_ref) != Some(&command.data.source_tip)
                || selected.refs.refs().get(&command.data.target_ref)
                    != Some(&command.data.target_tip)
            {
                return Err(ProjectionFailure::Refuse(RefusalCode::TargetRefMoved));
            }
            let objects = self.selected_objects.clone();
            let root = fgit_admission::permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))
            .map_err(ProjectionFailure::Unavailable)?;
            Ok(ValidatedClosure {
                objects,
                object_closure_root: root,
            })
        })())
    }
}

struct QueueFixture {
    store: Arc<RaceModel>,
    objects: Arc<ObjectBag>,
    selected_objects: BTreeSet<GitOid>,
    format: GitHashAlgorithm,
    head_key: HeadKey,
    tenant_id: TenantId,
    repository_id: RepositoryId,
    principal_id: PrincipalId,
    base: GitOid,
    target_t0: GitOid,
    pr7_ff_tip: GitOid,
    pr9_div_tip: GitOid,
    pr11_ff_tip: GitOid,
    pr9_cand_on_t0: GitOid,
    pr9_cand_on_t1: GitOid,
}

impl QueueFixture {
    fn new(format: GitHashAlgorithm, instance: u64) -> Self {
        let mut bag = ObjectBag::default();
        let b_base = bag.insert(format, GitObjectKind::Blob, b"base\n".to_vec());
        let b_pr7 = bag.insert(format, GitObjectKind::Blob, b"pr7\n".to_vec());
        let b_pr9 = bag.insert(format, GitObjectKind::Blob, b"pr9\n".to_vec());
        let b_pr11 = bag.insert(format, GitObjectKind::Blob, b"pr11\n".to_vec());

        let t_base = bag.tree(format, &[("100644", "base.txt", b_base)]);
        let base = bag.commit(t_base, &[], "base");
        let target_t0 = base;

        // PR #7: fast-forward child of target_t0 modifying pr7.txt.
        let t_pr7 = bag.tree(
            format,
            &[("100644", "base.txt", b_base), ("100644", "pr7.txt", b_pr7)],
        );
        let pr7_ff_tip = bag.commit(t_pr7, &[target_t0], "pr7 fast-forward");

        // PR #9: divergent branch rooted at target_t0 adding pr9.txt.
        let t_pr9 = bag.tree(
            format,
            &[("100644", "base.txt", b_base), ("100644", "pr9.txt", b_pr9)],
        );
        let pr9_div_tip = bag.commit(t_pr9, &[target_t0], "pr9 divergent");

        // PR #11: third candidate rooted at target_t0 adding pr11.txt.
        let t_pr11 = bag.tree(
            format,
            &[
                ("100644", "base.txt", b_base),
                ("100644", "pr11.txt", b_pr11),
            ],
        );
        let pr11_ff_tip = bag.commit(t_pr11, &[target_t0], "pr11 candidate");

        // Selected objects before any prepared candidate merges.
        let selected_objects: BTreeSet<GitOid> = bag.0.keys().copied().collect();

        // Candidate for PR #9 on T0 (two-parent merge of T0 and pr9_div_tip).
        let pr9_cand_on_t0 = bag.commit(t_pr9, &[target_t0, pr9_div_tip], "merge pr9 onto t0");

        // Candidate for PR #9 on T1 (= pr7_ff_tip): real clean merged tree combining pr7 + pr9.
        let t_pr7_pr9 = bag.tree(
            format,
            &[
                ("100644", "base.txt", b_base),
                ("100644", "pr7.txt", b_pr7),
                ("100644", "pr9.txt", b_pr9),
            ],
        );
        let pr9_cand_on_t1 = bag.commit(t_pr7_pr9, &[pr7_ff_tip, pr9_div_tip], "merge pr9 onto t1");

        let head_key = HeadKey::new(format!("queue-race-{instance}/head").into_bytes())
            .expect("valid head key");
        let tenant_id = TenantId::from_bytes([11; 16]);
        let repository_id = RepositoryId::from_bytes([22; 16]);
        let principal_id = PrincipalId::from_bytes([33; 16]);

        let store = Arc::new(RaceModel::new(instance));
        let refs = CanonicalRefState::new_with_head_target(
            BTreeMap::from([
                (ref_name(b"refs/heads/main"), target_t0),
                (ref_name(b"refs/heads/pr7"), pr7_ff_tip),
                (ref_name(b"refs/heads/pr9"), pr9_div_tip),
                (ref_name(b"refs/heads/pr11"), pr11_ff_tip),
            ]),
            ref_name(b"refs/heads/main"),
        )
        .expect("canonical initial refs");
        let ref_root = canonical_ref_state_root(&refs).expect("ref root");
        assert_eq!(
            store
                .stage(repository_id, REF_NAMESPACE, &refs)
                .expect("stage initial refs"),
            ref_root
        );
        let configuration_root = fgit_authority::stage_repository_configuration(
            &store.backend,
            &RepositoryConfigurationBody {
                root_layout: RootLayoutVersion::LegacyWholeBody,
                object_format: format,
                hidden_ref_rules: Vec::new(),
            },
        )
        .expect("stage repository configuration");
        let genesis = RepositoryAuthorityHeadBody {
            repository_id,
            generation: HeadGeneration::FIRST,
            predecessor_head_id: None,
            decision_tail_id: None,
            latest_decision_sequence: None,
            latest_committed_rcr_id: None,
            latest_repository_sequence: None,
            ref_root,
            forge_position_root: legacy_genesis_root(repository_id, b"forge-position"),
            outcome_index_root: digest(16),
            retention_root: digest(17),
            outbox_root: legacy_genesis_root(repository_id, b"outbox"),
            configuration_root,
            policy_epoch: PolicyEpoch::FIRST,
            format_registry_epoch: RegistryEpoch::FIRST,
            last_checkpoint_id: None,
        };
        initialize_repository(&store.backend, &head_key, &genesis).expect("init repo");

        Self {
            store,
            objects: Arc::new(bag),
            selected_objects,
            format,
            head_key,
            tenant_id,
            repository_id,
            principal_id,
            base,
            target_t0,
            pr7_ff_tip,
            pr9_div_tip,
            pr11_ff_tip,
            pr9_cand_on_t0,
            pr9_cand_on_t1,
        }
    }

    fn context(&self, key: &str) -> AdmissionContext {
        AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: self.principal_id,
            idempotency_key: IdempotencyKey::new(key.as_bytes().to_vec()).expect("key"),
            object_format: self.format,
        }
    }

    fn projection(&self, context: &AdmissionContext) -> QueueRaceProjection {
        QueueRaceProjection {
            store: self.store.clone(),
            canonical: CanonicalAdmissionProjection::new(
                Commitments {
                    store: self.store.clone(),
                    repository: context.repository_id,
                },
                DerivedEvidence {
                    store: self.store.clone(),
                    context: context.clone(),
                },
            ),
            objects: self.objects.clone(),
            selected_objects: self.selected_objects.clone(),
            object_format: context.object_format,
        }
    }

    fn current_basis(&self) -> PublicationBasis {
        let HeadRead::Present(receipt) = self
            .store
            .backend
            .read_head(&self.head_key)
            .expect("read head")
        else {
            panic!("initialized repository must have head");
        };
        let auth = self
            .store
            .backend
            .authenticate_head_receipt(&receipt)
            .expect("authenticate head");
        let body = auth.body().expect("head body");
        let raw_id = body_id(&CryptoBodyIdentity, &body).expect("head id");
        let head_id =
            RepositoryAuthorityHeadId::from_internal_object_id(raw_id).expect("authority head id");
        PublicationBasis::new(head_id, body)
    }

    fn current_refs(&self) -> CanonicalRefState {
        let basis = self.current_basis();
        self.store
            .read(self.repository_id, REF_NAMESPACE, basis.body().ref_root)
            .expect("read current refs")
    }

    fn current_queue(&self, number: QueueNumber) -> Option<MergeQueueSnapshot> {
        let basis = self.current_basis();
        poll_ready(read_queue_at(
            self.store.as_ref(),
            &(),
            &basis,
            number,
            &|_| true,
            &|| false,
        ))
        .expect("read queue")
    }

    fn open_pr(&self, num: u64, source: &[u8], source_tip: GitOid, key: &str) {
        let ctx = self.context(key);
        let proj = self.projection(&ctx);
        let cmd = PullRequestCommand {
            number: PullRequestNumber::try_new(num).expect("pr num"),
            expected_version: ExpectedVersion::NewStream,
            action: PullRequestAction::Open,
            data: PullRequestData {
                source_ref: ref_name(source),
                target_ref: ref_name(b"refs/heads/main"),
                source_tip,
                target_tip: self.target_t0,
                title: format!("PR {num}"),
                body: format!("Race fixture PR {num}"),
            },
        };
        let out = poll_ready(admit_pull_request_async(
            self.store.as_ref(),
            &(),
            &ctx,
            &cmd,
            AdmissionLimits::default(),
            &proj,
        ))
        .expect("open pr succeeds");
        assert!(is_committed(&out));
    }

    fn admit_queue(
        &self,
        key: &str,
        command: &QueueCommand,
    ) -> Result<TerminalOutcome, AdmissionError> {
        let ctx = self.context(key);
        let proj = self.projection(&ctx);
        poll_ready(admit_queue_async(
            self.store.as_ref(),
            &(),
            &ctx,
            command,
            AdmissionLimits::default(),
            &proj,
        ))
    }

    fn enqueue_cmd(
        &self,
        expected_version: ExpectedVersion,
        pr: u64,
        source: &[u8],
        source_tip: GitOid,
        priority: u32,
    ) -> QueueCommand {
        QueueCommand {
            number: QueueNumber::FIRST,
            target_ref: ref_name(b"refs/heads/main"),
            expected_version,
            action: QueueCommandAction::Enqueue {
                pull_request: PullRequestNumber::try_new(pr).expect("pr"),
                expected_pull_request_version: AggregateVersion::FIRST,
                source_ref: ref_name(source),
                head_tip: source_tip,
                expected_target_tip: self.target_t0,
                priority,
            },
        }
    }
}

/// Campaign 1: Target-branch movement under queued candidates invalidates stale
/// landings and speculative plans with ZERO stale lands, across both SHA-1 and
/// SHA-256, including a live CAS-boundary race where the target moves after the
/// candidate reads its authenticated snapshot.
#[test]
fn target_branch_movement_invalidates_queued_candidates_zero_stale_lands() {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let fix = Arc::new(QueueFixture::new(format, 100 + idx as u64));
        fix.open_pr(7, b"refs/heads/pr7", fix.pr7_ff_tip, "open-7");
        fix.open_pr(9, b"refs/heads/pr9", fix.pr9_div_tip, "open-9");

        // Enqueue PR #7 (priority 0) and PR #9 (priority 10) -> order [9, 7], then reorder to [7, 9].
        assert!(is_committed(
            &fix.admit_queue(
                "enq-7",
                &fix.enqueue_cmd(
                    ExpectedVersion::NewStream,
                    7,
                    b"refs/heads/pr7",
                    fix.pr7_ff_tip,
                    0,
                ),
            )
            .expect("enq 7")
        ));
        assert!(is_committed(
            &fix.admit_queue(
                "enq-9",
                &fix.enqueue_cmd(
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    9,
                    b"refs/heads/pr9",
                    fix.pr9_div_tip,
                    10,
                ),
            )
            .expect("enq 9")
        ));
        assert_eq!(
            fix.current_queue(QueueNumber::FIRST)
                .expect("queue")
                .deterministic_order(),
            vec![
                PullRequestNumber::try_new(9).expect("9"),
                PullRequestNumber::try_new(7).expect("7"),
            ]
        );
        assert!(is_committed(
            &fix.admit_queue(
                "reorder-7-9",
                &QueueCommand {
                    number: QueueNumber::FIRST,
                    target_ref: ref_name(b"refs/heads/main"),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(2).expect("2"),
                    ),
                    action: QueueCommandAction::Reorder {
                        order: vec![
                            PullRequestNumber::try_new(7).expect("7"),
                            PullRequestNumber::try_new(9).expect("9"),
                        ],
                    },
                },
            )
            .expect("reorder")
        ));

        // Race PR #9's stale-base candidate (computed against T0) against PR #7 landing T0 -> T1
        // RIGHT BEFORE PR #9's CAS publication!
        let fix_for_hook = Arc::clone(&fix);
        fix.store.arm_before_publish(move || {
            let ctx7 = fix_for_hook.context("land-pr7-moves-target");
            let proj7 = fix_for_hook.projection(&ctx7);
            let cmd7 = QueueLandingCommand {
                number: QueueNumber::FIRST,
                expected_version: AggregateVersion::try_new(3).expect("v3"),
                expected_policy_epoch: PolicyEpoch::FIRST,
                pull_request: PullRequestNumber::try_new(7).expect("7"),
                expected_pull_request_version: AggregateVersion::FIRST,
                source_ref: ref_name(b"refs/heads/pr7"),
                head_tip: fix_for_hook.pr7_ff_tip,
                target_ref: ref_name(b"refs/heads/main"),
                expected_target_tip: fix_for_hook.target_t0,
            };
            let out7 = poll_ready(admit_landing_async(
                fix_for_hook.store.as_ref(),
                &(),
                &ctx7,
                &cmd7,
                AdmissionLimits::default(),
                &proj7,
            ))
            .expect("pr7 fast-forward land succeeds");
            assert!(
                is_committed(&out7),
                "fresh PR 7 must move main before the competing CAS, got {:?}",
                out7.outcome
            );
        });

        // PR #9 attempts to land candidate built on T0 while PR #7 races ahead and moves main -> T1.
        let ctx9_stale = fix.context("land-pr9-stale-on-t0");
        let proj9_stale = fix.projection(&ctx9_stale);
        let stale_cand_cmd = QueueCandidateLandingCommand {
            number: QueueNumber::FIRST,
            expected_version: AggregateVersion::try_new(3).expect("v3"),
            expected_policy_epoch: PolicyEpoch::FIRST,
            pull_request: PullRequestNumber::try_new(9).expect("9"),
            expected_pull_request_version: AggregateVersion::FIRST,
            merge: NativeMerge {
                source_ref: ref_name(b"refs/heads/pr9"),
                source_tip: fix.pr9_div_tip,
                base_tip: fix.base,
                target_ref: ref_name(b"refs/heads/main"),
                target_tip_before: fix.target_t0,
                merge_commit: fix.pr9_cand_on_t0,
            },
        };
        let out9_stale = poll_ready(admit_candidate_landing_async(
            fix.store.as_ref(),
            &(),
            &ctx9_stale,
            &stale_cand_cmd,
            AdmissionLimits::default(),
            &proj9_stale,
        ))
        .expect("stale landing reaches terminal refusal");
        assert!(
            matches!(
                refusal_code(&out9_stale),
                Some(
                    RefusalCode::EvidenceStale
                        | RefusalCode::TargetRefMoved
                        | RefusalCode::ProtectedRefTransitionDenied
                )
            ),
            "stale T0 candidate MUST refuse after target moved to T1, got {:?}",
            out9_stale.outcome
        );

        // Even with updated queue version (v5), landing PR #9 against old target T0 MUST refuse!
        let ctx9_stale_v5 = fix.context("land-pr9-stale-base-v5");
        let proj9_stale_v5 = fix.projection(&ctx9_stale_v5);
        let mut stale_v5_cmd = stale_cand_cmd.clone();
        stale_v5_cmd.expected_version = AggregateVersion::try_new(5).expect("v5");
        let out9_stale_v5 = poll_ready(admit_candidate_landing_async(
            fix.store.as_ref(),
            &(),
            &ctx9_stale_v5,
            &stale_v5_cmd,
            AdmissionLimits::default(),
            &proj9_stale_v5,
        ))
        .expect("stale-base v5 landing reaches terminal refusal");
        assert_eq!(
            refusal_code(&out9_stale_v5),
            Some(RefusalCode::TargetRefMoved)
        );

        // Verify ZERO stale lands: main is still exactly pr7_ff_tip (T1), queue still holds [9].
        assert_eq!(
            fix.current_refs().refs().get(&ref_name(b"refs/heads/main")),
            Some(&fix.pr7_ff_tip)
        );
        let q_after_refusals = fix.current_queue(QueueNumber::FIRST).expect("queue");
        assert_eq!(q_after_refusals.version.get(), 5);
        assert_eq!(
            q_after_refusals.deterministic_order(),
            vec![PullRequestNumber::try_new(9).expect("9")]
        );

        // Adjacent permitted twin: explicitly refresh PR #9's recorded target to T1, then land
        // the freshly prepared candidate built onto ACTUAL base T1.
        let ctx_ref = fix.context("refresh-pr9-to-t1");
        let proj_ref = fix.projection(&ctx_ref);
        let refresh_cmd = QueueHeadRefreshCommand {
            number: QueueNumber::FIRST,
            expected_queue_version: AggregateVersion::try_new(5).expect("v5"),
            expected_policy_epoch: PolicyEpoch::FIRST,
            expected_recorded_target_tip: fix.target_t0,
            pull_request: PullRequestCommand {
                number: PullRequestNumber::try_new(9).expect("9"),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: PullRequestAction::Update,
                data: PullRequestData {
                    source_ref: ref_name(b"refs/heads/pr9"),
                    target_ref: ref_name(b"refs/heads/main"),
                    source_tip: fix.pr9_div_tip,
                    target_tip: fix.pr7_ff_tip,
                    title: "PR 9".to_owned(),
                    body: "Race fixture PR 9".to_owned(),
                },
            },
        };
        assert!(is_committed(
            &poll_ready(admit_queue_head_refresh_async(
                fix.store.as_ref(),
                &(),
                &ctx_ref,
                &refresh_cmd,
                AdmissionLimits::default(),
                &proj_ref,
            ))
            .expect("refresh succeeds")
        ));

        let ctx9_fresh = fix.context("land-pr9-fresh-on-t1");
        let proj9_fresh = fix.projection(&ctx9_fresh);
        let fresh_cmd = QueueCandidateLandingCommand {
            number: QueueNumber::FIRST,
            expected_version: AggregateVersion::try_new(5).expect("v5"),
            expected_policy_epoch: PolicyEpoch::FIRST,
            pull_request: PullRequestNumber::try_new(9).expect("9"),
            expected_pull_request_version: AggregateVersion::try_new(2).expect("pr v2"),
            merge: NativeMerge {
                source_ref: ref_name(b"refs/heads/pr9"),
                source_tip: fix.pr9_div_tip,
                base_tip: fix.base,
                target_ref: ref_name(b"refs/heads/main"),
                target_tip_before: fix.pr7_ff_tip,
                merge_commit: fix.pr9_cand_on_t1,
            },
        };
        assert!(is_committed(
            &poll_ready(admit_candidate_landing_async(
                fix.store.as_ref(),
                &(),
                &ctx9_fresh,
                &fresh_cmd,
                AdmissionLimits::default(),
                &proj9_fresh,
            ))
            .expect("fresh T1 candidate lands cleanly")
        ));
        assert_eq!(
            fix.current_refs().refs().get(&ref_name(b"refs/heads/main")),
            Some(&fix.pr9_cand_on_t1)
        );
        assert!(fix.current_queue(QueueNumber::FIRST).expect("q").is_empty());
    }
}

/// Campaign 2: Policy-snapshot movement under queued candidates invalidates
/// candidates sealed against the previous `PolicyEpoch` (both mid-CAS race and
/// sequential stale epoch) with ZERO stale lands.
#[test]
fn policy_snapshot_movement_invalidates_queued_candidates_zero_stale_lands() {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let fix = Arc::new(QueueFixture::new(format, 200 + idx as u64));
        fix.open_pr(7, b"refs/heads/pr7", fix.pr7_ff_tip, "open-7");
        assert!(is_committed(
            &fix.admit_queue(
                "enq-7",
                &fix.enqueue_cmd(
                    ExpectedVersion::NewStream,
                    7,
                    b"refs/heads/pr7",
                    fix.pr7_ff_tip,
                    0,
                ),
            )
            .expect("enq 7")
        ));

        // Arm a concurrent policy-epoch advancement (1 -> 2) RIGHT BEFORE PR #7's
        // landing CAS publishes!
        let fix_for_hook = Arc::clone(&fix);
        fix.store.arm_before_publish(move || {
            let ctx_pol = fix_for_hook.context("advance-policy-epoch-mid-race");
            let proj_pol = fix_for_hook.projection(&ctx_pol);
            let pol_cmd = ProtectionCommand {
                expected_version: ExpectedVersion::NewStream,
                expected_epoch: PolicyEpoch::FIRST,
                protection: ReviewProtection {
                    administrators: vec![fix_for_hook.principal_id],
                    branches: Vec::new(),
                    ref_policy: None,
                },
            };
            let out_pol = poll_ready(protection::admit_async(
                fix_for_hook.store.as_ref(),
                &(),
                &ctx_pol,
                &pol_cmd,
                AdmissionLimits::default(),
                &proj_pol,
            ))
            .expect("policy advancement commits");
            assert!(is_committed(&out_pol));
        });

        let ctx_land = fix.context("land-pr7-under-epoch-1");
        let proj_land = fix.projection(&ctx_land);
        let stale_epoch_cmd = QueueLandingCommand {
            number: QueueNumber::FIRST,
            expected_version: AggregateVersion::FIRST,
            expected_policy_epoch: PolicyEpoch::FIRST,
            pull_request: PullRequestNumber::try_new(7).expect("7"),
            expected_pull_request_version: AggregateVersion::FIRST,
            source_ref: ref_name(b"refs/heads/pr7"),
            head_tip: fix.pr7_ff_tip,
            target_ref: ref_name(b"refs/heads/main"),
            expected_target_tip: fix.target_t0,
        };
        let raced_out = poll_ready(admit_landing_async(
            fix.store.as_ref(),
            &(),
            &ctx_land,
            &stale_epoch_cmd,
            AdmissionLimits::default(),
            &proj_land,
        ))
        .expect("raced policy landing reaches terminal refusal");
        assert_eq!(refusal_code(&raced_out), Some(RefusalCode::EvidenceStale));
        // Zero stale lands: main is untouched and PR #7 remains queued at version 1.
        assert_eq!(
            fix.current_refs().refs().get(&ref_name(b"refs/heads/main")),
            Some(&fix.target_t0)
        );
        assert_eq!(
            fix.current_basis().body().policy_epoch,
            PolicyEpoch::try_new(2).expect("epoch 2")
        );
        assert_eq!(
            fix.current_queue(QueueNumber::FIRST)
                .expect("queue")
                .deterministic_order(),
            vec![PullRequestNumber::try_new(7).expect("7")]
        );

        // Adjacent permitted twin: landing with the observed fresh policy epoch (2) succeeds.
        let ctx_fresh = fix.context("land-pr7-under-epoch-2");
        let proj_fresh = fix.projection(&ctx_fresh);
        let mut fresh_cmd = stale_epoch_cmd;
        fresh_cmd.expected_policy_epoch = PolicyEpoch::try_new(2).expect("epoch 2");
        // The object is still readable in the bag. Removing it from the
        // admitted set must prevent even an otherwise current landing.
        let ctx_missing = fix.context("land-pr7-unselected");
        let mut missing = fix.projection(&ctx_missing);
        assert!(missing.selected_objects.remove(&fix.pr7_ff_tip));
        let denied = poll_ready(admit_landing_async(
            fix.store.as_ref(),
            &(),
            &ctx_missing,
            &fresh_cmd,
            AdmissionLimits::default(),
            &missing,
        ))
        .expect("unselected fast-forward reaches terminal refusal");
        assert_eq!(
            refusal_code(&denied),
            Some(RefusalCode::ObjectClosureIncomplete)
        );
        assert_eq!(
            fix.current_refs().refs().get(&ref_name(b"refs/heads/main")),
            Some(&fix.target_t0)
        );

        let fresh = poll_ready(admit_landing_async(
            fix.store.as_ref(),
            &(),
            &ctx_fresh,
            &fresh_cmd,
            AdmissionLimits::default(),
            &proj_fresh,
        ))
        .expect("fresh policy epoch landing succeeds");
        assert!(
            is_committed(&fresh),
            "landing under the current policy must commit, got {:?}",
            fresh.outcome
        );
        assert_eq!(
            fix.current_refs().refs().get(&ref_name(b"refs/heads/main")),
            Some(&fix.pr7_ff_tip)
        );
    }
}

/// Campaign 3: A candidate whose speculative check passed (`SpeculativePass`)
/// on top of a prior queued entry MUST refuse when its real base changes (prior
/// entry dropped or target branch advanced), and recomputing against the actual
/// base produces a distinct `QueueBatchId` that lands cleanly.
#[test]
fn speculative_pass_candidate_whose_real_base_changed_must_retest_never_lands_stale() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mk_oid = |byte: u8| {
            let width = match format {
                GitHashAlgorithm::Sha1 => 20,
                GitHashAlgorithm::Sha256 => 32,
            };
            GitOid::from_hex(format, &format!("{byte:02x}").repeat(width)).expect("oid")
        };
        let target = ref_name(b"refs/heads/main");
        let base_t0 = mk_oid(0x10);
        let base_t1 = mk_oid(0x11);
        let pr11 = PullRequestNumber::try_new(11).expect("11");
        let pr12 = PullRequestNumber::try_new(12).expect("12");
        let pr11_tip = mk_oid(0x21);
        let pr12_tip = mk_oid(0x22);
        let spec_11 = mk_oid(0x31);
        let spec_12_on_11 = mk_oid(0x32);
        let spec_12_on_t1 = mk_oid(0x42);

        let entries_train = vec![
            QueueBatchEntry {
                pull_request: pr11,
                source_ref: ref_name(b"refs/heads/pr11"),
                head_tip: pr11_tip,
            },
            QueueBatchEntry {
                pull_request: pr12,
                source_ref: ref_name(b"refs/heads/pr12"),
                head_tip: pr12_tip,
            },
        ];
        let old_batch_id =
            QueueBatchId::compute(&target, base_t0, &entries_train).expect("train batch id");
        let step_11 = SpeculativeMergeStep {
            pull_request: pr11,
            expected_pull_request_version: AggregateVersion::try_new(2).expect("v2"),
            candidate_source_ref: ref_name(b"refs/heads/pr11"),
            candidate_tip: pr11_tip,
            projected_base_tip: base_t0,
            merge_base_tip: mk_oid(0x01),
            resulting_speculative_tip: spec_11,
            workspace_epoch: WorkspaceEpoch::from_u64(4),
            merged_tree: MergedTree {
                entries: Vec::new(),
            },
        };
        let step_12 = SpeculativeMergeStep {
            pull_request: pr12,
            expected_pull_request_version: AggregateVersion::try_new(2).expect("v2"),
            candidate_source_ref: ref_name(b"refs/heads/pr12"),
            candidate_tip: pr12_tip,
            projected_base_tip: spec_11,
            merge_base_tip: mk_oid(0x01),
            resulting_speculative_tip: spec_12_on_11,
            workspace_epoch: WorkspaceEpoch::from_u64(4),
            merged_tree: MergedTree {
                entries: Vec::new(),
            },
        };
        let train_plan = SpeculativeBatchPlan {
            batch_id: old_batch_id,
            target_ref: target.clone(),
            initial_target_tip: base_t0,
            final_target_tip: spec_12_on_11,
            steps: vec![step_11, step_12.clone()],
        };
        let pass_receipt = QueueBatchReceipt {
            batch_id: old_batch_id,
            target_ref: target.clone(),
            base_tip: base_t0,
            resulting_tip: spec_12_on_11,
            entries: entries_train,
            status: BatchStatus::SpeculativePass,
            timestamp_epoch: 1_700_000_000,
        };
        let tips = BTreeMap::from([(pr11, pr11_tip), (pr12, pr12_tip)]);

        // Before base movement: valid speculative pass.
        pass_receipt
            .check_validity(&target, base_t0)
            .expect("valid on original base");
        train_plan
            .check_freshness(base_t0, &tips, WorkspaceEpoch::from_u64(4))
            .expect("fresh on original base");

        // Now PR #11 fails/dequeues or main moves to base_t1 -> PR #12's real base is base_t1,
        // NOT spec_11! Every freshness check MUST refuse fail-closed.
        assert!(matches!(
            pass_receipt.check_validity(&target, base_t1),
            Err(ForgeRefusal::MergeStale {
                reference: MergeSide::Target,
                ..
            })
        ));
        assert!(matches!(
            train_plan.check_freshness(base_t1, &tips, WorkspaceEpoch::from_u64(4)),
            Err(ForgeRefusal::MergeStale {
                reference: MergeSide::Target,
                ..
            })
        ));
        assert!(matches!(
            step_12.check_validity(pr12_tip, base_t1, WorkspaceEpoch::from_u64(4)),
            Err(ForgeRefusal::MergeStale {
                reference: MergeSide::Target,
                ..
            })
        ));
        assert!(matches!(
            step_12.check_validity(pr12_tip, spec_11, WorkspaceEpoch::from_u64(5)),
            Err(ForgeRefusal::WorkspaceMoved { .. })
        ));
        assert!(matches!(
            step_12.check_validity(mk_oid(0x99), spec_11, WorkspaceEpoch::from_u64(4)),
            Err(ForgeRefusal::MergeStale {
                reference: MergeSide::Source,
                ..
            })
        ));

        // Recompute PR #12 on its ACTUAL new base `base_t1` -> distinct BatchId, clean landing package.
        let recomputed_entries = vec![QueueBatchEntry {
            pull_request: pr12,
            source_ref: ref_name(b"refs/heads/pr12"),
            head_tip: pr12_tip,
        }];
        let new_batch_id =
            QueueBatchId::compute(&target, base_t1, &recomputed_entries).expect("recomputed id");
        assert_ne!(
            new_batch_id, old_batch_id,
            "recomputing after base change must mint a strictly distinct QueueBatchId"
        );
        let recomputed_plan = SpeculativeBatchPlan {
            batch_id: new_batch_id,
            target_ref: target.clone(),
            initial_target_tip: base_t1,
            final_target_tip: spec_12_on_t1,
            steps: vec![SpeculativeMergeStep {
                pull_request: pr12,
                expected_pull_request_version: AggregateVersion::try_new(2).expect("v2"),
                candidate_source_ref: ref_name(b"refs/heads/pr12"),
                candidate_tip: pr12_tip,
                projected_base_tip: base_t1,
                merge_base_tip: mk_oid(0x01),
                resulting_speculative_tip: spec_12_on_t1,
                workspace_epoch: WorkspaceEpoch::from_u64(5),
                merged_tree: MergedTree {
                    entries: Vec::new(),
                },
            }],
        };
        let tips_12 = BTreeMap::from([(pr12, pr12_tip)]);
        recomputed_plan
            .check_freshness(base_t1, &tips_12, WorkspaceEpoch::from_u64(5))
            .expect("recomputed plan is fresh on actual base");
        let pkg = assemble_batch_landing_package(
            &recomputed_plan,
            QueueNumber::FIRST,
            AggregateVersion::try_new(4).expect("v4"),
            base_t1,
            vec![spec_12_on_t1],
        )
        .expect("recomputed landing package assembles cleanly");
        assert_eq!(pkg.target_ref_intent.expected_tip, base_t1);
        assert_eq!(pkg.target_ref_intent.new_tip, spec_12_on_t1);
    }
}

fn seeded_indices(len: usize, mut seed: u64) -> Vec<usize> {
    let mut indices: Vec<usize> = (0..len).collect();
    for end in (1..indices.len()).rev() {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let modulus = u64::try_from(end + 1).expect("bounded");
        let idx = usize::try_from(seed % modulus).expect("bounded");
        indices.swap(end, idx);
    }
    indices
}

/// Campaign 4: Concurrent enqueue races under deterministic `fgit-lab`
/// schedules prove exactly-one CAS winner per version, deterministic named
/// tie-breaks `(priority DESC, enqueued_version ASC, pull_request ASC)`,
/// explicit reorder preservation, dequeue cancellation, and reply-loss
/// idempotency recovery.
#[test]
fn concurrent_enqueue_races_under_lab_schedules_preserve_named_tie_breaks_and_reply_loss_recovery()
{
    let seeds = [
        0x083B_0001_u64,
        0x083B_0002,
        0x083B_0003,
        0x083B_0004,
        0x083B_0005,
        0x083B_0006,
    ];
    let mut observed_orders = BTreeSet::new();

    for (run_idx, seed) in seeds.into_iter().enumerate() {
        let format = if run_idx % 2 == 0 {
            GitHashAlgorithm::Sha1
        } else {
            GitHashAlgorithm::Sha256
        };
        let fix = Arc::new(QueueFixture::new(format, 300 + run_idx as u64));
        fix.open_pr(7, b"refs/heads/pr7", fix.pr7_ff_tip, "open-7");
        fix.open_pr(9, b"refs/heads/pr9", fix.pr9_div_tip, "open-9");
        fix.open_pr(11, b"refs/heads/pr11", fix.pr11_ff_tip, "open-11");

        // Three contenders: PR #9 has high priority (10); PR #7 and PR #11 share priority (5).
        let specs = [
            (
                7_u64,
                b"refs/heads/pr7".as_slice(),
                fix.pr7_ff_tip,
                5_u32,
                "enq-7",
            ),
            (
                9_u64,
                b"refs/heads/pr9".as_slice(),
                fix.pr9_div_tip,
                10_u32,
                "enq-9",
            ),
            (
                11_u64,
                b"refs/heads/pr11".as_slice(),
                fix.pr11_ff_tip,
                5_u32,
                "enq-11",
            ),
        ];
        let perm = seeded_indices(specs.len(), seed);
        observed_orders.insert(perm.clone());

        // Construct an explicit fgit-lab schedule for the 2-way race at version 0:
        // contender A starts first, pauses before publish, contender B commits v1 first,
        // contender A resumes and loses CAS (EvidenceStale), then retries cleanly at v1.
        let step_a = StepId::new(format!("contender-{}", specs[perm[0]].0));
        let step_b = StepId::new(format!("contender-{}", specs[perm[1]].0));
        let schedule = LabSchedule::explicit(
            vec![step_a.clone(), step_b.clone()],
            vec![step_a.clone(), step_b, step_a],
        )
        .expect("explicit lab schedule");
        let mut cursor = schedule.cursor();
        let a = specs[perm[0]];
        let b = specs[perm[1]];
        let c = specs[perm[2]];

        assert_eq!(
            cursor.next_step().expect("step 1").as_str(),
            format!("contender-{}", a.0)
        );
        let fix_for_hook = Arc::clone(&fix);
        let b_key_v0 = format!("{}-race-v0", b.4);
        let b_cmd_v0 = fix.enqueue_cmd(ExpectedVersion::NewStream, b.0, b.1, b.2, b.3);
        let b_outcome_slot: Arc<Mutex<Option<TerminalOutcome>>> = Arc::new(Mutex::new(None));
        let b_outcome_hook = Arc::clone(&b_outcome_slot);
        let b_key_clone = b_key_v0.clone();
        let b_cmd_clone = b_cmd_v0.clone();
        fix.store.arm_before_publish(move || {
            let out = fix_for_hook
                .admit_queue(&b_key_clone, &b_cmd_clone)
                .expect("raced contender B commits v1");
            *b_outcome_hook.lock().expect("b_out") = Some(out);
        });
        assert_eq!(
            cursor.next_step().expect("step 2").as_str(),
            format!("contender-{}", b.0)
        );
        let a_raced = fix
            .admit_queue(
                &format!("{}-race-v0", a.4),
                &fix.enqueue_cmd(ExpectedVersion::NewStream, a.0, a.1, a.2, a.3),
            )
            .expect("contender A reaches terminal refusal");
        assert_eq!(
            cursor.next_step().expect("step 3").as_str(),
            format!("contender-{}", a.0)
        );
        assert!(cursor.is_exhausted());

        let b_winner = (*b_outcome_slot.lock().expect("b_out")).expect("contender B ran");
        assert!(is_committed(&b_winner));
        assert_eq!(refusal_code(&a_raced), Some(RefusalCode::EvidenceStale));

        // Retry loser A at observed version 1, then admit contender C at version 2.
        let a_retry = fix
            .admit_queue(
                &format!("{}-retry-v1", a.4),
                &fix.enqueue_cmd(
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    a.0,
                    a.1,
                    a.2,
                    a.3,
                ),
            )
            .expect("loser A retry commits at v2");
        assert!(is_committed(&a_retry));
        let c_commit = fix
            .admit_queue(
                &format!("{}-v2", c.4),
                &fix.enqueue_cmd(
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).expect("v2")),
                    c.0,
                    c.1,
                    c.2,
                    c.3,
                ),
            )
            .expect("contender C commits at v3");
        assert!(is_committed(&c_commit));

        // Verify named tie-break: (priority DESC, enqueued_version ASC, pull_request ASC).
        let q = fix.current_queue(QueueNumber::FIRST).expect("queue");
        assert_eq!(q.version.get(), 3);
        let mut expected_entries = q.entries.clone();
        expected_entries.sort_by(|lhs, rhs| {
            rhs.priority
                .cmp(&lhs.priority)
                .then_with(|| lhs.enqueued_version.cmp(&rhs.enqueued_version))
                .then_with(|| lhs.pull_request.cmp(&rhs.pull_request))
        });
        let expected_order: Vec<PullRequestNumber> =
            expected_entries.iter().map(|e| e.pull_request).collect();
        assert_eq!(q.deterministic_order(), expected_order);
        // Priority-10 PR #9 MUST always be head regardless of arrival order!
        assert_eq!(
            q.deterministic_order()[0],
            PullRequestNumber::try_new(9).expect("9")
        );

        // Explicit dequeue cancellation of PR #11 leaves [9, 7].
        assert!(is_committed(
            &fix.admit_queue(
                "cancel-pr11",
                &QueueCommand {
                    number: QueueNumber::FIRST,
                    target_ref: ref_name(b"refs/heads/main"),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(3).expect("v3"),
                    ),
                    action: QueueCommandAction::Dequeue {
                        pull_request: PullRequestNumber::try_new(11).expect("11"),
                        reason: DequeueReason::Withdrawn,
                    },
                },
            )
            .expect("dequeue pr11")
        ));
        let q_after_cancel = fix.current_queue(QueueNumber::FIRST).expect("q");
        assert_eq!(
            q_after_cancel.deterministic_order(),
            vec![
                PullRequestNumber::try_new(9).expect("9"),
                PullRequestNumber::try_new(7).expect("7"),
            ]
        );

        // Reply-loss recovery: replaying B's original v0 key AFTER queue advanced to v4
        // returns the EXACT original committed decision without mutating v4 queue state!
        let b_replay = fix
            .admit_queue(&b_key_v0, &b_cmd_v0)
            .expect("reply-loss replay returns original committed decision");
        assert_eq!(b_replay.decision_sequence, b_winner.decision_sequence);
        assert_eq!(b_replay.outcome, b_winner.outcome);
        assert_eq!(
            fix.current_queue(QueueNumber::FIRST).expect("q"),
            q_after_cancel,
            "reply-loss replay must not mutate current queue state"
        );

        // Key reuse with altered semantics (different priority) MUST fail closed!
        let altered_b_cmd = fix.enqueue_cmd(ExpectedVersion::NewStream, b.0, b.1, b.2, b.3 + 1);
        let conflict = fix.admit_queue(&b_key_v0, &altered_b_cmd);
        assert!(
            conflict.is_err(),
            "reusing original idempotency key with altered priority must fail closed"
        );
    }

    assert!(
        observed_orders.len() > 1,
        "seeded Lab schedules must explore multiple distinct arrival orders"
    );

    // Pure replay tie-break verification for simultaneous priority + reorder preservation.
    let mut snap = MergeQueueSnapshot::new(QueueNumber::FIRST, ref_name(b"refs/heads/main"));
    let pr10 = PullRequestNumber::try_new(10).expect("10");
    let pr20 = PullRequestNumber::try_new(20).expect("20");
    let pr30 = PullRequestNumber::try_new(30).expect("30");
    let tip = GitOid::from_hex(GitHashAlgorithm::Sha1, &"aa".repeat(20)).expect("oid");
    let actor = PrincipalId::from_bytes([7; 16]);
    for (ver, pr, prio) in [(1_u64, pr20, 5_u32), (2, pr10, 5), (3, pr30, 10)] {
        snap.apply_event(&ForgeEvent {
            aggregate: fgit_forge::aggregate::AggregateId::MergeQueue(QueueNumber::FIRST),
            version: AggregateVersion::try_new(ver).expect("v"),
            payload: ForgeEventPayload::MergeQueueChangedNative(
                fgit_forge::event::queue::NativeQueueEvent {
                    queue_number: QueueNumber::FIRST,
                    target_ref: ref_name(b"refs/heads/main"),
                    action: QueueAction::Enqueue {
                        pull_request: pr,
                        source_ref: ref_name(b"refs/heads/topic"),
                        head_tip: tip,
                        enqueued_by: actor,
                        priority: prio,
                    },
                },
            ),
        })
        .expect("enqueue replay");
    }
    // Named tie-break: prio 10 (PR 30), then FIFO version 1 (PR 20) before version 2 (PR 10).
    assert_eq!(snap.deterministic_order(), vec![pr30, pr20, pr10]);
}

fn combiner_tx_id(tag: u8) -> IdentityTxId {
    IdentityTxId::from_digest(
        DigestAlgorithmId::try_new(FIXTURE_ALGO).expect("algo"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag; 32]).expect("body"),
    )
}

fn combiner_capsule_id(tag: u8) -> PreparedTxnCapsuleId {
    PreparedTxnCapsuleId::from_digest(
        DigestAlgorithmId::try_new(FIXTURE_ALGO).expect("algo"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag; 32]).expect("body"),
    )
}

fn queue_head_capsule(tag: u8, refs: &[&[u8]], interactive: bool) -> PreparedCapsule {
    let mut witnesses = BTreeSet::new();
    for r in refs {
        witnesses.insert(
            ConflictWitness::try_new(WitnessDomain::Reference, r.to_vec()).expect("witness"),
        );
    }
    PreparedCapsule::try_new(
        combiner_capsule_id(tag),
        combiner_tx_id(tag),
        if interactive {
            PriorityClass::Interactive
        } else {
            PriorityClass::Normal
        },
        20,
        vec![tag; 16],
        witnesses,
    )
    .expect("bounded queue-head capsule")
}

fn reserve_slot(
    ledger: &ObligationLedger,
    lane: LaneId,
    tx: IdentityTxId,
) -> ReservedObligation<PreparedTxnSlot> {
    let grant = ledger
        .grant(ResourceVector::single(Grade::MemoryBytes, 1))
        .expect("slot grant");
    ledger
        .reserve::<PreparedTxnSlot>(
            LaneSlot {
                lane: lane.get(),
                transaction: tx,
            },
            grant,
        )
        .expect("slot reservation")
}

/// Campaign 5: Queue-head contention through the flat combiner (`fg014`)
/// produces deterministic canonical batching, conflict-graph edges for
/// contending queue heads, zero stale CAS lands under contention, and quiescent
/// obligation settlement across seeded arrival permutations.
#[test]
fn queue_head_contention_with_flat_combiner_is_deterministic_linearizable_and_quiescent() {
    let source_capsules = [
        // Two contending queue-head landings racing on refs/heads/main & refs/queue/main/head.
        queue_head_capsule(1, &[b"refs/heads/main", b"refs/queue/main/head"], true),
        queue_head_capsule(2, &[b"refs/heads/main", b"refs/queue/main/head"], false),
        // Third contender enqueueing onto refs/queue/main/head only.
        queue_head_capsule(3, &[b"refs/queue/main/head"], true),
        // Disjoint sibling queue on refs/heads/release & refs/queue/release/head.
        queue_head_capsule(
            4,
            &[b"refs/heads/release", b"refs/queue/release/head"],
            false,
        ),
    ];

    let seeds = [
        0xF1A7_0001_u64,
        0xF1A7_0002,
        0xF1A7_0003,
        0xF1A7_0004,
        0xF1A7_0005,
        0xF1A7_0006,
    ];

    for (bounds_idx, bounds) in [
        BatchBounds::try_new(8, 8_192, 10).expect("full batch bounds"),
        BatchBounds::try_new(2, 8_192, 10).expect("split bypass bounds"),
    ]
    .into_iter()
    .enumerate()
    {
        let mut expected_inputs: Option<Vec<PreparedAttemptOutcome>> = None;
        let mut expected_conflict_edges = None;
        let mut observed_perms = BTreeSet::new();

        for (offset, seed) in seeds.into_iter().enumerate() {
            let perm = seeded_indices(source_capsules.len(), seed);
            observed_perms.insert(perm.clone());
            let shuffled: Vec<PreparedCapsule> =
                perm.iter().map(|&i| source_capsules[i].clone()).collect();

            let ledger = ObligationLedger::root(
                RegionId::new(8_300 + (bounds_idx as u64) * 100 + offset as u64),
                LeakDisposition::FailFast,
                ResourceVector::single(Grade::MemoryBytes, 64),
            );
            let lane_id = LaneId::new(83);
            let mut lane =
                WritableLane::new(lane_id, LaneCapacity::try_new(16, 8_192).expect("lane cap"));
            for cap in &shuffled {
                lane.append(cap.clone()).expect("append capsule");
            }
            let slots: Vec<_> = shuffled
                .iter()
                .map(|cap| reserve_slot(&ledger, lane_id, cap.transaction_id()))
                .collect();

            let combination = FlatCombiner::new(bounds)
                .combine(
                    lane.seal(slots).expect("matching slots").begin_combining(),
                    25,
                )
                .expect("combiner succeeds");

            // Under full bounds, contending queue-head capsules (tags 1, 2, 3) MUST share conflict
            // edges while disjoint release-queue capsule (tag 4) MUST remain conflict-free.
            if bounds_idx == 0 {
                let batch = combination.batch().expect("full batch present");
                let edges = batch.conflict_graph().edges().to_vec();
                assert!(
                    !edges.is_empty(),
                    "contending queue-head capsules must emit conflict graph edges"
                );
                assert!(
                    !edges.iter().any(|edge| {
                        edge.first() == combiner_tx_id(4) || edge.second() == combiner_tx_id(4)
                    }),
                    "disjoint sibling queue must have no false conflict edge"
                );
                if let Some(prev) = &expected_conflict_edges {
                    assert_eq!(&edges, prev, "conflict graph must be permutation-invariant");
                } else {
                    expected_conflict_edges = Some(edges);
                }
            }

            let mut inputs = combination
                .batch()
                .map_or_else(Vec::new, |b| b.canonical_attempt_outcomes());
            inputs.extend(
                combination
                    .bypasses()
                    .iter()
                    .map(|b| b.attempt().canonical_attempt_outcome()),
            );
            inputs.sort_by_key(PreparedAttemptOutcome::transaction_id);

            if let Some(prev) = &expected_inputs {
                assert_eq!(
                    &inputs, prev,
                    "combiner canonical publication inputs must be deterministic across schedules"
                );
            } else {
                expected_inputs = Some(inputs.clone());
            }

            // Prove linearizability under contending queue-head CAS: two contenders targeting the
            // same predecessor head token produce AT MOST ONE Committed and one PredecessorMismatch!
            let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(830 + offset as u64));
            let key = HeadKey::new(b"fg/head/queue-combiner-race".to_vec()).expect("head key");
            let HeadInit::Created(genesis) = store
                .initialize_head(&key, HeadGeneration::FIRST, b"queue-head-v0")
                .expect("init")
            else {
                panic!("fresh head must create");
            };
            let next_gen = genesis.generation().next().expect("gen 2");
            let first_cas = store
                .compare_exchange_head(&key, genesis.token(), next_gen, inputs[0].canonical_bytes())
                .expect("first cas");
            let second_cas = store
                .compare_exchange_head(&key, genesis.token(), next_gen, inputs[1].canonical_bytes())
                .expect("second cas");
            assert!(matches!(first_cas, CasOutcome::Committed(_)));
            assert!(matches!(second_cas, CasOutcome::PredecessorMismatch));

            // Explicit drain/cancellation settles 100% of PreparedTxnSlot obligations.
            let cancelled = combination.cancel();
            assert_eq!(cancelled.settled_slots().len(), source_capsules.len());
            assert!(ledger.leaks().is_empty());
            assert!(ledger.close().is_quiescent());
        }
        assert!(observed_perms.len() > 1);
    }
}
