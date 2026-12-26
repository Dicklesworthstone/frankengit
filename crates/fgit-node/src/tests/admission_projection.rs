//! Fault injection at a real asynchronous authority read after projection entry.
//! The node, runtime, database, frames, materializer and protection evaluator are
//! production implementations. The adapter selects the one interrupted read;
//! this is deterministic native regression coverage, not a load campaign.

use super::*;
use crate::{
    ADMISSION_REF_STATE_KEY_PREFIX, DurableAdmissionMaterializer, admission_cache_scope,
    async_projection_unavailable,
};
use fgit_admission::ProjectionFailure;
use fgit_authority::{
    AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityVersionToken, CasOutcome,
    DuplicateAbsenceWitness, HeadKey, HeadReadReceipt, ImmutableKey, PutOutcome, StoreInstanceId,
};
use fgit_reference::effect::RefEffect;
use fgit_types::HeadGeneration;
use std::sync::atomic::AtomicBool;

const POSITION_PREFIX: &[u8] = b"frankengit/admission/forge-position-state/v1/";
const CONFIG_PREFIX: &[u8] = fgit_authority::BODY_KEY_PREFIX;

#[derive(Clone, Copy)]
enum Fault {
    Cancel,
    Deadline,
    Absent,
    Corrupt,
    InvalidReceipt,
}

/// Only a matching immutable read is changed. Cancellation goes through the
/// actual request Cx and FrankenSQLite operation, not a fabricated final error.
struct ReadFault<'a> {
    node: &'a OneNode,
    prefix: &'static [u8],
    fault: Fault,
    fired: AtomicBool,
}

impl<'a> ReadFault<'a> {
    fn new(node: &'a OneNode, prefix: &'static [u8], fault: Fault) -> Self {
        Self {
            node,
            prefix,
            fault,
            fired: AtomicBool::new(false),
        }
    }
}

impl AsyncAuthorityStore for ReadFault<'_> {
    type Context = FsqliteCx;

    fn instance_id(&self) -> StoreInstanceId {
        AsyncAuthorityStore::instance_id(&self.node.authority)
    }
    fn limits(&self) -> AuthorityLimits {
        AsyncAuthorityStore::limits(&self.node.authority)
    }

    async fn read_immutable(
        &self,
        cx: &FsqliteCx,
        key: &ImmutableKey,
    ) -> Result<ImmutableRead, AuthorityFailure> {
        if key.as_bytes().starts_with(self.prefix) && !self.fired.swap(true, Ordering::SeqCst) {
            match self.fault {
                Fault::Cancel => cx.cancel(),
                Fault::Deadline => cx.set_native_cx(self.node.runtime.request_cx_with_budget(
                    ClassLimits::finite(Duration::ZERO, 1_000, 1_000).at(self.node.runtime.now()),
                )),
                Fault::Absent => return Ok(ImmutableRead::Absent),
                Fault::Corrupt => {
                    return Ok(ImmutableRead::Present(b"corrupt canonical frame".to_vec()));
                }
                Fault::InvalidReceipt => {
                    let HeadRead::Present(receipt) = AsyncAuthorityStore::read_head(
                        &self.node.authority,
                        cx,
                        &self.node.head_key,
                    )
                    .await?
                    else {
                        panic!("the initialized node retains its head");
                    };
                    let mut changed = receipt.body().to_vec();
                    changed[0] ^= 1;
                    let tampered = HeadReadReceipt::new(
                        receipt.key().clone(),
                        receipt.token(),
                        receipt.generation(),
                        changed,
                    );
                    return Err(AsyncAuthorityStore::authenticate_head_receipt(
                        &self.node.authority,
                        cx,
                        &tampered,
                    )
                    .await
                    .expect_err("the real authority must reject altered issued bytes"));
                }
            }
        }
        AsyncAuthorityStore::read_immutable(&self.node.authority, cx, key).await
    }

    async fn put_if_absent(
        &self,
        cx: &FsqliteCx,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        AsyncAuthorityStore::put_if_absent(&self.node.authority, cx, key, body).await
    }

    async fn initialize_head(
        &self,
        cx: &FsqliteCx,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        AsyncAuthorityStore::initialize_head(&self.node.authority, cx, key, generation, body).await
    }

    async fn read_head(&self, cx: &FsqliteCx, key: &HeadKey) -> Result<HeadRead, AuthorityFailure> {
        AsyncAuthorityStore::read_head(&self.node.authority, cx, key).await
    }

    async fn compare_exchange_head(
        &self,
        cx: &FsqliteCx,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        AsyncAuthorityStore::compare_exchange_head(
            &self.node.authority,
            cx,
            key,
            expected,
            generation,
            body,
        )
        .await
    }

    async fn publish_head_with_outcomes(
        &self,
        cx: &FsqliteCx,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        generation: HeadGeneration,
        body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        AsyncAuthorityStore::publish_head_with_outcomes(
            &self.node.authority,
            cx,
            key,
            expected,
            generation,
            body,
            outcomes,
            witness,
        )
        .await
    }

    async fn authenticate_head_receipt(
        &self,
        cx: &FsqliteCx,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, AuthorityFailure> {
        AsyncAuthorityStore::authenticate_head_receipt(&self.node.authority, cx, receipt).await
    }
}

fn ref_fold(node: &OneNode) -> TransactionFoldReport {
    let (_, _, mut fold) = evidence_request(node);
    let FoldOutcome::Folded(effects) = &mut fold.outcome else {
        unreachable!()
    };
    effects.refs.insert(
        RefName::try_new(b"refs/heads/cancellation-twin").unwrap(),
        RefEffect::Set(
            GitOid::from_hex(
                node.object_format,
                &"12".repeat(if node.object_format == GitHashAlgorithm::Sha1 {
                    20
                } else {
                    32
                }),
            )
            .unwrap(),
        ),
    );
    fold
}

#[test]
fn authority_read_interruption_survives_snapshot_history_and_delivery_adapters() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf()).with_object_format(format);
        let (node, _) = OneNode::init(config).unwrap();
        let live = node.request_context();
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&live))
            .unwrap();
        for prefix in [
            ADMISSION_REF_STATE_KEY_PREFIX,
            CONFIG_PREFIX,
            POSITION_PREFIX,
        ] {
            for fault in [Fault::Cancel, Fault::Deadline] {
                let store = ReadFault::new(&node, prefix, fault);
                let interrupted = node.request_context();
                // The node's own materializer has verified this head already and
                // answers a delivery root that did not change without a read. One
                // that has seen nothing must read every body, as after a restart.
                let cold = DurableAdmissionMaterializer::new(admission_cache_scope().unwrap());
                let error = node
                    .runtime()
                    .block_on(cold.materialize_exact_in(
                        &store,
                        interrupted.authority(),
                        node.repository_id(),
                        selected.basis(),
                        selected.authenticated(),
                        &|| false,
                    ))
                    .unwrap_err();
                assert!(
                    store.fired.load(Ordering::SeqCst),
                    "the chosen production read was reached"
                );
                assert_eq!(
                    async_projection_unavailable(error),
                    ProjectionFailure::Unavailable(RefusalCode::CancellationInProgress),
                    "x2mv.4.51 acceptance 1: no corrupt/missing claim from an interrupted read"
                );
                let retry = node.request_context();
                let recovered = node
                    .runtime()
                    .block_on(node.materialize_admission_in(&retry))
                    .unwrap();
                assert_eq!(
                    recovered.basis(),
                    selected.basis(),
                    "permitted twin: healthy canonical state still materializes after interruption"
                );
            }
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn protection_read_interruption_remains_nonterminal_and_integrity_twins_stay_distinct() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf()).with_object_format(format);
        let (node, _) = OneNode::init(config).unwrap();
        let live = node.request_context();
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&live))
            .unwrap();
        let fold = ref_fold(&node);
        for (fault, expected) in [
            (Fault::Cancel, RefusalCode::CancellationInProgress),
            (Fault::Deadline, RefusalCode::CancellationInProgress),
            (Fault::InvalidReceipt, RefusalCode::AuthorityReceiptInvalid),
            (Fault::Corrupt, RefusalCode::EvidenceInvalid),
        ] {
            let store = ReadFault::new(&node, POSITION_PREFIX, fault);
            let request = node.request_context();
            let result = node.runtime().block_on(
                fgit_admission::merge::native::protection::enforce_direct_at(
                    &store,
                    request.authority(),
                    selected.basis(),
                    &selected.snapshot().refs,
                    &fold,
                    &|| false,
                ),
            );
            assert!(store.fired.load(Ordering::SeqCst));
            assert_eq!(
                result,
                Err(ProjectionFailure::Unavailable(expected)),
                "x2mv.4.51 acceptance 1/2: interruption and actual integrity remain distinct"
            );
            let retry = node.request_context();
            node.runtime()
                .block_on(
                    fgit_admission::merge::native::protection::enforce_direct_at(
                        &node.authority,
                        retry.authority(),
                        selected.basis(),
                        &selected.snapshot().refs,
                        &fold,
                        &|| false,
                    ),
                )
                .expect("permitted twin: the same unprotected ref remains admissible");
        }
        let missing = ReadFault::new(&node, ADMISSION_REF_STATE_KEY_PREFIX, Fault::Absent);
        let request = node.request_context();
        let error = node
            .runtime()
            .block_on(node.admission_materializer.materialize_exact_in(
                &missing,
                request.authority(),
                node.repository_id(),
                selected.basis(),
                selected.authenticated(),
                &|| false,
            ))
            .unwrap_err();
        assert!(missing.fired.load(Ordering::SeqCst));
        assert_eq!(
            async_projection_unavailable(error),
            ProjectionFailure::Unavailable(RefusalCode::EvidenceMissing),
            "x2mv.4.51 acceptance 2: actually absent selected evidence is still missing"
        );
        let retry = node.request_context();
        let recovered = node
            .runtime()
            .block_on(node.materialize_admission_in(&retry))
            .unwrap();
        assert_eq!(recovered.basis(), selected.basis());
        node.shutdown().unwrap();
    }
}

fn assert_interruption_not_integrity(label: &str, rendered: &str, allow_budget: bool) {
    for forbidden in [
        "AuthorityReceiptInvalid",
        "EvidenceInvalid",
        "EvidenceMissing",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "x2mv.4.51 acceptance 1 ({label}): interruption misclassified as {forbidden}: {rendered}"
        );
    }
    let is_cancellation = rendered.contains("CancellationInProgress")
        || rendered.contains("Cancelled")
        || rendered.contains("Timeout")
        || rendered.contains("DeadlineExceeded");
    let is_budget = allow_budget && rendered.contains("ResourceBudgetExceeded");
    assert!(
        is_cancellation || is_budget,
        "x2mv.4.51 acceptance 1 ({label}): expected cancellation/budget refusal, got: {rendered}"
    );
}

#[test]
fn named_deadline_expired_operations_surface_cancellation_not_integrity_refusals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let config = test_config(scratch.path().to_path_buf()).with_object_format(format);
        let (mut node, _) = OneNode::init(config).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let expired_context = || {
            let ctx = node.request_context();
            ctx.authority()
                .set_native_cx(node.runtime.request_cx_with_budget(
                    ClassLimits::finite(Duration::ZERO, 1_000, 1_000).at(node.runtime.now()),
                ));
            ctx
        };
        let principal = PrincipalId::from_bytes([0x41; 16]);
        let session = |key: &[u8]| {
            crate::LoopbackReceiveSession::authenticated(
                principal,
                crate::IdempotencyKey::new(key.to_vec()).unwrap(),
            )
        };

        // 1. Branch lifecycle operation (treefs_workspace::branches) under expired deadline
        let target_oid = GitOid::from_hex(
            format,
            &"11".repeat(if format == GitHashAlgorithm::Sha1 {
                20
            } else {
                32
            }),
        )
        .unwrap();
        let branch_cmd = [fgit_authority::RefCommand {
            name: RefName::try_new(b"refs/heads/expired-branch").unwrap(),
            expected_old: fgit_authority::ExpectedOld::Absent,
            proposed_new: fgit_authority::ProposedNew::Update(target_oid),
            force: false,
        }];
        let expired = expired_context();
        let branch_err = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &expired,
                &session(b"x2mv-4-51-branch-expired"),
                &branch_cmd,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        assert_interruption_not_integrity("branch_lifecycle", &format!("{branch_err:?}"), true);
        let live_branch_err = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &session(b"x2mv-4-51-branch-expired"),
                &branch_cmd,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        assert!(
            matches!(live_branch_err, crate::NodeWorkspaceRefusal::RefUnavailable),
            "control twin: live deadline reaches closure validation cleanly, got {live_branch_err:?}"
        );

        // 2. Receive-session admission projection under expired deadline + live permitted twin
        let receive_session = session(b"x2mv-4-51-receive-expired");
        let admission_ctx = AdmissionContext {
            head_key: node.head_key.clone(),
            tenant_id: node.tenant_id,
            repository_id: node.repository_id,
            principal_id: principal,
            idempotency_key: receive_session
                .authenticated_session()
                .unwrap()
                .client_idempotency_key()
                .clone(),
            object_format: format,
        };
        let live = node.request_context();
        let selected = node
            .runtime()
            .block_on(node.materialize_admission_in(&live))
            .unwrap();
        let projection = node.durable_admission_projection(&admission_ctx).unwrap();
        let expired = expired_context();
        let snapshot_err = node
            .runtime()
            .block_on(fgit_admission::AsyncAdmissionProjection::snapshot_async(
                &projection,
                &node.authority,
                expired.authority(),
                selected.basis(),
                selected.authenticated(),
            ))
            .unwrap_err();
        assert_interruption_not_integrity(
            "receive_projection_snapshot",
            &format!("{snapshot_err:?}"),
            true,
        );
        let live_snapshot = node
            .runtime()
            .block_on(fgit_admission::AsyncAdmissionProjection::snapshot_async(
                &projection,
                &node.authority,
                live.authority(),
                selected.basis(),
                selected.authenticated(),
            ))
            .expect("permitted twin: live receive projection snapshot succeeds");
        assert!(live_snapshot.refs.is_empty());
        drop(projection);

        // 3. Review-protection admission (initial_commit / protection) under expired deadline + live twin
        let command = fgit_forge::event::protection::ProtectionCommand {
            expected_version: fgit_forge::ExpectedVersion::NewStream,
            expected_epoch: fgit_types::PolicyEpoch::FIRST,
            protection: fgit_forge::event::protection::ReviewProtection {
                ref_policy: None,
                administrators: vec![principal],
                branches: vec![fgit_forge::event::protection::ProtectedBranch {
                    path_reviews: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    required_approvals: 1,
                    required_checks: Vec::new(),
                    name: RefName::try_new(b"refs/heads/main").unwrap(),
                    reviewers: vec![PrincipalId::from_bytes([0x43; 16])],
                    allowed_merge_methods: Default::default(),
                    approval_survival: Default::default(),
                    require_authenticated_reviewers: false,
                }],
            },
        };
        let expired = expired_context();
        let protection_budget_err = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &expired,
                &session(b"x2mv-4-51-protection-expired"),
                &command,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        assert_interruption_not_integrity(
            "review_protection_deadline",
            &format!("{protection_budget_err:?}"),
            true,
        );
        let cancelled = node.request_context();
        cancelled.authority().cancel();
        let protection_cancel_err = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &cancelled,
                &session(b"x2mv-4-51-protection-expired"),
                &command,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        assert_interruption_not_integrity(
            "review_protection_cancel",
            &format!("{protection_cancel_err:?}"),
            false,
        );
        let live_protection = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &live,
                &session(b"x2mv-4-51-protection-expired"),
                &command,
                AdmissionLimits::default(),
            ))
            .expect("permitted twin: retrying same key with live deadline commits");
        assert!(matches!(
            live_protection.1.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        ));

        node.shutdown().unwrap();
    }
}
