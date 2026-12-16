//! Region-backed typed two-phase obligation custody for `WorkflowCoordinator`.
//!
//! Replaces bare `usize` counters with a real `fgit_resource::ObligationLedger`
//! owning live `ReservedObligation<K>` and `CommittedObligation<K>` values for
//! `RunnerSlot`, `WorkspaceLease`, `OutboxEffectPermit`, and `SecretLease`.
//! Every state transition is recorded in the ledger's replayable journal,
//! checked for budget conservation, and enforced at `verify_quiescence()` and
//! `close_region()`.

use std::collections::VecDeque;

use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_resource::kinds::{
    DownstreamAck, EffectDispatched, MaterializerProfile, OutboxDispatch, OutboxEffectPermit,
    RunnerAbortReason, RunnerNotStarted, RunnerRequest, RunnerSlot, SecretAbortReason,
    SecretDelivered, SecretGrant, SecretLease, SecretRevoked, SecretWithheld, WorkspaceAbortReason,
    WorkspaceLease, WorkspacePublished, WorkspaceRequest, WorkspaceTornDown,
};
use fgit_resource::{
    CommittedObligation, DownstreamIdempotency, Grade, IdempotencyKey as ResourceIdempotencyKey,
    LeakDisposition, ObligationClass, ObligationLedger, OpaqueHandle, QuiescenceReceipt,
    RegionCloseOutcome, RegionId, ReservedObligation, ResourceVector,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DigestBytes, EvidenceRecordId, GenerationId, GitOid,
    RepositoryCommitId,
};

use super::delivery::CheckDeliveryRefusal;
use super::{CheckReceipt, CheckRunFact, Commitment, CoordinatorRefusal, ObligationSummary};
use crate::ResourceCeilings;

/// Finite declared capacity per grade for one coordinator region.
/// Sized at 2^50 so sequential runs never overflow `ResourceVector::combine`
/// while preserving exact conservation (`accounted() == capacity()`).
const POOL_GRADE_CAPACITY: u64 = 1_u64 << 50;
const MAX_SLOT_UNIT: u64 = 1_u64 << 40;
const OVERLAY_GEN_DOMAIN: &[u8] = b"frankengit/coordinator-workspace-overlay/v1\0";
const EVIDENCE_ID_DOMAIN: &[u8] = b"frankengit/coordinator-workspace-evidence/v1\0";

fn coordinator_pool_capacity() -> ResourceVector {
    ResourceVector::from_grades(&[
        (Grade::CpuMicros, POOL_GRADE_CAPACITY),
        (Grade::MemoryBytes, POOL_GRADE_CAPACITY),
        (Grade::FileDescriptors, POOL_GRADE_CAPACITY),
        (Grade::EgressBytes, POOL_GRADE_CAPACITY),
        (Grade::SecretExposureMicros, POOL_GRADE_CAPACITY),
        (Grade::FailureDomainSlots, POOL_GRADE_CAPACITY),
    ])
}

const fn rcr_from_commitment(head: Commitment) -> RepositoryCommitId {
    let digest = head.digest();
    RepositoryCommitId::from_digest(digest.algorithm(), CANONICAL_CODEC_VERSION, *digest.bytes())
}

fn derived_generation_id(tag: Commitment, seq: u64) -> GenerationId {
    let mut bytes = Vec::with_capacity(OVERLAY_GEN_DOMAIN.len() + 32 + 8);
    bytes.extend_from_slice(OVERLAY_GEN_DOMAIN);
    bytes.extend_from_slice(tag.digest().bytes().as_bytes());
    bytes.extend_from_slice(&seq.to_be_bytes());
    let digest = sha256_digest(&bytes);
    GenerationId::from_digest(
        DigestAlgorithm::Sha256.id(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&digest).expect("SHA-256 digest is 32 bytes"),
    )
}

fn derived_evidence_id(tag: Commitment, seq: u64) -> EvidenceRecordId {
    let mut bytes = Vec::with_capacity(EVIDENCE_ID_DOMAIN.len() + 32 + 8);
    bytes.extend_from_slice(EVIDENCE_ID_DOMAIN);
    bytes.extend_from_slice(tag.digest().bytes().as_bytes());
    bytes.extend_from_slice(&seq.to_be_bytes());
    let digest = sha256_digest(&bytes);
    EvidenceRecordId::from_digest(
        DigestAlgorithm::Sha256.id(),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&digest).expect("SHA-256 digest is 32 bytes"),
    )
}

/// Region-owned custody ledger driving every coordinator obligation.
#[derive(Debug)]
pub(super) struct CoordinatorObligationLedger {
    ledger: Option<ObligationLedger>,
    open_workspace_scopes: Vec<(u64, ReservedObligation<WorkspaceLease>)>,
    pending_outbox: VecDeque<CommittedObligation<OutboxEffectPermit>>,
    unsettled_runner_slots: Vec<CommittedObligation<RunnerSlot>>,
    unsettled_secret_leases: Vec<CommittedObligation<SecretLease>>,
    summary: ObligationSummary,
    next_overlay_seq: u64,
}

impl CoordinatorObligationLedger {
    pub(super) fn new() -> Self {
        Self {
            ledger: Some(ObligationLedger::root(
                RegionId::new(1),
                LeakDisposition::RecordAndContinue,
                coordinator_pool_capacity(),
            )),
            open_workspace_scopes: Vec::new(),
            pending_outbox: VecDeque::new(),
            unsettled_runner_slots: Vec::new(),
            unsettled_secret_leases: Vec::new(),
            summary: ObligationSummary::default(),
            next_overlay_seq: 0,
        }
    }

    pub(super) const fn summary(&self) -> &ObligationSummary {
        &self.summary
    }

    pub(super) const fn ledger(&self) -> &ObligationLedger {
        self.ledger
            .as_ref()
            .expect("coordinator obligation ledger exists until close_region consumes self")
    }

    pub(super) fn has_open_workspace_scopes(&self) -> bool {
        !self.open_workspace_scopes.is_empty()
            || self
                .ledger()
                .outstanding()
                .iter()
                .any(|entry| entry.class() == ObligationClass::WorkspaceLease)
    }

    pub(super) fn reserve_runner_slot(
        &mut self,
        request: RunnerRequest,
        ceilings: ResourceCeilings,
    ) -> Result<ReservedObligation<RunnerSlot>, CoordinatorRefusal> {
        let amount = ResourceVector::from_grades(&[
            (
                Grade::CpuMicros,
                ceilings.cpu_micros.clamp(1, MAX_SLOT_UNIT),
            ),
            (
                Grade::MemoryBytes,
                ceilings.memory_bytes.clamp(1, MAX_SLOT_UNIT),
            ),
            (Grade::FileDescriptors, u64::from(ceilings.processes.max(1))),
            (Grade::FailureDomainSlots, 1),
        ]);
        let grant = self.ledger().grant(amount).map_err(|err| {
            CoordinatorRefusal::ObligationLeak(format!("runner slot grant: {err}"))
        })?;
        let reserved = self
            .ledger()
            .reserve::<RunnerSlot>(request, grant)
            .map_err(|err| {
                CoordinatorRefusal::ObligationLeak(format!("runner slot reserve: {err}"))
            })?;
        self.summary.runner_slots_reserved += 1;
        Ok(reserved)
    }

    pub(super) fn abort_runner_slot(
        &mut self,
        reserved: ReservedObligation<RunnerSlot>,
        reason: RunnerAbortReason,
    ) {
        let _settled = reserved.abort_unused(RunnerNotStarted { reason });
        self.summary.runner_slots_aborted += 1;
    }

    pub(super) fn settle_runner_slot(
        &mut self,
        reserved: ReservedObligation<RunnerSlot>,
        receipt: &CheckReceipt,
        verified_containment: bool,
    ) -> Result<(), CoordinatorRefusal> {
        let reserved_cpu = reserved.reserved().get(Grade::CpuMicros);
        let actual_cpu = receipt.usage().cpu_micros.min(reserved_cpu);
        let actual = ResourceVector::single(Grade::CpuMicros, actual_cpu);
        let committed = match reserved.commit(receipt.runner_finished(), &actual) {
            Ok(committed) => committed,
            Err(refused) => {
                let err = refused.error();
                let _aborted = refused.into_obligation().abort_unused(RunnerNotStarted {
                    reason: RunnerAbortReason::Cancelled,
                });
                self.summary.runner_slots_aborted += 1;
                return Err(CoordinatorRefusal::ObligationLeak(format!(
                    "runner slot commit refused: {err}"
                )));
            }
        };
        self.summary.runner_slots_committed += 1;
        if verified_containment {
            let _settled = committed.acknowledge(receipt.reaped());
            self.summary.runner_slots_acknowledged += 1;
        } else {
            // Unverified evidence or containment/reaping failure leaves the
            // RunnerSlot committed but unacknowledged so verify_quiescence()
            // and close_region() surface a typed containment failure.
            self.unsettled_runner_slots.push(committed);
        }
        Ok(())
    }

    pub(super) fn reserve_secret_lease(
        &self,
        grant_spec: SecretGrant,
    ) -> Result<ReservedObligation<SecretLease>, CoordinatorRefusal> {
        let amount = ResourceVector::single(Grade::SecretExposureMicros, 1);
        let grant = self.ledger().grant(amount).map_err(|err| {
            CoordinatorRefusal::ObligationLeak(format!("secret lease grant: {err}"))
        })?;
        self.ledger()
            .reserve::<SecretLease>(grant_spec, grant)
            .map_err(|err| {
                CoordinatorRefusal::ObligationLeak(format!("secret lease reserve: {err}"))
            })
    }

    pub(super) fn abort_secret_lease(
        reserved: ReservedObligation<SecretLease>,
        reason: SecretAbortReason,
    ) {
        let _settled = reserved.abort_unused(SecretWithheld { reason });
    }

    pub(super) fn commit_secret_lease(
        &mut self,
        reserved: ReservedObligation<SecretLease>,
        delivered_micros: u64,
    ) -> Result<CommittedObligation<SecretLease>, CoordinatorRefusal> {
        let actual = ResourceVector::single(Grade::SecretExposureMicros, 1);
        match reserved.commit(SecretDelivered { delivered_micros }, &actual) {
            Ok(committed) => {
                self.summary.secret_leases_issued += 1;
                Ok(committed)
            }
            Err(refused) => {
                let err = refused.error();
                let _aborted = refused.into_obligation().abort_unused(SecretWithheld {
                    reason: SecretAbortReason::Cancelled,
                });
                Err(CoordinatorRefusal::ObligationLeak(format!(
                    "secret lease commit refused: {err}"
                )))
            }
        }
    }

    pub(super) fn acknowledge_secret_revocation(
        &mut self,
        committed: CommittedObligation<SecretLease>,
        revoked_micros: u64,
    ) {
        let _settled = committed.acknowledge(SecretRevoked {
            revoked_micros,
            drained_consumers: 1,
        });
        self.summary.secret_leases_revoked += 1;
    }

    pub(super) fn retain_unrevoked_secret(&mut self, committed: CommittedObligation<SecretLease>) {
        self.unsettled_secret_leases.push(committed);
    }

    pub(super) fn open_workspace_scope(
        &mut self,
        base_tree: GitOid,
        tag: Commitment,
    ) -> Result<(), CoordinatorRefusal> {
        let seq = self.next_overlay_seq.checked_add(1).ok_or_else(|| {
            CoordinatorRefusal::ObligationLeak("workspace scope sequence exhausted".to_owned())
        })?;
        let amount =
            ResourceVector::from_grades(&[(Grade::MemoryBytes, 1), (Grade::FileDescriptors, 1)]);
        let grant = self.ledger().grant(amount).map_err(|err| {
            CoordinatorRefusal::ObligationLeak(format!("workspace lease grant: {err}"))
        })?;
        let request = WorkspaceRequest {
            overlay: derived_generation_id(tag, seq),
            base_tree,
            materializer: MaterializerProfile::SparseCheckout,
        };
        let reserved = self
            .ledger()
            .reserve::<WorkspaceLease>(request, grant)
            .map_err(|err| {
                CoordinatorRefusal::ObligationLeak(format!("workspace lease reserve: {err}"))
            })?;
        self.next_overlay_seq = seq;
        self.open_workspace_scopes.push((seq, reserved));
        self.summary.workflow_scopes_opened += 1;
        Ok(())
    }

    pub(super) fn commit_workspace_scope(
        &mut self,
        evidence_tag: Commitment,
    ) -> Result<(), CoordinatorRefusal> {
        let (seq, reserved) = self.open_workspace_scopes.pop().ok_or_else(|| {
            CoordinatorRefusal::ObligationLeak(
                "attempted to commit workspace scope without an open reservation".to_owned(),
            )
        })?;
        let receipt = WorkspacePublished {
            snapshot: derived_generation_id(evidence_tag, seq),
            evidence: derived_evidence_id(evidence_tag, seq),
        };
        match reserved.commit_internal(receipt, &ResourceVector::ZERO) {
            Ok(_settled) => {
                self.summary.workflow_scopes_closed += 1;
                Ok(())
            }
            Err(refused) => {
                let err = refused.error();
                self.open_workspace_scopes
                    .push((seq, refused.into_obligation()));
                Err(CoordinatorRefusal::ObligationLeak(format!(
                    "workspace lease commit refused: {err}"
                )))
            }
        }
    }

    pub(super) fn abort_workspace_scope(
        &mut self,
        reason: WorkspaceAbortReason,
    ) -> Result<(), CoordinatorRefusal> {
        let (_seq, reserved) = self.open_workspace_scopes.pop().ok_or_else(|| {
            CoordinatorRefusal::ObligationLeak(
                "attempted to abort workspace scope without an open reservation".to_owned(),
            )
        })?;
        let _settled = reserved.abort_unused(WorkspaceTornDown {
            incomplete_outputs: 0,
            reason,
        });
        self.summary.workflow_scopes_closed += 1;
        Ok(())
    }

    pub(super) fn can_emit_check_publications(&self, count: usize) -> bool {
        let needed = u64::try_from(count).unwrap_or(u64::MAX);
        self.ledger().snapshot().available().get(Grade::EgressBytes) >= needed
    }

    pub(super) fn emit_check_publication(
        &mut self,
        fact: &CheckRunFact,
        authority_head: Commitment,
    ) -> Result<(), CoordinatorRefusal> {
        let amount = ResourceVector::single(Grade::EgressBytes, 1);
        let grant = self.ledger().grant(amount).map_err(|err| {
            CoordinatorRefusal::ObligationLeak(format!("outbox permit grant: {err}"))
        })?;
        let endpoint = OpaqueHandle::new(b"coordinator-check-outbox")
            .expect("static outbox endpoint handle fits MAX_IDENTITY_LEN");
        let dispatch = OutboxDispatch {
            idempotency: ResourceIdempotencyKey::new(fact.canonical_commitment().digest()),
            precondition_rcr: rcr_from_commitment(authority_head),
            endpoint,
            idempotency_strength: DownstreamIdempotency::Strong,
        };
        let reserved = self
            .ledger()
            .reserve::<OutboxEffectPermit>(dispatch, grant)
            .map_err(|err| {
                CoordinatorRefusal::ObligationLeak(format!("outbox permit reserve: {err}"))
            })?;
        let committed = match reserved.commit(EffectDispatched { attempt: 1 }, &amount) {
            Ok(committed) => committed,
            Err(refused) => {
                let err = refused.error();
                let _aborted = refused.into_obligation().abort_unused(
                    fgit_resource::kinds::DispatchAbandoned {
                        reason: fgit_resource::kinds::DispatchAbortReason::Cancelled,
                    },
                );
                return Err(CoordinatorRefusal::ObligationLeak(format!(
                    "outbox permit commit refused: {err}"
                )));
            }
        };
        self.pending_outbox.push_back(committed);
        self.summary.check_publications_emitted += 1;
        Ok(())
    }

    pub(super) fn settle_check_publications(
        &mut self,
        count: usize,
        receipt: OpaqueHandle,
    ) -> Result<(), CheckDeliveryRefusal> {
        let settled = self
            .summary
            .check_publications_settled
            .checked_add(count)
            .ok_or(CheckDeliveryRefusal::InvalidBatch)?;
        if settled > self.summary.check_publications_emitted || self.pending_outbox.len() < count {
            return Err(CheckDeliveryRefusal::InvalidBatch);
        }
        for _ in 0..count {
            let committed = self
                .pending_outbox
                .pop_front()
                .ok_or(CheckDeliveryRefusal::InvalidBatch)?;
            let _settled = committed.acknowledge(DownstreamAck {
                receipt,
                attempt: 1,
            });
        }
        self.summary.check_publications_settled = settled;
        Ok(())
    }

    pub(super) fn verify_quiescence(&self) -> Result<(), CoordinatorRefusal> {
        let ledger = self.ledger();
        let outstanding = ledger.outstanding();
        let leaks = ledger.leaks();
        let snapshot = ledger.snapshot();
        if !self.summary.is_quiescent()
            || !self.open_workspace_scopes.is_empty()
            || !self.pending_outbox.is_empty()
            || !self.unsettled_runner_slots.is_empty()
            || !self.unsettled_secret_leases.is_empty()
            || !outstanding.is_empty()
            || !leaks.is_empty()
            || !snapshot.is_conserved()
        {
            return Err(CoordinatorRefusal::ObligationLeak(format!(
                "Coordinator is not quiescent: summary={:?}, outstanding={}, leaks={}, conserved={}",
                self.summary,
                outstanding.len(),
                leaks.len(),
                snapshot.is_conserved(),
            )));
        }
        Ok(())
    }

    pub(super) fn close_region(mut self) -> Result<QuiescenceReceipt, CoordinatorRefusal> {
        let ledger = self.ledger.take().ok_or_else(|| {
            CoordinatorRefusal::ContainmentFailure("coordinator region already closed".to_owned())
        })?;
        // Close the ledger BEFORE dropping held obligations so unsettled
        // obligations appear explicitly in ContainmentFailure::unsettled().
        match ledger.close() {
            RegionCloseOutcome::Quiescent(receipt) => Ok(receipt),
            RegionCloseOutcome::ContainmentFailure(failure) => {
                Err(CoordinatorRefusal::ContainmentFailure(failure.to_string()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ContainmentSubstrate, CoordinatorLimits, LogRedactionReceipt, ResourceCeilings,
        ResourceUsage, SandboxPlan, SourceObject, SubstrateObservation, SubstrateRefusal,
        TriggerContext,
    };
    use fgit_resource::kinds::{
        ContainmentClass, ExitClass, NetworkPolicy, RunnerFinished, RunnerReaped, SandboxProfile,
        SecretClass,
    };
    use fgit_resource::{LeakClass, ObligationState, replay_journal};
    use fgit_schema::workflow::{Limits, compile};
    use fgit_types::{GitOidSha1, PrincipalId, RepositoryId, TenantId};

    fn test_ceilings() -> ResourceCeilings {
        ResourceCeilings::new(100_000, 512 * 1024 * 1024, 1024 * 1024, 0, 16, 60_000).unwrap()
    }

    fn test_runner_request() -> RunnerRequest {
        RunnerRequest {
            sandbox: SandboxProfile::ProcessIsolated,
            toolchain: OpaqueHandle::new(b"rust-nightly").unwrap(),
            network: NetworkPolicy::Denied,
            cache_namespace: OpaqueHandle::new(b"cache-ns").unwrap(),
        }
    }

    fn test_secret_grant() -> SecretGrant {
        SecretGrant {
            class: SecretClass::RunnerJoin,
            consumer: PrincipalId::from_bytes([0x11; 16]),
            delivery: OpaqueHandle::new(b"secret-pipe").unwrap(),
            allowed_effect: ObligationClass::RunnerSlot,
            expires_micros: 60_000_000,
        }
    }

    fn test_oid() -> GitOid {
        GitOid::Sha1(GitOidSha1::from_bytes([0x42; 20]))
    }

    #[test]
    fn ledger_covers_every_obligation_state_transition_and_replays_cleanly() {
        let mut ledger = CoordinatorObligationLedger::new();
        let head = Commitment::of_bytes(b"authority-head");

        // 1. RunnerSlot: Reserve -> Abort
        let aborted_slot = ledger
            .reserve_runner_slot(test_runner_request(), test_ceilings())
            .unwrap();
        let aborted_slot_id = aborted_slot.id();
        ledger.abort_runner_slot(aborted_slot, RunnerAbortReason::NoCapacity);
        assert_eq!(
            ledger.ledger().handle().state_of(aborted_slot_id),
            Some(ObligationState::Aborted)
        );
        assert_eq!(ledger.summary().runner_slots_reserved, 1);
        assert_eq!(ledger.summary().runner_slots_aborted, 1);

        // 2. RunnerSlot: Reserve -> Commit -> Acknowledge
        let acked_slot = ledger
            .reserve_runner_slot(test_runner_request(), test_ceilings())
            .unwrap();
        let acked_slot_id = acked_slot.id();
        let finished = RunnerFinished {
            exit_class: ExitClass::Succeeded,
            artifacts: 0,
            log_root: derived_evidence_id(head, 1),
        };
        let committed_slot = acked_slot
            .commit(finished, &ResourceVector::single(Grade::CpuMicros, 500))
            .unwrap();
        assert_eq!(
            ledger.ledger().handle().state_of(acked_slot_id),
            Some(ObligationState::Committed)
        );
        let _settled_slot = committed_slot.acknowledge(RunnerReaped {
            processes_reaped: 3,
            containment: ContainmentClass::Cooperative,
        });
        assert_eq!(
            ledger.ledger().handle().state_of(acked_slot_id),
            Some(ObligationState::Acknowledged)
        );
        ledger.summary.runner_slots_committed += 1;
        ledger.summary.runner_slots_acknowledged += 1;

        // 3. WorkspaceLease: Reserve -> Abort AND Reserve -> CommitInternal (Acknowledged)
        ledger.open_workspace_scope(test_oid(), head).unwrap();
        assert!(ledger.has_open_workspace_scopes());
        assert!(ledger.verify_quiescence().is_err());
        ledger
            .abort_workspace_scope(WorkspaceAbortReason::MaterializationFailed)
            .unwrap();
        assert!(!ledger.has_open_workspace_scopes());

        ledger.open_workspace_scope(test_oid(), head).unwrap();
        ledger.commit_workspace_scope(head).unwrap();
        assert!(!ledger.has_open_workspace_scopes());
        assert_eq!(ledger.summary().workflow_scopes_opened, 2);
        assert_eq!(ledger.summary().workflow_scopes_closed, 2);

        // 4. OutboxEffectPermit: Reserve -> Commit -> Acknowledge
        let fact = CheckRunFact {
            run_id: crate::WorkflowRunId::derive(
                &TenantId::from_bytes([1; 16]),
                &RepositoryId::from_bytes([2; 16]),
                head,
                &test_oid(),
                head,
                "push",
                1,
            ),
            job_id: "build".to_owned(),
            status: crate::CheckRunStatus::Queued,
            conclusion: None,
            receipt_commitment: None,
            timestamp_millis: 100,
        };
        ledger.emit_check_publication(&fact, head).unwrap();
        assert!(ledger.verify_quiescence().is_err());
        ledger
            .settle_check_publications(1, OpaqueHandle::new(b"journal-ack").unwrap())
            .unwrap();

        // 5. SecretLease: Reserve -> Abort AND Reserve -> Commit -> Acknowledge
        let aborted_secret = ledger.reserve_secret_lease(test_secret_grant()).unwrap();
        let aborted_secret_id = aborted_secret.id();
        CoordinatorObligationLedger::abort_secret_lease(
            aborted_secret,
            SecretAbortReason::AuthorizationWithdrawn,
        );
        assert_eq!(
            ledger.ledger().handle().state_of(aborted_secret_id),
            Some(ObligationState::Aborted)
        );

        let live_secret = ledger.reserve_secret_lease(test_secret_grant()).unwrap();
        let live_secret_id = live_secret.id();
        let delivered = ledger.commit_secret_lease(live_secret, 42).unwrap();
        assert!(ledger.verify_quiescence().is_err());
        ledger.acknowledge_secret_revocation(delivered, 99);
        assert_eq!(
            ledger.ledger().handle().state_of(live_secret_id),
            Some(ObligationState::Acknowledged)
        );

        // Replay full journal and verify conservation + clean region close.
        let journal = ledger.ledger().journal();
        let final_states = replay_journal(&journal).expect("ledger journal must replay cleanly");
        assert_eq!(final_states.len(), 7);
        assert!(final_states.values().all(|state| state.is_terminal()));
        assert!(ledger.ledger().snapshot().is_conserved());
        ledger.verify_quiescence().unwrap();
        let receipt = ledger.close_region().expect("quiescent region close");
        assert_eq!(receipt.settled(), 7);
    }

    #[test]
    fn dropped_obligation_records_leak_and_blocks_quiescence_and_region_close() {
        let mut ledger = CoordinatorObligationLedger::new();
        let leaked = ledger
            .reserve_runner_slot(test_runner_request(), test_ceilings())
            .unwrap();
        let leaked_id = leaked.id();
        drop(leaked);

        assert_eq!(
            ledger.ledger().handle().state_of(leaked_id),
            Some(ObligationState::Leaked)
        );
        let leaks = ledger.ledger().leaks();
        assert_eq!(leaks.len(), 1);
        assert_eq!(leaks[0].class(), LeakClass::ReservedObligationDropped);
        assert!(ledger.ledger().snapshot().is_conserved());
        assert!(ledger.verify_quiescence().is_err());

        let journal = ledger.ledger().journal();
        let replayed = replay_journal(&journal).unwrap();
        assert_eq!(replayed[&leaked_id], ObligationState::Leaked);

        let err = ledger
            .close_region()
            .expect_err("leaked obligation must block clean region close");
        assert!(matches!(err, CoordinatorRefusal::ContainmentFailure(_)));
    }

    #[test]
    fn unacknowledged_containment_slot_and_unrevoked_secret_block_region_close() {
        let mut ledger = CoordinatorObligationLedger::new();
        let live_secret = ledger.reserve_secret_lease(test_secret_grant()).unwrap();
        let delivered = ledger.commit_secret_lease(live_secret, 10).unwrap();
        ledger.retain_unrevoked_secret(delivered);
        assert!(ledger.verify_quiescence().is_err());
        let err = ledger
            .close_region()
            .expect_err("unrevoked secret lease must fail region close");
        assert!(matches!(err, CoordinatorRefusal::ContainmentFailure(_)));

        // Coordinator-level integration: containment failure during execute_job
        // leaves the RunnerSlot committed-but-unacknowledged and fails region close.
        struct UnverifiableReapSubstrate;
        impl ContainmentSubstrate for UnverifiableReapSubstrate {
            fn launch(
                &mut self,
                _plan: &SandboxPlan,
            ) -> Result<SubstrateObservation, SubstrateRefusal> {
                Err(SubstrateRefusal::ReapingUnverifiable)
            }
        }
        let mut c =
            crate::WorkflowCoordinator::new(CoordinatorLimits::default(), test_ceilings(), 2)
                .unwrap();
        let graph = compile(
            "name: containment\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: echo leaked\n",
            &Limits::default(),
        )
        .unwrap();
        let run = c
            .enqueue_run(
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16]),
                Commitment::of_bytes(b"head"),
                test_oid(),
                graph,
                TriggerContext::trusted_push("alice"),
                1,
                100,
            )
            .unwrap();
        let source = vec![SourceObject::new(Commitment::of_bytes(b"blob"), 4)];
        let receipt = c
            .execute_job(
                run,
                "build",
                &mut UnverifiableReapSubstrate,
                101,
                source,
                Commitment::of_bytes(b"lock"),
                "rust-nightly",
            )
            .unwrap();
        assert_eq!(
            receipt.outcome(),
            crate::CheckOutcome::SubstrateRefused {
                refusal: SubstrateRefusal::ReapingUnverifiable
            }
        );
        c.drain_check_facts();
        assert_eq!(c.obligations().runner_slots_committed, 1);
        assert_eq!(c.obligations().runner_slots_acknowledged, 0);
        assert!(c.verify_quiescence().is_err());
        let outstanding = c.obligation_ledger().outstanding();
        assert_eq!(outstanding.len(), 1);
        assert_eq!(outstanding[0].class(), ObligationClass::RunnerSlot);
        assert_eq!(outstanding[0].state(), ObligationState::Committed);
        let close_err = c
            .close_region()
            .expect_err("unverifiable reaping must fail coordinator region close");
        assert!(matches!(
            close_err,
            CoordinatorRefusal::ContainmentFailure(_)
        ));

        // Permitted twin: cooperative substrate settles RunnerSlot and closes quiescent.
        struct CooperativeSubstrate;
        impl ContainmentSubstrate for CooperativeSubstrate {
            fn launch(
                &mut self,
                _plan: &SandboxPlan,
            ) -> Result<SubstrateObservation, SubstrateRefusal> {
                Ok(SubstrateObservation {
                    exit: ExitClass::Succeeded,
                    usage: ResourceUsage {
                        cpu_micros: 10,
                        memory_bytes: 1024,
                        disk_bytes: 0,
                        network_bytes: 0,
                        processes: 1,
                        wall_clock_millis: 5,
                    },
                    reaped: RunnerReaped {
                        processes_reaped: 1,
                        containment: ContainmentClass::Cooperative,
                    },
                    log_redaction: LogRedactionReceipt::new(Commitment::of_bytes(b"log"), 0, 0),
                    artifacts: Vec::new(),
                })
            }
        }
        let mut ok_c =
            crate::WorkflowCoordinator::new(CoordinatorLimits::default(), test_ceilings(), 2)
                .unwrap();
        let ok_graph = compile(
            "name: containment\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: echo clean\n",
            &Limits::default(),
        )
        .unwrap();
        let ok_run = ok_c
            .enqueue_run(
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16]),
                Commitment::of_bytes(b"head"),
                test_oid(),
                ok_graph,
                TriggerContext::trusted_push("alice"),
                1,
                100,
            )
            .unwrap();
        let ok_source = vec![SourceObject::new(Commitment::of_bytes(b"blob"), 4)];
        ok_c.execute_job(
            ok_run,
            "build",
            &mut CooperativeSubstrate,
            101,
            ok_source,
            Commitment::of_bytes(b"lock"),
            "rust-nightly",
        )
        .unwrap();
        ok_c.drain_check_facts();
        assert_eq!(ok_c.obligations().runner_slots_committed, 1);
        assert_eq!(ok_c.obligations().runner_slots_acknowledged, 1);
        ok_c.verify_quiescence().unwrap();
        let receipt = ok_c
            .close_region()
            .expect("permitted twin closes quiescent");
        assert!(receipt.settled() >= 4);
    }

    #[test]
    fn coordinator_region_closes_quiescent_after_clean_run_and_delivery() {
        let mut c =
            crate::WorkflowCoordinator::new(CoordinatorLimits::default(), test_ceilings(), 2)
                .unwrap();
        let graph = compile(
            "name: clean\non: push\njobs:\n  build:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: echo ok\n",
            &Limits::default(),
        )
        .unwrap();
        let _run = c
            .enqueue_run(
                TenantId::from_bytes([1; 16]),
                RepositoryId::from_bytes([2; 16]),
                Commitment::of_bytes(b"head"),
                test_oid(),
                graph,
                TriggerContext::trusted_push("alice"),
                1,
                100,
            )
            .unwrap();
        assert!(c.verify_quiescence().is_err());
        let drained = c.drain_check_facts();
        assert_eq!(drained.len(), 1);
        c.verify_quiescence().unwrap();
        let journal = c.obligation_ledger().journal();
        let replayed = replay_journal(&journal).unwrap();
        assert!(
            replayed
                .values()
                .all(|s| *s == ObligationState::Acknowledged)
        );
        let receipt = c
            .close_region()
            .expect("clean coordinator closes quiescent");
        assert_eq!(receipt.settled(), 1);
    }
}
