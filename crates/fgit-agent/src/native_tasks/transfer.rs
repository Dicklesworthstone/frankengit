//! Durable cross-head task transfer and receiver activation over `NativeTaskStore`.
//!
//! Consumes [`crate::CrossHeadTaskTransferEnvelope`],
//! [`crate::persist_cross_head_task_transfer`], and
//! [`crate::CrossHeadTaskTransferActivationReceipt`] against the concrete
//! `task.journal` store. Transfer records an assignment preference only; the
//! receiver must independently construct and persist its own plan and claim
//! before activating work.

use fgit_authority::AuthorityHeadAncestryReceipt;
use fgit_crypto::sha256_digest;

use super::codec::{EntryKind, Row};
use super::control::{self, NativeTaskClaimOutcome};
use super::store::NativeTaskHistoryKind;
use super::{
    NativeTaskClaimRequest, NativeTaskPosition, NativeTaskRefusal, NativeTaskStore, NativeTaskView,
    adapter_identity, digest,
};
use crate::{
    AgentHandoffCapsule, AgentHandoffCapsuleSpec, AgentInstanceId,
    CrossHeadTaskTransferActivationReceipt, CrossHeadTaskTransferEnvelope,
    CrossHeadTaskTransferPersistenceOutcome, HandoffCapabilityAttenuation, HandoffTargetResolution,
    IntentRun, LogicalTime, PersistedCrossHeadTaskTransfer, RequirementDisposition, RunId,
    RunReconciliationReport, TaskClaimPersistenceOutcome, TaskClaimReceipt,
    TaskProjectionAssignment, persist_cross_head_task_transfer,
};

/// Result of persisting a cross-head task transfer into `task.journal`.
///
/// Even when [`CrossHeadTaskTransferPersistenceOutcome::Persisted`] is
/// returned, the receiver has NO active lease yet: it must construct and
/// persist its own plan and claim starting from the transfer's resulting
/// generation.
#[derive(Clone, Debug)]
pub struct NativeTaskCrossHeadTransferOutcome {
    pub persistence: CrossHeadTaskTransferPersistenceOutcome,
    pub position: NativeTaskPosition,
}

/// Read-only recovery of an already recorded cross-head task transfer.
#[derive(Clone, Debug)]
pub struct NativeTaskCrossHeadTransferRecovery {
    pub envelope_id: [u8; 32],
    pub acceptance_id: [u8; 32],
    pub ancestry_receipt_id: [u8; 32],
    pub receiver_run_id: RunId,
    pub receiver_run_commitment: [u8; 32],
    pub previous_generation: [u8; 32],
    pub resulting_generation: [u8; 32],
    pub observed_at: LogicalTime,
    pub position: NativeTaskPosition,
    pub current: NativeTaskView,
    pub transfer_is_current: bool,
}

impl NativeTaskStore<'_> {
    /// Validates a proof-carrying cross-head task transfer against the locked
    /// `task.journal` without mutating any state. Refuses missing predecessor
    /// claim history, wrong source run, invalid descendant ancestry, or
    /// capability escalation before any file write occurs.
    pub fn prepare_cross_head_transfer(
        &mut self,
        source_request: &NativeTaskClaimRequest,
        source_run: &IntentRun,
        receiver_run: &IntentRun,
        ancestry: AuthorityHeadAncestryReceipt,
        transferred_at: LogicalTime,
    ) -> Result<CrossHeadTaskTransferEnvelope, NativeTaskRefusal> {
        self.reload()?;
        if source_request.origin != self.origin
            || source_request.repository != self.header.repository
            || source_request.sponsor != self.header.sponsor
            || source_request.definition != self.header.definition
            || sha256_digest(&source_request.encode()?) != source_request.request_id()
            || receiver_run.authority_read_receipt() != Some(&self.authority)
        {
            return Err(NativeTaskRefusal::Binding);
        }
        self.verify_prefix(source_request.before_position)?;
        self.verify_prefix(source_request.claimed_position)?;

        let source_control = control::build(source_request, source_run)?;
        let claimed_row = Row::from_snapshot(source_control.application.snapshot())?;
        let claimed_index = usize::try_from(
            source_request
                .claimed_position
                .entries
                .checked_sub(1)
                .ok_or(NativeTaskRefusal::Binding)?,
        )
        .map_err(|_| NativeTaskRefusal::Limit)?;
        let recorded_claim = self
            .entries
            .get(claimed_index)
            .ok_or(NativeTaskRefusal::NotObserved)?;
        if recorded_claim.kind != EntryKind::Standard
            || recorded_claim.envelope != source_request.envelope
            || recorded_claim.after != claimed_row
        {
            return Err(NativeTaskRefusal::NotObserved);
        }

        let source_claim = TaskClaimReceipt::admit(
            &source_control.pulse,
            &source_control.plan,
            source_run,
            source_control.application.projection().clone(),
        )
        .map_err(|_| NativeTaskRefusal::Control("source claim"))?;
        let source_snapshot = source_control.application.snapshot();
        let source_activation = control::situation(
            source_run,
            *source_snapshot.generation(),
            source_request.claimed_at,
        )?;
        let source_active_claim = source_claim
            .activate(&source_activation, source_run)
            .map_err(|_| NativeTaskRefusal::Control("source activation"))?;
        let reconciliation =
            RunReconciliationReport::build(source_run, Vec::new(), source_activation.observed_at())
                .map_err(|_| NativeTaskRefusal::Control("source reconciliation"))?;

        let receiver_commitment = receiver_run
            .commitment()
            .map_err(|_| NativeTaskRefusal::Binding)?;
        let target_selector = sha256_digest(receiver_commitment.as_bytes());
        let source_instance = AgentInstanceId::new(1);
        let receiver_instance = AgentInstanceId::new(2);
        let attenuation = HandoffCapabilityAttenuation::new(
            receiver_run.allowed_operation_classes(),
            receiver_run.resource_budget(),
            receiver_run.expiry(),
        );
        let dispositions = vec![
            Some(RequirementDisposition::Unsatisfied);
            source_control.plan.evidence_plan().len()
        ];
        let capsule = AgentHandoffCapsule::build(
            &source_activation,
            &source_control.plan,
            source_active_claim,
            source_run,
            reconciliation,
            AgentHandoffCapsuleSpec::new(
                source_instance,
                target_selector,
                attenuation,
                digest(&source_request.request_id()),
            )
            .with_evidence(dispositions, Vec::new(), Vec::new()),
        )
        .map_err(|_| NativeTaskRefusal::Control("handoff capsule"))?;

        let receiver_predecessor =
            claimed_row.snapshot(&self.authority, self.header.task_id(), transferred_at)?;
        let receiver_situation =
            control::situation(receiver_run, claimed_row.generation, transferred_at)?;
        let acceptance = capsule
            .accept_at_descendant_head(
                &receiver_situation,
                receiver_run,
                receiver_instance,
                HandoffTargetResolution::new(
                    target_selector,
                    receiver_run.run_id(),
                    receiver_instance,
                    adapter_identity(),
                    digest(&target_selector),
                ),
                ancestry,
            )
            .map_err(|_| NativeTaskRefusal::Control("handoff acceptance"))?;

        CrossHeadTaskTransferEnvelope::build(
            source_snapshot,
            &source_claim,
            source_active_claim,
            source_run,
            &capsule,
            &acceptance,
            &receiver_situation,
            &receiver_predecessor,
            receiver_run,
            transferred_at,
            adapter_identity(),
            digest(&source_request.request_id()),
        )
        .map_err(|_| NativeTaskRefusal::Control("cross-head transfer envelope"))
    }

    /// Commits a previously validated [`CrossHeadTaskTransferEnvelope`] through
    /// the [`crate::CrossHeadTaskTransferStore`] boundary on `task.journal`.
    pub fn commit_cross_head_transfer(
        &mut self,
        envelope: CrossHeadTaskTransferEnvelope,
    ) -> Result<NativeTaskCrossHeadTransferOutcome, NativeTaskRefusal> {
        let persistence = persist_cross_head_task_transfer(self, envelope).map_err(|_| {
            self.last_error
                .clone()
                .unwrap_or(NativeTaskRefusal::Control("cross-head transfer store"))
        })?;
        Ok(NativeTaskCrossHeadTransferOutcome {
            persistence,
            position: self.position,
        })
    }

    /// Persists one proof-carrying cross-head task transfer from a recorded
    /// source claim at an ancestor authority head to `receiver_run` at `self`'s
    /// current descendant authority head.
    pub fn persist_cross_head_transfer(
        &mut self,
        source_request: &NativeTaskClaimRequest,
        source_run: &IntentRun,
        receiver_run: &IntentRun,
        ancestry: AuthorityHeadAncestryReceipt,
        transferred_at: LogicalTime,
    ) -> Result<NativeTaskCrossHeadTransferOutcome, NativeTaskRefusal> {
        let envelope = self.prepare_cross_head_transfer(
            source_request,
            source_run,
            receiver_run,
            ancestry,
            transferred_at,
        )?;
        self.commit_cross_head_transfer(envelope)
    }

    /// Verifies that a receiver subsequently acquired and activated its own
    /// ordinary persisted plan and claim from the exact cross-head transfer
    /// generation without inheriting the source plan.
    pub fn admit_transfer_activation(
        transfer: &PersistedCrossHeadTaskTransfer,
        receiver_run: &IntentRun,
        claim_outcome: &NativeTaskClaimOutcome,
    ) -> Result<CrossHeadTaskTransferActivationReceipt, NativeTaskRefusal> {
        let TaskClaimPersistenceOutcome::Persisted(persisted_claim) = &claim_outcome.persistence
        else {
            return Err(NativeTaskRefusal::Control("receiver claim not persisted"));
        };
        let active_claim = claim_outcome
            .activation
            .ok_or(NativeTaskRefusal::Control("receiver claim not activated"))?;
        let activation_situation = control::situation(
            receiver_run,
            *persisted_claim
                .claim_receipt()
                .claimed_task_projection_generation(),
            active_claim.observed_at(),
        )?;
        CrossHeadTaskTransferActivationReceipt::admit(
            transfer,
            receiver_run,
            &activation_situation,
            persisted_claim,
            active_claim,
        )
        .map_err(|_| NativeTaskRefusal::Control("cross-head transfer activation"))
    }

    /// Read-only lookup of a persisted cross-head transfer entry by exact
    /// envelope ID. Never mutates or activates a lease; returns `NotObserved`
    /// when no matching transfer entry exists in `task.journal`.
    pub fn recover_cross_head_transfer(
        &mut self,
        expected_envelope_id: &[u8; 32],
    ) -> Result<NativeTaskCrossHeadTransferRecovery, NativeTaskRefusal> {
        if expected_envelope_id == &[0; 32] {
            return Err(NativeTaskRefusal::Binding);
        }
        let entries = self.history()?;
        let matched = entries
            .into_iter()
            .find(|entry| {
                entry.kind == NativeTaskHistoryKind::CrossHeadTransfer
                    && &entry.envelope_id == expected_envelope_id
            })
            .ok_or(NativeTaskRefusal::NotObserved)?;
        let TaskProjectionAssignment::Assigned {
            run_id,
            run_commitment,
        } = matched.after_assignment
        else {
            return Err(NativeTaskRefusal::Corrupt);
        };
        let current = self.view()?;
        let transfer_is_current = *current.snapshot.generation() == matched.after_generation
            && current.snapshot.lease().is_none()
            && current.snapshot.assignment() == matched.after_assignment;
        Ok(NativeTaskCrossHeadTransferRecovery {
            envelope_id: matched.envelope_id,
            acceptance_id: matched.transition_or_acceptance_id,
            ancestry_receipt_id: matched.inner_or_ancestry_id,
            receiver_run_id: run_id,
            receiver_run_commitment: *run_commitment.as_bytes(),
            previous_generation: matched.before_generation,
            resulting_generation: matched.after_generation,
            observed_at: matched.observed_at,
            position: matched.position,
            current,
            transfer_is_current,
        })
    }
}
