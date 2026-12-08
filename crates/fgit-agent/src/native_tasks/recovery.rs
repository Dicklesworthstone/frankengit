//! Read-only original-outcome recovery from the complete native task journal.
//!
//! An exact historical transition remains observable after a later release or
//! claim. It is not a current-state persistence confirmation or an activation:
//! consumers receive the original envelope and its journal position separately
//! from the freshly observed current task. Neither recovery path writes a frame,
//! invokes compare-and-replace, or extends the original run or lease.

use super::codec::{self, Entry, EntryKind, Row};
use super::control::Control;
use super::{
    NativeTaskClaimRequest, NativeTaskPosition, NativeTaskRefusal, NativeTaskStore, NativeTaskView,
    adapter_identity, digest,
};
use crate::{
    IntentRun, TaskClaimReceipt, TaskPhase, TaskProjectionMutationEnvelope, TaskReleaseDisposition,
};

/// The exact original transition verified in the native journal. This is a
/// historical observation, not a claim that its successor is still current.
#[derive(Clone, Debug)]
pub struct NativeTaskTransitionReceipt {
    pub envelope: TaskProjectionMutationEnvelope,
    pub position: NativeTaskPosition,
}

/// An original claim outcome and the separately observed current task state.
/// There is deliberately no activatable claim or cancellation projection.
#[derive(Clone, Debug)]
pub struct NativeTaskClaimRecovery {
    pub original: NativeTaskTransitionReceipt,
    pub current: NativeTaskView,
    /// Exact row equality only; this does not establish lease liveness.
    pub claim_is_current: bool,
}

/// An original release outcome, even when another run has since claimed the
/// task. This confirms no cleanup of processes, workspaces, or external effects.
#[derive(Clone, Debug)]
pub struct NativeTaskReleaseRecovery {
    pub original_claim: NativeTaskTransitionReceipt,
    pub original: NativeTaskTransitionReceipt,
    pub disposition: TaskReleaseDisposition,
    pub current: NativeTaskView,
    pub release_is_current: bool,
}

impl NativeTaskStore<'_> {
    /// Recover only an already recorded exact claim. The independent pins must
    /// come from the original preparation response; decoding a request is not
    /// evidence of its identity or of a durable claim. The host must restore
    /// `run` against its real authority backend before calling this method.
    ///
    /// Recovery remains available after run expiry and later task mutations.
    /// A missing or competing claim returns `NotObserved`, never a replacement
    /// claim or permission to repeat an uncertain mutation.
    pub fn recover_claim(
        &mut self,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
        expected_request: &[u8; 32],
        expected_run: &[u8; 32],
    ) -> Result<NativeTaskClaimRecovery, NativeTaskRefusal> {
        let control = self.recovery_control(request, run, expected_request, expected_run)?;
        let original = self.recorded_claim(request, &control)?;
        let current = self.view()?;
        let claim_is_current = Row::from_snapshot(&current.snapshot)?
            == Row::from_snapshot(original.envelope.after_snapshot())?;
        Ok(NativeTaskClaimRecovery {
            original,
            current,
            claim_is_current,
        })
    }

    /// Recover the native release of this original claim with the exact
    /// requested disposition. The original claim's immediate successor owns
    /// its release; a later task owner's release cannot substitute for it.
    ///
    /// This never calls the mutation path, even when the claim remains current
    /// and the requested release would otherwise be permissible. No frame means
    /// `NotObserved`. A different disposition is not this requested outcome.
    pub fn recover_release(
        &mut self,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
        expected_request: &[u8; 32],
        expected_run: &[u8; 32],
        disposition: TaskReleaseDisposition,
    ) -> Result<NativeTaskReleaseRecovery, NativeTaskRefusal> {
        let control = self.recovery_control(request, run, expected_request, expected_run)?;
        let original_claim = self.recorded_claim(request, &control)?;
        let index = usize::try_from(request.claimed_position.entries)
            .map_err(|_| NativeTaskRefusal::Limit)?;
        let recorded = self
            .entries
            .get(index)
            .ok_or(NativeTaskRefusal::NotObserved)?;
        let claimed = Row::from_snapshot(control.application.snapshot())?;
        if recorded.kind != EntryKind::Standard {
            return Err(NativeTaskRefusal::NotObserved);
        }
        if recorded.before != claimed || recorded.after.lease.is_some() {
            return Err(NativeTaskRefusal::Corrupt);
        }
        let next_phase = match disposition {
            TaskReleaseDisposition::ReturnToOpen => TaskPhase::Open,
            TaskReleaseDisposition::RequireRework => TaskPhase::Rework,
        };
        if recorded.after.phase != next_phase {
            return Err(NativeTaskRefusal::NotObserved);
        }
        let claim = TaskClaimReceipt::admit(
            &control.pulse,
            &control.plan,
            run,
            control.application.projection().clone(),
        )
        .map_err(|_| NativeTaskRefusal::Control("original claim recovery"))?;
        let before = claimed.snapshot(&self.authority, self.header.task_id(), recorded.at)?;
        let (after, transition) = before
            .release_confirmed_claim(
                &claim,
                run,
                disposition,
                recorded.at,
                adapter_identity(),
                digest(&request.request_id()),
            )
            .map_err(|_| NativeTaskRefusal::Control("original release recovery"))?;
        let envelope = TaskProjectionMutationEnvelope::from_parts(before, after, &transition)
            .map_err(|_| NativeTaskRefusal::Control("release recovery envelope"))?;
        // A same-looking unassigned row is not evidence of the native release.
        // Reconstruct all envelope, transition, and evidence commitments.
        let bytes = recorded.encode()?;
        if bytes != Entry::from_envelope(&envelope)?.encode()? {
            return Err(NativeTaskRefusal::Binding);
        }
        let position = codec::frame(request.claimed_position, &bytes)?.1;
        let current = self.view()?;
        let release_is_current = Row::from_snapshot(&current.snapshot)?
            == Row::from_snapshot(envelope.after_snapshot())?;
        Ok(NativeTaskReleaseRecovery {
            original_claim,
            original: NativeTaskTransitionReceipt { envelope, position },
            disposition,
            current,
            release_is_current,
        })
    }

    fn recovery_control(
        &mut self,
        request: &NativeTaskClaimRequest,
        run: &IntentRun,
        expected_request: &[u8; 32],
        expected_run: &[u8; 32],
    ) -> Result<Control, NativeTaskRefusal> {
        // Refuse substituted pins before reading task data. checked_control
        // also recomputes the request body and the original predicted frame.
        if &request.request_id() != expected_request
            || &request.expected_run() != expected_run
            || run
                .commitment()
                .map_err(|_| NativeTaskRefusal::Binding)?
                .as_bytes()
                != expected_run
        {
            return Err(NativeTaskRefusal::Binding);
        }
        self.checked_control(request, run)
    }

    fn recorded_claim(
        &self,
        request: &NativeTaskClaimRequest,
        control: &Control,
    ) -> Result<NativeTaskTransitionReceipt, NativeTaskRefusal> {
        (self.clock)()?;
        let envelope = TaskProjectionMutationEnvelope::from_claim(&control.application)
            .map_err(|_| NativeTaskRefusal::Control("claim recovery envelope"))?;
        let index = usize::try_from(request.before_position.entries)
            .map_err(|_| NativeTaskRefusal::Limit)?;
        let recorded = self
            .entries
            .get(index)
            .ok_or(NativeTaskRefusal::NotObserved)?;
        let bytes = recorded.encode()?;
        let expected = Entry::from_envelope(&envelope)?.encode()?;
        if bytes != expected {
            // The independently retained position predicts a possible claim;
            // it does not prove that the prepared request won its CAS. A valid
            // different entry at that position can be a competing claimant.
            if recorded.envelope != request.envelope {
                return Err(NativeTaskRefusal::NotObserved);
            }
            return Err(NativeTaskRefusal::Binding);
        }
        let position = codec::frame(request.before_position, &bytes)?.1;
        if position != request.claimed_position {
            return Err(NativeTaskRefusal::Anchor);
        }
        Ok(NativeTaskTransitionReceipt { envelope, position })
    }
}
