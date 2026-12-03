//! Cleanup of an original committed workspace attempt, without running it again.
//!
//! Both the original journal prefix and the typed outcome commitment must have
//! been retained independently. Local artifact bytes alone cannot establish
//! what the live owner observed before its acknowledgement was interrupted.

use core::fmt;

use fgit_resource::{LifecycleEvent, ObligationState};

use super::{
    WorkspaceEffectObservation, WorkspaceEffectOutcome, WorkspaceEffectRefusal,
    WorkspaceEffectRequest, verify_bound_workspace_record,
};
use crate::{
    EffectJournalEntry, EffectJournalEvent, EffectTerminalOutcome, IntentRun, IntentRunCommitment,
    LogicalTime,
    effect_journal::{
        EffectJournalCodecRefusal, EffectJournalPersistenceRefusal, EffectJournalPosition,
        RecoveredEffectJournal,
    },
};

/// A historical workspace outcome could not settle this exact responsibility.
#[derive(Debug)]
pub enum WorkspaceRecoveryRefusal {
    /// The selected effect is absent or its retained outcome pin differs.
    Binding,
    /// This state cannot be acknowledged by workspace outcome recovery.
    State(ObligationState),
    /// An existing terminal or output is not the exact original acknowledgement.
    TerminalCommitment,
    /// The original run, request, charge, or retained bytes differ.
    Workspace(WorkspaceEffectRefusal),
    /// The independently anchored history fails the ordinary journal contract.
    Journal(EffectJournalCodecRefusal),
}

impl fmt::Display for WorkspaceRecoveryRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "recovered workspace acknowledgement refused: {self:?}"
        )
    }
}
impl core::error::Error for WorkspaceRecoveryRefusal {}

/// The only ACK that may follow the independently pinned committed prefix.
/// The successor inventory remains private until a host confirms durability.
#[must_use = "persist this exact acknowledgement or retain its cleanup debt"]
#[derive(Debug)]
pub struct PreparedWorkspaceAcknowledgement {
    run_commitment: IntentRunCommitment,
    before: EffectJournalPosition,
    observation: WorkspaceEffectObservation,
    frame: Vec<u8>,
    successor: RecoveredEffectJournal,
    already_acknowledged: bool,
}

impl PreparedWorkspaceAcknowledgement {
    #[must_use]
    pub const fn run_commitment(&self) -> IntentRunCommitment {
        self.run_commitment
    }

    #[must_use]
    pub const fn before_position(&self) -> EffectJournalPosition {
        self.before
    }

    /// A candidate position until `persist` has succeeded.
    #[must_use]
    pub const fn after_position(&self) -> EffectJournalPosition {
        self.successor.position()
    }

    /// Empty only when the anchored prefix already contains the matching ACK.
    #[must_use]
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    #[must_use]
    pub const fn observation(&self) -> &WorkspaceEffectObservation {
        &self.observation
    }

    #[must_use]
    pub const fn already_acknowledged(&self) -> bool {
        self.already_acknowledged
    }

    /// Confirm only this exact successor. Failure preserves the passive
    /// observation and retry frame, never a settled resource token or inventory.
    pub fn persist<S: WorkspaceAcknowledgementSink + ?Sized>(
        self,
        sink: &mut S,
    ) -> Result<RecoveredWorkspaceAcknowledgement, WorkspaceRecoveryPersistenceRefused> {
        let position = match sink.persist_workspace_acknowledgement(&self) {
            Ok(position) => position,
            Err(reason) => {
                return Err(WorkspaceRecoveryPersistenceRefused {
                    prepared: self,
                    reason,
                });
            }
        };
        if position != self.after_position() {
            return Err(WorkspaceRecoveryPersistenceRefused {
                prepared: self,
                reason: EffectJournalPersistenceRefusal::Binding,
            });
        }
        Ok(RecoveredWorkspaceAcknowledgement {
            before: self.before,
            observation: self.observation,
            journal: self.successor,
            already_acknowledged: self.already_acknowledged,
        })
    }
}

/// Storage boundary accepting only a checked workspace acknowledgement.
///
/// The host retains exclusive journal custody through prefix verification,
/// outcome observation, preparation and sync. It must compare the complete
/// original run and exact prefix. Any existing suffix must be an exact prefix
/// of `prepared.frame()`; different or extra bytes refuse without truncation.
/// Append only missing bytes, synchronize even an already complete frame, then
/// check cancellation before returning the exact `after_position`. An empty
/// frame permits no suffix. Failure always leaves reconciliation responsibility.
/// This boundary cannot issue work or append caller-selected lifecycle events.
pub trait WorkspaceAcknowledgementSink {
    fn persist_workspace_acknowledgement(
        &mut self,
        prepared: &PreparedWorkspaceAcknowledgement,
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal>;
}

/// Durable acknowledgement of a retained outcome, which may explicitly be
/// failure. Other effects and the original spent budget remain unchanged.
#[must_use]
#[derive(Debug)]
pub struct RecoveredWorkspaceAcknowledgement {
    before: EffectJournalPosition,
    observation: WorkspaceEffectObservation,
    journal: RecoveredEffectJournal,
    already_acknowledged: bool,
}

impl RecoveredWorkspaceAcknowledgement {
    #[must_use]
    pub const fn before_position(&self) -> EffectJournalPosition {
        self.before
    }

    #[must_use]
    pub const fn after_position(&self) -> EffectJournalPosition {
        self.journal.position()
    }

    #[must_use]
    pub const fn observation(&self) -> &WorkspaceEffectObservation {
        &self.observation
    }

    #[must_use]
    pub const fn journal(&self) -> &RecoveredEffectJournal {
        &self.journal
    }

    #[must_use]
    pub const fn already_acknowledged(&self) -> bool {
        self.already_acknowledged
    }

    #[must_use]
    pub fn into_parts(self) -> (WorkspaceEffectObservation, RecoveredEffectJournal) {
        (self.observation, self.journal)
    }
}

/// Failed or ambiguous durability. The exact candidate remains available for
/// a fresh, independently anchored retry; no issuing broker can be restored.
#[must_use]
#[derive(Debug)]
pub struct WorkspaceRecoveryPersistenceRefused {
    prepared: PreparedWorkspaceAcknowledgement,
    reason: EffectJournalPersistenceRefusal,
}

impl WorkspaceRecoveryPersistenceRefused {
    #[must_use]
    pub const fn prepared(&self) -> &PreparedWorkspaceAcknowledgement {
        &self.prepared
    }

    #[must_use]
    pub const fn reason(&self) -> EffectJournalPersistenceRefusal {
        self.reason
    }

    #[must_use]
    pub fn into_prepared(self) -> PreparedWorkspaceAcknowledgement {
        self.prepared
    }
}

impl fmt::Display for WorkspaceRecoveryPersistenceRefused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "recovered workspace acknowledgement needs reconciliation: {:?}",
            self.reason
        )
    }
}
impl core::error::Error for WorkspaceRecoveryPersistenceRefused {}

/// Acknowledge an independently retained, exact original workspace outcome.
///
/// `expected_outcome` is the commitment obtained from the live typed receipt,
/// not a value inferred from the artifacts being recovered. A lost receipt pin
/// cannot be replaced by locally consistent files. Cleanup may follow expiry
/// or revocation, but never authorizes another attempt or refunds its charge.
pub fn prepare_recovered_workspace_acknowledgement(
    run: &IntentRun,
    journal: &RecoveredEffectJournal,
    request: &WorkspaceEffectRequest,
    outcome: WorkspaceEffectOutcome,
    expected_outcome: &[u8; 32],
    observed_at: LogicalTime,
) -> Result<PreparedWorkspaceAcknowledgement, WorkspaceRecoveryRefusal> {
    journal
        .reconciliation_report(run, observed_at)
        .map_err(WorkspaceRecoveryRefusal::Journal)?;
    let record = journal
        .records()
        .iter()
        .find(|record| record.effect_id == request.effect_id())
        .ok_or(WorkspaceRecoveryRefusal::Binding)?;
    let observation = verify_bound_workspace_record(run, request, outcome, record)
        .map_err(WorkspaceRecoveryRefusal::Workspace)?;
    if *expected_outcome == [0; 32] || observation.commitment() != expected_outcome {
        return Err(WorkspaceRecoveryRefusal::Binding);
    }
    let already_acknowledged = record.obligation_state == ObligationState::Acknowledged;
    let (frame, successor) = if already_acknowledged {
        if record.terminal_outcome != Some(EffectTerminalOutcome::Acknowledged)
            || record.output_commitments.as_slice() != core::slice::from_ref(expected_outcome)
        {
            return Err(WorkspaceRecoveryRefusal::TerminalCommitment);
        }
        (Vec::new(), journal.clone())
    } else {
        if record.obligation_state != ObligationState::Committed {
            return Err(WorkspaceRecoveryRefusal::State(record.obligation_state));
        }
        if record.terminal_outcome.is_some() || !record.output_commitments.is_empty() {
            return Err(WorkspaceRecoveryRefusal::TerminalCommitment);
        }
        journal
            .prepare_append(
                run,
                EffectJournalEntry {
                    sequence: journal.position().entries,
                    event: EffectJournalEvent::Lifecycle {
                        effect_id: request.effect_id(),
                        event: LifecycleEvent::Acknowledge,
                        // Live lifecycle persistence records the complete cumulative
                        // charge. Matching those exact bytes also repairs partial ACKs.
                        budget_consumed: record.budget_consumed,
                        output_commitments: vec![*expected_outcome],
                        reconciliation_evidence: None,
                        terminal_outcome: Some(EffectTerminalOutcome::Acknowledged),
                    },
                },
            )
            .map_err(WorkspaceRecoveryRefusal::Journal)?
    };
    successor
        .reconciliation_report(run, observed_at)
        .map_err(WorkspaceRecoveryRefusal::Journal)?;
    Ok(PreparedWorkspaceAcknowledgement {
        run_commitment: observation.run_commitment(),
        before: journal.position(),
        observation,
        frame,
        successor,
        already_acknowledged,
    })
}
