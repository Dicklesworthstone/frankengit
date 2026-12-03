//! Native cleanup custody for one retained workspace outcome. The opened owner
//! never reveals its private prefix as a complete inventory of the file.

use core::fmt;
use std::path::Path;

use fgit_agent::{
    IntentRun, LogicalTime, RunId,
    effect_journal::{
        EffectJournalPersistenceRefusal, EffectJournalPosition, RecoveredEffectJournal,
    },
    workspace_effect::{
        WorkspaceEffectObservation, WorkspaceEffectOutcome, WorkspaceEffectRequest,
        WorkspaceRecoveryPersistenceRefused, WorkspaceRecoveryRefusal,
        prepare_recovered_workspace_acknowledgement,
    },
};

use super::{
    AgentJournalHostRefusal, RecoveredAgentJournal, settlement::FileRefTransactionSettlement,
};
use crate::{NodeRequestContext, OneNode};

/// An authenticated original run under exclusive journal custody. Hosts inspect
/// the actual retained outcome while this owner is held, then acknowledge only
/// its independently pinned receipt. Dropping it performs no write or execution.
#[must_use = "retain custody until the outcome is checked and acknowledged"]
pub struct NativeWorkspaceSettlement {
    run: IntentRun,
    file: FileRefTransactionSettlement,
    prefix: RecoveredEffectJournal,
}

impl NativeWorkspaceSettlement {
    /// Unchanged original authority; this is not a new or activated run.
    #[must_use]
    pub const fn original_run(&self) -> &IntentRun {
        &self.run
    }

    /// Persist only the original missing ACK. `expected_outcome` must have been
    /// retained independently from the live typed receipt. Hashing current
    /// local files supplies `outcome`, never that external recovery pin.
    pub fn acknowledge(
        mut self,
        effect: &WorkspaceEffectRequest,
        outcome: WorkspaceEffectOutcome,
        expected_outcome: &[u8; 32],
        observed_at: LogicalTime,
    ) -> Result<NativeRecoveredWorkspaceSettlement, NativeRecoveredWorkspaceRefusal> {
        let prepared = prepare_recovered_workspace_acknowledgement(
            &self.run,
            &self.prefix,
            effect,
            outcome,
            expected_outcome,
            observed_at,
        )
        .map_err(NativeRecoveredWorkspaceRefusal::Preparation)?;
        let settled = prepared
            .persist(&mut self.file)
            .map_err(NativeRecoveredWorkspaceRefusal::Persistence)?;
        let already_acknowledged = settled.already_acknowledged();
        let (observation, journal) = settled.into_parts();
        Ok(NativeRecoveredWorkspaceSettlement {
            observation,
            recovered: RecoveredAgentJournal::from_settled(self.run, journal),
            already_acknowledged,
        })
    }
}

/// A durable outcome acknowledgement, not a fresh attempt or candidate export.
#[must_use]
#[derive(Debug)]
pub struct NativeRecoveredWorkspaceSettlement {
    pub observation: WorkspaceEffectObservation,
    pub recovered: RecoveredAgentJournal,
    pub already_acknowledged: bool,
}

/// Cleanup refusal retains original responsibility. An ambiguous persistence
/// retains the exact retry frame and passive observation, never new authority.
#[must_use]
#[derive(Debug)]
pub enum NativeRecoveredWorkspaceRefusal {
    Journal(AgentJournalHostRefusal),
    Preparation(WorkspaceRecoveryRefusal),
    Persistence(WorkspaceRecoveryPersistenceRefused),
}

impl fmt::Display for NativeRecoveredWorkspaceRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Journal(reason) => write!(formatter, "workspace cleanup: {reason}"),
            Self::Preparation(reason) => write!(formatter, "workspace cleanup: {reason}"),
            Self::Persistence(reason) => write!(formatter, "workspace cleanup: {reason}"),
        }
    }
}
impl core::error::Error for NativeRecoveredWorkspaceRefusal {}

impl OneNode {
    /// Restore the original run through this node's real issuance ledger and
    /// acquire exclusive custody of its independently pinned old prefix. No
    /// candidate inventory escapes before the exact outcome ACK is durable.
    ///
    /// Trusted hosts must select the actual original attempt directory, retain
    /// task/directory custody, and independently retain both the full run and
    /// tail. Read the actual retained outcome only while this owner is held.
    /// An absent, partial or complete matching ACK after the prefix can be
    /// synchronized; any different suffix refuses without truncation. Run
    /// expiry or revocation does not prevent cleanup, and this operation never
    /// recreates an issuing broker or renews capability, budget, or task claim.
    /// Like native patch custody, this entry point requires the Unix host's
    /// no-follow open and stable opened/named file identity checks.
    pub async fn open_recovered_agent_workspace_in(
        &self,
        request: &NodeRequestContext,
        directory: &Path,
        run_id: RunId,
        expected_run: &[u8; 32],
        expected_tail: EffectJournalPosition,
    ) -> Result<NativeWorkspaceSettlement, NativeRecoveredWorkspaceRefusal> {
        if !cfg!(unix) {
            return Err(NativeRecoveredWorkspaceRefusal::Journal(
                AgentJournalHostRefusal::Path,
            ));
        }
        let run = self
            .restore_original_agent_run_in(request, directory, run_id, expected_run)
            .await
            .map_err(NativeRecoveredWorkspaceRefusal::Journal)?;
        let owned = request.authority().clone();
        let (file, prefix) = FileRefTransactionSettlement::open(
            directory,
            &run,
            expected_tail,
            Box::new(move || {
                if matches!(
                    crate::checkpoint_pack_context(&owned),
                    crate::PackContextCheckpoint::Live
                ) {
                    Ok(())
                } else {
                    Err(EffectJournalPersistenceRefusal::Cancelled)
                }
            }),
        )
        .map_err(NativeRecoveredWorkspaceRefusal::Journal)?;
        Ok(NativeWorkspaceSettlement { run, file, prefix })
    }
}
