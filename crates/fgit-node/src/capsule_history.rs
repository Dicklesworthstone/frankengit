//! Native materialization errors for the shared authenticated history reader.

use fgit_authority::{AsyncAuthorityStore, MAX_REPLAY_BATCHES, OutcomeFailure};
use fgit_chronicle::{HistoryStepRefusal, PublicationBasis, read_history_step_async};
use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_forge::snapshot::{HistoricalBatch, PositionTarget};
use fgit_types::{Digest, RepositoryAuthorityHeadId};
use std::collections::BTreeMap;

use crate::{AdmissionMaterializationRefusal, CanonicalRefState};

pub use fgit_chronicle::HistoryStep;

/// One verified history, with at most two exact head or capsule selections.
/// A checkpoint has no decision row. Its capsule covers the predecessor,
/// while its activation is a separate head with the same decision sequence.
pub struct SnapshotHistory {
    /// Head authenticated at the start of this walk.
    pub source_head: RepositoryAuthorityHeadId,
    /// Initial refs before applying the first ref delta.
    pub genesis_refs: CanonicalRefState,
    /// Complete batches, oldest first.
    pub batches: Vec<HistoricalBatch>,
    pub(super) positions: BTreeMap<PositionTarget, PublicationBasis>,
}

impl SnapshotHistory {
    /// Exact retained basis for a requested head or activated capsule.
    /// A staged or unrelated capsule can never supply an entry.
    #[must_use]
    pub fn selected_basis(&self, target: PositionTarget) -> Option<&PublicationBasis> {
        self.positions.get(&target)
    }
}

pub async fn predecessor_in<S>(
    store: &S,
    cx: &S::Context,
    successor: &RepositoryAuthorityHeadBody,
    walked: &mut usize,
    is_cancelled: &(impl Fn() -> bool + Sync),
) -> Result<HistoryStep, AdmissionMaterializationRefusal>
where
    S: AsyncAuthorityStore + ?Sized,
{
    read_history_step_async(
        store,
        cx,
        successor,
        walked,
        MAX_REPLAY_BATCHES,
        is_cancelled,
    )
    .await
    .map_err(|error| match error {
        HistoryStepRefusal::Cancelled => AdmissionMaterializationRefusal::Cancelled,
        HistoryStepRefusal::BoundExceeded { limit } => {
            AdmissionMaterializationRefusal::DecisionHistory(Box::new(
                OutcomeFailure::ReplayBoundExceeded { limit },
            ))
        }
        HistoryStepRefusal::UnboundHead => AdmissionMaterializationRefusal::DecisionHistoryUnbound,
        HistoryStepRefusal::Authority(error) => AdmissionMaterializationRefusal::Authority(error),
        HistoryStepRefusal::Body(error) => AdmissionMaterializationRefusal::DecisionHistory(error),
        HistoryStepRefusal::CapsuleAbsent(id) => {
            let id = id.as_internal_object_id();
            AdmissionMaterializationRefusal::ImmutableAbsent(Digest::new(
                id.algorithm(),
                *id.digest(),
            ))
        }
        HistoryStepRefusal::Checkpoint(error) => {
            AdmissionMaterializationRefusal::CheckpointTransition(error)
        }
        HistoryStepRefusal::Decision(error) => {
            AdmissionMaterializationRefusal::DecisionHistoryVerification(error)
        }
    })
}
