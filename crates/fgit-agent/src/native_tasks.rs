//! Durable, trusted-local coordination for one explicitly selected native task.
//!
//! This scheduler is distinct from Beads and repository authority. A private
//! journal supplies exact predecessor replacement and complete lease history;
//! callers still supply authenticated repository reads and explicit run grants.
//! Task documents cannot issue capability, publish code, or execute their checks.
//! There is no cross-directory reservation or distributed scheduling claim.

mod codec;
mod context;
mod control;
mod definition;
mod recovery;
mod request;
mod situation;
mod store;
#[cfg(test)]
mod tests;
mod transfer;

pub use control::{NativeTaskClaimOutcome, NativeTaskReleaseOutcome};
pub use definition::NativeTaskDefinition;
pub use recovery::{
    NativeTaskClaimRecovery, NativeTaskReleaseRecovery, NativeTaskTransitionReceipt,
};
pub use request::NativeTaskClaimRequest;
pub use situation::{NativeTaskSituation, NativeTaskSituationReadiness, SITUATION_PROFILE};
pub use store::{
    NativeTaskCoordinationSummary, NativeTaskHistoryEntry, NativeTaskHistoryKind, NativeTaskStore,
};
pub use transfer::{NativeTaskCrossHeadTransferOutcome, NativeTaskCrossHeadTransferRecovery};

use fgit_crypto::{DigestAlgorithm, sha256_digest};
use fgit_types::{Digest, DigestBytes, PrincipalId, RepositoryId};

use crate::{AuthorityBoundTaskProjectionSnapshot, LogicalTime};

pub const PROFILE: &str = "native-single-task-journal-v1";
pub const MAX_DEFINITION_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_BYTES: usize = 128 * 1024;
/// Aggregate native context transport, including lineage evidence and excerpts.
pub const MAX_CLAIM_CONTEXT_BYTES: usize = 64 * 1024;
/// Maximum retained packets in one original native request.
pub const MAX_CLAIM_CONTEXT_PACKETS: usize = 8;
pub const MAX_JOURNAL_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_JOURNAL_ENTRIES: u64 = 1024;
pub(crate) const MAX_RECORD_BYTES: usize = 32 * 1024;
pub(crate) const JOURNAL_NAME: &str = "task.journal";

/// An independently retained, exact prefix anchor. Later complete entries may
/// follow it; absence, rollback, or different bytes at this position refuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeTaskPosition {
    pub entries: u64,
    pub bytes: u64,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeTaskRefusal {
    Path,
    Busy,
    Exists,
    Read,
    /// A possibly visible write did not finish its durability/confirmation path.
    OutcomeUnknown,
    Corrupt,
    Limit,
    Cancelled,
    Binding,
    Anchor,
    Generation,
    /// The exact original transition was not observed in the complete locked
    /// journal. This observation neither mutates the task nor authorizes retry.
    NotObserved,
    Claimed,
    Expired,
    Definition(&'static str),
    Control(&'static str),
}
impl core::fmt::Display for NativeTaskRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "native task refused: {self:?}")
    }
}
impl core::error::Error for NativeTaskRefusal {}

/// A real journal observation, rebound only to the caller's authenticated read.
#[derive(Clone, Debug)]
pub struct NativeTaskView {
    pub definition: NativeTaskDefinition,
    pub repository: RepositoryId,
    pub sponsor: PrincipalId,
    pub snapshot: AuthorityBoundTaskProjectionSnapshot,
    pub position: NativeTaskPosition,
    pub origin: [u8; 32],
}

pub(crate) type Clock<'a> = &'a dyn Fn() -> Result<LogicalTime, NativeTaskRefusal>;

#[must_use]
pub fn adapter_identity() -> [u8; 32] {
    sha256_digest(PROFILE.as_bytes())
}

pub(crate) fn digest(bytes: &[u8]) -> Digest {
    Digest::new(
        DigestAlgorithm::Sha256.id(),
        DigestBytes::try_new(&sha256_digest(bytes)).expect("SHA-256 has a fixed supported width"),
    )
}
