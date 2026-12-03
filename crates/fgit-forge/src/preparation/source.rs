//! Verified, selected native-object reads shared by the pure planners.

use fgit_diff::{MergeBaseLimits, MergeBaseQueryResult};
use fgit_types::GitOid;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitInput {
    pub tree: GitOid,
    pub parents: Vec<GitOid>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MergeEntry {
    pub name: Vec<u8>,
    pub mode: u32,
    pub oid: GitOid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MergeSourceError {
    Cancelled,
    BudgetExceeded,
    Unavailable(GitOid),
    InvalidObject(GitOid),
    OutsideSelection,
}

/// Implementations must bound reads before allocation, verify the requested
/// native identity and kind, and refuse objects outside their selected source.
/// The pure planner cannot grant those capabilities to an object adapter.
pub trait MergeObjectSource {
    fn checkpoint(&self) -> Result<(), MergeSourceError>;
    fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError>;
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError>;
    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError>;

    /// Optional exact ancestry from previously verified native metadata. An
    /// implementation must bind the index to this selected source, recheck
    /// current membership and logical read/parser budgets for every visit, and
    /// retain checkpoints and query limits. `None` requests the ordinary lazy
    /// frontier walk; missing cached history must not trigger additional I/O
    /// merely to populate an index. An indexed answer grants no publication or
    /// object-disclosure capability.
    fn indexed_merge_bases(
        &self,
        _left: GitOid,
        _right: GitOid,
        _limits: MergeBaseLimits,
    ) -> Option<MergeBaseQueryResult<GitOid, MergeSourceError>> {
        None
    }

    /// The commit plus its committer date in seconds, when one is usable. The
    /// date only orders merge-base traversal, later dates first: a wrong or
    /// missing date can cost work, never select a different base. The default
    /// supplies none.
    fn commit_with_date(&self, id: GitOid) -> Result<(CommitInput, Option<i64>), MergeSourceError> {
        Ok((self.commit(id)?, None))
    }
}
