//! O(page) first-parent commit-range listing starting from an authority-verified
//! commit and optionally stopping at an exclusive `stop_commit` (`from..to`).
//!
//! Unlike [`super::first_parent::first_parent_history`], this engine does NOT
//! re-walk from the branch tip on every page; the owning node (`OneNode`)
//! establishes reachability of `start_commit` from a current visible ref via an
//! authenticated continuation cursor, verified `.fggraph1` commit-graph index,
//! or bounded verified ancestry walk before calling [`first_parent_commit_range`].

use super::{HistoryCommit, HistoryError, HistorySource, charge, check_oid};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};
use std::collections::BTreeSet;

pub const DEFAULT_COMMIT_RANGE_LIMIT: usize = 100;
pub const MAX_COMMIT_RANGE_LIMIT: usize = 500;
pub const DEFAULT_COMMIT_RANGE_METADATA_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_COMMIT_RANGE_METADATA_BYTES: usize = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitRangeOptions {
    pub limit: usize,
    pub max_metadata_bytes: usize,
}

impl Default for CommitRangeOptions {
    fn default() -> Self {
        Self {
            limit: DEFAULT_COMMIT_RANGE_LIMIT,
            max_metadata_bytes: DEFAULT_COMMIT_RANGE_METADATA_BYTES,
        }
    }
}

impl CommitRangeOptions {
    pub const fn validate(self) -> Result<(), HistoryError> {
        if self.limit == 0
            || self.limit > MAX_COMMIT_RANGE_LIMIT
            || self.max_metadata_bytes == 0
            || self.max_metadata_bytes > MAX_COMMIT_RANGE_METADATA_BYTES
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitRangePage {
    pub start_commit: GitOid,
    pub stop_commit: Option<GitOid>,
    pub commits: Vec<HistoryCommit>,
    pub next_commit: Option<GitOid>,
    pub root_reached: bool,
    pub stop_reached: bool,
    pub metadata_bytes: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitRangeReport {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub source_ref_tip: GitOid,
    pub page: CommitRangePage,
}

/// Walk at most `options.limit` commits along `parents[0]` starting at
/// `start_commit`, stopping cleanly (without emitting) if `stop_commit` is
/// encountered or after emitting a root commit.
pub fn first_parent_commit_range(
    source: &impl HistorySource,
    format: GitHashAlgorithm,
    start_commit: GitOid,
    stop_commit: Option<GitOid>,
    options: CommitRangeOptions,
) -> Result<CommitRangePage, HistoryError> {
    options.validate()?;
    source.checkpoint()?;
    check_oid(format, start_commit)?;
    if let Some(stop) = stop_commit {
        check_oid(format, stop)?;
    }

    let mut seen = BTreeSet::new();
    let mut commits = Vec::with_capacity(options.limit.min(64));
    let mut metadata_bytes = 0_usize;
    let mut current = Some(start_commit);
    let mut root_reached = false;
    let mut stop_reached = false;

    while let Some(id) = current {
        if stop_commit == Some(id) {
            stop_reached = true;
            current = None;
            break;
        }
        if commits.len() >= options.limit {
            break;
        }
        source.checkpoint()?;
        if !seen.insert(id) {
            return Err(HistoryError::CyclicHistory);
        }
        let meta = source.commit(id)?;
        check_oid(format, meta.tree)?;
        for &parent in &meta.parents {
            check_oid(format, parent)?;
        }
        let body = source.commit_body(id)?;
        if git_object_id(format, GitObjectKind::Commit, &body) != id {
            return Err(HistoryError::InvalidObject(id));
        }
        charge(
            &mut metadata_bytes,
            body.len(),
            options.max_metadata_bytes,
            "commit metadata bytes",
        )?;
        let next = meta.parents.first().copied();
        commits.push(HistoryCommit {
            id,
            tree: meta.tree,
            parents: meta.parents,
            body,
        });
        match next {
            Some(parent) if stop_commit == Some(parent) => {
                stop_reached = true;
                current = None;
                break;
            }
            Some(parent) => current = Some(parent),
            None => {
                root_reached = true;
                current = None;
                break;
            }
        }
    }

    source.checkpoint()?;
    Ok(CommitRangePage {
        start_commit,
        stop_commit,
        commits,
        next_commit: current,
        root_reached,
        stop_reached,
        metadata_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preparation::{CommitInput, MergeEntry, MergeObjectSource, MergeSourceError};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemoryHistory {
        commits: BTreeMap<GitOid, (CommitInput, Vec<u8>)>,
    }

    impl MergeObjectSource for MemoryHistory {
        fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
            self.commits
                .get(&id)
                .map(|(input, _)| input.clone())
                .ok_or(MergeSourceError::Unavailable(id))
        }
        fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
            Err(MergeSourceError::Unavailable(id))
        }
        fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
            Err(MergeSourceError::Unavailable(id))
        }
        fn checkpoint(&self) -> Result<(), MergeSourceError> {
            Ok(())
        }
    }

    impl HistorySource for MemoryHistory {
        fn commit_body(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
            self.commits
                .get(&id)
                .map(|(_, body)| body.clone())
                .ok_or(MergeSourceError::Unavailable(id))
        }
    }

    fn make_commit(
        store: &mut MemoryHistory,
        tree_seed: u8,
        parents: Vec<GitOid>,
        msg: &str,
    ) -> GitOid {
        let tree =
            GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{tree_seed:040x}")).expect("tree");
        let mut body = format!("tree {tree}\n");
        {
            use std::fmt::Write as _;
            for p in &parents {
                let _ = writeln!(body, "parent {p}");
            }
            let _ = writeln!(
                body,
                "author Ada <ada@example.com> 1700000000 +0000\ncommitter Ada <ada@example.com> 1700000000 +0000\n\n{msg}"
            );
        }
        let bytes = body.into_bytes();
        let id = git_object_id(GitHashAlgorithm::Sha1, GitObjectKind::Commit, &bytes);
        store
            .commits
            .insert(id, (CommitInput { tree, parents }, bytes));
        id
    }

    #[test]
    fn paginated_range_walks_to_root_and_respects_exclusive_stop() {
        let mut store = MemoryHistory::default();
        let mut chain = Vec::new();
        for i in 1..=7_u8 {
            let parents = chain.last().copied().into_iter().collect();
            let id = make_commit(&mut store, i, parents, &format!("commit {i}"));
            chain.push(id);
        }
        let tip = *chain.last().expect("tip");

        // Paginate limit=2 from tip to root.
        let mut collected = Vec::new();
        let mut cursor = Some(tip);
        let mut saw_root = false;
        while let Some(start) = cursor {
            let page = first_parent_commit_range(
                &store,
                GitHashAlgorithm::Sha1,
                start,
                None,
                CommitRangeOptions {
                    limit: 2,
                    ..CommitRangeOptions::default()
                },
            )
            .expect("page");
            collected.extend(page.commits.iter().map(|c| c.id));
            saw_root = page.root_reached;
            cursor = page.next_commit;
        }
        assert!(saw_root);
        let mut expected = chain.clone();
        expected.reverse();
        assert_eq!(collected, expected);

        // Exclusive stop at chain[2] (commit 3) emits commits 7, 6, 5, 4 only.
        let stop = chain[2];
        let mut range_ids = Vec::new();
        let mut cursor = Some(tip);
        let mut saw_stop = false;
        while let Some(start) = cursor {
            let page = first_parent_commit_range(
                &store,
                GitHashAlgorithm::Sha1,
                start,
                Some(stop),
                CommitRangeOptions {
                    limit: 2,
                    ..CommitRangeOptions::default()
                },
            )
            .expect("range page");
            range_ids.extend(page.commits.iter().map(|c| c.id));
            saw_stop = page.stop_reached;
            cursor = page.next_commit;
        }
        assert!(saw_stop);
        assert_eq!(range_ids, vec![chain[6], chain[5], chain[4], chain[3]]);

        // start == stop returns empty page with stop_reached = true.
        let empty = first_parent_commit_range(
            &store,
            GitHashAlgorithm::Sha1,
            stop,
            Some(stop),
            CommitRangeOptions::default(),
        )
        .expect("empty stop range");
        assert!(empty.commits.is_empty());
        assert!(empty.stop_reached);
        assert!(empty.next_commit.is_none());
    }
}
