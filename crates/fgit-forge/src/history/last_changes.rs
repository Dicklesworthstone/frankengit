//! Bounded, window-paginated last-change-per-path calculation along first-parent history.
//!
//! For each scanned commit `C`, compares `C.tree` against `C.parents[0].tree`
//! (or the empty tree for a root commit), skipping unchanged subtrees in O(1)
//! by identical tree OID. Every changed file and each of its ancestor
//! directories records the newest commit that touched it.

use super::{HistoryError, check_oid};
use crate::preparation::{CommitInput, MergeObjectSource};
use crate::source_browse::cmp_path_components;
use fgit_diff::{
    RenameProfile, TreeChange, TreeDiffLimits, TreeDiffOptions, TreeEntry, TreeMode, diff_trees,
};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_LAST_CHANGES_MAX_COMMITS: usize = 2_048;
pub const MAX_LAST_CHANGES_MAX_COMMITS: usize = 100_000;
pub const DEFAULT_LAST_CHANGES_LIMIT: usize = 2_000;
pub const MAX_LAST_CHANGES_LIMIT: usize = 5_000;
pub const DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES: usize = 200_000;
pub const MAX_LAST_CHANGES_MAX_TREE_ENTRIES: usize = 500_000;
pub const DEFAULT_LAST_CHANGES_MAX_RESOLVED: usize = 100_000;
pub const MAX_LAST_CHANGES_MAX_RESOLVED: usize = 250_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LastChangesOptions {
    pub path_prefix: Option<Vec<u8>>,
    pub after_path: Option<Vec<u8>>,
    pub limit: usize,
    pub max_commits: usize,
    pub max_tree_entries: usize,
    pub max_resolved_entries: usize,
    pub skip_merges: bool,
}

impl Default for LastChangesOptions {
    fn default() -> Self {
        Self {
            path_prefix: None,
            after_path: None,
            limit: DEFAULT_LAST_CHANGES_LIMIT,
            max_commits: DEFAULT_LAST_CHANGES_MAX_COMMITS,
            max_tree_entries: DEFAULT_LAST_CHANGES_MAX_TREE_ENTRIES,
            max_resolved_entries: DEFAULT_LAST_CHANGES_MAX_RESOLVED,
            skip_merges: false,
        }
    }
}

impl LastChangesOptions {
    pub fn validate(&self) -> Result<(), HistoryError> {
        if self.limit == 0
            || self.limit > MAX_LAST_CHANGES_LIMIT
            || self.max_commits == 0
            || self.max_commits > MAX_LAST_CHANGES_MAX_COMMITS
            || self.max_tree_entries == 0
            || self.max_tree_entries > MAX_LAST_CHANGES_MAX_TREE_ENTRIES
            || self.max_resolved_entries == 0
            || self.max_resolved_entries > MAX_LAST_CHANGES_MAX_RESOLVED
        {
            return Err(HistoryError::InvalidOptions);
        }
        if let Some(prefix) = &self.path_prefix
            && !valid_path(prefix)
        {
            return Err(HistoryError::InvalidOptions);
        }
        if let Some(after) = &self.after_path
            && !valid_path(after)
        {
            return Err(HistoryError::InvalidOptions);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LastChangeEntry {
    pub path: Vec<u8>,
    pub commit_id: GitOid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LastChangesPage {
    pub start_commit: GitOid,
    pub entries: Vec<LastChangeEntry>,
    /// Non-`None` when more resolved paths remain in this commit window; pass
    /// back with the SAME `start_commit` to drain the rest of the window.
    pub next_after_path: Option<Vec<u8>>,
    /// Non-`None` once this window's entries are drained (`next_after_path` is
    /// `None`) and older first-parent history remains beyond `max_commits`.
    pub next_commit: Option<GitOid>,
    pub root_reached: bool,
    pub commits_scanned: usize,
    pub tree_entries_visited: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LastChangesReport {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub source_ref_tip: GitOid,
    pub page: LastChangesPage,
}

fn valid_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains(&0)
        && path
            .split(|&b| b == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

fn is_prefix_of(prefix: &[u8], path: &[u8]) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(b"/"))
}

const fn is_tree(mode: u32) -> bool {
    mode == 0o040000
}

type EntryPair = (Option<TreeEntry<GitOid>>, Option<TreeEntry<GitOid>>);

/// Compute one bounded commit-window of last-change-per-path starting at
/// `start_commit` and following first parents.
pub fn last_changes_window<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    start_commit: GitOid,
    options: &LastChangesOptions,
) -> Result<LastChangesPage, HistoryError> {
    options.validate()?;
    source.checkpoint()?;
    check_oid(format, start_commit)?;

    let mut visited_commits = BTreeSet::new();
    let mut resolved: BTreeMap<Vec<u8>, GitOid> = BTreeMap::new();
    let mut tree_entries_visited = 0_usize;
    let mut commits_scanned = 0_usize;
    let mut current = Some(start_commit);
    let mut root_reached = false;
    let mut prefetched_commit: Option<(GitOid, CommitInput)> = None;
    let mut prev_old_trees: BTreeMap<GitOid, Vec<TreeEntry<GitOid>>> = BTreeMap::new();

    while let Some(commit_id) = current {
        if commits_scanned >= options.max_commits {
            break;
        }
        source.checkpoint()?;
        if !visited_commits.insert(commit_id) {
            return Err(HistoryError::CyclicHistory);
        }
        let commit = match prefetched_commit.take() {
            Some((id, cached)) if id == commit_id => cached,
            _ => source.commit(commit_id)?,
        };
        check_oid(format, commit.tree)?;
        let first_parent = commit.parents.first().copied();
        if let Some(parent) = first_parent {
            check_oid(format, parent)?;
        }
        let is_merge = commit.parents.len() > 1;
        let mut next_prefetched = None;
        if !(options.skip_merges && is_merge) {
            let parent_tree = match first_parent {
                Some(parent) => {
                    let parent_commit = source.commit(parent)?;
                    check_oid(format, parent_commit.tree)?;
                    let tree_id = parent_commit.tree;
                    next_prefetched = Some((parent, parent_commit));
                    Some(tree_id)
                }
                None => None,
            };
            if parent_tree != Some(commit.tree) {
                let mut staged_resolved = BTreeMap::new();
                let mut tentative_tree_entries = tree_entries_visited;
                let mut next_old_trees = BTreeMap::new();
                let mut diff_walker = DiffWalker {
                    source,
                    format,
                    commit_id,
                    options,
                    resolved: &resolved,
                    staged_resolved: &mut staged_resolved,
                    tree_entries_visited: &mut tentative_tree_entries,
                    curr_new_trees: &prev_old_trees,
                    next_old_trees: &mut next_old_trees,
                };
                match diff_walker.directory(parent_tree, Some(commit.tree), &[], 0) {
                    Ok(()) => {
                        resolved.extend(staged_resolved);
                        tree_entries_visited = tentative_tree_entries;
                        prev_old_trees = next_old_trees;
                    }
                    Err(
                        err @ (HistoryError::Budget("tree entries")
                        | HistoryError::Budget("last-changes entries")),
                    ) => {
                        if commits_scanned > 0 {
                            // Stop cleanly at this commit boundary so the caller
                            // receives all completed commits and continues at
                            // `next_commit = Some(commit_id)` deterministically.
                            break;
                        }
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                }
            }
        } else {
            prev_old_trees.clear();
        }
        prefetched_commit = next_prefetched;
        commits_scanned += 1;
        match first_parent {
            Some(parent) => current = Some(parent),
            None => {
                current = None;
                root_reached = true;
            }
        }
    }

    let mut all_entries: Vec<LastChangeEntry> = resolved
        .into_iter()
        .map(|(path, commit_id)| LastChangeEntry { path, commit_id })
        .collect();
    all_entries.sort_by(|a, b| cmp_path_components(&a.path, &b.path));

    let mut filtered = all_entries.into_iter().filter(|entry| {
        options
            .after_path
            .as_ref()
            .is_none_or(|after| cmp_path_components(&entry.path, after) == Ordering::Greater)
    });
    let mut entries = Vec::new();
    let mut has_more_in_window = false;
    for entry in &mut filtered {
        if entries.len() >= options.limit {
            has_more_in_window = true;
            break;
        }
        entries.push(entry);
    }
    let next_after_path = has_more_in_window
        .then(|| entries.last().map(|entry| entry.path.clone()))
        .flatten();
    let next_commit = if has_more_in_window || root_reached {
        None
    } else {
        current
    };

    source.checkpoint()?;
    Ok(LastChangesPage {
        start_commit,
        entries,
        next_after_path,
        next_commit,
        root_reached,
        commits_scanned,
        tree_entries_visited,
    })
}

struct DiffWalker<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
    commit_id: GitOid,
    options: &'a LastChangesOptions,
    resolved: &'a BTreeMap<Vec<u8>, GitOid>,
    staged_resolved: &'a mut BTreeMap<Vec<u8>, GitOid>,
    tree_entries_visited: &'a mut usize,
    curr_new_trees: &'a BTreeMap<GitOid, Vec<TreeEntry<GitOid>>>,
    next_old_trees: &'a mut BTreeMap<GitOid, Vec<TreeEntry<GitOid>>>,
}

impl<S: MergeObjectSource> DiffWalker<'_, S> {
    fn selected(&self, path: &[u8]) -> bool {
        self.options
            .path_prefix
            .as_ref()
            .is_none_or(|prefix| is_prefix_of(prefix, path))
    }

    fn descend_allowed(&self, path: &[u8]) -> bool {
        self.options
            .path_prefix
            .as_ref()
            .is_none_or(|prefix| is_prefix_of(prefix, path) || is_prefix_of(path, prefix))
    }

    fn already_resolved(&self, path: &[u8]) -> bool {
        self.resolved.contains_key(path) || self.staged_resolved.contains_key(path)
    }

    fn total_resolved(&self) -> usize {
        self.resolved.len() + self.staged_resolved.len()
    }

    fn record_path_and_ancestors(&mut self, path: &[u8]) -> Result<(), HistoryError> {
        if self.selected(path) && !self.already_resolved(path) {
            if self.total_resolved() >= self.options.max_resolved_entries {
                return Err(HistoryError::Budget("last-changes entries"));
            }
            self.staged_resolved.insert(path.to_vec(), self.commit_id);
        }
        let mut cursor = path;
        while let Some(slash) = cursor.iter().rposition(|&b| b == b'/') {
            cursor = &cursor[..slash];
            if !self.selected(cursor) {
                break;
            }
            if self.already_resolved(cursor) {
                break;
            }
            if self.total_resolved() >= self.options.max_resolved_entries {
                return Err(HistoryError::Budget("last-changes entries"));
            }
            self.staged_resolved.insert(cursor.to_vec(), self.commit_id);
        }
        Ok(())
    }

    fn read_tree(
        &mut self,
        id: Option<GitOid>,
        is_old: bool,
    ) -> Result<Vec<TreeEntry<GitOid>>, HistoryError> {
        let Some(id) = id else {
            return Ok(Vec::new());
        };
        self.source.checkpoint()?;
        if !is_old && let Some(cached) = self.curr_new_trees.get(&id) {
            return Ok(cached.clone());
        }
        let entries = self.source.tree(id)?;
        *self.tree_entries_visited = self
            .tree_entries_visited
            .checked_add(entries.len())
            .filter(|&n| n <= self.options.max_tree_entries)
            .ok_or(HistoryError::Budget("tree entries"))?;
        let mut seen = BTreeSet::new();
        for entry in &entries {
            if !valid_path(&entry.name)
                || entry.name.contains(&b'/')
                || !seen.insert(&entry.name)
                || !matches!(
                    entry.mode,
                    0o040000 | 0o100644 | 0o100755 | 0o120000 | 0o160000
                )
                || entry.oid.is_zero()
                || entry.oid.algorithm() != self.format
            {
                return Err(HistoryError::InvalidTree);
            }
        }
        let parsed: Vec<TreeEntry<GitOid>> = entries
            .into_iter()
            .map(|entry| TreeEntry {
                path: entry.name,
                mode: TreeMode(entry.mode),
                object: entry.oid,
            })
            .collect();
        if is_old {
            self.next_old_trees.insert(id, parsed.clone());
        }
        Ok(parsed)
    }

    fn directory(
        &mut self,
        old: Option<GitOid>,
        new: Option<GitOid>,
        parent: &[u8],
        depth: usize,
    ) -> Result<(), HistoryError> {
        self.source.checkpoint()?;
        if old == new {
            return Ok(());
        }
        if depth > 128 {
            return Err(HistoryError::Budget("tree depth"));
        }
        let old_entries = self.read_tree(old, true)?;
        let new_entries = self.read_tree(new, false)?;
        let max_len = old_entries.len().max(new_entries.len()).max(1);
        let differences = diff_trees(
            old_entries,
            new_entries,
            TreeDiffOptions {
                rename: RenameProfile::Disabled,
                limits: TreeDiffLimits {
                    max_entries_per_tree: max_len,
                    max_changes: max_len * 2,
                },
            },
        )
        .map_err(|_| HistoryError::InvalidTree)?;
        let mut pairs: BTreeMap<Vec<u8>, EntryPair> = BTreeMap::new();
        for change in differences.changes {
            let (old_e, new_e) = match change {
                TreeChange::Added(new_e) => (None, Some(new_e)),
                TreeChange::Deleted(old_e) => (Some(old_e), None),
                TreeChange::Modified { before, after }
                | TreeChange::ModeChanged { before, after, .. } => (Some(before), Some(after)),
                TreeChange::Renamed { .. } => return Err(HistoryError::InvalidTree),
            };
            let name = old_e
                .as_ref()
                .or(new_e.as_ref())
                .ok_or(HistoryError::InvalidTree)?
                .path
                .clone();
            let pair = pairs.entry(name).or_default();
            if old_e.is_some() {
                pair.0 = old_e;
            }
            if new_e.is_some() {
                pair.1 = new_e;
            }
        }
        for (name, (old_e, new_e)) in pairs {
            self.source.checkpoint()?;
            let extra = usize::from(!parent.is_empty());
            if parent.len() + extra + name.len() > 4096 {
                return Err(HistoryError::Budget("path bytes"));
            }
            let mut path = Vec::with_capacity(parent.len() + extra + name.len());
            if !parent.is_empty() {
                path.extend_from_slice(parent);
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            let old_tree = old_e
                .as_ref()
                .filter(|entry| is_tree(entry.mode.0))
                .map(|entry| entry.object);
            let new_tree = new_e
                .as_ref()
                .filter(|entry| is_tree(entry.mode.0))
                .map(|entry| entry.object);
            if old_tree.is_none() || new_tree.is_none() || self.selected(&path) {
                self.record_path_and_ancestors(&path)?;
            }
            if (old_tree.is_some() || new_tree.is_some()) && self.descend_allowed(&path) {
                self.directory(old_tree, new_tree, &path, depth + 1)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preparation::{CommitInput, MergeEntry, MergeSourceError};

    #[derive(Default)]
    struct MemorySource {
        commits: BTreeMap<GitOid, CommitInput>,
        trees: BTreeMap<GitOid, Vec<MergeEntry>>,
    }

    impl MergeObjectSource for MemorySource {
        fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
            self.commits
                .get(&id)
                .cloned()
                .ok_or(MergeSourceError::Unavailable(id))
        }
        fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
            self.trees
                .get(&id)
                .cloned()
                .ok_or(MergeSourceError::Unavailable(id))
        }
        fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
            Err(MergeSourceError::Unavailable(id))
        }
        fn checkpoint(&self) -> Result<(), MergeSourceError> {
            Ok(())
        }
    }

    fn oid(n: u8) -> GitOid {
        GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{n:040x}")).expect("oid")
    }

    #[test]
    fn multi_window_and_entry_pagination_match_full_walk() {
        let mut src = MemorySource::default();
        // c1 adds src/a.rs and README.md; c2 modifies src/a.rs; c3 adds src/b.rs.
        let src_t1 = oid(30);
        src.trees.insert(
            src_t1,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"a.rs".to_vec(),
                oid: oid(50),
            }],
        );
        let root_t1 = oid(20);
        src.trees.insert(
            root_t1,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"README.md".to_vec(),
                    oid: oid(51),
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"src".to_vec(),
                    oid: src_t1,
                },
            ],
        );

        let src_t2 = oid(31);
        src.trees.insert(
            src_t2,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"a.rs".to_vec(),
                oid: oid(52),
            }],
        );
        let root_t2 = oid(21);
        src.trees.insert(
            root_t2,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"README.md".to_vec(),
                    oid: oid(51),
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"src".to_vec(),
                    oid: src_t2,
                },
            ],
        );

        let src_t3 = oid(32);
        src.trees.insert(
            src_t3,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"a.rs".to_vec(),
                    oid: oid(52),
                },
                MergeEntry {
                    mode: 0o100644,
                    name: b"b.rs".to_vec(),
                    oid: oid(53),
                },
            ],
        );
        let root_t3 = oid(22);
        src.trees.insert(
            root_t3,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"README.md".to_vec(),
                    oid: oid(51),
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"src".to_vec(),
                    oid: src_t3,
                },
            ],
        );

        let (c1, c2, c3) = (oid(1), oid(2), oid(3));
        src.commits.insert(
            c1,
            CommitInput {
                tree: root_t1,
                parents: vec![],
            },
        );
        src.commits.insert(
            c2,
            CommitInput {
                tree: root_t2,
                parents: vec![c1],
            },
        );
        src.commits.insert(
            c3,
            CommitInput {
                tree: root_t3,
                parents: vec![c2],
            },
        );

        let full = last_changes_window(
            &src,
            GitHashAlgorithm::Sha1,
            c3,
            &LastChangesOptions::default(),
        )
        .expect("full walk");
        assert!(full.root_reached);
        assert!(full.next_commit.is_none());
        let map: BTreeMap<String, GitOid> = full
            .entries
            .iter()
            .map(|e| {
                (
                    String::from_utf8(e.path.clone()).expect("utf8"),
                    e.commit_id,
                )
            })
            .collect();
        assert_eq!(map.get("README.md"), Some(&c1));
        assert_eq!(map.get("src/a.rs"), Some(&c2));
        assert_eq!(map.get("src/b.rs"), Some(&c3));
        assert_eq!(map.get("src"), Some(&c3));

        // Walk 1 commit per window and 1 entry per page; merge newest-wins.
        let mut merged: BTreeMap<Vec<u8>, GitOid> = BTreeMap::new();
        let mut start = Some(c3);
        while let Some(commit) = start {
            let mut after = None;
            loop {
                let page = last_changes_window(
                    &src,
                    GitHashAlgorithm::Sha1,
                    commit,
                    &LastChangesOptions {
                        max_commits: 1,
                        limit: 1,
                        after_path: after.clone(),
                        ..LastChangesOptions::default()
                    },
                )
                .expect("window page");
                for entry in page.entries {
                    merged.entry(entry.path).or_insert(entry.commit_id);
                }
                if let Some(next_after) = page.next_after_path {
                    after = Some(next_after);
                } else {
                    start = page.next_commit;
                    break;
                }
            }
        }
        let expected: BTreeMap<Vec<u8>, GitOid> = full
            .entries
            .into_iter()
            .map(|e| (e.path, e.commit_id))
            .collect();
        assert_eq!(merged, expected);
    }

    #[test]
    fn budget_boundary_stops_at_commit_and_avoids_duplicate_linear_tree_reads() {
        use std::cell::Cell;

        struct CountingSource {
            inner: MemorySource,
            tree_reads: Cell<usize>,
            commit_reads: Cell<usize>,
        }

        impl MergeObjectSource for CountingSource {
            fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
                self.commit_reads.set(self.commit_reads.get() + 1);
                self.inner.commit(id)
            }
            fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
                self.tree_reads.set(self.tree_reads.get() + 1);
                self.inner.tree(id)
            }
            fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
                self.inner.blob(id)
            }
            fn checkpoint(&self) -> Result<(), MergeSourceError> {
                Ok(())
            }
        }

        fn oid_u16(n: u16) -> GitOid {
            GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{n:040x}")).expect("oid")
        }

        // 12 commits over a 25-file root tree where each commit modifies one file.
        let mut inner = MemorySource::default();
        let mut prev_commit = None;
        let mut blobs: Vec<GitOid> = (0..25).map(|i| oid_u16(1000 + i)).collect();
        for step in 0_u16..12 {
            if step > 0 {
                blobs[usize::from(step)] = oid_u16(2000 + step);
            }
            let tree_id = oid_u16(100 + step);
            let entries: Vec<MergeEntry> = blobs
                .iter()
                .enumerate()
                .map(|(i, &b)| MergeEntry {
                    mode: 0o100644,
                    name: format!("file_{i:02}.rs").into_bytes(),
                    oid: b,
                })
                .collect();
            inner.trees.insert(tree_id, entries);
            let cid = oid_u16(1 + step);
            inner.commits.insert(
                cid,
                CommitInput {
                    tree: tree_id,
                    parents: prev_commit.into_iter().collect(),
                },
            );
            prev_commit = Some(cid);
        }
        let tip = prev_commit.expect("tip");
        let src = CountingSource {
            inner,
            tree_reads: Cell::new(0),
            commit_reads: Cell::new(0),
        };

        // Full walk reads each of the 12 trees and 12 commits exactly once!
        let full = last_changes_window(
            &src,
            GitHashAlgorithm::Sha1,
            tip,
            &LastChangesOptions::default(),
        )
        .expect("full walk");
        assert!(full.root_reached);
        assert_eq!(full.commits_scanned, 12);
        assert_eq!(src.tree_reads.get(), 12);
        assert_eq!(src.commit_reads.get(), 12);
        assert_eq!(full.tree_entries_visited, 12 * 25);

        // Tight tree budget (75 entries: commit 1 needs 50 entries, commit 2 needs 25 via cache,
        // commit 3 would hit 100 > 75) with max_commits=2048 and intra-window limit=1 must
        // stop cleanly at commit boundaries and match the full walk identically.
        let mut merged = BTreeMap::new();
        let mut start = Some(tip);
        let mut windows = 0_usize;
        while let Some(commit) = start {
            windows += 1;
            let mut after = None;
            loop {
                let page = last_changes_window(
                    &src,
                    GitHashAlgorithm::Sha1,
                    commit,
                    &LastChangesOptions {
                        max_commits: 2048,
                        max_tree_entries: 75,
                        limit: 1,
                        after_path: after.clone(),
                        ..LastChangesOptions::default()
                    },
                )
                .expect("budget-bounded window page");
                assert!(page.commits_scanned >= 1);
                assert!(page.tree_entries_visited <= 75);
                for e in page.entries {
                    merged.entry(e.path).or_insert(e.commit_id);
                }
                if let Some(next_after) = page.next_after_path {
                    after = Some(next_after);
                } else {
                    start = page.next_commit;
                    break;
                }
            }
        }
        assert!(windows > 1, "must span multiple budget-bounded windows");
        let expected: BTreeMap<Vec<u8>, GitOid> = full
            .entries
            .into_iter()
            .map(|e| (e.path, e.commit_id))
            .collect();
        assert_eq!(merged, expected);

        // When even the first commit exceeds max_tree_entries (50 > 40), fail closed with Budget.
        assert!(matches!(
            last_changes_window(
                &src,
                GitHashAlgorithm::Sha1,
                tip,
                &LastChangesOptions {
                    max_commits: 2048,
                    max_tree_entries: 40,
                    ..LastChangesOptions::default()
                },
            ),
            Err(HistoryError::Budget("tree entries"))
        ));
    }
}
