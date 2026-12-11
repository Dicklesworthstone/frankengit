//! Bounded, paginated recursive whole-tree listing in canonical component order.
//!
//! Uses component-wise lexicographic DFS so every directory precedes its
//! descendants before any greater sibling (even across ASCII delimiters like
//! `-`, `.`, and `/`). When `after_path` is supplied, subtrees strictly before
//! `after_path` are pruned in O(1) without reading their tree objects, allowing
//! 21k+ file repositories to paginate smoothly in O(page + depth) tree reads.

use super::SourceEntryKind;
use crate::preparation::{MergeEntry, MergeSourceError};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};
use std::cmp::Ordering;
use std::collections::BTreeSet;

pub const DEFAULT_WHOLE_TREE_LIMIT: usize = 500;
pub const MAX_WHOLE_TREE_LIMIT: usize = 2_000;
pub const DEFAULT_WHOLE_TREE_MAX_ENTRIES: usize = 200_000;
pub const MAX_WHOLE_TREE_MAX_ENTRIES: usize = 500_000;
pub const DEFAULT_WHOLE_TREE_MAX_DEPTH: usize = 64;
pub const MAX_WHOLE_TREE_MAX_DEPTH: usize = 128;

/// Verified read-only object source for whole-tree listing.
pub trait WholeTreeSource {
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError>;
    /// Exact payload length of a verified blob/symlink without loading its bytes.
    fn blob_size(&self, id: GitOid) -> Result<u64, MergeSourceError>;
    fn checkpoint(&self) -> Result<(), MergeSourceError>;
}

/// Bounded options for one whole-tree page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WholeTreeOptions {
    pub path_prefix: Option<Vec<u8>>,
    pub after_path: Option<Vec<u8>>,
    pub limit: usize,
    pub include_blob_sizes: bool,
    pub max_tree_entries: usize,
    pub max_depth: usize,
}

impl Default for WholeTreeOptions {
    fn default() -> Self {
        Self {
            path_prefix: None,
            after_path: None,
            limit: DEFAULT_WHOLE_TREE_LIMIT,
            include_blob_sizes: true,
            max_tree_entries: DEFAULT_WHOLE_TREE_MAX_ENTRIES,
            max_depth: DEFAULT_WHOLE_TREE_MAX_DEPTH,
        }
    }
}

impl WholeTreeOptions {
    pub fn validate(&self) -> Result<(), WholeTreeError> {
        if self.limit == 0
            || self.limit > MAX_WHOLE_TREE_LIMIT
            || self.max_tree_entries == 0
            || self.max_tree_entries > MAX_WHOLE_TREE_MAX_ENTRIES
            || self.max_depth == 0
            || self.max_depth > MAX_WHOLE_TREE_MAX_DEPTH
        {
            return Err(WholeTreeError::InvalidOptions);
        }
        if let Some(prefix) = &self.path_prefix
            && !valid_rel_path(prefix)
        {
            return Err(WholeTreeError::InvalidOptions);
        }
        if let Some(after) = &self.after_path
            && !valid_rel_path(after)
        {
            return Err(WholeTreeError::InvalidOptions);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WholeTreeEntry {
    pub path: Vec<u8>,
    pub mode: u32,
    pub kind: SourceEntryKind,
    pub oid: GitOid,
    /// Exact blob/symlink size when `include_blob_sizes` is enabled; `None` for
    /// directories and gitlinks (or when `include_blob_sizes` is false).
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WholeTreePage {
    pub root_tree: GitOid,
    pub entries: Vec<WholeTreeEntry>,
    pub next_after_path: Option<Vec<u8>>,
    pub visited_tree_entries: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WholeTreeReport {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub source_ref_tip: GitOid,
    pub commit: GitOid,
    pub page: WholeTreePage,
}

#[derive(Debug)]
pub enum WholeTreeError {
    InvalidOptions,
    InvalidObject(GitOid),
    InvalidTree,
    Budget(&'static str),
    Source(MergeSourceError),
}

impl std::fmt::Display for WholeTreeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "whole-tree browse refused: {self:?}")
    }
}

impl std::error::Error for WholeTreeError {}

impl From<MergeSourceError> for WholeTreeError {
    fn from(value: MergeSourceError) -> Self {
        Self::Source(value)
    }
}

/// Compare two validated relative paths strictly by `/`-separated path components.
/// Under this order every directory `a/b` immediately precedes `a/b/c` before any
/// sibling `a/b-other`, making DFS child-name order globally monotonic.
#[must_use]
pub fn cmp_path_components(a: &[u8], b: &[u8]) -> Ordering {
    let mut left = a.split(|&byte| byte == b'/');
    let mut right = b.split(|&byte| byte == b'/');
    loop {
        match (left.next(), right.next()) {
            (Some(l), Some(r)) => match l.cmp(r) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            },
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}

pub(crate) fn valid_rel_path(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains(&0)
        && path
            .split(|&byte| byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}

fn is_path_prefix_of(prefix: &[u8], path: &[u8]) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(b"/"))
}

fn entry_kind(mode: u32) -> Result<SourceEntryKind, WholeTreeError> {
    match mode {
        0o040000 => Ok(SourceEntryKind::Directory),
        0o100644 => Ok(SourceEntryKind::File),
        0o100755 => Ok(SourceEntryKind::Executable),
        0o120000 => Ok(SourceEntryKind::Symlink),
        0o160000 => Ok(SourceEntryKind::Gitlink),
        _ => Err(WholeTreeError::InvalidTree),
    }
}

/// Read one bounded, paginated slice of `root_tree` in canonical component order.
pub fn whole_tree_page<S: WholeTreeSource>(
    source: &S,
    format: GitHashAlgorithm,
    root_tree: GitOid,
    options: &WholeTreeOptions,
) -> Result<WholeTreePage, WholeTreeError> {
    options.validate()?;
    source.checkpoint()?;
    if root_tree.is_zero() || root_tree.algorithm() != format {
        return Err(WholeTreeError::InvalidObject(root_tree));
    }
    let mut walker = WholeTreeWalker {
        source,
        format,
        options,
        entries: Vec::new(),
        has_more: false,
        visited_tree_entries: 0,
    };
    walker.descend(root_tree, &[], 0)?;
    let next_after_path = walker
        .has_more
        .then(|| walker.entries.last().map(|entry| entry.path.clone()))
        .flatten();
    source.checkpoint()?;
    Ok(WholeTreePage {
        root_tree,
        entries: walker.entries,
        next_after_path,
        visited_tree_entries: walker.visited_tree_entries,
    })
}

struct WholeTreeWalker<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
    options: &'a WholeTreeOptions,
    entries: Vec<WholeTreeEntry>,
    has_more: bool,
    visited_tree_entries: usize,
}

impl<S: WholeTreeSource> WholeTreeWalker<'_, S> {
    fn should_emit(&self, path: &[u8]) -> bool {
        if let Some(prefix) = &self.options.path_prefix
            && !is_path_prefix_of(prefix, path)
        {
            return false;
        }
        if let Some(after) = &self.options.after_path
            && cmp_path_components(path, after) != Ordering::Greater
        {
            return false;
        }
        true
    }

    fn should_descend(&self, dir_path: &[u8]) -> bool {
        if let Some(prefix) = &self.options.path_prefix
            && !is_path_prefix_of(prefix, dir_path)
            && !is_path_prefix_of(dir_path, prefix)
        {
            return false;
        }
        if let Some(after) = &self.options.after_path {
            // Skip subtree completely when dir_path < after AND dir_path is not a
            // prefix of after (every descendant under dir_path is also < after).
            if cmp_path_components(dir_path, after) == Ordering::Less
                && !is_path_prefix_of(dir_path, after)
            {
                return false;
            }
        }
        true
    }

    fn descend(
        &mut self,
        tree_id: GitOid,
        parent: &[u8],
        depth: usize,
    ) -> Result<(), WholeTreeError> {
        if self.has_more {
            return Ok(());
        }
        self.source.checkpoint()?;
        if depth > self.options.max_depth {
            return Err(WholeTreeError::Budget("tree depth"));
        }
        let mut children = self.source.tree(tree_id)?;
        self.visited_tree_entries = self
            .visited_tree_entries
            .checked_add(children.len())
            .filter(|&count| count <= self.options.max_tree_entries)
            .ok_or(WholeTreeError::Budget("tree entries"))?;
        children.sort_by(|a, b| a.name.cmp(&b.name));
        let mut seen = BTreeSet::new();
        for child in &children {
            if !valid_rel_path(&child.name)
                || child.name.contains(&b'/')
                || !seen.insert(&child.name)
                || child.oid.is_zero()
                || child.oid.algorithm() != self.format
            {
                return Err(WholeTreeError::InvalidTree);
            }
            let _ = entry_kind(child.mode)?;
        }
        for child in children {
            if self.has_more {
                return Ok(());
            }
            self.source.checkpoint()?;
            let extra = usize::from(!parent.is_empty());
            if parent.len() + extra + child.name.len() > 4096 {
                return Err(WholeTreeError::Budget("path bytes"));
            }
            let mut path = Vec::with_capacity(parent.len() + extra + child.name.len());
            if !parent.is_empty() {
                path.extend_from_slice(parent);
                path.push(b'/');
            }
            path.extend_from_slice(&child.name);
            let kind = entry_kind(child.mode)?;
            if self.should_emit(&path) {
                if self.entries.len() >= self.options.limit {
                    self.has_more = true;
                    return Ok(());
                }
                let size = if self.options.include_blob_sizes
                    && matches!(
                        kind,
                        SourceEntryKind::File
                            | SourceEntryKind::Executable
                            | SourceEntryKind::Symlink
                    ) {
                    Some(self.source.blob_size(child.oid)?)
                } else {
                    None
                };
                self.entries.push(WholeTreeEntry {
                    path: path.clone(),
                    mode: child.mode,
                    kind,
                    oid: child.oid,
                    size,
                });
            }
            if kind == SourceEntryKind::Directory && self.should_descend(&path) {
                self.descend(child.oid, &path, depth + 1)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct FakeTreeSource {
        trees: BTreeMap<GitOid, Vec<MergeEntry>>,
        sizes: BTreeMap<GitOid, u64>,
        tree_reads: Cell<usize>,
    }

    impl WholeTreeSource for FakeTreeSource {
        fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
            self.tree_reads.set(self.tree_reads.get() + 1);
            self.trees
                .get(&id)
                .cloned()
                .ok_or(MergeSourceError::Unavailable(id))
        }
        fn blob_size(&self, id: GitOid) -> Result<u64, MergeSourceError> {
            self.sizes
                .get(&id)
                .copied()
                .ok_or(MergeSourceError::Unavailable(id))
        }
        fn checkpoint(&self) -> Result<(), MergeSourceError> {
            Ok(())
        }
    }

    fn oid(n: u8) -> GitOid {
        GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{n:040x}")).expect("oid")
    }

    #[test]
    fn pagination_handles_dash_dot_slash_siblings_and_prunes_earlier_subtrees() {
        let mut src = FakeTreeSource::default();
        let sub_a = oid(10);
        let sub_foo = oid(11);
        let root = oid(1);
        for b in [20_u8, 21, 22, 23, 24, 25] {
            src.sizes.insert(oid(b), u64::from(b) * 10);
        }
        src.trees.insert(
            sub_a,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"deep.txt".to_vec(),
                oid: oid(20),
            }],
        );
        src.trees.insert(
            sub_foo,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"alpha.rs".to_vec(),
                    oid: oid(21),
                },
                MergeEntry {
                    mode: 0o100755,
                    name: b"beta.sh".to_vec(),
                    oid: oid(22),
                },
            ],
        );
        // Deliberately include `foo` (dir), `foo-bar` (file), `foo.txt` (file) to
        // test ASCII `'-'` (0x2d) < `'.'` (0x2e) < `'/'` (0x2f) cursor monotonicity.
        src.trees.insert(
            root,
            vec![
                MergeEntry {
                    mode: 0o040000,
                    name: b"a".to_vec(),
                    oid: sub_a,
                },
                MergeEntry {
                    mode: 0o040000,
                    name: b"foo".to_vec(),
                    oid: sub_foo,
                },
                MergeEntry {
                    mode: 0o100644,
                    name: b"foo-bar".to_vec(),
                    oid: oid(23),
                },
                MergeEntry {
                    mode: 0o100644,
                    name: b"foo.txt".to_vec(),
                    oid: oid(24),
                },
                MergeEntry {
                    mode: 0o160000,
                    name: b"submod".to_vec(),
                    oid: oid(25),
                },
            ],
        );

        let full = whole_tree_page(
            &src,
            GitHashAlgorithm::Sha1,
            root,
            &WholeTreeOptions::default(),
        )
        .expect("full tree");
        let expected_paths: Vec<String> = full
            .entries
            .iter()
            .map(|e| String::from_utf8(e.path.clone()).expect("utf8"))
            .collect();
        assert_eq!(
            expected_paths,
            vec![
                "a",
                "a/deep.txt",
                "foo",
                "foo/alpha.rs",
                "foo/beta.sh",
                "foo-bar",
                "foo.txt",
                "submod"
            ]
        );
        assert!(full.next_after_path.is_none());
        assert_eq!(full.entries[0].size, None);
        assert_eq!(full.entries[1].size, Some(200));
        assert_eq!(full.entries[7].size, None);

        // Paginate with limit=2 across every boundary and verify exact reassembly.
        let mut cursor = None;
        let mut reassembled = Vec::new();
        loop {
            let page = whole_tree_page(
                &src,
                GitHashAlgorithm::Sha1,
                root,
                &WholeTreeOptions {
                    limit: 2,
                    after_path: cursor.clone(),
                    ..WholeTreeOptions::default()
                },
            )
            .expect("page");
            reassembled.extend(page.entries);
            match page.next_after_path {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(reassembled, full.entries);

        // Verify subtree pruning: starting after `foo-bar` must read ONLY `root`
        // (1 tree read), skipping both `a` and `foo` subtrees completely.
        src.tree_reads.set(0);
        let tail = whole_tree_page(
            &src,
            GitHashAlgorithm::Sha1,
            root,
            &WholeTreeOptions {
                after_path: Some(b"foo-bar".to_vec()),
                ..WholeTreeOptions::default()
            },
        )
        .expect("tail");
        assert_eq!(src.tree_reads.get(), 1);
        assert_eq!(tail.entries.len(), 2);
        assert_eq!(tail.entries[0].path, b"foo.txt");
        assert_eq!(tail.entries[1].path, b"submod");
    }

    #[test]
    fn path_prefix_and_budget_refusals_work() {
        let mut src = FakeTreeSource::default();
        let sub = oid(10);
        let root = oid(1);
        src.sizes.insert(oid(20), 42);
        src.trees.insert(
            sub,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"file.rs".to_vec(),
                oid: oid(20),
            }],
        );
        src.trees.insert(
            root,
            vec![MergeEntry {
                mode: 0o040000,
                name: b"src".to_vec(),
                oid: sub,
            }],
        );

        let filtered = whole_tree_page(
            &src,
            GitHashAlgorithm::Sha1,
            root,
            &WholeTreeOptions {
                path_prefix: Some(b"src".to_vec()),
                ..WholeTreeOptions::default()
            },
        )
        .expect("filtered");
        assert_eq!(filtered.entries.len(), 2);
        assert_eq!(filtered.entries[0].path, b"src");
        assert_eq!(filtered.entries[1].path, b"src/file.rs");

        let refused = whole_tree_page(
            &src,
            GitHashAlgorithm::Sha1,
            root,
            &WholeTreeOptions {
                max_tree_entries: 1,
                ..WholeTreeOptions::default()
            },
        )
        .expect_err("over tree entry budget refuses");
        assert!(matches!(refused, WholeTreeError::Budget("tree entries")));
    }
}
