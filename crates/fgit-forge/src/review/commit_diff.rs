//! Bounded first-parent commit diff with explicit per-file and total line limits.
//!
//! Diffs one commit against its first parent (or the empty tree for a root
//! commit), reusing [`super::Walker`] and [`super::ReviewLimits`] while adding
//! explicit per-file and total unified-diff line ceilings plus a `paths_only`
//! mode for oversized commits.

#[cfg(test)]
use super::ChangeKind;
use super::{
    ReviewContent, ReviewError, ReviewLimits, ReviewOptions, ReviewedEntry, Walker, valid_path,
};
use crate::preparation::MergeObjectSource;
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};

/// Default per-file unified-diff line ceiling (context + removed + added lines).
pub const DEFAULT_MAX_FILE_LINES: usize = 4_096;
/// Hard ceiling on per-file unified-diff lines in one commit-diff call.
pub const MAX_FILE_LINES_CEILING: usize = 65_536;
/// Default total unified-diff line ceiling across all files in one commit diff.
pub const DEFAULT_MAX_TOTAL_LINES: usize = 16_384;
/// Hard ceiling on total unified-diff lines across all files in one commit diff.
pub const MAX_TOTAL_LINES_CEILING: usize = 262_144;
/// Default changed-entry ceiling for one commit diff.
pub const DEFAULT_COMMIT_DIFF_MAX_CHANGES: usize = 4_096;
/// Hard ceiling on changed entries in one commit diff (enables large `paths_only` commits).
pub const MAX_COMMIT_DIFF_CHANGES_CEILING: usize = 20_000;
/// Default text-file ceiling for one commit diff (matches viewer `MAX_DRAWN_FILES`).
pub const DEFAULT_COMMIT_DIFF_MAX_TEXT_FILES: usize = 300;
/// Hard ceiling on text files diffed in one commit diff.
pub const MAX_COMMIT_DIFF_TEXT_FILES_CEILING: usize = 1_024;
/// Default tree-entry ceiling for one commit diff.
pub const DEFAULT_COMMIT_DIFF_MAX_TREE_ENTRIES: usize = 200_000;
/// Hard ceiling on tree entries read in one commit diff.
pub const MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING: usize = 500_000;

/// Bounded budgets for one first-parent commit diff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CommitDiffLimits {
    pub review: ReviewLimits,
    /// Maximum unified-diff lines (context + deleted + inserted) allowed in one text file.
    pub max_file_lines: usize,
    /// Maximum unified-diff lines allowed across all text files in the commit diff.
    pub max_total_lines: usize,
}

impl Default for CommitDiffLimits {
    fn default() -> Self {
        Self {
            review: ReviewLimits {
                max_tree_entries: DEFAULT_COMMIT_DIFF_MAX_TREE_ENTRIES,
                max_changes: DEFAULT_COMMIT_DIFF_MAX_CHANGES,
                max_text_files: DEFAULT_COMMIT_DIFF_MAX_TEXT_FILES,
                ..ReviewLimits::default()
            },
            max_file_lines: DEFAULT_MAX_FILE_LINES,
            max_total_lines: DEFAULT_MAX_TOTAL_LINES,
        }
    }
}

/// Caller options for one bounded commit diff.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitDiffOptions {
    /// Raw path-component prefixes, never globs or shell patterns.
    pub paths: Vec<Vec<u8>>,
    pub context_lines: usize,
    /// When true, emits changed paths and object identities without reading
    /// blob payloads or computing text hunks.
    pub paths_only: bool,
    pub limits: CommitDiffLimits,
}

impl Default for CommitDiffOptions {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            context_lines: 3,
            paths_only: false,
            limits: CommitDiffLimits::default(),
        }
    }
}

impl CommitDiffOptions {
    pub fn validate(&self) -> Result<(), ReviewError> {
        let base_max = ReviewLimits::default();
        let limits = self.limits.review;
        for (value, ceiling) in [
            (
                limits.max_tree_entries,
                MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING,
            ),
            (limits.max_changes, MAX_COMMIT_DIFF_CHANGES_CEILING),
            (limits.max_text_files, MAX_COMMIT_DIFF_TEXT_FILES_CEILING),
            (limits.max_blob_bytes, base_max.max_blob_bytes),
            (limits.max_output_bytes, base_max.max_output_bytes),
            (limits.max_hunks, base_max.max_hunks),
            (limits.max_diff_work, base_max.max_diff_work),
            (self.limits.max_file_lines, MAX_FILE_LINES_CEILING),
            (self.limits.max_total_lines, MAX_TOTAL_LINES_CEILING),
        ] {
            if value == 0 || value > ceiling {
                return Err(ReviewError::InvalidOptions);
            }
        }
        if self.context_lines > 64 || self.paths.len() > 64 {
            return Err(ReviewError::InvalidOptions);
        }
        if self.paths.iter().any(|path| !valid_path(path)) {
            return Err(ReviewError::InvalidOptions);
        }
        Ok(())
    }

    pub(crate) fn to_review_options(&self) -> ReviewOptions {
        ReviewOptions {
            mode: super::ComparisonMode::Direct,
            paths: self.paths.clone(),
            context_lines: self.context_lines,
            limits: self.limits.review,
        }
    }
}

/// Pure commit comparison result without authority-head framing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitDiffComparison {
    pub commit: GitOid,
    pub first_parent: Option<GitOid>,
    pub before_tree: Option<GitOid>,
    pub after_tree: GitOid,
    pub paths_only: bool,
    pub total_diff_lines: usize,
    pub entries: Vec<ReviewedEntry>,
}

/// Authority-pinned commit diff report returned by `OneNode`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitDiffReport {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub source_ref_tip: GitOid,
    pub comparison: CommitDiffComparison,
}

/// Compare one immutable commit against its first parent (or empty tree when
/// root), or against an explicit `before_override` commit, enforcing per-file
/// and total unified-diff line ceilings.
pub fn compare_commit_first_parent<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    commit: GitOid,
    before_override: Option<GitOid>,
    options: &CommitDiffOptions,
) -> Result<CommitDiffComparison, ReviewError> {
    options.validate()?;
    source.checkpoint()?;
    if commit.is_zero() || commit.algorithm() != format {
        return Err(ReviewError::InvalidObject(commit));
    }
    if let Some(before) = before_override
        && (before.is_zero() || before.algorithm() != format)
    {
        return Err(ReviewError::InvalidObject(before));
    }
    let commit_input = source.commit(commit)?;
    if commit_input.tree.is_zero() || commit_input.tree.algorithm() != format {
        return Err(ReviewError::InvalidObject(commit_input.tree));
    }
    let first_parent = match before_override {
        Some(before) => Some(before),
        None => commit_input.parents.first().copied(),
    };
    let before_tree = match first_parent {
        Some(parent) => {
            if parent.is_zero() || parent.algorithm() != format {
                return Err(ReviewError::InvalidObject(parent));
            }
            let parent_tree = source.commit(parent)?.tree;
            if parent_tree.is_zero() || parent_tree.algorithm() != format {
                return Err(ReviewError::InvalidObject(parent_tree));
            }
            Some(parent_tree)
        }
        None => None,
    };
    let review_options = options.to_review_options();
    let mut walker = Walker {
        source,
        format,
        options: &review_options,
        entries: Vec::new(),
        trees: 0,
        text_files: 0,
        identities_only: options.paths_only,
        output_bytes: 0,
        hunks: 0,
        max_file_lines: (!options.paths_only).then_some(options.limits.max_file_lines),
        max_total_lines: (!options.paths_only).then_some(options.limits.max_total_lines),
        total_diff_lines: 0,
    };
    walker.directory(before_tree, Some(commit_input.tree), &[], 0)?;
    walker.entries.sort_by(|a, b| a.path.cmp(&b.path));
    if walker
        .entries
        .windows(2)
        .any(|pair| pair[0].path == pair[1].path)
    {
        return Err(ReviewError::InvalidTree);
    }
    if options.paths_only {
        debug_assert!(
            walker
                .entries
                .iter()
                .all(|entry| matches!(entry.content, ReviewContent::ObjectOnly))
        );
    }
    source.checkpoint()?;
    Ok(CommitDiffComparison {
        commit,
        first_parent,
        before_tree,
        after_tree: commit_input.tree,
        paths_only: options.paths_only,
        total_diff_lines: walker.total_diff_lines,
        entries: walker.entries,
    })
}

/// Summary helper for tests and diagnostics: verify every root-commit entry is `Added`.
#[cfg(test)]
fn all_added(entries: &[ReviewedEntry]) -> bool {
    entries
        .iter()
        .all(|entry| entry.kind == ChangeKind::Added && entry.before.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preparation::{CommitInput, MergeEntry, MergeSourceError};
    use std::collections::BTreeMap;

    #[derive(Default)]
    struct MemorySource {
        commits: BTreeMap<GitOid, CommitInput>,
        trees: BTreeMap<GitOid, Vec<MergeEntry>>,
        blobs: BTreeMap<GitOid, Vec<u8>>,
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
            self.blobs
                .get(&id)
                .cloned()
                .ok_or(MergeSourceError::Unavailable(id))
        }
        fn checkpoint(&self) -> Result<(), MergeSourceError> {
            Ok(())
        }
    }

    fn oid(byte: u8) -> GitOid {
        GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{byte:040x}")).expect("sha1 oid")
    }

    fn lines(count: usize, prefix: &str) -> Vec<u8> {
        use std::fmt::Write as _;
        let mut out = String::new();
        for i in 0..count {
            let _ = writeln!(out, "{prefix}-{i}");
        }
        out.into_bytes()
    }

    #[test]
    fn root_commit_and_first_parent_merge_diff_and_line_limits() {
        let mut source = MemorySource::default();
        let b1 = oid(10);
        let b2 = oid(11);
        let b3 = oid(12);
        source.blobs.insert(b1, lines(5, "a"));
        source.blobs.insert(b2, lines(6, "b"));
        source.blobs.insert(b3, lines(4, "c"));

        let t1 = oid(20);
        source.trees.insert(
            t1,
            vec![MergeEntry {
                mode: 0o100644,
                name: b"one.txt".to_vec(),
                oid: b1,
            }],
        );
        let t2 = oid(21);
        source.trees.insert(
            t2,
            vec![
                MergeEntry {
                    mode: 0o100644,
                    name: b"one.txt".to_vec(),
                    oid: b2,
                },
                MergeEntry {
                    mode: 0o100644,
                    name: b"two.txt".to_vec(),
                    oid: b3,
                },
            ],
        );

        let c1 = oid(1);
        let c_side = oid(2);
        let c_merge = oid(3);
        source.commits.insert(
            c1,
            CommitInput {
                tree: t1,
                parents: vec![],
            },
        );
        source.commits.insert(
            c_side,
            CommitInput {
                tree: t2,
                parents: vec![c1],
            },
        );
        // Merge commit has first parent c1 and second parent c_side; first-parent
        // diff compares t1 -> t2 (ignoring second parent).
        source.commits.insert(
            c_merge,
            CommitInput {
                tree: t2,
                parents: vec![c1, c_side],
            },
        );

        let root = compare_commit_first_parent(
            &source,
            GitHashAlgorithm::Sha1,
            c1,
            None,
            &CommitDiffOptions::default(),
        )
        .expect("root diff");
        assert!(root.first_parent.is_none());
        assert!(root.before_tree.is_none());
        assert!(all_added(&root.entries));
        assert_eq!(root.total_diff_lines, 5);

        // Merge first-parent diff: one.txt has 5 deleted + 6 added = 11 diff lines;
        // two.txt has 4 added = 4 diff lines; total = 15 diff lines.
        let mut exact_file_opts = CommitDiffOptions::default();
        exact_file_opts.limits.max_file_lines = 11;
        exact_file_opts.limits.max_total_lines = 15;
        let merge = compare_commit_first_parent(
            &source,
            GitHashAlgorithm::Sha1,
            c_merge,
            None,
            &exact_file_opts,
        )
        .expect("exact boundary diff passes");
        assert_eq!(merge.first_parent, Some(c1));
        assert_eq!(merge.total_diff_lines, 15);

        // One line below per-file limit refuses with Budget("file lines").
        let mut over_file = exact_file_opts.clone();
        over_file.limits.max_file_lines = 10;
        let err =
            compare_commit_first_parent(&source, GitHashAlgorithm::Sha1, c_merge, None, &over_file)
                .expect_err("per-file line limit refuses");
        assert!(matches!(err, ReviewError::Budget("file lines")));

        // One line below total limit refuses with Budget("total lines").
        let mut over_total = exact_file_opts;
        over_total.limits.max_total_lines = 14;
        let err = compare_commit_first_parent(
            &source,
            GitHashAlgorithm::Sha1,
            c_merge,
            None,
            &over_total,
        )
        .expect_err("total line limit refuses");
        assert!(matches!(err, ReviewError::Budget("total lines")));

        // paths_only mode succeeds even with strict line limits and emits ObjectOnly.
        let mut paths_only = over_file;
        paths_only.paths_only = true;
        let listed = compare_commit_first_parent(
            &source,
            GitHashAlgorithm::Sha1,
            c_merge,
            None,
            &paths_only,
        )
        .expect("paths_only succeeds");
        assert!(listed.paths_only);
        assert_eq!(listed.total_diff_lines, 0);
        assert_eq!(listed.entries.len(), 2);
        assert!(
            listed
                .entries
                .iter()
                .all(|e| matches!(e.content, ReviewContent::ObjectOnly))
        );
    }
}
