//! Bounded native merge preparation, without a storage or publication effect.
//!
//! `PathMergeV1` merges exact paths, recurses through changed directories, and
//! uses the existing line merge for regular-file content. It does not run Git,
//! hooks, attributes, external drivers, rename heuristics, or virtual-base
//! synthesis. `RecursivePathMergeV1` additionally combines multiple best bases
//! against their own ancestors when every intermediate merge is clean.
//! Conflicts never produce a candidate.
//! The node adapter supplies identity-verified, authority-selected objects.

use std::collections::{BTreeMap, BTreeSet};

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_diff::{
    AncestryQueryWork, CommitGraph, ContentMergeError, ContentMergeOptions, ContentMergeOutcome,
    DiffError, DiffProfile, MergeBaseError, MergeBaseLimits, MergeBaseQueryResult, MergeBaseResult,
    MergeCancellation, ParentSet, frontier_merge_bases_all,
    merge_content_with_cancellation_and_work,
};
use fgit_types::{GitHashAlgorithm, GitOid};

mod attributes;
pub mod memory_budget;
pub mod queue_prefix;
pub mod rebase;
mod recursive_base;
pub mod renames;
pub mod replay;
pub mod resolution;
mod source;
mod tree_entries;
pub use memory_budget::{
    DEFAULT_SHARED_MEMORY_BUDGET_BYTES, DEFAULT_SHARED_MEMORY_WAIT, MergeMemoryBudget,
    MergeMemoryReservation, with_shared_memory_budget,
};
pub use source::{CommitInput, MergeEntry, MergeObjectSource, MergeSourceError};

/// Legacy v1 per-file text byte cap (base + ours + theirs combined).
pub const LEGACY_MAX_TEXT_BYTES: usize = 1024 * 1024;
/// Legacy v1 per-file line cap across a diff pair.
pub const LEGACY_MAX_DIFF_UNITS: usize = 16_384;
/// Legacy v1 per-file diff/merge work cap.
pub const LEGACY_MAX_DIFF_WORK: usize = 1_000_000;
/// Legacy v1 per-file Myers trace cell cap.
pub const LEGACY_MAX_TRACE_CELLS: usize = 262_144;
/// Legacy v1 per-file hunk cap.
pub const LEGACY_MAX_HUNKS: usize = 4096;

/// `builtin-attributes-compact-v2` per-file byte cap (base + ours + theirs combined).
pub const V2_MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;
/// `builtin-attributes-compact-v2` per-file line cap across a diff pair.
pub const V2_MAX_DIFF_UNITS: usize = 400_000;
/// `builtin-attributes-compact-v2` per-file compact trace cell cap:
/// 8,000,000 4-byte `i32` cells = 32,000,000 bytes (~30.5 MiB).
pub const V2_MAX_TRACE_CELLS: usize = 8_000_000;
/// `builtin-attributes-compact-v2` per-file diff work step cap.
pub const V2_MAX_DIFF_WORK: usize = 100_000_000;
/// `builtin-attributes-compact-v2` per-file merge assembly work step cap.
pub const V2_MAX_WORK_STEPS: usize = 100_000_000;
/// `builtin-attributes-compact-v2` per-file hunk cap.
pub const V2_MAX_HUNKS: usize = 65_536;
/// Whole-merge cumulative text byte cap across all content-merged files.
pub const DEFAULT_MAX_TOTAL_TEXT_BYTES: usize = 64 * 1024 * 1024;
/// Whole-merge cumulative content diff + merge work cap across all files.
pub const DEFAULT_MAX_TOTAL_CONTENT_WORK: usize = 200_000_000;

/// Tree construction semantics. Pin a profile when retrying earlier work.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MergeProfile {
    PathMergeV1,
    /// Unique content-identical regular-file moves, including cross-directory
    /// moves. No similarity scores, copy detection or directory-rename inference.
    ExactRenamesV1,
    /// Exact, basename, and prefix-filtered content-similarity renames (50%
    /// threshold, Git 64-byte line chunks) paired with built-in `.gitattributes`
    /// rules, V2 compact-trimmed limits, and typed directory-rename conflicts.
    SimilarityRenamesV1,
    /// Exact-path merges using stable, repository-owned attribute rules and
    /// built-in text/binary decisions. Never runs filters or external drivers.
    /// Keeps its original 1 MiB / 16,384-line / full-width Myers limits so
    /// sealed candidates naming `builtin-attributes-v1` remain reproducible.
    #[default]
    BuiltinAttributesV1,
    /// Built-in `.gitattributes` merging with common prefix/suffix trimming,
    /// 4-byte compact reachable-diagonal Myers traces (8M cells = 32 MB), and
    /// 16 MiB / 400,000-line / 100M-step per-file limits bounded by whole-merge
    /// cumulative budgets and the shared concurrent memory budget.
    BuiltinAttributesCompactV2,
    /// Exact-path merging with deterministic, conflict-free recursive synthesis
    /// of multiple best common ancestors. The other profiles keep their unique
    /// base requirement. Never uses an empty or arbitrarily chosen ancestor.
    RecursivePathMergeV1,
    /// Exact-path merging with compact active-diagonal Myers traces. This has
    /// the same trace tie-break as PathMergeV1, but its trace budget selects a
    /// different refinement boundary, so callers must opt into this profile.
    CompactPathMergeV1,
}

impl MergeProfile {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PathMergeV1 => "path-merge-v1",
            Self::BuiltinAttributesV1 => "builtin-attributes-v1",
            Self::BuiltinAttributesCompactV2 => "builtin-attributes-compact-v2",
            Self::ExactRenamesV1 => "exact-renames-v1",
            Self::SimilarityRenamesV1 => "similarity-renames-v1",
            Self::RecursivePathMergeV1 => "recursive-path-merge-v1",
            Self::CompactPathMergeV1 => "compact-path-merge-v1",
        }
    }

    /// Only profiles whose exact comparison can be repeated by the resolver.
    #[must_use]
    pub const fn supports_resolution(self) -> bool {
        matches!(
            self,
            Self::PathMergeV1 | Self::BuiltinAttributesV1 | Self::BuiltinAttributesCompactV2
        )
    }

    /// Canonical wire names. Omission selects the default, empty text refuses.
    #[must_use]
    pub fn from_wire(value: Option<&str>) -> Option<Self> {
        match value {
            None => Some(Self::default()),
            Some("path-merge-v1") => Some(Self::PathMergeV1),
            Some("builtin-attributes-v1") => Some(Self::BuiltinAttributesV1),
            Some("builtin-attributes-compact-v2") => Some(Self::BuiltinAttributesCompactV2),
            Some("exact-renames-v1") => Some(Self::ExactRenamesV1),
            Some("similarity-renames-v1") => Some(Self::SimilarityRenamesV1),
            Some("recursive-path-merge-v1") => Some(Self::RecursivePathMergeV1),
            Some("compact-path-merge-v1") => Some(Self::CompactPathMergeV1),
            Some(_) => None,
        }
    }
}

/// Parent shape is independent of the tree merge profile. Squash retains the
/// target as its only parent while applying the same bounded merge semantics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MergeCommitStyle {
    #[default]
    TwoParent,
    Squash,
}

/// Fixed ceilings for bounded native merge preparation. Callers may narrow,
/// but never exceed, these ceilings. Legacy v1 profiles keep their original
/// 1 MiB / 16,384-line / 1M-step per-file caps even when `PreparationLimits`
/// uses the v2 defaults.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreparationLimits {
    pub max_commits: usize,
    pub max_edges: usize,
    pub max_tree_entries: usize,
    pub max_depth: usize,
    pub max_path_bytes: usize,
    pub max_content_merges: usize,
    pub max_text_bytes: usize,
    pub max_total_text_bytes: usize,
    pub max_total_content_work: usize,
    pub max_conflicts: usize,
    pub max_objects: usize,
    pub max_output_bytes: usize,
}

impl Default for PreparationLimits {
    fn default() -> Self {
        Self {
            max_commits: 4096,
            max_edges: 16_384,
            max_tree_entries: 100_000,
            max_depth: 64,
            max_path_bytes: 4096,
            max_content_merges: 64,
            max_text_bytes: V2_MAX_TEXT_BYTES,
            max_total_text_bytes: DEFAULT_MAX_TOTAL_TEXT_BYTES,
            max_total_content_work: DEFAULT_MAX_TOTAL_CONTENT_WORK,
            max_conflicts: 128,
            max_objects: 10_000,
            max_output_bytes: 64 * 1024 * 1024,
        }
    }
}

impl PreparationLimits {
    pub fn validate(self) -> Result<(), PreparationError> {
        let maximum = Self::default();
        for (value, ceiling) in [
            (self.max_commits, maximum.max_commits),
            (self.max_edges, maximum.max_edges),
            (self.max_tree_entries, maximum.max_tree_entries),
            (self.max_depth, maximum.max_depth),
            (self.max_path_bytes, maximum.max_path_bytes),
            (self.max_content_merges, maximum.max_content_merges),
            (self.max_text_bytes, maximum.max_text_bytes),
            (self.max_total_text_bytes, maximum.max_total_text_bytes),
            (self.max_total_content_work, maximum.max_total_content_work),
            (self.max_conflicts, maximum.max_conflicts),
            (self.max_objects, maximum.max_objects),
            (self.max_output_bytes, maximum.max_output_bytes),
        ] {
            if value == 0 || value > ceiling {
                return Err(PreparationError::InvalidLimits);
            }
        }
        Ok(())
    }
}

/// Explicit identity and time make the candidate reproducible. UTC is the
/// only timezone in v1. Metadata is never read from ambient Git configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MergeMetadata {
    pub author: String,
    pub committer: String,
    pub timestamp: u64,
    pub message: Vec<u8>,
}

impl MergeMetadata {
    pub fn validate(&self) -> Result<(), PreparationError> {
        for identity in [&self.author, &self.committer] {
            let Some((name, address)) = identity.rsplit_once(" <") else {
                return Err(PreparationError::InvalidMetadata);
            };
            if identity.len() > 1024
                || name.trim().is_empty()
                || name.contains(['<', '>'])
                || !address.ends_with('>')
                || address.len() <= 1
                || address[..address.len() - 1].contains(['<', '>'])
                || identity.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(PreparationError::InvalidMetadata);
            }
        }
        if self.timestamp == 0
            || self.timestamp > i64::MAX as u64
            || self.message.is_empty()
            || self.message.len() > 64 * 1024
            || self.message.contains(&0)
        {
            return Err(PreparationError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConflictKind {
    Content,
    Binary,
    ModifyDelete,
    TypeChange,
    Mode,
    Opaque,
    AttributesRequireDriver,
}

/// Raw Git path bytes and native identities, not lossy path strings or marker
/// files. A conflict result deliberately has no tree, commit or object pack.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MergeConflict {
    pub path: Vec<u8>,
    pub kind: ConflictKind,
    /// Bounded, escaped explanation for unsupported in-tree attribute decisions.
    pub attribute_message: Option<String>,
    pub base: Option<MergeEntry>,
    pub ours: Option<MergeEntry>,
    pub theirs: Option<MergeEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedMergeObject {
    pub id: GitOid,
    pub kind: GitObjectKind,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecursiveMergeBase {
    /// Every real best common ancestor, in ascending native-identity order.
    pub bases: Vec<GitOid>,
    /// Exact effective comparison tree, synthesized recursively when needed.
    /// It is derived evidence, not a selected commit or an admission witness.
    pub tree: GitOid,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedMerge {
    pub style: MergeCommitStyle,
    /// Real selected common-ancestor witness for admission. For the recursive
    /// profile this is the smallest member of `recursive_base.bases`; the
    /// comparison uses the explicitly recorded effective tree, not this
    /// witness's tree.
    pub base: GitOid,
    /// Present only for RecursivePathMergeV1, including its single-base case.
    pub recursive_base: Option<RecursiveMergeBase>,
    pub target: GitOid,
    pub source: GitOid,
    pub tree: GitOid,
    pub commit: GitOid,
    /// New objects only, in deterministic native-ID order. Unchanged subtrees
    /// are referenced by identity rather than copied into the artifact.
    pub objects: Vec<PlannedMergeObject>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MergePreparation {
    Clean(PreparedMerge),
    Conflicted {
        base: GitOid,
        recursive_base: Option<RecursiveMergeBase>,
        conflicts: Vec<MergeConflict>,
    },
    AlreadyUpToDate {
        target: GitOid,
    },
}

#[derive(Debug)]
pub enum PreparationError {
    Rename(renames::RenameRefusal),
    InvalidLimits,
    InvalidMetadata,
    InvalidPrefix,
    ObjectFormat,
    Source(MergeSourceError),
    Graph(MergeBaseError<GitOid, MergeSourceError>),
    NoCommonAncestor,
    MultipleMergeBases(Vec<GitOid>),
    /// A recursive comparison base itself conflicts. These conflicts are not
    /// final-tip conflicts and cannot authorize a partially synthesized tree.
    RecursiveBaseConflict {
        bases: Vec<GitOid>,
        conflicts: Vec<MergeConflict>,
    },
    InvalidTree,
    Budget(&'static str),
    TotalTextBytesExceeded {
        path: Vec<u8>,
        limit: usize,
        observed: usize,
    },
    TotalWorkExceeded {
        path: Vec<u8>,
        limit: usize,
        observed: usize,
    },
    SharedMemoryBudgetExhausted {
        path: Vec<u8>,
        requested_bytes: usize,
        limit_bytes: usize,
        active_bytes: usize,
    },
    Content {
        path: Vec<u8>,
        error: ContentMergeError,
    },
}

impl PreparationError {
    /// Cancellation retains the same meaning across source, ancestry and
    /// content work; transport adapters must not lose that boundary.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(
            self,
            Self::Source(MergeSourceError::Cancelled)
                | Self::Graph(MergeBaseError::Source(MergeSourceError::Cancelled))
                | Self::Content {
                    error: ContentMergeError::Cancelled
                        | ContentMergeError::Diff(DiffError::Cancelled),
                    ..
                }
        )
    }

    /// Explicit planner, source, graph, content and diff resource refusals.
    /// Malformed input and unavailable objects remain distinct from exhaustion.
    #[must_use]
    pub const fn is_resource_limit(&self) -> bool {
        matches!(
            self,
            Self::Budget(_)
                | Self::TotalTextBytesExceeded { .. }
                | Self::TotalWorkExceeded { .. }
                | Self::SharedMemoryBudgetExhausted { .. }
                | Self::Source(MergeSourceError::BudgetExceeded)
                | Self::Graph(
                    MergeBaseError::Source(MergeSourceError::BudgetExceeded)
                        | MergeBaseError::CommitLimitExceeded { .. }
                        | MergeBaseError::EdgeLimitExceeded { .. }
                )
                | Self::Content {
                    error: ContentMergeError::InputBytesExceeded { .. }
                        | ContentMergeError::OutputBytesExceeded { .. }
                        | ContentMergeError::HunkLimitExceeded { .. }
                        | ContentMergeError::ConflictLimitExceeded { .. }
                        | ContentMergeError::WorkLimitExceeded { .. }
                        | ContentMergeError::DepthLimitExceeded { .. }
                        | ContentMergeError::Diff(
                            DiffError::InputBytesExceeded { .. }
                                | DiffError::UnitsExceeded { .. }
                                | DiffError::WorkExceeded { .. }
                                | DiffError::AllocationFailed { .. }
                        ),
                    ..
                }
        )
    }

    /// Bounded, printable-ASCII diagnostic for resource-limit refusals suitable
    /// for CLI, HTTP, browser, and MCP error payloads. Always distinguishes a
    /// limit refusal from a conflict, formats repository paths as safe text,
    /// names the exceeded limit and observed size, and directs the caller to
    /// merge locally and push.
    #[must_use]
    pub fn resource_limit_detail(&self) -> Option<String> {
        if !self.is_resource_limit() {
            return None;
        }
        let message = match self {
            Self::Content { path, error } => {
                let text_path = format_display_path(path);
                match error {
                    ContentMergeError::InputBytesExceeded { limit, actual } => format!(
                        "merge limit exceeded for '{text_path}': input size {actual} bytes exceeds max_text_bytes limit {limit} bytes (base, target, and source combined); merge locally and push"
                    ),
                    ContentMergeError::OutputBytesExceeded { limit } => format!(
                        "merge limit exceeded for '{text_path}': merged output size exceeds max_output_bytes limit {limit} bytes; merge locally and push"
                    ),
                    ContentMergeError::HunkLimitExceeded { limit } => format!(
                        "merge limit exceeded for '{text_path}': hunk count exceeds max_hunks limit {limit}; merge locally and push"
                    ),
                    ContentMergeError::ConflictLimitExceeded { limit } => format!(
                        "merge limit exceeded for '{text_path}': conflict region count exceeds max_conflicts limit {limit}; merge locally and push"
                    ),
                    ContentMergeError::WorkLimitExceeded { limit } => format!(
                        "merge limit exceeded for '{text_path}': merge assembly work exceeds max_work_steps limit {limit} steps; merge locally and push"
                    ),
                    ContentMergeError::DepthLimitExceeded { limit } => format!(
                        "merge limit exceeded for '{text_path}': recursive merge depth exceeds max_depth limit {limit}; merge locally and push"
                    ),
                    ContentMergeError::Diff(DiffError::InputBytesExceeded { limit, actual }) => {
                        format!(
                            "merge limit exceeded for '{text_path}': diff input size {actual} bytes exceeds max_input_bytes limit {limit} bytes; merge locally and push"
                        )
                    }
                    ContentMergeError::Diff(DiffError::UnitsExceeded { limit, actual }) => format!(
                        "merge limit exceeded for '{text_path}': line count {actual} exceeds max_units limit {limit} lines; merge locally and push"
                    ),
                    ContentMergeError::Diff(DiffError::WorkExceeded { limit }) => format!(
                        "merge limit exceeded for '{text_path}': diff work exceeds max_work limit {limit} steps; merge locally and push"
                    ),
                    ContentMergeError::Diff(DiffError::AllocationFailed { requested }) => format!(
                        "merge limit exceeded for '{text_path}': scratch allocation of {requested} elements exceeded available memory; merge locally and push"
                    ),
                    _ => return None,
                }
            }
            Self::TotalTextBytesExceeded {
                path,
                limit,
                observed,
            } => format!(
                "merge limit exceeded for '{}': cumulative text size {observed} bytes exceeds max_total_text_bytes limit {limit} bytes across this merge; merge locally and push",
                format_display_path(path)
            ),
            Self::TotalWorkExceeded {
                path,
                limit,
                observed,
            } => format!(
                "merge limit exceeded for '{}': cumulative content work {observed} steps exceeds max_total_content_work limit {limit} steps across this merge; merge locally and push",
                format_display_path(path)
            ),
            Self::SharedMemoryBudgetExhausted {
                path,
                requested_bytes,
                limit_bytes,
                active_bytes,
            } => format!(
                "merge limit exceeded for '{}': requested working memory {requested_bytes} bytes cannot fit in shared merge memory budget (active {active_bytes} of {limit_bytes} bytes); retry later or merge locally and push",
                format_display_path(path)
            ),
            Self::Budget(limit) => {
                format!("merge limit exceeded: {limit} limit reached; merge locally and push")
            }
            Self::Source(MergeSourceError::BudgetExceeded)
            | Self::Graph(MergeBaseError::Source(MergeSourceError::BudgetExceeded)) => {
                "merge limit exceeded: repository object read budget reached; merge locally and push"
                    .to_owned()
            }
            Self::Graph(MergeBaseError::CommitLimitExceeded { limit }) => format!(
                "merge limit exceeded: merge-base traversal exceeded max_commits limit {limit} commits; merge locally and push"
            ),
            Self::Graph(MergeBaseError::EdgeLimitExceeded { limit }) => format!(
                "merge limit exceeded: merge-base traversal exceeded max_edges limit {limit} parent edges; merge locally and push"
            ),
            _ => return None,
        };
        Some(sanitize_bounded_detail(&message))
    }
}

fn format_display_path(path: &[u8]) -> String {
    const MAX_DISPLAY_PATH_BYTES: usize = 200;
    let truncated = path.len() > MAX_DISPLAY_PATH_BYTES;
    let slice = if truncated {
        &path[..MAX_DISPLAY_PATH_BYTES]
    } else {
        path
    };
    let lossy = String::from_utf8_lossy(slice);
    let mut out = String::with_capacity(lossy.len() + 8);
    for ch in lossy.chars() {
        if ch.is_ascii() && !ch.is_ascii_control() {
            out.push(ch);
        } else {
            for escaped in ch.escape_default() {
                out.push(escaped);
            }
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn sanitize_bounded_detail(text: &str) -> String {
    const MAX_DETAIL_BYTES: usize = 512;
    let mut out = String::with_capacity(text.len().min(MAX_DETAIL_BYTES));
    for byte in text.bytes() {
        let ch = if (0x20..=0x7e).contains(&byte) {
            byte as char
        } else {
            '?'
        };
        if out.len() + 1 > MAX_DETAIL_BYTES {
            break;
        }
        out.push(ch);
    }
    out
}

impl std::fmt::Display for PreparationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(detail) = self.resource_limit_detail() {
            return write!(f, "native merge preparation refused: {detail}");
        }
        if let Self::Rename(refusal) = self {
            return match refusal {
                renames::RenameRefusal::AmbiguousIdentity { side, oid } => write!(
                    f,
                    "native merge preparation refused: ambiguous exact rename identity on {side:?} for object {oid}"
                ),
                renames::RenameRefusal::Divergent {
                    from,
                    target,
                    source,
                } => write!(
                    f,
                    "native merge preparation refused: divergent rename conflict from '{}' to target '{}' and source '{}'",
                    format_display_path(from),
                    format_display_path(target),
                    format_display_path(source),
                ),
                renames::RenameRefusal::RenameDelete { from, to } => write!(
                    f,
                    "native merge preparation refused: rename/delete conflict between '{}' and '{}'",
                    format_display_path(from),
                    format_display_path(to),
                ),
                renames::RenameRefusal::DestinationOccupied { path } => write!(
                    f,
                    "native merge preparation refused: rename destination '{}' is already occupied",
                    format_display_path(path),
                ),
                renames::RenameRefusal::RenameOntoExisting { from, to, occupied } => write!(
                    f,
                    "native merge preparation refused: rename/add conflict moving '{}' onto existing path '{}' (occupied at '{}')",
                    format_display_path(from),
                    format_display_path(to),
                    format_display_path(occupied),
                ),
                renames::RenameRefusal::DirectoryRenameAddedFile {
                    old_dir,
                    new_dir,
                    added_path,
                } => write!(
                    f,
                    "native merge preparation refused: directory rename conflict ('{}' moved to '{}') with file '{}' added under the old directory",
                    format_display_path(old_dir),
                    format_display_path(new_dir),
                    format_display_path(added_path),
                ),
                renames::RenameRefusal::UnsupportedEntry { path } => write!(
                    f,
                    "native merge preparation refused: unsupported non-regular entry at rename path '{}'",
                    format_display_path(path),
                ),
                renames::RenameRefusal::AttributesRequireDriver { path } => write!(
                    f,
                    "native merge preparation refused: attribute context at '{}' requires an explicit driver",
                    format_display_path(path),
                ),
            };
        }
        if let Self::Content { path, error } = self {
            return write!(
                f,
                "native merge preparation refused for '{}': {error:?}",
                format_display_path(path)
            );
        }
        write!(f, "native merge preparation refused: {self:?}")
    }
}
impl std::error::Error for PreparationError {}
impl From<MergeSourceError> for PreparationError {
    fn from(value: MergeSourceError) -> Self {
        Self::Source(value)
    }
}

struct Graph<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
}
impl<S: MergeObjectSource> Graph<'_, S> {
    fn checked(
        &self,
        id: &GitOid,
        read: impl FnOnce(GitOid) -> Result<(CommitInput, Option<i64>), MergeSourceError>,
    ) -> Result<(ParentSet<GitOid>, Option<i64>), MergeSourceError> {
        self.source.checkpoint()?;
        if id.is_zero() || id.algorithm() != self.format {
            return Err(MergeSourceError::InvalidObject(*id));
        }
        let (commit, date) = read(*id)?;
        if commit.tree.is_zero()
            || commit.tree.algorithm() != self.format
            || commit
                .parents
                .iter()
                .any(|parent| parent.is_zero() || parent.algorithm() != self.format)
        {
            return Err(MergeSourceError::InvalidObject(*id));
        }
        self.source.checkpoint()?;
        Ok((ParentSet::Complete(commit.parents), date))
    }
}

impl<S: MergeObjectSource> CommitGraph for Graph<'_, S> {
    type CommitId = GitOid;
    type Error = MergeSourceError;
    fn parents_of(&self, id: &GitOid) -> Result<ParentSet<GitOid>, MergeSourceError> {
        self.checked(id, |id| Ok((self.source.commit(id)?, None)))
            .map(|(parents, _)| parents)
    }
    // An unusable date sorts last; it never makes a commit look newer.
    fn parents_with_order_hint(
        &self,
        id: &GitOid,
    ) -> Result<(ParentSet<GitOid>, i64), MergeSourceError> {
        self.checked(id, |id| self.source.commit_with_date(id))
            .map(|(parents, date)| (parents, date.unwrap_or(i64::MIN)))
    }
}

/// Find the exact best bases, reading from the selected source only the
/// commits between the tips and those bases (frankengit-rffg). `limits` bound
/// the commits and parent edges this query reads, not the repository's total
/// history, so a long history with a recent base succeeds. This query does not
/// cache answers: every traversal charges its own commits/edges and checks
/// cancellation. A source may reuse verified metadata while retaining its own
/// current selection and logical object budgets. Automatic preparation, explicit
/// resolution and review share this graph boundary, while object disclosure and
/// eventual publication remain
/// owned by the caller's source and admission path respectively.
pub(crate) fn source_merge_bases<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    left: GitOid,
    right: GitOid,
    limits: MergeBaseLimits,
) -> MergeBaseQueryResult<GitOid, MergeSourceError> {
    source.checkpoint().map_err(MergeBaseError::Source)?;
    for id in [left, right] {
        if id.is_zero() || id.algorithm() != format {
            return Err(MergeBaseError::Source(MergeSourceError::InvalidObject(id)));
        }
    }
    if let Some(result) = source.indexed_merge_bases(left, right, limits) {
        // Preserve the exact first refusal before any later checkpoint.
        let bases = result?;
        source.checkpoint().map_err(MergeBaseError::Source)?;
        return Ok(bases);
    }
    frontier_merge_bases_all(
        &Graph { source, format },
        left,
        right,
        limits,
        &mut AncestryQueryWork::default(),
        || source.checkpoint(),
    )
}

/// The content core accepts a boolean stop probe. Retain the exact first
/// source refusal here rather than trying to reconstruct it with a later
/// checkpoint, which may return another error or succeed.
struct Cancellation<'a, S> {
    source: &'a S,
    result: std::cell::RefCell<Result<(), MergeSourceError>>,
}

impl<'a, S> Cancellation<'a, S> {
    const fn new(source: &'a S) -> Self {
        Self {
            source,
            result: std::cell::RefCell::new(Ok(())),
        }
    }

    const fn into_result(self) -> Result<(), MergeSourceError> {
        self.result.into_inner()
    }
}

impl<S: MergeObjectSource> MergeCancellation for Cancellation<'_, S> {
    fn is_cancelled(&self) -> bool {
        let mut result = self.result.borrow_mut();
        if result.is_ok() {
            *result = self.source.checkpoint();
        }
        result.is_err()
    }
}

/// Construct a reviewable, explicit two-parent merge. The target is the first
/// parent. A fast-forward-capable merge still creates two parents; an already
/// integrated source returns `AlreadyUpToDate` without inventing a new commit.
/// Multiple best ancestors are refused, never selected by incidental order.
pub fn prepare_merge<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    target: GitOid,
    incoming: GitOid,
    metadata: &MergeMetadata,
    limits: PreparationLimits,
) -> Result<MergePreparation, PreparationError> {
    prepare_merge_with_profile(
        source,
        format,
        target,
        incoming,
        metadata,
        limits,
        MergeProfile::default(),
    )
}

/// Select merge semantics explicitly without changing authority, base selection,
/// commit parent order or explicit PathMergeV1 semantics. Rename analysis
/// shares the tree/content planner and all of its aggregate construction limits.
pub fn prepare_merge_with_profile<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    target: GitOid,
    incoming: GitOid,
    metadata: &MergeMetadata,
    limits: PreparationLimits,
    profile: MergeProfile,
) -> Result<MergePreparation, PreparationError> {
    prepare_merge_with_options(
        source,
        format,
        target,
        incoming,
        metadata,
        limits,
        profile,
        MergeCommitStyle::TwoParent,
    )
}

/// Select tree semantics and commit parent shape independently. Squash creates
/// one commit with the target as its sole parent; source ancestry, conflicts,
/// cancellation and construction limits are checked exactly as for two parents.
/// An already integrated source still returns `AlreadyUpToDate`.
pub fn prepare_merge_with_options<S: MergeObjectSource>(
    source: &S,
    format: GitHashAlgorithm,
    target: GitOid,
    incoming: GitOid,
    metadata: &MergeMetadata,
    limits: PreparationLimits,
    profile: MergeProfile,
    style: MergeCommitStyle,
) -> Result<MergePreparation, PreparationError> {
    limits.validate()?;
    metadata.validate()?;
    source.checkpoint()?;
    if [target, incoming]
        .iter()
        .any(|id| id.is_zero() || id.algorithm() != format)
    {
        return Err(PreparationError::ObjectFormat);
    }
    let mut planner = Planner::with_profile(source, format, limits, profile);
    let recursive_base = if profile == MergeProfile::RecursivePathMergeV1 {
        Some(recursive_base::select(
            source,
            &mut planner,
            target,
            incoming,
            &mut AncestryQueryWork::default(),
        )?)
    } else {
        None
    };
    let base = if let Some(evidence) = &recursive_base {
        *evidence
            .bases
            .first()
            .ok_or(PreparationError::NoCommonAncestor)?
    } else {
        let bases = source_merge_bases(
            source,
            format,
            target,
            incoming,
            MergeBaseLimits {
                max_commits: limits.max_commits,
                max_edges: limits.max_edges,
            },
        )
        .map_err(PreparationError::Graph)?;
        source.checkpoint()?;
        match bases {
            MergeBaseResult::NoCommonAncestor => return Err(PreparationError::NoCommonAncestor),
            MergeBaseResult::Bases(bases) if bases.len() == 1 => bases[0],
            MergeBaseResult::Bases(bases) => {
                return Err(PreparationError::MultipleMergeBases(bases));
            }
        }
    };
    if base == incoming {
        return Ok(MergePreparation::AlreadyUpToDate { target });
    }
    let base_tree = match &recursive_base {
        Some(evidence) => evidence.tree,
        None => source.commit(base)?.tree,
    };
    let our_tree = source.commit(target)?.tree;
    let their_tree = source.commit(incoming)?.tree;
    let tree = match profile {
        MergeProfile::PathMergeV1
        | MergeProfile::RecursivePathMergeV1
        | MergeProfile::CompactPathMergeV1 => {
            planner.directory(Some(base_tree), our_tree, their_tree, &[], 0, false)?
        }
        MergeProfile::ExactRenamesV1 => {
            renames::merge(&mut planner, base_tree, our_tree, their_tree)?
        }
        MergeProfile::SimilarityRenamesV1 => {
            renames::merge_similarity(&mut planner, base_tree, our_tree, their_tree)?
        }
        MergeProfile::BuiltinAttributesV1 | MergeProfile::BuiltinAttributesCompactV2 => planner
            .directory_context(
                Some(base_tree),
                our_tree,
                their_tree,
                &[],
                0,
                &attributes::Context::builtin(),
            )?,
    };
    source.checkpoint()?;
    if !planner.conflicts.is_empty() {
        planner
            .conflicts
            .sort_by(|left, right| left.path.cmp(&right.path));
        return Ok(MergePreparation::Conflicted {
            base,
            recursive_base,
            conflicts: planner.conflicts,
        });
    }
    let tree = tree.ok_or(PreparationError::InvalidTree)?;
    if recursive_base
        .as_ref()
        .is_some_and(|evidence| evidence.bases.len() > 1)
    {
        // Comparison-only trees and blobs are not candidate dependencies. Keep
        // any generated objects the final tree actually uses, without refunding
        // any work spent constructing discarded virtual bases.
        renames::retain_candidate_objects(&mut planner, tree, &BTreeSet::new())?;
    }
    let mut plan = finish_merge_with_style(planner, base, target, incoming, tree, metadata, style)?;
    plan.recursive_base = recursive_base;
    Ok(MergePreparation::Clean(plan))
}

/// Explicit resolution retains its existing two-parent commit contract.
fn finish_merge<S: MergeObjectSource>(
    planner: Planner<'_, S>,
    base: GitOid,
    target: GitOid,
    incoming: GitOid,
    tree: GitOid,
    metadata: &MergeMetadata,
) -> Result<PreparedMerge, PreparationError> {
    finish_merge_with_style(
        planner,
        base,
        target,
        incoming,
        tree,
        metadata,
        MergeCommitStyle::TwoParent,
    )
}

fn finish_merge_with_style<S: MergeObjectSource>(
    mut planner: Planner<'_, S>,
    base: GitOid,
    target: GitOid,
    incoming: GitOid,
    tree: GitOid,
    metadata: &MergeMetadata,
    style: MergeCommitStyle,
) -> Result<PreparedMerge, PreparationError> {
    let commit = emit_merge_commit(&mut planner, target, incoming, tree, metadata, style)?;
    Ok(PreparedMerge {
        style,
        base,
        recursive_base: None,
        target,
        source: incoming,
        tree,
        commit,
        objects: planner.objects.into_values().collect(),
    })
}

/// Emit one native commit without consuming the shared construction planner.
/// Sequence preparation keeps the same tree/content/object/byte counters and
/// generated objects while preserving ordinary merge bytes exactly.
fn emit_merge_commit<S: MergeObjectSource>(
    planner: &mut Planner<'_, S>,
    target: GitOid,
    incoming: GitOid,
    tree: GitOid,
    metadata: &MergeMetadata,
    style: MergeCommitStyle,
) -> Result<GitOid, PreparationError> {
    let incoming_parent = match style {
        MergeCommitStyle::TwoParent => format!("parent {incoming}\n"),
        MergeCommitStyle::Squash => String::new(),
    };
    let mut body = format!(
        "tree {tree}\nparent {target}\n{incoming_parent}author {} {} +0000\ncommitter {} {} +0000\n\n",
        metadata.author, metadata.timestamp, metadata.committer, metadata.timestamp,
    ).into_bytes();
    if body.len().saturating_add(metadata.message.len()) > planner.limits.max_output_bytes {
        return Err(PreparationError::Budget("commit bytes"));
    }
    body.extend_from_slice(&metadata.message);
    let commit = planner.emit(GitObjectKind::Commit, body)?;
    planner.source.checkpoint()?;
    Ok(commit)
}

#[derive(Clone, Copy)]
struct ContentProfileLimits {
    diff_profile: DiffProfile,
    max_text_bytes: usize,
    max_units: usize,
    max_work: usize,
    max_trace_cells: usize,
    max_hunks: usize,
    max_work_steps: usize,
    compact_trace: bool,
}

struct Planner<'a, S> {
    source: &'a S,
    format: GitHashAlgorithm,
    limits: PreparationLimits,
    profile: MergeProfile,
    entries: usize,
    content_merges: usize,
    total_text_bytes: usize,
    total_content_work: usize,
    // Construction work is never refunded when rename alignment discards a
    // temporary comparison tree. A sequence spends one object-work budget.
    emitted_objects: usize,
    output_bytes: usize,
    objects: BTreeMap<GitOid, PlannedMergeObject>,
    // Request-owned, validated immutable maps. Generated trees stay available
    // to subsequent replay steps; original-source retention has separate caps.
    // Neither kind is authority for a new source read or another preparation.
    trees: BTreeMap<GitOid, tree_entries::Tree>,
    conflicts: Vec<MergeConflict>,
    resolutions: BTreeMap<Vec<u8>, resolution::BoundResolution>,
}

impl<'a, S: MergeObjectSource> Planner<'a, S> {
    const fn new(source: &'a S, format: GitHashAlgorithm, limits: PreparationLimits) -> Self {
        Self::with_profile(source, format, limits, MergeProfile::PathMergeV1)
    }

    const fn with_profile(
        source: &'a S,
        format: GitHashAlgorithm,
        limits: PreparationLimits,
        profile: MergeProfile,
    ) -> Self {
        Self {
            source,
            format,
            limits,
            profile,
            entries: 0,
            content_merges: 0,
            total_text_bytes: 0,
            total_content_work: 0,
            emitted_objects: 0,
            output_bytes: 0,
            objects: BTreeMap::new(),
            trees: BTreeMap::new(),
            conflicts: Vec::new(),
            resolutions: BTreeMap::new(),
        }
    }

    const fn content_profile_limits(&self) -> ContentProfileLimits {
        match self.profile {
            MergeProfile::BuiltinAttributesCompactV2 | MergeProfile::SimilarityRenamesV1 => {
                ContentProfileLimits {
                    diff_profile: DiffProfile::MyersCompactTrimmed,
                    max_text_bytes: self.limits.max_text_bytes,
                    max_units: V2_MAX_DIFF_UNITS,
                    max_work: V2_MAX_DIFF_WORK,
                    max_trace_cells: V2_MAX_TRACE_CELLS,
                    max_hunks: V2_MAX_HUNKS,
                    max_work_steps: V2_MAX_WORK_STEPS,
                    compact_trace: true,
                }
            }
            MergeProfile::CompactPathMergeV1 => ContentProfileLimits {
                diff_profile: DiffProfile::MyersCompact,
                max_text_bytes: if self.limits.max_text_bytes < LEGACY_MAX_TEXT_BYTES {
                    self.limits.max_text_bytes
                } else {
                    LEGACY_MAX_TEXT_BYTES
                },
                max_units: LEGACY_MAX_DIFF_UNITS,
                max_work: LEGACY_MAX_DIFF_WORK,
                max_trace_cells: LEGACY_MAX_TRACE_CELLS,
                max_hunks: LEGACY_MAX_HUNKS,
                max_work_steps: LEGACY_MAX_DIFF_WORK,
                compact_trace: true,
            },
            MergeProfile::PathMergeV1
            | MergeProfile::ExactRenamesV1
            | MergeProfile::BuiltinAttributesV1
            | MergeProfile::RecursivePathMergeV1 => ContentProfileLimits {
                diff_profile: DiffProfile::MyersMinimal,
                max_text_bytes: if self.limits.max_text_bytes < LEGACY_MAX_TEXT_BYTES {
                    self.limits.max_text_bytes
                } else {
                    LEGACY_MAX_TEXT_BYTES
                },
                max_units: LEGACY_MAX_DIFF_UNITS,
                max_work: LEGACY_MAX_DIFF_WORK,
                max_trace_cells: LEGACY_MAX_TRACE_CELLS,
                max_hunks: LEGACY_MAX_HUNKS,
                max_work_steps: LEGACY_MAX_DIFF_WORK,
                compact_trace: false,
            },
        }
    }

    fn blob(&self, id: GitOid) -> Result<Vec<u8>, PreparationError> {
        self.source.checkpoint()?;
        if let Some(object) = self.objects.get(&id) {
            if object.kind != GitObjectKind::Blob {
                return Err(PreparationError::InvalidTree);
            }
            return Ok(object.body.clone());
        }
        Ok(self.source.blob(id)?)
    }

    fn emit(&mut self, kind: GitObjectKind, body: Vec<u8>) -> Result<GitOid, PreparationError> {
        self.source.checkpoint()?;
        let id = git_object_id(self.format, kind, &body);
        if let Some(existing) = self.objects.get(&id) {
            if existing.kind != kind || existing.body != body {
                return Err(PreparationError::InvalidTree);
            }
            return Ok(id);
        }
        if self.emitted_objects == self.limits.max_objects {
            return Err(PreparationError::Budget("objects"));
        }
        self.emitted_objects += 1;
        self.output_bytes = self
            .output_bytes
            .checked_add(body.len())
            .filter(|bytes| *bytes <= self.limits.max_output_bytes)
            .ok_or(PreparationError::Budget("output bytes"))?;
        self.objects
            .insert(id, PlannedMergeObject { id, kind, body });
        Ok(id)
    }

    fn entries(&mut self, id: Option<GitOid>) -> Result<tree_entries::Tree, PreparationError> {
        self.source.checkpoint()?;
        let Some(id) = id else {
            return Ok(std::sync::Arc::new(BTreeMap::new()));
        };
        if id.is_zero() || id.algorithm() != self.format {
            return Err(PreparationError::ObjectFormat);
        }
        if let Some(entries) = self.trees.get(&id) {
            // Caching avoids I/O, parsing and map copies, never the logical
            // entry visits or current invocation's cancellation checkpoint.
            self.entries = self
                .entries
                .checked_add(entries.len())
                .filter(|count| *count <= self.limits.max_tree_entries)
                .ok_or(PreparationError::Budget("tree entries"))?;
            self.source.checkpoint()?;
            return Ok(std::sync::Arc::clone(entries));
        }
        let entries = self.source.tree(id)?;
        self.entries = self
            .entries
            .checked_add(entries.len())
            .filter(|count| *count <= self.limits.max_tree_entries)
            .ok_or(PreparationError::Budget("tree entries"))?;
        let (entries, name_bytes) =
            tree_entries::checked(entries, self.format, self.limits.max_path_bytes, || {
                self.source.checkpoint()
            })?;
        if self.trees.len() < tree_entries::MAX_CACHED_SOURCE_TREES
            && entries.len() <= tree_entries::MAX_CACHED_SOURCE_ENTRIES
            && name_bytes <= tree_entries::MAX_CACHED_SOURCE_NAME_BYTES
        {
            self.trees.insert(id, std::sync::Arc::clone(&entries));
        }
        Ok(entries)
    }

    fn remember_tree(
        &mut self,
        id: GitOid,
        entries: Vec<MergeEntry>,
    ) -> Result<(), PreparationError> {
        let (entries, _) =
            tree_entries::checked(entries, self.format, self.limits.max_path_bytes, || {
                self.source.checkpoint()
            })?;
        if let Some(previous) = self.trees.get(&id) {
            if previous != &entries {
                return Err(PreparationError::InvalidTree);
            }
        } else {
            self.trees.insert(id, entries);
        }
        Ok(())
    }

    fn directory(
        &mut self,
        base: Option<GitOid>,
        ours: GitOid,
        theirs: GitOid,
        path: &[u8],
        depth: usize,
        inherited_attributes: bool,
    ) -> Result<Option<GitOid>, PreparationError> {
        self.directory_context(
            base,
            ours,
            theirs,
            path,
            depth,
            &attributes::Context::legacy(inherited_attributes),
        )
    }

    fn directory_context(
        &mut self,
        base: Option<GitOid>,
        ours: GitOid,
        theirs: GitOid,
        path: &[u8],
        depth: usize,
        inherited_attributes: &attributes::Context,
    ) -> Result<Option<GitOid>, PreparationError> {
        self.source.checkpoint()?;
        if depth > self.limits.max_depth {
            return Err(PreparationError::Budget("tree depth"));
        }
        if ours == theirs || base == Some(theirs) {
            return Ok(Some(ours));
        }
        if base == Some(ours) {
            return Ok(Some(theirs));
        }
        let b = self.entries(base)?;
        let o = self.entries(Some(ours))?;
        let t = self.entries(Some(theirs))?;
        let attributes = inherited_attributes.descend([&b, &o, &t], path);
        let before = self.conflicts.len();
        let mut result = Vec::new();
        for (name, [base, ours, theirs]) in tree_entries::Join::new(&b, &o, &t) {
            self.source.checkpoint()?;
            let length = path
                .len()
                .checked_add(usize::from(!path.is_empty()))
                .and_then(|bytes| bytes.checked_add(name.len()))
                .filter(|bytes| *bytes <= self.limits.max_path_bytes)
                .ok_or(PreparationError::Budget("path bytes"))?;
            // Most paths in a large directory are unchanged or one-sided.
            // Check their full path bound, but allocate no temporary full path.
            match tree_entries::trivial(base, ours, theirs) {
                tree_entries::Trivial::Entry(entry) => {
                    result.push(entry.clone());
                    continue;
                }
                tree_entries::Trivial::Delete => continue,
                tree_entries::Trivial::Nontrivial => {}
            }
            let mut child = Vec::with_capacity(length);
            child.extend_from_slice(path);
            if !path.is_empty() {
                child.push(b'/');
            }
            child.extend_from_slice(name);
            if let Some(entry) = self.entry(base, ours, theirs, &child, depth, &attributes)? {
                result.push(entry);
            }
        }
        if self.conflicts.len() != before {
            return Ok(None);
        }
        // Git compares a directory as if its name ended in '/', a file as if
        // it ended in NUL. Plain lexicographic name sorting is not sufficient.
        result.sort_by_cached_key(|entry| {
            let mut key = entry.name.clone();
            key.push(if entry.mode == 0o040000 { b'/' } else { 0 });
            key
        });
        let mut body = Vec::new();
        for entry in &result {
            self.source.checkpoint()?;
            let prefix = format!("{:o} ", entry.mode);
            let new_len = body
                .len()
                .checked_add(prefix.len())
                .and_then(|len| len.checked_add(entry.name.len() + 1 + entry.oid.as_bytes().len()))
                .filter(|len| *len <= self.limits.max_output_bytes)
                .ok_or(PreparationError::Budget("tree bytes"))?;
            body.try_reserve(new_len - body.len())
                .map_err(|_| PreparationError::Budget("tree allocation"))?;
            body.extend_from_slice(prefix.as_bytes());
            body.extend_from_slice(&entry.name);
            body.push(0);
            body.extend_from_slice(entry.oid.as_bytes());
        }
        let id = git_object_id(self.format, GitObjectKind::Tree, &body);
        if Some(id) == base || id == ours || id == theirs {
            return Ok(Some(id));
        }
        let id = self.emit(GitObjectKind::Tree, body)?;
        self.remember_tree(id, result)?;
        Ok(Some(id))
    }

    fn conflict(
        &mut self,
        path: &[u8],
        kind: ConflictKind,
        base: Option<&MergeEntry>,
        ours: Option<&MergeEntry>,
        theirs: Option<&MergeEntry>,
    ) -> Result<Option<MergeEntry>, PreparationError> {
        self.record_conflict(path, kind, base, ours, theirs, None)
    }

    fn record_conflict(
        &mut self,
        path: &[u8],
        kind: ConflictKind,
        base: Option<&MergeEntry>,
        ours: Option<&MergeEntry>,
        theirs: Option<&MergeEntry>,
        attribute_message: Option<String>,
    ) -> Result<Option<MergeEntry>, PreparationError> {
        if let Some(bound) = self.resolutions.remove(path) {
            // Only the explicit-resolution constructor can install this map.
            // The second pass must reproduce the exact first-pass conflict.
            if bound.conflict.kind != kind
                || bound.conflict.base.as_ref() != base
                || bound.conflict.ours.as_ref() != ours
                || bound.conflict.theirs.as_ref() != theirs
            {
                return Err(PreparationError::InvalidTree);
            }
            return Ok(bound.result);
        }
        if self.conflicts.len() == self.limits.max_conflicts {
            return Err(PreparationError::Budget("conflicts"));
        }
        self.conflicts.push(MergeConflict {
            path: path.to_vec(),
            kind,
            attribute_message,
            base: base.cloned(),
            ours: ours.cloned(),
            theirs: theirs.cloned(),
        });
        Ok(None)
    }

    fn entry(
        &mut self,
        base: Option<&MergeEntry>,
        ours: Option<&MergeEntry>,
        theirs: Option<&MergeEntry>,
        path: &[u8],
        depth: usize,
        attributes: &attributes::Context,
    ) -> Result<Option<MergeEntry>, PreparationError> {
        match tree_entries::trivial(base, ours, theirs) {
            tree_entries::Trivial::Entry(entry) => return Ok(Some(entry.clone())),
            tree_entries::Trivial::Delete => return Ok(None),
            tree_entries::Trivial::Nontrivial => {}
        }
        let (Some(o), Some(t)) = (ours, theirs) else {
            return self.conflict(path, ConflictKind::ModifyDelete, base, ours, theirs);
        };
        if o.mode == 0o040000 && t.mode == 0o040000 && base.is_none_or(|b| b.mode == 0o040000) {
            let merged = self.directory_context(
                base.map(|b| b.oid),
                o.oid,
                t.oid,
                path,
                depth + 1,
                attributes,
            )?;
            return Ok(merged.map(|oid| MergeEntry {
                name: o.name.clone(),
                mode: 0o040000,
                oid,
            }));
        }
        let regular = |entry: &MergeEntry| matches!(entry.mode, 0o100644 | 0o100755);
        if !regular(o) || !regular(t) || base.is_some_and(|b| !regular(b)) {
            let kind = if o.mode & 0o170000 != t.mode & 0o170000
                || base.is_some_and(|b| b.mode & 0o170000 != o.mode & 0o170000)
            {
                ConflictKind::TypeChange
            } else {
                ConflictKind::Opaque
            };
            return self.conflict(path, kind, base, ours, theirs);
        }
        let mode = if o.mode == t.mode || base.is_some_and(|b| b.mode == t.mode) {
            o.mode
        } else if base.is_some_and(|b| b.mode == o.mode) {
            t.mode
        } else {
            return self.conflict(path, ConflictKind::Mode, base, ours, theirs);
        };
        let oid = if o.oid == t.oid || base.is_some_and(|b| b.oid == t.oid) {
            o.oid
        } else if base.is_some_and(|b| b.oid == o.oid) {
            t.oid
        } else {
            match attributes.driver(self, path)? {
                attributes::Driver::Text => {}
                attributes::Driver::Binary => {
                    return self.conflict(path, ConflictKind::Binary, base, ours, theirs);
                }
                attributes::Driver::Unsupported(message) => {
                    return self.record_conflict(
                        path,
                        ConflictKind::AttributesRequireDriver,
                        base,
                        ours,
                        theirs,
                        message,
                    );
                }
            }
            if self.content_merges == self.limits.max_content_merges {
                return Err(PreparationError::Budget("content merges"));
            }
            self.content_merges += 1;
            let b = match base {
                Some(b) => self.blob(b.oid)?,
                None => Vec::new(),
            };
            let o_bytes = self.blob(o.oid)?;
            let t_bytes = self.blob(t.oid)?;
            self.source.checkpoint()?;
            if [&b, &o_bytes, &t_bytes]
                .iter()
                .any(|bytes| bytes.contains(&0))
            {
                return self.conflict(path, ConflictKind::Binary, base, ours, theirs);
            }
            let profile_limits = self.content_profile_limits();
            let file_text_bytes = b
                .len()
                .checked_add(o_bytes.len())
                .and_then(|total| total.checked_add(t_bytes.len()))
                .ok_or_else(|| PreparationError::Content {
                    path: path.to_vec(),
                    error: ContentMergeError::ArithmeticOverflow,
                })?;
            if file_text_bytes > profile_limits.max_text_bytes {
                return Err(PreparationError::Content {
                    path: path.to_vec(),
                    error: ContentMergeError::InputBytesExceeded {
                        limit: profile_limits.max_text_bytes,
                        actual: file_text_bytes,
                    },
                });
            }
            let next_total_text_bytes = self
                .total_text_bytes
                .checked_add(file_text_bytes)
                .ok_or_else(|| PreparationError::TotalTextBytesExceeded {
                    path: path.to_vec(),
                    limit: self.limits.max_total_text_bytes,
                    observed: usize::MAX,
                })?;
            if next_total_text_bytes > self.limits.max_total_text_bytes {
                return Err(PreparationError::TotalTextBytesExceeded {
                    path: path.to_vec(),
                    limit: self.limits.max_total_text_bytes,
                    observed: next_total_text_bytes,
                });
            }
            self.total_text_bytes = next_total_text_bytes;

            let remaining_total_work = self
                .limits
                .max_total_content_work
                .saturating_sub(self.total_content_work);
            if remaining_total_work == 0 {
                return Err(PreparationError::TotalWorkExceeded {
                    path: path.to_vec(),
                    limit: self.limits.max_total_content_work,
                    observed: self.total_content_work,
                });
            }

            let base_lines = memory_budget::line_count(&b);
            let ours_lines = memory_budget::line_count(&o_bytes);
            let theirs_lines = memory_budget::line_count(&t_bytes);
            let max_pair_lines = base_lines.saturating_add(ours_lines.max(theirs_lines));
            if max_pair_lines > profile_limits.max_units {
                return Err(PreparationError::Content {
                    path: path.to_vec(),
                    error: ContentMergeError::Diff(DiffError::UnitsExceeded {
                        limit: profile_limits.max_units,
                        actual: max_pair_lines,
                    }),
                });
            }

            let work_clamped_by_total = remaining_total_work < profile_limits.max_work;
            let assembly_clamped_by_total = remaining_total_work < profile_limits.max_work_steps;
            let mut options = ContentMergeOptions::default();
            options.profile.diff_options.profile = profile_limits.diff_profile;
            options.limits.max_input_bytes = profile_limits.max_text_bytes;
            options.limits.max_output_bytes = profile_limits.max_text_bytes;
            options.limits.max_hunks = profile_limits.max_hunks;
            options.limits.max_conflicts = self.limits.max_conflicts;
            options.limits.max_work_steps = profile_limits.max_work_steps.min(remaining_total_work);
            options.profile.diff_options.limits.max_input_bytes = profile_limits.max_text_bytes;
            options.profile.diff_options.limits.max_units = profile_limits.max_units;
            options.profile.diff_options.limits.max_work =
                profile_limits.max_work.min(remaining_total_work);
            options.profile.diff_options.limits.max_trace_cells = profile_limits.max_trace_cells;

            let requested_memory = memory_budget::estimate_content_merge_bytes(
                b.len(),
                o_bytes.len(),
                t_bytes.len(),
                base_lines,
                ours_lines,
                theirs_lines,
                profile_limits.max_trace_cells,
                profile_limits.compact_trace,
            );
            let active_budget = memory_budget::ActiveBudget::current();
            let mut checkpoint = || self.source.checkpoint();
            let _reservation =
                active_budget
                    .as_budget()
                    .acquire(requested_memory, path, &mut checkpoint)?;

            let cancellation = Cancellation::new(self.source);
            let merged = merge_content_with_cancellation_and_work(
                &b,
                &o_bytes,
                &t_bytes,
                options,
                &cancellation,
            );
            drop(_reservation);
            cancellation.into_result()?;
            self.source.checkpoint()?;
            let (merged, file_work) = merged.map_err(|error| match error {
                ContentMergeError::Diff(DiffError::WorkExceeded { .. })
                    if work_clamped_by_total =>
                {
                    PreparationError::TotalWorkExceeded {
                        path: path.to_vec(),
                        limit: self.limits.max_total_content_work,
                        observed: self
                            .total_content_work
                            .saturating_add(remaining_total_work)
                            .saturating_add(1),
                    }
                }
                ContentMergeError::WorkLimitExceeded { .. } if assembly_clamped_by_total => {
                    PreparationError::TotalWorkExceeded {
                        path: path.to_vec(),
                        limit: self.limits.max_total_content_work,
                        observed: self
                            .total_content_work
                            .saturating_add(remaining_total_work)
                            .saturating_add(1),
                    }
                }
                error => PreparationError::Content {
                    path: path.to_vec(),
                    error,
                },
            })?;
            let next_total_work = self.total_content_work.saturating_add(file_work);
            if next_total_work > self.limits.max_total_content_work {
                return Err(PreparationError::TotalWorkExceeded {
                    path: path.to_vec(),
                    limit: self.limits.max_total_content_work,
                    observed: next_total_work,
                });
            }
            self.total_content_work = next_total_work;
            match merged.outcome {
                ContentMergeOutcome::Clean { bytes } => {
                    if bytes == o_bytes {
                        o.oid
                    } else if bytes == t_bytes {
                        t.oid
                    } else if bytes == b && base.is_some() {
                        base.ok_or(PreparationError::InvalidTree)?.oid
                    } else {
                        self.emit(GitObjectKind::Blob, bytes)?
                    }
                }
                ContentMergeOutcome::Conflicted { .. } => {
                    return self.conflict(path, ConflictKind::Content, base, ours, theirs);
                }
            }
        };
        Ok(Some(MergeEntry {
            name: o.name.clone(),
            mode,
            oid,
        }))
    }
}

#[cfg(test)]
mod tests {
    mod ancestry;
    mod content_refusals;
    mod recursive_base;
    mod shared_trees;
    mod squash;

    use super::*;
    use std::cell::Cell;
    use std::fmt::Write as _;

    struct Source {
        format: GitHashAlgorithm,
        commits: BTreeMap<GitOid, CommitInput>,
        trees: BTreeMap<GitOid, Vec<MergeEntry>>,
        blobs: BTreeMap<GitOid, Vec<u8>>,
        live: Cell<bool>,
    }
    impl Source {
        fn new(format: GitHashAlgorithm) -> Self {
            Self {
                format,
                commits: BTreeMap::new(),
                trees: BTreeMap::new(),
                blobs: BTreeMap::new(),
                live: Cell::new(true),
            }
        }
        fn file(&mut self, name: &[u8], bytes: &[u8], mode: u32) -> MergeEntry {
            let oid = git_object_id(self.format, GitObjectKind::Blob, bytes);
            self.blobs.insert(oid, bytes.to_vec());
            MergeEntry {
                name: name.to_vec(),
                mode,
                oid,
            }
        }
        fn store_tree(&mut self, mut entries: Vec<MergeEntry>) -> GitOid {
            entries.sort_by_cached_key(|entry| {
                let mut key = entry.name.clone();
                key.push(if entry.mode == 0o040000 { b'/' } else { 0 });
                key
            });
            let mut body = Vec::new();
            for entry in &entries {
                body.extend(format!("{:o} ", entry.mode).as_bytes());
                body.extend(&entry.name);
                body.push(0);
                body.extend(entry.oid.as_bytes());
            }
            let id = git_object_id(self.format, GitObjectKind::Tree, &body);
            self.trees.insert(id, entries);
            id
        }
        fn store_commit(&mut self, tree: GitOid, parents: &[GitOid], label: &str) -> GitOid {
            let mut body = format!("tree {tree}\n");
            for parent in parents {
                let _ = writeln!(body, "parent {parent}");
            }
            let _ = write!(
                body,
                "author T <t@x> 1 +0000\ncommitter T <t@x> 1 +0000\n\n{label}"
            );
            let id = git_object_id(self.format, GitObjectKind::Commit, body.as_bytes());
            self.commits.insert(
                id,
                CommitInput {
                    tree,
                    parents: parents.to_vec(),
                },
            );
            id
        }
    }
    impl MergeObjectSource for Source {
        fn checkpoint(&self) -> Result<(), MergeSourceError> {
            if self.live.get() {
                Ok(())
            } else {
                Err(MergeSourceError::Cancelled)
            }
        }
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
    }

    #[test]
    fn indexed_merge_base_dispatch_preserves_fallback_limits_and_first_refusal() {
        use fgit_diff::{AncestryQueryScratch, CommitAncestryIndex};

        #[derive(Clone, Copy)]
        enum Mode {
            Fallback,
            Reuse,
            RefuseThenCancel,
            AnswerThenCancel,
        }
        struct Indexed<'a> {
            source: &'a Source,
            index: &'a CommitAncestryIndex<GitOid>,
            mode: Cell<Mode>,
            reads: Cell<usize>,
            queries: Cell<usize>,
        }
        impl MergeObjectSource for Indexed<'_> {
            fn checkpoint(&self) -> Result<(), MergeSourceError> {
                self.source.checkpoint()
            }
            fn commit(&self, id: GitOid) -> Result<CommitInput, MergeSourceError> {
                self.reads.set(self.reads.get() + 1);
                self.source.commit(id)
            }
            fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
                self.source.tree(id)
            }
            fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
                self.source.blob(id)
            }
            fn indexed_merge_bases(
                &self,
                left: GitOid,
                right: GitOid,
                limits: MergeBaseLimits,
            ) -> Option<MergeBaseQueryResult<GitOid, MergeSourceError>> {
                self.queries.set(self.queries.get() + 1);
                match self.mode.get() {
                    Mode::Fallback => None,
                    Mode::RefuseThenCancel => {
                        self.source.live.set(false);
                        Some(Err(MergeBaseError::Source(
                            MergeSourceError::BudgetExceeded,
                        )))
                    }
                    Mode::Reuse | Mode::AnswerThenCancel => {
                        let result = self.index.merge_bases_all_with_visits(
                            &left,
                            &right,
                            &mut AncestryQueryScratch::default(),
                            limits,
                            || self.checkpoint(),
                            |id| {
                                self.checkpoint()?;
                                if self.source.commits.contains_key(id) {
                                    Ok(())
                                } else {
                                    Err(MergeSourceError::Unavailable(*id))
                                }
                            },
                        );
                        if matches!(self.mode.get(), Mode::AnswerThenCancel) {
                            self.source.live.set(false);
                        }
                        Some(result)
                    }
                }
            }
        }

        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut source = Source::new(format);
            let tree = source.store_tree(Vec::new());
            let base = source.store_commit(tree, &[], "base");
            let left = source.store_commit(tree, &[base], "left");
            let right = source.store_commit(tree, &[base], "right");
            let limits = MergeBaseLimits {
                max_commits: 8,
                max_edges: 8,
            };
            let expected = source_merge_bases(&source, format, left, right, limits).unwrap();
            let index = CommitAncestryIndex::build(
                &Graph {
                    source: &source,
                    format,
                },
                [left, right],
                limits,
            )
            .unwrap();
            let indexed = Indexed {
                source: &source,
                index: &index,
                mode: Cell::new(Mode::Fallback),
                reads: Cell::new(0),
                queries: Cell::new(0),
            };
            assert_eq!(
                source_merge_bases(&indexed, format, left, right, limits).unwrap(),
                expected
            );
            assert_eq!(indexed.reads.replace(0), 3);
            indexed.mode.set(Mode::Reuse);
            assert_eq!(
                source_merge_bases(&indexed, format, left, right, limits).unwrap(),
                expected
            );
            assert_eq!(
                indexed.reads.get(),
                0,
                "index query avoids loading parent rows"
            );
            assert_eq!(
                source_merge_bases(
                    &indexed,
                    format,
                    left,
                    right,
                    MergeBaseLimits {
                        max_commits: 1,
                        ..limits
                    }
                ),
                Err(MergeBaseError::CommitLimitExceeded { limit: 1 })
            );
            let queried = indexed.queries.get();
            let zero = GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap();
            assert_eq!(
                source_merge_bases(&indexed, format, zero, right, limits),
                Err(MergeBaseError::Source(MergeSourceError::InvalidObject(
                    zero
                )))
            );
            assert_eq!(indexed.queries.get(), queried);
            indexed.mode.set(Mode::RefuseThenCancel);
            assert_eq!(
                source_merge_bases(&indexed, format, left, right, limits),
                Err(MergeBaseError::Source(MergeSourceError::BudgetExceeded))
            );
            source.live.set(true);
            indexed.mode.set(Mode::AnswerThenCancel);
            assert_eq!(
                source_merge_bases(&indexed, format, left, right, limits),
                Err(MergeBaseError::Source(MergeSourceError::Cancelled))
            );
        }
    }

    fn metadata() -> MergeMetadata {
        MergeMetadata {
            author: "T <t@x>".into(),
            committer: "T <t@x>".into(),
            timestamp: 1,
            message: b"merge\n".to_vec(),
        }
    }
    fn branch_pair(
        source: &mut Source,
        b: Vec<MergeEntry>,
        o: Vec<MergeEntry>,
        t: Vec<MergeEntry>,
    ) -> (GitOid, GitOid) {
        let bt = source.store_tree(b);
        let base = source.store_commit(bt, &[], "base");
        let ot = source.store_tree(o);
        let ours = source.store_commit(ot, &[base], "ours");
        let tt = source.store_tree(t);
        let theirs = source.store_commit(tt, &[base], "theirs");
        (ours, theirs)
    }

    #[test]
    fn recursive_text_mode_and_unchanged_subtrees_are_deterministic_in_both_formats() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let mut s = Source::new(format);
            let base_file = s.file(b"text", b"one\ntwo\nthree\nfour\nfive\n", 0o100644);
            let our_file = s.file(b"text", b"ONE\ntwo\nthree\nfour\nfive\n", 0o100755);
            let their_file = s.file(b"text", b"one\ntwo\nthree\nfour\nFIVE\n", 0o100644);
            let bt = s.store_tree(vec![base_file]);
            let ot = s.store_tree(vec![our_file]);
            let tt = s.store_tree(vec![their_file]);
            let dir = |oid| MergeEntry {
                name: b"dir".to_vec(),
                mode: 0o040000,
                oid,
            };
            let keep = s.file(b"keep", b"do not copy me\n", 0o100644);
            let (ours, theirs) = branch_pair(
                &mut s,
                vec![dir(bt), keep.clone()],
                vec![dir(ot), keep.clone()],
                vec![dir(tt), keep.clone()],
            );
            let result = prepare_merge(
                &s,
                format,
                ours,
                theirs,
                &metadata(),
                PreparationLimits::default(),
            )
            .unwrap();
            assert_eq!(
                result,
                prepare_merge(
                    &s,
                    format,
                    ours,
                    theirs,
                    &metadata(),
                    PreparationLimits::default()
                )
                .unwrap()
            );
            let MergePreparation::Clean(plan) = result else {
                panic!("separate lines must merge");
            };
            assert!(plan.objects.iter().any(
                |o| o.kind == GitObjectKind::Blob && o.body == b"ONE\ntwo\nthree\nfour\nFIVE\n"
            ));
            assert!(!plan.objects.iter().any(|o| o.id == keep.oid));
            let commit = plan.objects.iter().find(|o| o.id == plan.commit).unwrap();
            assert!(String::from_utf8_lossy(&commit.body).starts_with(&format!(
                "tree {}\nparent {ours}\nparent {theirs}\n",
                plan.tree
            )));
            assert!(
                plan.objects
                    .iter()
                    .any(|o| o.kind == GitObjectKind::Tree && o.body.starts_with(b"100755 text\0"))
            );
            for object in &plan.objects {
                assert_eq!(object.id, git_object_id(format, object.kind, &object.body));
            }
        }
    }

    #[test]
    fn conflicts_never_return_partial_candidate_objects() {
        for (base, ours, theirs, kind) in [
            (
                b"base\n".as_slice(),
                b"ours\n".as_slice(),
                b"theirs\n".as_slice(),
                ConflictKind::Content,
            ),
            (
                b"\0base".as_slice(),
                b"\0ours".as_slice(),
                b"\0theirs".as_slice(),
                ConflictKind::Binary,
            ),
        ] {
            let mut s = Source::new(GitHashAlgorithm::Sha1);
            let b = s.file(b"file", base, 0o100644);
            let o = s.file(b"file", ours, 0o100644);
            let t = s.file(b"file", theirs, 0o100644);
            let (ours, theirs) = branch_pair(&mut s, vec![b], vec![o], vec![t]);
            let result = prepare_merge(
                &s,
                s.format,
                ours,
                theirs,
                &metadata(),
                PreparationLimits::default(),
            )
            .unwrap();
            assert!(
                matches!(result, MergePreparation::Conflicted { conflicts, .. } if conflicts.len() == 1 && conflicts[0].kind == kind)
            );
        }
    }

    #[test]
    fn deletion_and_opaque_changes_do_not_get_silently_resolved() {
        let mut s = Source::new(GitHashAlgorithm::Sha256);
        let b = s.file(b"file", b"base", 0o120000);
        let t = s.file(b"file", b"new target", 0o120000);
        let (ours, theirs) = branch_pair(&mut s, vec![b], vec![], vec![t]);
        let result = prepare_merge(
            &s,
            s.format,
            ours,
            theirs,
            &metadata(),
            PreparationLimits::default(),
        )
        .unwrap();
        assert!(
            matches!(result, MergePreparation::Conflicted { conflicts, .. } if conflicts[0].kind == ConflictKind::ModifyDelete)
        );
    }

    #[test]
    fn attributes_require_an_explicit_driver_instead_of_default_text_resolution() {
        let mut s = Source::new(GitHashAlgorithm::Sha1);
        let attr = s.file(b".gitattributes", b"* merge=custom\n", 0o100644);
        let b = s.file(b"file", b"a\nb\nc\n", 0o100644);
        let o = s.file(b"file", b"A\nb\nc\n", 0o100644);
        let t = s.file(b"file", b"a\nb\nC\n", 0o100644);
        let (ours, theirs) = branch_pair(
            &mut s,
            vec![attr.clone(), b],
            vec![attr.clone(), o],
            vec![attr, t],
        );
        let result = prepare_merge(
            &s,
            s.format,
            ours,
            theirs,
            &metadata(),
            PreparationLimits::default(),
        )
        .unwrap();
        assert!(
            matches!(result, MergePreparation::Conflicted { conflicts, .. } if conflicts[0].kind == ConflictKind::AttributesRequireDriver)
        );
    }

    #[test]
    fn criss_cross_and_no_common_base_are_refused_without_picking_an_arbitrary_base() {
        let mut s = Source::new(GitHashAlgorithm::Sha1);
        let tree = s.store_tree(vec![]);
        let root = s.store_commit(tree, &[], "root");
        let a = s.store_commit(tree, &[root], "a");
        let b = s.store_commit(tree, &[root], "b");
        let left = s.store_commit(tree, &[a, b], "left");
        let right = s.store_commit(tree, &[b, a], "right");
        assert!(matches!(
            prepare_merge(
                &s,
                s.format,
                left,
                right,
                &metadata(),
                PreparationLimits::default()
            ),
            Err(PreparationError::MultipleMergeBases(_))
        ));
        let other = s.store_commit(tree, &[], "unrelated");
        assert!(matches!(
            prepare_merge(
                &s,
                s.format,
                left,
                other,
                &metadata(),
                PreparationLimits::default()
            ),
            Err(PreparationError::NoCommonAncestor)
        ));
        assert_eq!(
            prepare_merge(
                &s,
                s.format,
                left,
                a,
                &metadata(),
                PreparationLimits::default()
            )
            .unwrap(),
            MergePreparation::AlreadyUpToDate { target: left }
        );
    }

    #[test]
    fn cancellation_limits_and_metadata_injection_refuse() {
        let mut s = Source::new(GitHashAlgorithm::Sha1);
        let tree = s.store_tree(vec![]);
        let base = s.store_commit(tree, &[], "base");
        let tip = s.store_commit(tree, &[base], "tip");
        let mut bad = metadata();
        bad.author = "T <t@x>\nparent forged".into();
        assert!(matches!(
            prepare_merge(&s, s.format, base, tip, &bad, PreparationLimits::default()),
            Err(PreparationError::InvalidMetadata)
        ));
        let limits = PreparationLimits {
            max_commits: 1,
            ..PreparationLimits::default()
        };
        assert!(matches!(
            prepare_merge(&s, s.format, base, tip, &metadata(), limits),
            Err(PreparationError::Graph(
                MergeBaseError::CommitLimitExceeded { .. }
            ))
        ));
        s.live.set(false);
        assert!(matches!(
            prepare_merge(
                &s,
                s.format,
                base,
                tip,
                &metadata(),
                PreparationLimits::default()
            ),
            Err(PreparationError::Source(MergeSourceError::Cancelled))
        ));
    }

    #[test]
    fn one_sided_deletion_and_disjoint_addition_merge_without_resurrecting_the_file() {
        let mut s = Source::new(GitHashAlgorithm::Sha1);
        let deleted = s.file(b"deleted", b"gone", 0o100644);
        let added = s.file(b"added", b"new", 0o100644);
        let expected_tree = s.store_tree(vec![added.clone()]);
        let (ours, theirs) =
            branch_pair(&mut s, vec![deleted.clone()], vec![], vec![added, deleted]);
        let result = prepare_merge(
            &s,
            s.format,
            ours,
            theirs,
            &metadata(),
            PreparationLimits::default(),
        )
        .unwrap();
        assert!(matches!(result, MergePreparation::Clean(plan) if plan.tree == expected_tree));
    }

    #[test]
    fn fast_forward_capable_input_still_produces_an_explicit_two_parent_candidate() {
        let mut s = Source::new(GitHashAlgorithm::Sha256);
        let old_tree = s.store_tree(vec![]);
        let target = s.store_commit(old_tree, &[], "target");
        let added = s.file(b"added", b"new", 0o100644);
        let new_tree = s.store_tree(vec![added]);
        let incoming = s.store_commit(new_tree, &[target], "incoming");
        let result = prepare_merge(
            &s,
            s.format,
            target,
            incoming,
            &metadata(),
            PreparationLimits::default(),
        )
        .unwrap();
        let MergePreparation::Clean(plan) = result else {
            panic!("candidate required");
        };
        assert_eq!(plan.tree, new_tree);
        assert_eq!(plan.objects.len(), 1);
        assert_eq!(plan.objects[0].kind, GitObjectKind::Commit);
        assert!(
            String::from_utf8_lossy(&plan.objects[0].body).starts_with(&format!(
                "tree {new_tree}\nparent {target}\nparent {incoming}\n"
            ))
        );
    }
}
