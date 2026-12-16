//! Authority-bound `OneNode` readers for scalable forge source browsing
//! (`frankengit-sbmj`): bounded first-parent commit-diff with line limits,
//! paginated whole-tree listing, paginated last-change-per-path, and O(page)
//! first-parent commit-range pagination.
//!
//! Every entry point selects one authenticated `RepositoryAuthorityHead` and
//! visible ref first; no arbitrary OID or hidden-ref commit is ever disclosed.

use super::source_history::NodeHistoryRefusal;
use super::source_review::NodeReviewRefusal;
use super::{
    AncestryMetadataAccess, Cell, MergeObjectSource, MergeSourceError, ObjectType, ParseLimits,
    RefVisibility, SelectedSource, VerifiedFabricPackSource,
};
use crate::ancestry_metadata::index::{AdmissionIndexedOutcome, IndexedAncestryLimits};
use crate::{
    AdmissionMaterializationRefusal, AuthoritySelectedClosure, NodeRequestContext, OneNode,
};
use fgit_crypto::{hmac_sha256, verify_mac};
use fgit_diff::MergeBaseLimits;
use fgit_forge::history::HistoryError;
use fgit_forge::history::commit_range::{
    CommitRangeOptions, CommitRangeReport, first_parent_commit_range,
};
use fgit_forge::history::last_changes::{
    LastChangesOptions, LastChangesReport, last_changes_window,
};
use fgit_forge::preparation::MergeEntry;
use fgit_forge::review::{
    CommitDiffComparison, CommitDiffOptions, CommitDiffReport, MAX_COMMIT_DIFF_CHANGES_CEILING,
    MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING, ReviewError, compare_commit_first_parent,
};
use fgit_forge::source_browse::{
    WholeTreeError, WholeTreeOptions, WholeTreeReport, WholeTreeSource, whole_tree_page,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::sync::OnceLock;

const MAX_REACHABILITY_COMMITS: usize = 100_000;
const MAX_REACHABILITY_EDGES: usize = 400_000;
const CURSOR_DOMAIN: &[u8] = b"frankengit.source.browse.cursor.v1";

/// Maximum paths admitted in one `POST /api/v1/source/blobs` batch request.
pub const MAX_BATCH_BLOBS: usize = 256;
/// Default aggregate raw blob byte budget per `POST /api/v1/source/blobs` batch.
pub const DEFAULT_BATCH_BLOBS_MAX_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// Ceiling for aggregate raw blob bytes per `POST /api/v1/source/blobs` batch
/// (8 MiB raw encodes to ~10.7 MiB base64 JSON, safely below the 16 MiB reply cap).
pub const MAX_BATCH_BLOBS_TOTAL_BYTES_CEILING: usize = 8 * 1024 * 1024;
/// Default per-blob size ceiling for `POST /api/v1/source/blobs` (matches viewer `RAW_MAX`).
pub const DEFAULT_BATCH_BLOB_MAX_BYTES: usize = 10 * 1024 * 1024;
/// Hard per-blob size ceiling for `POST /api/v1/source/blobs`
/// (11 MiB raw encodes to ~14.7 MiB base64 JSON, safely below the 16 MiB reply cap).
pub const MAX_BATCH_BLOB_BYTES_CEILING: usize = 11 * 1024 * 1024;
const MAX_BATCH_PATH_BYTES: usize = 4_096;
const MAX_BATCH_CACHED_TREES: usize = 2_048;

/// Maximum commits admitted in one `POST /api/v1/source/commit-diffs` batch request.
pub const MAX_BATCH_COMMIT_DIFFS: usize = 256;
/// Default estimated JSON output byte budget per `POST /api/v1/source/commit-diffs` batch.
pub const DEFAULT_BATCH_COMMIT_DIFF_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Ceiling for estimated JSON output bytes per `POST /api/v1/source/commit-diffs` batch.
pub const MAX_BATCH_COMMIT_DIFF_OUTPUT_BYTES_CEILING: usize = 8 * 1024 * 1024;
/// Default total unified diff lines per `POST /api/v1/source/commit-diffs` batch.
pub const DEFAULT_BATCH_COMMIT_DIFF_LINES: usize = 60_000;
/// Ceiling for total unified diff lines per `POST /api/v1/source/commit-diffs` batch.
pub const MAX_BATCH_COMMIT_DIFF_LINES_CEILING: usize = 120_000;
const MAX_BATCH_COMMIT_DIFF_READ_BYTES: usize = 48 * 1024 * 1024;
const MAX_BATCH_DIFF_CACHED_TREES: usize = 4_096;

/// Typed refusal for `OneNode::read_whole_tree_in`.
#[derive(Debug)]
pub enum NodeBrowseApiRefusal {
    Cell(CellRefusal),
    Authority(Box<AdmissionMaterializationRefusal>),
    WholeTree(Box<WholeTreeError>),
    SnapshotMoved,
    CommitMoved,
    UnpinnedContinuation,
    /// Missing/hidden ref and unreachable commits return the same refusal.
    Unavailable,
}

impl std::fmt::Display for NodeBrowseApiRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "source browse api unavailable: {self:?}")
    }
}

impl std::error::Error for NodeBrowseApiRefusal {}

impl NodeBrowseApiRefusal {
    #[must_use]
    pub const fn is_snapshot_moved(&self) -> bool {
        matches!(self, Self::SnapshotMoved)
    }

    #[must_use]
    pub const fn is_commit_moved(&self) -> bool {
        matches!(self, Self::CommitMoved)
    }

    #[must_use]
    pub const fn is_unpinned_continuation(&self) -> bool {
        matches!(self, Self::UnpinnedContinuation)
    }

    #[must_use]
    pub const fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable)
    }

    #[must_use]
    pub fn whole_tree_error(&self) -> Option<&WholeTreeError> {
        match self {
            Self::WholeTree(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl WholeTreeSource for SelectedSource<'_> {
    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        <Self as MergeObjectSource>::tree(self, id)
    }

    fn blob_size(&self, id: GitOid) -> Result<u64, MergeSourceError> {
        self.check_selected(id)?;
        let (kind, length) = self
            .inner
            .read_object_header_within(&id, usize::MAX)
            .map_err(|_| MergeSourceError::Unavailable(id))?;
        <Self as MergeObjectSource>::checkpoint(self)?;
        if kind != ObjectType::Blob {
            return Err(MergeSourceError::InvalidObject(id));
        }
        Ok(length as u64)
    }

    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        <Self as MergeObjectSource>::checkpoint(self)
    }
}

fn process_cursor_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0_u8; 32];
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut urandom) = std::fs::File::open("/dev/urandom")
                && urandom.read_exact(&mut key).is_ok()
            {
                return key;
            }
        }
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        for chunk in key.as_chunks_mut::<8>().0 {
            let state = RandomState::new();
            let mut hasher = state.build_hasher();
            hasher.write_u32(std::process::id());
            chunk.copy_from_slice(&hasher.finish().to_le_bytes());
        }
        key
    })
}

fn cursor_mac(
    kind: &str,
    repository_id: RepositoryId,
    head: RepositoryAuthorityHeadId,
    reference: &RefName,
    ref_tip: GitOid,
    target_commit: GitOid,
    stop_commit: Option<GitOid>,
) -> [u8; 32] {
    let mut payload = Vec::with_capacity(256);
    let mut push = |bytes: &[u8]| {
        payload.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        payload.extend_from_slice(bytes);
    };
    push(CURSOR_DOMAIN);
    push(kind.as_bytes());
    push(repository_id.to_string().as_bytes());
    push(head.to_string().as_bytes());
    push(reference.as_bytes());
    push(ref_tip.to_string().as_bytes());
    push(target_commit.to_string().as_bytes());
    match stop_commit {
        Some(stop) => push(stop.to_string().as_bytes()),
        None => push(&[]),
    }
    hmac_sha256(process_cursor_key(), &payload)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn hex_decode_32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let bytes = text.as_bytes();
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0_u8; 32];
    for i in 0..32 {
        let hi = digit(bytes[i * 2])?;
        let lo = digit(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn mint_cursor(
    kind: &str,
    repository_id: RepositoryId,
    head: RepositoryAuthorityHeadId,
    reference: &RefName,
    ref_tip: GitOid,
    target_commit: GitOid,
    stop_commit: Option<GitOid>,
) -> String {
    let tag = cursor_mac(
        kind,
        repository_id,
        head,
        reference,
        ref_tip,
        target_commit,
        stop_commit,
    );
    format!("v1:{target_commit}:{}", hex_encode(&tag))
}

fn verify_cursor(
    token: &str,
    kind: &str,
    format: GitHashAlgorithm,
    repository_id: RepositoryId,
    head: RepositoryAuthorityHeadId,
    reference: &RefName,
    ref_tip: GitOid,
    stop_commit: Option<GitOid>,
) -> Option<GitOid> {
    let rest = token.strip_prefix("v1:")?;
    let (commit_hex, mac_hex) = rest.split_once(':')?;
    if !commit_hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let target = GitOid::from_hex(format, commit_hex).ok()?;
    if target.is_zero() {
        return None;
    }
    let candidate = hex_decode_32(mac_hex)?;
    let expected = cursor_mac(
        kind,
        repository_id,
        head,
        reference,
        ref_tip,
        target,
        stop_commit,
    );
    verify_mac(&expected, &candidate).then_some(target)
}

enum ReachabilityFailure {
    Unavailable,
    Budget,
    Cancelled,
    Source(MergeSourceError),
}

fn verify_commit_reachable(
    selected: &AuthoritySelectedClosure,
    ancestry: &AncestryMetadataAccess<'_>,
    source: &SelectedSource<'_>,
    ref_tip: GitOid,
    target: GitOid,
    request: &NodeRequestContext,
) -> Result<(), ReachabilityFailure> {
    if !request.is_live() {
        return Err(ReachabilityFailure::Cancelled);
    }
    if target == ref_tip {
        return Ok(());
    }
    if !selected.closure().objects().contains(&target) {
        return Err(ReachabilityFailure::Unavailable);
    }
    let bounds = IndexedAncestryLimits {
        limits: MergeBaseLimits {
            max_commits: MAX_REACHABILITY_COMMITS,
            max_edges: MAX_REACHABILITY_EDGES,
        },
        parser: &source.limits,
        object_limit: source.inner.maximum_object_bytes,
    };
    match ancestry.indexed_is_ancestor_for_admission(
        selected,
        target,
        ref_tip,
        &bounds,
        |_| false,
        || {
            if request.is_live() { Ok(()) } else { Err(()) }
        },
    ) {
        AdmissionIndexedOutcome::Answer(true) => return Ok(()),
        AdmissionIndexedOutcome::Answer(false) | AdmissionIndexedOutcome::OutsideSelection => {
            return Err(ReachabilityFailure::Unavailable);
        }
        AdmissionIndexedOutcome::BudgetExceeded => return Err(ReachabilityFailure::Budget),
        AdmissionIndexedOutcome::Stopped(()) => return Err(ReachabilityFailure::Cancelled),
        AdmissionIndexedOutcome::Fallback => {}
    }

    // Bounded verified BFS fallback (leverages AncestryMetadataAccess RAM cache).
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    let mut edges = 0_usize;
    visited.insert(ref_tip);
    queue.push_back(ref_tip);
    while let Some(current) = queue.pop_front() {
        if !request.is_live() {
            return Err(ReachabilityFailure::Cancelled);
        }
        let commit = source
            .commit(current)
            .map_err(ReachabilityFailure::Source)?;
        for parent in commit.parents {
            edges += 1;
            if edges > MAX_REACHABILITY_EDGES {
                return Err(ReachabilityFailure::Budget);
            }
            if parent == target {
                return Ok(());
            }
            if visited.insert(parent) {
                if visited.len() > MAX_REACHABILITY_COMMITS {
                    return Err(ReachabilityFailure::Budget);
                }
                queue.push_back(parent);
            }
        }
    }
    Err(ReachabilityFailure::Unavailable)
}

fn make_selected_source<'a>(
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    selected: &'a AuthoritySelectedClosure,
    ancestry: AncestryMetadataAccess<'a>,
    exhaustion: &'a Cell<Option<fgit_runtime::Exhaustion>>,
    maximum_object_bytes: usize,
) -> SelectedSource<'a> {
    SelectedSource {
        inner: VerifiedFabricPackSource {
            fabric: &node.fabric,
            object_format: node.object_format,
            maximum_object_bytes,
            database_context: request.authority(),
            database_exhaustion: exhaustion,
            session_is_live: None,
        },
        selected,
        ancestry: Some(ancestry),
        limits: ParseLimits {
            max_object_bytes: maximum_object_bytes,
            tree_reference_bytes: node.object_format.digest_len(),
            ..ParseLimits::default()
        },
        read_bytes: Cell::new(0),
        budget_failed: Cell::new(false),
    }
}

/// Authority-bound visible-ref anchor shared across scalable source-browsing
/// operations (`commit-diff`, `commit-diffs`, `whole-tree`, `blobs`, `last-changes`, `commit-range`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceBrowseAnchor {
    pub reference: RefName,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub expected_ref_tip: Option<GitOid>,
}

/// Request options for `OneNode::read_source_blobs_in`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceBlobsOptions {
    pub paths: Vec<Vec<u8>>,
    pub max_total_bytes: usize,
    pub max_blob_bytes: usize,
}

impl SourceBlobsOptions {
    pub fn validate(&self) -> Result<(), WholeTreeError> {
        if self.paths.is_empty()
            || self.paths.len() > MAX_BATCH_BLOBS
            || self.max_total_bytes == 0
            || self.max_total_bytes > MAX_BATCH_BLOBS_TOTAL_BYTES_CEILING
            || self.max_blob_bytes == 0
            || self.max_blob_bytes > MAX_BATCH_BLOB_BYTES_CEILING
        {
            return Err(WholeTreeError::InvalidOptions);
        }
        for path in &self.paths {
            if !is_valid_repository_path(path) {
                return Err(WholeTreeError::InvalidOptions);
            }
        }
        Ok(())
    }
}

fn is_valid_repository_path(path: &[u8]) -> bool {
    if path.is_empty()
        || path.len() > MAX_BATCH_PATH_BYTES
        || path.starts_with(b"/")
        || path.ends_with(b"/")
        || path.contains(&0)
    {
        return false;
    }
    for segment in path.split(|&b| b == b'/') {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return false;
        }
    }
    true
}

/// Outcome for one requested path in `POST /api/v1/source/blobs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchBlobOutcome {
    Ok {
        object_id: GitOid,
        mode: u32,
        size: u64,
        bytes: Vec<u8>,
    },
    NotFound,
    NotABlob {
        object_id: GitOid,
        mode: u32,
    },
    TooLarge {
        object_id: GitOid,
        mode: u32,
        size: u64,
    },
}

/// One resolved item in a `SourceBlobsReport`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchBlobEntry {
    pub path: Vec<u8>,
    pub outcome: BatchBlobOutcome,
}

/// Authority-bound multi-blob batch response (`POST /api/v1/source/blobs`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceBlobsReport {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub source_ref_tip: GitOid,
    pub commit: GitOid,
    pub blobs: Vec<BatchBlobEntry>,
    pub total_bytes: usize,
    pub next_index: Option<usize>,
}

/// Request options for `OneNode::read_commit_diffs_batch_in`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitDiffsBatchOptions {
    pub commits: Vec<GitOid>,
    pub per_commit: CommitDiffOptions,
    pub fallback_paths_only: bool,
    pub fallback_max_changes: usize,
    pub max_batch_output_bytes: usize,
    pub max_batch_diff_lines: usize,
}

impl CommitDiffsBatchOptions {
    pub fn validate(&self, format: GitHashAlgorithm) -> Result<(), ReviewError> {
        if self.commits.is_empty()
            || self.commits.len() > MAX_BATCH_COMMIT_DIFFS
            || self.fallback_max_changes == 0
            || self.fallback_max_changes > MAX_COMMIT_DIFF_CHANGES_CEILING
            || self.max_batch_output_bytes == 0
            || self.max_batch_output_bytes > MAX_BATCH_COMMIT_DIFF_OUTPUT_BYTES_CEILING
            || self.max_batch_diff_lines == 0
            || self.max_batch_diff_lines > MAX_BATCH_COMMIT_DIFF_LINES_CEILING
        {
            return Err(ReviewError::InvalidOptions);
        }
        self.per_commit.validate()?;
        for &commit in &self.commits {
            if commit.is_zero() || commit.algorithm() != format {
                return Err(ReviewError::InvalidObject(commit));
            }
        }
        Ok(())
    }
}

/// Outcome for one commit in `POST /api/v1/source/commit-diffs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BatchCommitDiffEntry {
    Full(CommitDiffComparison),
    ListedOnly(CommitDiffComparison),
    TooManyPaths {
        commit: GitOid,
        first_parent: Option<GitOid>,
    },
}

/// Authority-bound multi-commit diff response (`POST /api/v1/source/commit-diffs`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitDiffsBatchReport {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub reference: RefName,
    pub source_ref_tip: GitOid,
    pub commits: Vec<BatchCommitDiffEntry>,
    pub next_index: Option<usize>,
}

/// Bounded in-request tree cache sharing decoded directory trees across
/// consecutive first-parent commits and refusing blobs over `max_blob_bytes`
/// via O(1) object-header size lookup before decompressing or hashing payloads.
struct CachingTreeSource<'a, 'b> {
    inner: &'a SelectedSource<'b>,
    max_blob_bytes: usize,
    trees: RefCell<BTreeMap<GitOid, Vec<MergeEntry>>>,
}

impl<'a, 'b> CachingTreeSource<'a, 'b> {
    const fn new(inner: &'a SelectedSource<'b>, max_blob_bytes: usize) -> Self {
        Self {
            inner,
            max_blob_bytes,
            trees: RefCell::new(BTreeMap::new()),
        }
    }
}

impl MergeObjectSource for CachingTreeSource<'_, '_> {
    fn indexed_merge_bases(
        &self,
        left: GitOid,
        right: GitOid,
        limits: MergeBaseLimits,
    ) -> Option<fgit_diff::MergeBaseQueryResult<GitOid, MergeSourceError>> {
        self.inner.indexed_merge_bases(left, right, limits)
    }

    fn checkpoint(&self) -> Result<(), MergeSourceError> {
        MergeObjectSource::checkpoint(self.inner)
    }

    fn commit(&self, id: GitOid) -> Result<fgit_forge::preparation::CommitInput, MergeSourceError> {
        self.inner.commit(id)
    }

    fn commit_with_date(
        &self,
        id: GitOid,
    ) -> Result<(fgit_forge::preparation::CommitInput, Option<i64>), MergeSourceError> {
        self.inner.commit_with_date(id)
    }

    fn tree(&self, id: GitOid) -> Result<Vec<MergeEntry>, MergeSourceError> {
        MergeObjectSource::checkpoint(self.inner)?;
        if let Some(entries) = self.trees.borrow().get(&id) {
            return Ok(entries.clone());
        }
        let entries = MergeObjectSource::tree(self.inner, id)?;
        let mut cache = self.trees.borrow_mut();
        if cache.len() >= MAX_BATCH_DIFF_CACHED_TREES {
            cache.clear();
        }
        cache.insert(id, entries.clone());
        Ok(entries)
    }

    fn blob(&self, id: GitOid) -> Result<Vec<u8>, MergeSourceError> {
        // Check header length in O(1) before decompressing/hashing huge blobs
        // (such as a 48 MiB JSONL file) that exceed the diff's per-blob cap.
        let size = self.inner.blob_size(id)?;
        if size > self.max_blob_bytes as u64 {
            return Err(MergeSourceError::BudgetExceeded);
        }
        self.inner.blob(id)
    }
}

fn estimate_comparison_json_bytes(cmp: &CommitDiffComparison) -> usize {
    let mut total: usize = 320;
    for entry in &cmp.entries {
        total = total
            .saturating_add(256)
            .saturating_add(entry.path.len().saturating_mul(2));
        if let fgit_forge::review::ReviewContent::Text { hunks, .. } = &entry.content {
            for hunk in hunks {
                total = total
                    .saturating_add(160)
                    .saturating_add(hunk.before.len().saturating_mul(2))
                    .saturating_add(hunk.after.len().saturating_mul(2));
            }
        }
    }
    total
}

impl OneNode {
    /// Bounded first-parent diff of one commit reachable from a visible ref,
    /// enforcing per-file and total unified-diff line ceilings plus optional
    /// `paths_only` listing.
    pub async fn read_commit_diff_in(
        &self,
        request: &NodeRequestContext,
        anchor: &SourceBrowseAnchor,
        visibility: &RefVisibility,
        commit: Option<GitOid>,
        before_commit: Option<GitOid>,
        options: &CommitDiffOptions,
    ) -> Result<CommitDiffReport, NodeReviewRefusal> {
        let reference = &anchor.reference;
        let expected_head = anchor.expected_head;
        let expected_ref_tip = anchor.expected_ref_tip;
        options
            .validate()
            .map_err(|e| NodeReviewRefusal::Review(Box::new(e)))?;
        for id in [expected_ref_tip, commit, before_commit]
            .into_iter()
            .flatten()
        {
            if id.is_zero() || id.algorithm() != self.object_format {
                return Err(NodeReviewRefusal::Review(Box::new(
                    ReviewError::InvalidObject(id),
                )));
            }
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeReviewRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeReviewRefusal::Authority(Box::new(error)))?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeReviewRefusal::SnapshotMoved);
        }
        if visibility.hides(reference.as_bytes())
            || selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            return Err(NodeReviewRefusal::Unavailable);
        }
        let ref_tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeReviewRefusal::Unavailable)?;
        if expected_ref_tip.is_some_and(|expected| expected != ref_tip) {
            return Err(NodeReviewRefusal::VersionMoved);
        }
        let target = commit.unwrap_or(ref_tip);
        let exhaustion = Cell::new(None);
        let maximum_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
        let source = make_selected_source(
            self,
            request,
            selected.selected_closure(),
            ancestry,
            &exhaustion,
            maximum_object_bytes,
        );
        let check_reach = |wanted: GitOid| {
            let anc = AncestryMetadataAccess::for_node_at_head(self, head);
            verify_commit_reachable(
                selected.selected_closure(),
                &anc,
                &source,
                ref_tip,
                wanted,
                request,
            )
            .map_err(|err| match err {
                ReachabilityFailure::Unavailable => NodeReviewRefusal::Unavailable,
                ReachabilityFailure::Budget => {
                    NodeReviewRefusal::Review(Box::new(ReviewError::Budget("ancestry commits")))
                }
                ReachabilityFailure::Cancelled => NodeReviewRefusal::Review(Box::new(
                    ReviewError::Source(MergeSourceError::Cancelled),
                )),
                ReachabilityFailure::Source(src) => {
                    NodeReviewRefusal::Review(Box::new(ReviewError::Source(src)))
                }
            })
        };
        check_reach(target)?;
        if let Some(before) = before_commit {
            check_reach(before)?;
        }
        let caching = CachingTreeSource::new(&source, options.limits.review.max_blob_bytes);
        let comparison = compare_commit_first_parent(
            &caching,
            self.object_format,
            target,
            before_commit,
            options,
        )
        .map_err(|error| NodeReviewRefusal::Review(Box::new(error)))?;
        if !request.is_live() {
            return Err(NodeReviewRefusal::Review(Box::new(ReviewError::Source(
                MergeSourceError::Cancelled,
            ))));
        }
        Ok(CommitDiffReport {
            repository_id: self.repository_id(),
            source_head: head,
            reference: reference.clone(),
            source_ref_tip: ref_tip,
            comparison,
        })
    }

    /// Bounded, cursor-paginated recursive whole-tree listing for a visible ref's
    /// commit (or reachable ancestor commit).
    pub async fn read_whole_tree_in(
        &self,
        request: &NodeRequestContext,
        anchor: &SourceBrowseAnchor,
        visibility: &RefVisibility,
        commit: Option<GitOid>,
        options: &WholeTreeOptions,
    ) -> Result<WholeTreeReport, NodeBrowseApiRefusal> {
        let reference = &anchor.reference;
        let expected_head = anchor.expected_head;
        let expected_ref_tip = anchor.expected_ref_tip;
        options
            .validate()
            .map_err(|e| NodeBrowseApiRefusal::WholeTree(Box::new(e)))?;
        if options.after_path.is_some() && expected_head.is_none() {
            return Err(NodeBrowseApiRefusal::UnpinnedContinuation);
        }
        for id in [expected_ref_tip, commit].into_iter().flatten() {
            if id.is_zero() || id.algorithm() != self.object_format {
                return Err(NodeBrowseApiRefusal::WholeTree(Box::new(
                    WholeTreeError::InvalidObject(id),
                )));
            }
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeBrowseApiRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeBrowseApiRefusal::Authority(Box::new(error)))?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeBrowseApiRefusal::SnapshotMoved);
        }
        if visibility.hides(reference.as_bytes())
            || selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            return Err(NodeBrowseApiRefusal::Unavailable);
        }
        let ref_tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeBrowseApiRefusal::Unavailable)?;
        if expected_ref_tip.is_some_and(|expected| expected != ref_tip) {
            return Err(NodeBrowseApiRefusal::CommitMoved);
        }
        let target = commit.unwrap_or(ref_tip);
        let exhaustion = Cell::new(None);
        let maximum_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
        let source = make_selected_source(
            self,
            request,
            selected.selected_closure(),
            ancestry,
            &exhaustion,
            maximum_object_bytes,
        );
        let anc = AncestryMetadataAccess::for_node_at_head(self, head);
        verify_commit_reachable(
            selected.selected_closure(),
            &anc,
            &source,
            ref_tip,
            target,
            request,
        )
        .map_err(|err| match err {
            ReachabilityFailure::Unavailable => NodeBrowseApiRefusal::Unavailable,
            ReachabilityFailure::Budget => NodeBrowseApiRefusal::WholeTree(Box::new(
                WholeTreeError::Budget("ancestry commits"),
            )),
            ReachabilityFailure::Cancelled => NodeBrowseApiRefusal::WholeTree(Box::new(
                WholeTreeError::Source(MergeSourceError::Cancelled),
            )),
            ReachabilityFailure::Source(src) => {
                NodeBrowseApiRefusal::WholeTree(Box::new(WholeTreeError::Source(src)))
            }
        })?;
        let root_tree = source
            .commit(target)
            .map_err(|src| NodeBrowseApiRefusal::WholeTree(Box::new(WholeTreeError::Source(src))))?
            .tree;
        let page = whole_tree_page(&source, self.object_format, root_tree, options)
            .map_err(|error| NodeBrowseApiRefusal::WholeTree(Box::new(error)))?;
        if !request.is_live() {
            return Err(NodeBrowseApiRefusal::WholeTree(Box::new(
                WholeTreeError::Source(MergeSourceError::Cancelled),
            )));
        }
        Ok(WholeTreeReport {
            repository_id: self.repository_id(),
            source_head: head,
            reference: reference.clone(),
            source_ref_tip: ref_tip,
            commit: target,
            page,
        })
    }

    /// Bounded, window-paginated last-change-per-path for a visible ref.
    /// Returns `(report, next_cursor)` where `next_cursor` authenticates O(1)
    /// continuation to `report.page.next_commit`.
    pub async fn read_last_changes_in(
        &self,
        request: &NodeRequestContext,
        anchor: &SourceBrowseAnchor,
        visibility: &RefVisibility,
        start_commit: Option<GitOid>,
        cursor: Option<&str>,
        options: &LastChangesOptions,
    ) -> Result<(LastChangesReport, Option<String>), NodeHistoryRefusal> {
        let reference = &anchor.reference;
        let expected_head = anchor.expected_head;
        let expected_ref_tip = anchor.expected_ref_tip;
        options
            .validate()
            .map_err(|e| NodeHistoryRefusal::History(Box::new(e)))?;
        if (options.after_path.is_some() || cursor.is_some()) && expected_head.is_none() {
            return Err(NodeHistoryRefusal::UnpinnedContinuation);
        }
        for id in [expected_ref_tip, start_commit].into_iter().flatten() {
            if id.is_zero() || id.algorithm() != self.object_format {
                return Err(NodeHistoryRefusal::History(Box::new(
                    HistoryError::InvalidObject(id),
                )));
            }
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeHistoryRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeHistoryRefusal::Authority(Box::new(error)))?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeHistoryRefusal::SnapshotMoved);
        }
        if visibility.hides(reference.as_bytes())
            || selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            return Err(NodeHistoryRefusal::Unavailable);
        }
        let ref_tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeHistoryRefusal::Unavailable)?;
        if expected_ref_tip.is_some_and(|expected| expected != ref_tip) {
            return Err(NodeHistoryRefusal::SnapshotMoved);
        }
        let exhaustion = Cell::new(None);
        let maximum_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
        let source = make_selected_source(
            self,
            request,
            selected.selected_closure(),
            ancestry,
            &exhaustion,
            maximum_object_bytes,
        );
        let effective_start = if let Some(token) = cursor {
            let Some(verified) = verify_cursor(
                token,
                "last-changes",
                self.object_format,
                self.repository_id(),
                head,
                reference,
                ref_tip,
                None,
            ) else {
                return Err(NodeHistoryRefusal::History(Box::new(
                    HistoryError::InvalidOptions,
                )));
            };
            if start_commit.is_some_and(|supplied| supplied != verified) {
                return Err(NodeHistoryRefusal::History(Box::new(
                    HistoryError::InvalidOptions,
                )));
            }
            if !selected
                .selected_closure()
                .closure()
                .objects()
                .contains(&verified)
            {
                return Err(NodeHistoryRefusal::Unavailable);
            }
            verified
        } else {
            let target = start_commit.unwrap_or(ref_tip);
            let anc = AncestryMetadataAccess::for_node_at_head(self, head);
            verify_commit_reachable(
                selected.selected_closure(),
                &anc,
                &source,
                ref_tip,
                target,
                request,
            )
            .map_err(|err| match err {
                ReachabilityFailure::Unavailable => NodeHistoryRefusal::Unavailable,
                ReachabilityFailure::Budget => {
                    NodeHistoryRefusal::History(Box::new(HistoryError::Budget("ancestry commits")))
                }
                ReachabilityFailure::Cancelled => NodeHistoryRefusal::History(Box::new(
                    HistoryError::Source(MergeSourceError::Cancelled),
                )),
                ReachabilityFailure::Source(src) => {
                    NodeHistoryRefusal::History(Box::new(HistoryError::Source(src)))
                }
            })?;
            target
        };
        let page = last_changes_window(&source, self.object_format, effective_start, options)
            .map_err(|error| NodeHistoryRefusal::History(Box::new(error)))?;
        if !request.is_live() {
            return Err(NodeHistoryRefusal::History(Box::new(HistoryError::Source(
                MergeSourceError::Cancelled,
            ))));
        }
        let next_cursor = page.next_commit.map(|next| {
            mint_cursor(
                "last-changes",
                self.repository_id(),
                head,
                reference,
                ref_tip,
                next,
                None,
            )
        });
        Ok((
            LastChangesReport {
                repository_id: self.repository_id(),
                source_head: head,
                reference: reference.clone(),
                source_ref_tip: ref_tip,
                page,
            },
            next_cursor,
        ))
    }

    /// O(page) paginated first-parent commit-range listing along a visible ref.
    /// Returns `(report, next_cursor)` where `next_cursor` authenticates O(1)
    /// continuation to `report.page.next_commit`.
    pub async fn read_commit_range_in(
        &self,
        request: &NodeRequestContext,
        anchor: &SourceBrowseAnchor,
        visibility: &RefVisibility,
        start_commit: Option<GitOid>,
        cursor: Option<&str>,
        stop_commit: Option<GitOid>,
        options: CommitRangeOptions,
    ) -> Result<(CommitRangeReport, Option<String>), NodeHistoryRefusal> {
        let reference = &anchor.reference;
        let expected_head = anchor.expected_head;
        let expected_ref_tip = anchor.expected_ref_tip;
        options
            .validate()
            .map_err(|e| NodeHistoryRefusal::History(Box::new(e)))?;
        if cursor.is_some() && expected_head.is_none() {
            return Err(NodeHistoryRefusal::UnpinnedContinuation);
        }
        for id in [expected_ref_tip, start_commit, stop_commit]
            .into_iter()
            .flatten()
        {
            if id.is_zero() || id.algorithm() != self.object_format {
                return Err(NodeHistoryRefusal::History(Box::new(
                    HistoryError::InvalidObject(id),
                )));
            }
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeHistoryRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeHistoryRefusal::Authority(Box::new(error)))?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeHistoryRefusal::SnapshotMoved);
        }
        if visibility.hides(reference.as_bytes())
            || selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            return Err(NodeHistoryRefusal::Unavailable);
        }
        let ref_tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeHistoryRefusal::Unavailable)?;
        if expected_ref_tip.is_some_and(|expected| expected != ref_tip) {
            return Err(NodeHistoryRefusal::SnapshotMoved);
        }
        let exhaustion = Cell::new(None);
        let maximum_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
        let source = make_selected_source(
            self,
            request,
            selected.selected_closure(),
            ancestry,
            &exhaustion,
            maximum_object_bytes,
        );
        let check_reach = |wanted: GitOid| {
            let anc = AncestryMetadataAccess::for_node_at_head(self, head);
            verify_commit_reachable(
                selected.selected_closure(),
                &anc,
                &source,
                ref_tip,
                wanted,
                request,
            )
            .map_err(|err| match err {
                ReachabilityFailure::Unavailable => NodeHistoryRefusal::Unavailable,
                ReachabilityFailure::Budget => {
                    NodeHistoryRefusal::History(Box::new(HistoryError::Budget("ancestry commits")))
                }
                ReachabilityFailure::Cancelled => NodeHistoryRefusal::History(Box::new(
                    HistoryError::Source(MergeSourceError::Cancelled),
                )),
                ReachabilityFailure::Source(src) => {
                    NodeHistoryRefusal::History(Box::new(HistoryError::Source(src)))
                }
            })
        };
        let effective_start = if let Some(token) = cursor {
            let Some(verified) = verify_cursor(
                token,
                "commit-range",
                self.object_format,
                self.repository_id(),
                head,
                reference,
                ref_tip,
                stop_commit,
            ) else {
                return Err(NodeHistoryRefusal::History(Box::new(
                    HistoryError::InvalidOptions,
                )));
            };
            if start_commit.is_some_and(|supplied| supplied != verified) {
                return Err(NodeHistoryRefusal::History(Box::new(
                    HistoryError::InvalidOptions,
                )));
            }
            if !selected
                .selected_closure()
                .closure()
                .objects()
                .contains(&verified)
            {
                return Err(NodeHistoryRefusal::Unavailable);
            }
            verified
        } else {
            let target = start_commit.unwrap_or(ref_tip);
            check_reach(target)?;
            if let Some(stop) = stop_commit {
                check_reach(stop)?;
            }
            target
        };
        let page = first_parent_commit_range(
            &source,
            self.object_format,
            effective_start,
            stop_commit,
            options,
        )
        .map_err(|error| NodeHistoryRefusal::History(Box::new(error)))?;
        if !request.is_live() {
            return Err(NodeHistoryRefusal::History(Box::new(HistoryError::Source(
                MergeSourceError::Cancelled,
            ))));
        }
        let next_cursor = page.next_commit.map(|next| {
            mint_cursor(
                "commit-range",
                self.repository_id(),
                head,
                reference,
                ref_tip,
                next,
                stop_commit,
            )
        });
        Ok((
            CommitRangeReport {
                repository_id: self.repository_id(),
                source_head: head,
                reference: reference.clone(),
                source_ref_tip: ref_tip,
                page,
            },
            next_cursor,
        ))
    }

    /// Authority-bound batch blob read at a visible ref's tip (`POST /api/v1/source/blobs`).
    ///
    /// Authenticates the authority head and visible ref ONCE, caches decoded
    /// directory trees across the batch, checks object headers before loading
    /// payloads, and stops deterministically at a blob boundary when adding the
    /// next blob would exceed `options.max_total_bytes` (returning `next_index`).
    pub async fn read_source_blobs_in(
        &self,
        request: &NodeRequestContext,
        anchor: &SourceBrowseAnchor,
        visibility: &RefVisibility,
        options: &SourceBlobsOptions,
    ) -> Result<SourceBlobsReport, NodeBrowseApiRefusal> {
        let reference = &anchor.reference;
        let expected_head = anchor.expected_head;
        let expected_ref_tip = anchor.expected_ref_tip;
        options
            .validate()
            .map_err(|e| NodeBrowseApiRefusal::WholeTree(Box::new(e)))?;
        if let Some(id) = expected_ref_tip
            && (id.is_zero() || id.algorithm() != self.object_format)
        {
            return Err(NodeBrowseApiRefusal::WholeTree(Box::new(
                WholeTreeError::InvalidObject(id),
            )));
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeBrowseApiRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeBrowseApiRefusal::Authority(Box::new(error)))?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeBrowseApiRefusal::SnapshotMoved);
        }
        if visibility.hides(reference.as_bytes())
            || selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            return Err(NodeBrowseApiRefusal::Unavailable);
        }
        let ref_tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeBrowseApiRefusal::Unavailable)?;
        if expected_ref_tip.is_some_and(|expected| expected != ref_tip) {
            return Err(NodeBrowseApiRefusal::CommitMoved);
        }

        let exhaustion = Cell::new(None);
        let maximum_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
        let source = make_selected_source(
            self,
            request,
            selected.selected_closure(),
            ancestry,
            &exhaustion,
            maximum_object_bytes,
        );
        let root_tree = source
            .commit(ref_tip)
            .map_err(|src| NodeBrowseApiRefusal::WholeTree(Box::new(WholeTreeError::Source(src))))?
            .tree;

        let mut tree_cache: BTreeMap<GitOid, Rc<[MergeEntry]>> = BTreeMap::new();
        let mut load_tree = |tree_id: GitOid| -> Result<Rc<[MergeEntry]>, NodeBrowseApiRefusal> {
            if !request.is_live() {
                return Err(NodeBrowseApiRefusal::WholeTree(Box::new(
                    WholeTreeError::Source(MergeSourceError::Cancelled),
                )));
            }
            if let Some(entries) = tree_cache.get(&tree_id) {
                return Ok(Rc::clone(entries));
            }
            let entries: Rc<[MergeEntry]> = MergeObjectSource::tree(&source, tree_id)
                .map_err(|src| {
                    NodeBrowseApiRefusal::WholeTree(Box::new(WholeTreeError::Source(src)))
                })?
                .into();
            if tree_cache.len() >= MAX_BATCH_CACHED_TREES {
                tree_cache.clear();
            }
            tree_cache.insert(tree_id, Rc::clone(&entries));
            Ok(entries)
        };

        let mut blobs = Vec::with_capacity(options.paths.len());
        let mut total_bytes: usize = 0;
        let mut next_index = None;

        for (idx, path) in options.paths.iter().enumerate() {
            if !request.is_live() {
                return Err(NodeBrowseApiRefusal::WholeTree(Box::new(
                    WholeTreeError::Source(MergeSourceError::Cancelled),
                )));
            }
            let segments: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
            let mut cur_tree = root_tree;
            let mut resolved_early = None;
            for &dir in &segments[..segments.len() - 1] {
                let entries = load_tree(cur_tree)?;
                match entries.iter().find(|e| e.name.as_slice() == dir) {
                    None => {
                        resolved_early = Some(BatchBlobOutcome::NotFound);
                        break;
                    }
                    Some(entry) if entry.mode == 0o040000 => {
                        cur_tree = entry.oid;
                    }
                    Some(entry) => {
                        resolved_early = Some(BatchBlobOutcome::NotABlob {
                            object_id: entry.oid,
                            mode: entry.mode,
                        });
                        break;
                    }
                }
            }
            if let Some(outcome) = resolved_early {
                blobs.push(BatchBlobEntry {
                    path: path.clone(),
                    outcome,
                });
                continue;
            }
            let leaf = segments[segments.len() - 1];
            let entries = load_tree(cur_tree)?;
            let Some(entry) = entries.iter().find(|e| e.name.as_slice() == leaf) else {
                blobs.push(BatchBlobEntry {
                    path: path.clone(),
                    outcome: BatchBlobOutcome::NotFound,
                });
                continue;
            };
            if !matches!(entry.mode, 0o100644 | 0o100755 | 0o120000) {
                blobs.push(BatchBlobEntry {
                    path: path.clone(),
                    outcome: BatchBlobOutcome::NotABlob {
                        object_id: entry.oid,
                        mode: entry.mode,
                    },
                });
                continue;
            }
            let size = source.blob_size(entry.oid).map_err(|src| {
                NodeBrowseApiRefusal::WholeTree(Box::new(WholeTreeError::Source(src)))
            })?;
            if size > options.max_blob_bytes as u64 {
                blobs.push(BatchBlobEntry {
                    path: path.clone(),
                    outcome: BatchBlobOutcome::TooLarge {
                        object_id: entry.oid,
                        mode: entry.mode,
                        size,
                    },
                });
                continue;
            }
            let size_usize = usize::try_from(size).unwrap_or(usize::MAX);
            if !blobs.is_empty() && total_bytes.saturating_add(size_usize) > options.max_total_bytes
            {
                next_index = Some(idx);
                break;
            }
            let bytes = source.blob(entry.oid).map_err(|src| {
                NodeBrowseApiRefusal::WholeTree(Box::new(WholeTreeError::Source(src)))
            })?;
            total_bytes = total_bytes.saturating_add(bytes.len());
            blobs.push(BatchBlobEntry {
                path: path.clone(),
                outcome: BatchBlobOutcome::Ok {
                    object_id: entry.oid,
                    mode: entry.mode,
                    size,
                    bytes,
                },
            });
        }

        if !request.is_live() {
            return Err(NodeBrowseApiRefusal::WholeTree(Box::new(
                WholeTreeError::Source(MergeSourceError::Cancelled),
            )));
        }

        Ok(SourceBlobsReport {
            repository_id: self.repository_id(),
            source_head: head,
            reference: reference.clone(),
            source_ref_tip: ref_tip,
            commit: ref_tip,
            blobs,
            total_bytes,
            next_index,
        })
    }

    /// Authority-bound batch first-parent commit-diff (`POST /api/v1/source/commit-diffs`).
    ///
    /// Materializes admission ONCE for up to 256 commits, verifies reachability
    /// from the visible ref (short-circuiting in O(1) along verified first-parent
    /// chains), shares a bounded decoded-tree cache across consecutive commits,
    /// optionally falls back in-process to `paths_only` on individually oversized
    /// commits, and stops deterministically at commit boundaries on batch budgets.
    pub async fn read_commit_diffs_batch_in(
        &self,
        request: &NodeRequestContext,
        anchor: &SourceBrowseAnchor,
        visibility: &RefVisibility,
        options: &CommitDiffsBatchOptions,
    ) -> Result<CommitDiffsBatchReport, NodeReviewRefusal> {
        let reference = &anchor.reference;
        let expected_head = anchor.expected_head;
        let expected_ref_tip = anchor.expected_ref_tip;
        options
            .validate(self.object_format)
            .map_err(|e| NodeReviewRefusal::Review(Box::new(e)))?;
        if let Some(id) = expected_ref_tip
            && (id.is_zero() || id.algorithm() != self.object_format)
        {
            return Err(NodeReviewRefusal::Review(Box::new(
                ReviewError::InvalidObject(id),
            )));
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeReviewRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeReviewRefusal::Authority(Box::new(error)))?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeReviewRefusal::SnapshotMoved);
        }
        if visibility.hides(reference.as_bytes())
            || selected.snapshot().hidden_refs.hides(reference.as_bytes())
        {
            return Err(NodeReviewRefusal::Unavailable);
        }
        let ref_tip = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeReviewRefusal::Unavailable)?;
        if expected_ref_tip.is_some_and(|expected| expected != ref_tip) {
            return Err(NodeReviewRefusal::VersionMoved);
        }

        let exhaustion = Cell::new(None);
        let maximum_object_bytes = usize::try_from(self.max_object_bytes)
            .unwrap_or(usize::MAX)
            .min(32 * 1024 * 1024);
        let ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
        let source = make_selected_source(
            self,
            request,
            selected.selected_closure(),
            ancestry,
            &exhaustion,
            maximum_object_bytes,
        );
        let caching =
            CachingTreeSource::new(&source, options.per_commit.limits.review.max_blob_bytes);

        let mut verified_reachable: BTreeSet<GitOid> = BTreeSet::new();
        verified_reachable.insert(ref_tip);

        let mut paths_only_opts = options.per_commit.clone();
        paths_only_opts.paths_only = true;
        paths_only_opts.limits.review.max_changes = options.fallback_max_changes;
        paths_only_opts.limits.review.max_tree_entries = MAX_COMMIT_DIFF_TREE_ENTRIES_CEILING;

        let mut results = Vec::with_capacity(options.commits.len());
        let mut accumulated_output_bytes: usize = 0;
        let mut accumulated_diff_lines: usize = 0;
        let mut next_index = None;

        for (idx, &commit_id) in options.commits.iter().enumerate() {
            if !request.is_live() {
                return Err(NodeReviewRefusal::Review(Box::new(ReviewError::Source(
                    MergeSourceError::Cancelled,
                ))));
            }
            if !results.is_empty()
                && (accumulated_output_bytes >= options.max_batch_output_bytes
                    || accumulated_diff_lines >= options.max_batch_diff_lines
                    || source.read_bytes.get() >= MAX_BATCH_COMMIT_DIFF_READ_BYTES)
            {
                next_index = Some(idx);
                break;
            }
            if !verified_reachable.contains(&commit_id) {
                let anc = AncestryMetadataAccess::for_node_at_head(self, head);
                verify_commit_reachable(
                    selected.selected_closure(),
                    &anc,
                    &source,
                    ref_tip,
                    commit_id,
                    request,
                )
                .map_err(|err| match err {
                    ReachabilityFailure::Unavailable => NodeReviewRefusal::Unavailable,
                    ReachabilityFailure::Budget => {
                        NodeReviewRefusal::Review(Box::new(ReviewError::Budget("ancestry commits")))
                    }
                    ReachabilityFailure::Cancelled => NodeReviewRefusal::Review(Box::new(
                        ReviewError::Source(MergeSourceError::Cancelled),
                    )),
                    ReachabilityFailure::Source(src) => {
                        NodeReviewRefusal::Review(Box::new(ReviewError::Source(src)))
                    }
                })?;
                verified_reachable.insert(commit_id);
            }
            let commit_obj = caching
                .commit(commit_id)
                .map_err(|src| NodeReviewRefusal::Review(Box::new(ReviewError::Source(src))))?;
            for &parent in &commit_obj.parents {
                verified_reachable.insert(parent);
            }

            match compare_commit_first_parent(
                &caching,
                self.object_format,
                commit_id,
                None,
                &options.per_commit,
            ) {
                Ok(cmp) => {
                    let est = estimate_comparison_json_bytes(&cmp);
                    if !results.is_empty()
                        && accumulated_output_bytes.saturating_add(est)
                            > options.max_batch_output_bytes
                    {
                        next_index = Some(idx);
                        break;
                    }
                    accumulated_output_bytes = accumulated_output_bytes.saturating_add(est);
                    accumulated_diff_lines =
                        accumulated_diff_lines.saturating_add(cmp.total_diff_lines);
                    results.push(BatchCommitDiffEntry::Full(cmp));
                }
                Err(ReviewError::Source(MergeSourceError::Cancelled)) => {
                    return Err(NodeReviewRefusal::Review(Box::new(ReviewError::Source(
                        MergeSourceError::Cancelled,
                    ))));
                }
                Err(ReviewError::Source(MergeSourceError::BudgetExceeded))
                    if !results.is_empty() && source.budget_failed.get() =>
                {
                    next_index = Some(idx);
                    break;
                }
                Err(
                    ReviewError::Budget(_)
                    | ReviewError::Diff(_)
                    | ReviewError::Source(MergeSourceError::BudgetExceeded),
                ) if options.fallback_paths_only => {
                    let run_fresh_paths_only = || {
                        let fresh_exhaustion = Cell::new(None);
                        let fresh_ancestry = AncestryMetadataAccess::for_node_at_head(self, head);
                        let fresh_source = make_selected_source(
                            self,
                            request,
                            selected.selected_closure(),
                            fresh_ancestry,
                            &fresh_exhaustion,
                            maximum_object_bytes,
                        );
                        compare_commit_first_parent(
                            &fresh_source,
                            self.object_format,
                            commit_id,
                            None,
                            &paths_only_opts,
                        )
                    };
                    let fallback_res = if source.budget_failed.get() {
                        // Single commit exceeded MAX_READ_BYTES while reading large blobs;
                        // run a fresh tree-only SelectedSource for paths_only listing.
                        run_fresh_paths_only()
                    } else {
                        match compare_commit_first_parent(
                            &caching,
                            self.object_format,
                            commit_id,
                            None,
                            &paths_only_opts,
                        ) {
                            Err(ReviewError::Source(MergeSourceError::BudgetExceeded))
                                if source.budget_failed.get() =>
                            {
                                // The shared read budget ran out mid-fallback. Never misclassify
                                // this commit as TooManyPaths: paginate cleanly if we already
                                // returned earlier commits, or retry commit 0 with a fresh budget.
                                if !results.is_empty() {
                                    next_index = Some(idx);
                                    break;
                                }
                                run_fresh_paths_only()
                            }
                            other => other,
                        }
                    };
                    match fallback_res {
                        Ok(cmp) => {
                            let est = estimate_comparison_json_bytes(&cmp);
                            if !results.is_empty()
                                && accumulated_output_bytes.saturating_add(est)
                                    > options.max_batch_output_bytes
                            {
                                next_index = Some(idx);
                                break;
                            }
                            accumulated_output_bytes = accumulated_output_bytes.saturating_add(est);
                            results.push(BatchCommitDiffEntry::ListedOnly(cmp));
                        }
                        Err(ReviewError::Source(MergeSourceError::Cancelled)) => {
                            return Err(NodeReviewRefusal::Review(Box::new(ReviewError::Source(
                                MergeSourceError::Cancelled,
                            ))));
                        }
                        Err(
                            ReviewError::Budget(_)
                            | ReviewError::Diff(_)
                            | ReviewError::Source(MergeSourceError::BudgetExceeded),
                        ) => {
                            results.push(BatchCommitDiffEntry::TooManyPaths {
                                commit: commit_id,
                                first_parent: commit_obj.parents.first().copied(),
                            });
                        }
                        Err(other) => {
                            return Err(NodeReviewRefusal::Review(Box::new(other)));
                        }
                    }
                    // If the original shared SelectedSource saturated on index 0,
                    // stop cleanly after commit 0 so commit 1 gets a fresh budget.
                    if source.budget_failed.get() && idx + 1 < options.commits.len() {
                        next_index = Some(idx + 1);
                        break;
                    }
                }
                Err(other) => {
                    return Err(NodeReviewRefusal::Review(Box::new(other)));
                }
            }
        }

        if !request.is_live() {
            return Err(NodeReviewRefusal::Review(Box::new(ReviewError::Source(
                MergeSourceError::Cancelled,
            ))));
        }

        Ok(CommitDiffsBatchReport {
            repository_id: self.repository_id(),
            source_head: head,
            reference: reference.clone(),
            source_ref_tip: ref_tip,
            commits: results,
            next_index,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caching_tree_source_rejects_oversized_blob_from_header_without_decompressing_payload() {
        const BIG_BLOB_LEN: usize = 64 * 1024;
        const TIGHT_MAX_BLOB: usize = 1024;

        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let (_scratch, node, main_tip, _topic) = super::super::tests::fixture_with_preserved(
                format,
                false,
                false,
                vec![b'z'; BIG_BLOB_LEN],
                32 * 1024 * 1024,
            );
            let request = node.request_context();
            let selected = node
                .runtime()
                .block_on(node.materialize_admission_in(&request))
                .expect("materialize admission");
            let head = selected.basis().id();
            let exhaustion = Cell::new(None);
            let ancestry = AncestryMetadataAccess::for_node_at_head(&node, head);
            let source = make_selected_source(
                &node,
                &request,
                selected.selected_closure(),
                ancestry,
                &exhaustion,
                32 * 1024 * 1024,
            );
            // `main_tip`'s first parent is the root commit that adds the 64 KiB `keep` blob.
            let base_commit = source
                .commit(main_tip)
                .expect("read main commit")
                .parents
                .first()
                .copied()
                .expect("main has base parent");

            // 1. Tight cap (1 KiB): CachingTreeSource MUST reject the 64 KiB blob via O(1)
            //    header lookup WITHOUT decompressing it into `source.read_bytes`.
            let before_read = source.read_bytes.get();
            let mut tight_opts = CommitDiffOptions::default();
            tight_opts.limits.review.max_blob_bytes = TIGHT_MAX_BLOB;
            let tight_caching = CachingTreeSource::new(&source, TIGHT_MAX_BLOB);
            let tight_err =
                compare_commit_first_parent(&tight_caching, format, base_commit, None, &tight_opts)
                    .expect_err("64 KiB blob must be refused under 1 KiB max_blob_bytes");
            assert!(
                matches!(
                    tight_err,
                    ReviewError::Source(MergeSourceError::BudgetExceeded)
                ),
                "expected header-first MergeSourceError::BudgetExceeded, got {tight_err:?}"
            );
            let read_delta = source.read_bytes.get().saturating_sub(before_read);
            assert!(
                read_delta < 16 * 1024,
                "header-first max_blob_bytes check must NOT decompress 64 KiB payload \
                 (read_bytes increased by {read_delta} bytes)"
            );
            assert!(
                !source.budget_failed.get(),
                "header-first blob rejection must not poison the shared 64 MiB read budget"
            );

            // 2. Permitted twin (128 KiB): reading the same commit succeeds and DOES
            //    decompress the 64 KiB payload into `source.read_bytes`.
            let before_ok = source.read_bytes.get();
            let mut ok_opts = CommitDiffOptions::default();
            ok_opts.limits.review.max_blob_bytes = 128 * 1024;
            let ok_caching = CachingTreeSource::new(&source, 128 * 1024);
            let cmp = compare_commit_first_parent(&ok_caching, format, base_commit, None, &ok_opts)
                .expect("128 KiB cap must admit 64 KiB blob");
            assert!(!cmp.paths_only);
            let ok_delta = source.read_bytes.get().saturating_sub(before_ok);
            assert!(
                ok_delta >= BIG_BLOB_LEN,
                "permitted twin must actually read the 64 KiB blob (delta={ok_delta})"
            );
        }
    }
}
