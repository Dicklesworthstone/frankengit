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
    CommitDiffOptions, CommitDiffReport, ReviewError, compare_commit_first_parent,
};
use fgit_forge::source_browse::{
    WholeTreeError, WholeTreeOptions, WholeTreeReport, WholeTreeSource, whole_tree_page,
};
use fgit_types::cell::{CellRefusal, ReadMode, admits_read};
use fgit_types::{GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId};
use std::collections::{BTreeSet, VecDeque};
use std::sync::OnceLock;

const MAX_REACHABILITY_COMMITS: usize = 100_000;
const MAX_REACHABILITY_EDGES: usize = 400_000;
const CURSOR_DOMAIN: &[u8] = b"frankengit.source.browse.cursor.v1";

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
        for chunk in key.chunks_exact_mut(8) {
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
/// operations (`commit-diff`, `whole-tree`, `last-changes`, `commit-range`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceBrowseAnchor {
    pub reference: RefName,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub expected_ref_tip: Option<GitOid>,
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
        let comparison = compare_commit_first_parent(
            &source,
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
}
