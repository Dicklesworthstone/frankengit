//! Exact ancestry reuse over complete, already-verified cached metadata.
//!
//! No source read is issued to warm this index. A miss, incomplete closure,
//! malformed adjacency, busy cache or construction bound selects the existing
//! frontier walk. A retained index is immutable and binds both the repository
//! scope and the authenticated closure root/source; it stores no query answer.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use fgit_diff::{
    AncestryQueryScratch, AncestryQueryWork, CommitAncestryIndex, CommitGraph, MergeBaseError,
    MergeBaseLimits, MergeBaseQueryResult, MergeBaseResult, ParentSet,
};
use fgit_types::{Digest, RepositoryAuthorityHeadId};

use super::persistent::{self, GraphAncestryRefusal};
use super::{
    AncestryMetadataAccess, AncestryMetadataCache, MAX_ENTRIES, MergeSourceError, OwnedScope,
    ParseLimits, Scope, State, VerifiedCommitMetadata,
};
use crate::{AuthoritySelectedClosure, ClosureSelectionSource, GitOid};

// Construction is optional work bounded separately from the requested query.
// Reserve conservatively for the loader's B-trees, adjacency, topological work
// vectors, and final side table. Each dimension receives half the cache budget.
const BUILD_BYTES_PER_COMMIT: usize = 1024;
const BUILD_BYTES_PER_EDGE: usize = 256;
const INDEX_OVERHEAD: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct BuildAttempt {
    root: Digest,
    source: ClosureSelectionSource,
    left: GitOid,
    right: GitOid,
    metadata_sequence: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ReadCost {
    pub(super) body_bytes: usize,
    pub(super) header_lines: usize,
    pub(super) maximum_header_line_bytes: usize,
}

impl ReadCost {
    pub(super) const fn from_metadata(entry: &VerifiedCommitMetadata) -> Self {
        Self {
            body_bytes: entry.native.body_bytes(),
            header_lines: entry.native.header_lines(),
            maximum_header_line_bytes: entry.native.maximum_header_line_bytes(),
        }
    }

    pub(super) const fn fits(&self, limits: &ParseLimits, object_limit: usize) -> bool {
        self.body_bytes <= object_limit
            && self.body_bytes <= limits.max_object_bytes
            && self.header_lines <= limits.max_header_lines
            && self.maximum_header_line_bytes <= limits.max_header_line_bytes
    }
}

#[derive(Debug)]
pub(super) struct CachedAncestry {
    authority_head: Option<RepositoryAuthorityHeadId>,
    root: Digest,
    source: ClosureSelectionSource,
    index: CommitAncestryIndex<GitOid>,
    costs: Vec<ReadCost>,
    retained_bytes: usize,
}

impl CachedAncestry {
    pub(super) fn from_persistent(
        authority_head: RepositoryAuthorityHeadId,
        root: Digest,
        source: ClosureSelectionSource,
        index: CommitAncestryIndex<GitOid>,
        costs: Vec<ReadCost>,
        retained_bytes: usize,
    ) -> Self {
        Self {
            authority_head: Some(authority_head),
            root,
            source,
            index,
            costs,
            retained_bytes,
        }
    }

    pub(super) const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    fn covers(&self, selected: &AuthoritySelectedClosure, left: GitOid, right: GitOid) -> bool {
        self.root == selected.root()
            && self.source == selected.source()
            && self.index.generation(&left).is_some()
            && self.index.generation(&right).is_some()
    }

    fn covers_persistent_head(
        &self,
        head: RepositoryAuthorityHeadId,
        selected: &AuthoritySelectedClosure,
    ) -> bool {
        self.authority_head == Some(head)
            && self.root == selected.root()
            && self.source == selected.source()
    }
}

#[derive(Debug)]
enum BuildFailure {
    Incomplete,
    Stopped(MergeSourceError),
}

struct CachedGraph<'a> {
    state: &'a State,
    selected: &'a AuthoritySelectedClosure,
    scope: Scope<'a>,
    max_edges: usize,
}

impl CommitGraph for CachedGraph<'_> {
    type CommitId = GitOid;
    type Error = BuildFailure;

    fn parents_of(&self, id: &GitOid) -> Result<ParentSet<GitOid>, BuildFailure> {
        if id.is_zero()
            || id.algorithm() != self.scope.format
            || !self.selected.closure().objects().contains(id)
        {
            return Err(BuildFailure::Incomplete);
        }
        let (_, entry) = self.state.entries.get(id).ok_or(BuildFailure::Incomplete)?;
        if entry.id() != *id
            || entry.tree.is_zero()
            || entry.tree.algorithm() != self.scope.format
            || entry.native.parents().len() > self.max_edges
            || entry
                .native
                .parents()
                .iter()
                .any(|parent| parent.is_zero() || parent.algorithm() != self.scope.format)
        {
            return Err(BuildFailure::Incomplete);
        }
        let mut parents = Vec::new();
        parents
            .try_reserve_exact(entry.native.parents().len())
            .map_err(|_| BuildFailure::Incomplete)?;
        // Preserve repeated historical parents: forge's graph boundary refuses
        // duplicates rather than adopting admission's deduplicated graph view.
        parents.extend_from_slice(entry.native.parents());
        Ok(ParentSet::Complete(parents))
    }
}

impl AncestryMetadataCache {
    fn selected_index(
        &self,
        scope: Scope<'_>,
        selected: &AuthoritySelectedClosure,
        left: GitOid,
        right: GitOid,
        checkpoint: &impl Fn() -> Result<(), MergeSourceError>,
    ) -> Result<Option<Arc<CachedAncestry>>, MergeSourceError> {
        checkpoint()?;
        if self.max_bytes == 0 {
            return Ok(None);
        }
        // Never wait for another reader or builder. This lock covers bounded
        // in-memory construction only; no source reads occur while it is held.
        let Ok(mut state) = self.state.try_lock() else {
            return Ok(None);
        };
        if !state
            .scope
            .as_ref()
            .is_some_and(|stored| stored.matches(scope))
        {
            return Ok(None);
        }
        if let Some(index) = &state.index
            && index.covers(selected, left, right)
        {
            #[cfg(test)]
            self.index_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(Some(Arc::clone(index)));
        }
        let attempt = BuildAttempt {
            root: selected.root(),
            source: selected.source(),
            left: left.min(right),
            right: left.max(right),
            metadata_sequence: state.sequence,
        };
        if state.index_attempt == Some(attempt) {
            return Ok(None);
        }
        let half_budget = self.max_bytes / 2;
        let limits = MergeBaseLimits {
            max_commits: (half_budget / BUILD_BYTES_PER_COMMIT).min(MAX_ENTRIES),
            max_edges: half_budget / BUILD_BYTES_PER_EDGE,
        };
        let graph = CachedGraph {
            state: &state,
            selected,
            scope,
            max_edges: limits.max_edges,
        };
        let index =
            match CommitAncestryIndex::build_with_checkpoints(&graph, [left, right], limits, || {
                checkpoint().map_err(BuildFailure::Stopped)
            }) {
                Ok(index) => index,
                Err(MergeBaseError::Source(BuildFailure::Stopped(error))) => return Err(error),
                Err(_) => {
                    state.index_attempt = Some(attempt);
                    return Ok(None);
                }
            };
        let mut costs = Vec::new();
        if costs.try_reserve_exact(index.commit_count()).is_err() {
            return Ok(None);
        }
        for id in index.identities() {
            checkpoint()?;
            let Some((_, entry)) = state.entries.get(id) else {
                return Ok(None);
            };
            costs.push(ReadCost::from_metadata(entry));
        }
        let Some(charge) = index.allocation_bytes().and_then(|bytes| {
            costs
                .capacity()
                .checked_mul(std::mem::size_of::<ReadCost>())?
                .checked_add(bytes)?
                .checked_add(INDEX_OVERHEAD)
        }) else {
            return Ok(None);
        };
        let Some(scope_bytes) = state
            .scope
            .as_ref()
            .and_then(super::OwnedScope::retained_bytes)
        else {
            return Ok(None);
        };
        if scope_bytes
            .checked_add(charge)
            .is_none_or(|bytes| bytes > self.max_bytes)
        {
            state.index_attempt = Some(attempt);
            return Ok(None);
        }
        checkpoint()?;
        if let Some(previous) = state.index.take() {
            state.retained_bytes -= previous.retained_bytes;
        }
        while state.retained_bytes > self.max_bytes - charge {
            checkpoint()?;
            let Some((_, oldest)) = state.order.pop_first() else {
                return Ok(None);
            };
            if let Some((_, removed)) = state.entries.remove(&oldest) {
                state.retained_bytes -= removed.retained_bytes().unwrap_or(0);
            }
        }
        let index = Arc::new(CachedAncestry {
            authority_head: None,
            root: selected.root(),
            source: selected.source(),
            index,
            costs,
            retained_bytes: charge,
        });
        state.retained_bytes += charge;
        state.index = Some(Arc::clone(&index));
        state.index_attempt = None;
        #[cfg(test)]
        self.index_builds
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(Some(index))
    }
}

pub(crate) struct IndexedAncestryLimits<'a> {
    pub limits: MergeBaseLimits,
    pub parser: &'a ParseLimits,
    pub object_limit: usize,
}

pub(crate) enum AdmissionIndexedOutcome<E> {
    Answer(bool),
    Fallback,
    OutsideSelection,
    BudgetExceeded,
    Stopped(E),
}

impl AncestryMetadataAccess<'_> {
    pub(super) fn install_persistent_index(&self, index: Arc<CachedAncestry>) {
        if self.cache.max_bytes == 0 {
            return;
        }
        let Ok(mut state) = self.cache.state.try_lock() else {
            return;
        };
        let matches = state
            .scope
            .as_ref()
            .is_some_and(|stored| stored.matches(self.scope));
        if !matches {
            let owned = OwnedScope::from_scope(self.scope);
            let Some(scope_charge) = owned.retained_bytes() else {
                return;
            };
            if scope_charge > self.cache.max_bytes {
                return;
            }
            *state = State {
                scope: Some(owned),
                retained_bytes: scope_charge,
                ..State::default()
            };
        }
        if let Some(previous) = state.index.take() {
            state.retained_bytes = state.retained_bytes.saturating_sub(previous.retained_bytes());
        }
        if state
            .retained_bytes
            .checked_add(index.retained_bytes())
            .is_some_and(|total| total <= self.cache.max_bytes)
        {
            state.retained_bytes += index.retained_bytes();
            state.index = Some(index);
            state.index_attempt = None;
        }
    }

    fn hydrate_persistent_index(
        &self,
        selected: &AuthoritySelectedClosure,
    ) -> Option<Arc<CachedAncestry>> {
        if self.cache.max_bytes == 0 {
            return None;
        }
        let head = self.authority_head?;
        let storage_root = self.storage_root?;
        if let Ok(state) = self.cache.state.try_lock()
            && state
                .scope
                .as_ref()
                .is_some_and(|stored| stored.matches(self.scope))
            && let Some(existing) = &state.index
            && existing.covers_persistent_head(head, selected)
        {
            self.cache
                .persistent_index_hits
                .fetch_add(1, Ordering::Relaxed);
            return Some(Arc::clone(existing));
        }
        let loaded = persistent::load_verified_cached_ancestry(
            storage_root,
            self.scope,
            head,
            selected,
        )?;
        self.cache.persistent_loads.fetch_add(1, Ordering::Relaxed);
        self.cache
            .persistent_index_hits
            .fetch_add(1, Ordering::Relaxed);
        self.install_persistent_index(Arc::clone(&loaded));
        Some(loaded)
    }

    /// Answer a fast-forward `is_ancestor` check directly from a verified
    /// persisted `GRAPH-001` index if one is present for `authority_head`.
    /// Returns `None` if no persisted index is available or covers both tips,
    /// allowing `branches.rs` to fall back cleanly to its existing path.
    pub(crate) fn indexed_fast_forward(
        &self,
        selected: &AuthoritySelectedClosure,
        ancestor: GitOid,
        tip: GitOid,
        parser: &ParseLimits,
        object_limit: usize,
        checkpoint: impl Fn() -> Result<(), MergeSourceError>,
    ) -> Option<Result<bool, MergeSourceError>> {
        let index = self.hydrate_persistent_index(selected)?;
        if !index.covers(selected, ancestor, tip) {
            return None;
        }
        // Validate ancestor membership and read-cost bounds even if
        // generation-number pruning answers in O(1) without traversing edges.
        if let Err(err) = checkpoint() {
            return Some(Err(err));
        }
        if !selected.closure().objects().contains(&ancestor) {
            return Some(Err(MergeSourceError::OutsideSelection));
        }
        let Ok(anc_ord) = index.index.identities().binary_search(&ancestor) else {
            return None;
        };
        if !index.costs[anc_ord].fits(parser, object_limit) {
            return Some(Err(MergeSourceError::BudgetExceeded));
        }
        let mut scratch = AncestryQueryScratch::default();
        let limits = MergeBaseLimits {
            max_commits: index.index.commit_count().max(1),
            max_edges: index.index.edge_count().max(1),
        };
        match index.index.is_ancestor_with_visits(
            &ancestor,
            &tip,
            &mut scratch,
            limits,
            &checkpoint,
            |id| {
                checkpoint()?;
                if !selected.closure().objects().contains(id) {
                    return Err(MergeSourceError::OutsideSelection);
                }
                let ordinal = index
                    .index
                    .identities()
                    .binary_search(id)
                    .map_err(|_| MergeSourceError::InvalidObject(*id))?;
                if !index.costs[ordinal].fits(parser, object_limit) {
                    return Err(MergeSourceError::BudgetExceeded);
                }
                checkpoint()
            },
        ) {
            Ok(answer) => Some(Ok(answer)),
            Err(MergeBaseError::Source(err)) => Some(Err(err)),
            Err(_) => None,
        }
    }

    /// Answer an admission `is_ancestor` query directly from a verified
    /// persisted `GRAPH-001` index while enforcing selected-closure membership,
    /// staged-byte exclusion, parser/object limits, and cancellation checks.
    /// Returns `Ok(None)` if no persisted index covers both commits, if any
    /// visited commit is staged, or if the query hits graph ceilings (letting
    /// the canonical frontier walk evaluate its exact budget).
    pub(crate) fn indexed_is_ancestor_for_admission<E>(
        &self,
        selected: &AuthoritySelectedClosure,
        ancestor: GitOid,
        tip: GitOid,
        bounds: &IndexedAncestryLimits<'_>,
        is_staged: impl Fn(&GitOid) -> bool,
        mut checkpoint: impl FnMut() -> Result<(), E>,
    ) -> AdmissionIndexedOutcome<E> {
        enum VisitStop<E> {
            Fallback,
            OutsideSelection,
            BudgetExceeded,
            Stopped(E),
        }

        if is_staged(&ancestor) || is_staged(&tip) {
            return AdmissionIndexedOutcome::Fallback;
        }
        let Some(index) = self.hydrate_persistent_index(selected) else {
            return AdmissionIndexedOutcome::Fallback;
        };
        if !index.covers(selected, ancestor, tip) {
            return AdmissionIndexedOutcome::Fallback;
        }
        if let Err(err) = checkpoint() {
            return AdmissionIndexedOutcome::Stopped(err);
        }
        if !selected.closure().objects().contains(&ancestor) {
            return AdmissionIndexedOutcome::OutsideSelection;
        }
        let Ok(anc_ord) = index.index.identities().binary_search(&ancestor) else {
            return AdmissionIndexedOutcome::Fallback;
        };
        if !index.costs[anc_ord].fits(bounds.parser, bounds.object_limit) {
            return AdmissionIndexedOutcome::BudgetExceeded;
        }
        let mut scratch = AncestryQueryScratch::default();
        let checkpoint_cell = std::cell::RefCell::new(&mut checkpoint);
        match index.index.is_ancestor_with_visits(
            &ancestor,
            &tip,
            &mut scratch,
            bounds.limits,
            || (checkpoint_cell.borrow_mut())().map_err(VisitStop::Stopped),
            |id| {
                (checkpoint_cell.borrow_mut())().map_err(VisitStop::Stopped)?;
                if is_staged(id) {
                    return Err(VisitStop::Fallback);
                }
                if !selected.closure().objects().contains(id) {
                    return Err(VisitStop::OutsideSelection);
                }
                let ordinal = index
                    .index
                    .identities()
                    .binary_search(id)
                    .map_err(|_| VisitStop::Fallback)?;
                if !index.costs[ordinal].fits(bounds.parser, bounds.object_limit) {
                    return Err(VisitStop::BudgetExceeded);
                }
                (checkpoint_cell.borrow_mut())().map_err(VisitStop::Stopped)
            },
        ) {
            Ok(answer) => AdmissionIndexedOutcome::Answer(answer),
            Err(MergeBaseError::Source(VisitStop::Stopped(err))) => {
                AdmissionIndexedOutcome::Stopped(err)
            }
            Err(MergeBaseError::Source(VisitStop::OutsideSelection)) => {
                AdmissionIndexedOutcome::OutsideSelection
            }
            Err(MergeBaseError::Source(VisitStop::BudgetExceeded)) => {
                AdmissionIndexedOutcome::BudgetExceeded
            }
            Err(MergeBaseError::Source(VisitStop::Fallback)) | Err(_) => {
                AdmissionIndexedOutcome::Fallback
            }
        }
    }

    pub(super) fn indexed_is_ancestor_with_work(
        &self,
        selected: &AuthoritySelectedClosure,
        ancestor: GitOid,
        tip: GitOid,
        bounds: &IndexedAncestryLimits<'_>,
        checkpoint: impl Fn() -> Result<(), GraphAncestryRefusal>,
    ) -> Result<Option<(bool, AncestryQueryWork)>, GraphAncestryRefusal> {
        let Some(index) = self.hydrate_persistent_index(selected) else {
            return Ok(None);
        };
        if !index.covers(selected, ancestor, tip) {
            return Ok(None);
        }
        checkpoint()?;
        if !selected.closure().objects().contains(&ancestor) {
            return Err(GraphAncestryRefusal::ObjectInvalid {
                oid: ancestor,
                detail: "ancestor outside authority-selected closure".into(),
            });
        }
        let Ok(anc_ord) = index.index.identities().binary_search(&ancestor) else {
            return Ok(None);
        };
        if !index.costs[anc_ord].fits(bounds.parser, bounds.object_limit) {
            return Err(GraphAncestryRefusal::BudgetExceeded {
                detail: format!("commit {ancestor} exceeds parser/object limits"),
            });
        }
        let mut scratch = AncestryQueryScratch::default();
        match index.index.is_ancestor_with_visits(
            &ancestor,
            &tip,
            &mut scratch,
            bounds.limits,
            &checkpoint,
            |id| {
                checkpoint()?;
                if !selected.closure().objects().contains(id) {
                    return Err(GraphAncestryRefusal::ObjectInvalid {
                        oid: *id,
                        detail: "commit outside authority-selected closure".into(),
                    });
                }
                let ordinal = index.index.identities().binary_search(id).map_err(|_| {
                    GraphAncestryRefusal::ObjectInvalid {
                        oid: *id,
                        detail: "missing indexed commit ordinal".into(),
                    }
                })?;
                if !index.costs[ordinal].fits(bounds.parser, bounds.object_limit) {
                    return Err(GraphAncestryRefusal::BudgetExceeded {
                        detail: format!("commit {id} exceeds parser/object limits"),
                    });
                }
                checkpoint()
            },
        ) {
            Ok(answer) => Ok(Some((answer, scratch.work()))),
            Err(MergeBaseError::Source(err)) => Err(err),
            Err(_) => Ok(None),
        }
    }

    pub(super) fn indexed_merge_bases_with_work(
        &self,
        selected: &AuthoritySelectedClosure,
        left: GitOid,
        right: GitOid,
        bounds: &IndexedAncestryLimits<'_>,
        checkpoint: impl Fn() -> Result<(), GraphAncestryRefusal>,
    ) -> Result<Option<(Vec<GitOid>, AncestryQueryWork)>, GraphAncestryRefusal> {
        let Some(index) = self.hydrate_persistent_index(selected) else {
            return Ok(None);
        };
        if !index.covers(selected, left, right) {
            return Ok(None);
        }
        let mut scratch = AncestryQueryScratch::default();
        match index.index.merge_bases_all_with_visits(
            &left,
            &right,
            &mut scratch,
            bounds.limits,
            &checkpoint,
            |id| {
                checkpoint()?;
                if !selected.closure().objects().contains(id) {
                    return Err(GraphAncestryRefusal::ObjectInvalid {
                        oid: *id,
                        detail: "commit outside authority-selected closure".into(),
                    });
                }
                let ordinal = index.index.identities().binary_search(id).map_err(|_| {
                    GraphAncestryRefusal::ObjectInvalid {
                        oid: *id,
                        detail: "missing indexed commit ordinal".into(),
                    }
                })?;
                if !index.costs[ordinal].fits(bounds.parser, bounds.object_limit) {
                    return Err(GraphAncestryRefusal::BudgetExceeded {
                        detail: format!("commit {id} exceeds parser/object limits"),
                    });
                }
                checkpoint()
            },
        ) {
            Ok(MergeBaseResult::Bases(bases)) => Ok(Some((bases, scratch.work()))),
            Ok(MergeBaseResult::NoCommonAncestor) => Ok(Some((Vec::new(), scratch.work()))),
            Err(MergeBaseError::Source(err)) => Err(err),
            Err(_) => Ok(None),
        }
    }

    pub(crate) fn indexed_merge_bases(
        &self,
        selected: &AuthoritySelectedClosure,
        left: GitOid,
        right: GitOid,
        limits: MergeBaseLimits,
        parser: &ParseLimits,
        object_limit: usize,
        checkpoint: impl Fn() -> Result<(), MergeSourceError>,
        mut charge: impl FnMut(GitOid, usize) -> Result<(), MergeSourceError>,
    ) -> Option<MergeBaseQueryResult<GitOid, MergeSourceError>> {
        let index = if let Some(persistent) = self.hydrate_persistent_index(selected)
            && persistent.covers(selected, left, right)
        {
            persistent
        } else {
            match self
                .cache
                .selected_index(self.scope, selected, left, right, &checkpoint)
            {
                Ok(Some(index)) => index,
                Ok(None) => return None,
                Err(error) => return Some(Err(MergeBaseError::Source(error))),
            }
        };
        let mut scratch = AncestryQueryScratch::default();
        Some(index.index.merge_bases_all_with_visits(
            &left,
            &right,
            &mut scratch,
            limits,
            &checkpoint,
            |id| {
                checkpoint()?;
                if !selected.closure().objects().contains(id) {
                    return Err(MergeSourceError::OutsideSelection);
                }
                let ordinal = index
                    .index
                    .identities()
                    .binary_search(id)
                    .map_err(|_| MergeSourceError::InvalidObject(*id))?;
                let cost = &index.costs[ordinal];
                if !cost.fits(parser, object_limit) {
                    return Err(MergeSourceError::BudgetExceeded);
                }
                charge(*id, cost.body_bytes)?;
                checkpoint()
            },
        ))
    }
}

#[cfg(test)]
mod tests;
