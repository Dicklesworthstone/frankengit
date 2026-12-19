#![forbid(unsafe_code)]
//! Revalidate one immutable lexical generation against current native source.
//!
//! Repository metadata may advance without changing a branch's Git commit.
//! That does not change its complete path/blob inventory or lexical postings.
//! This explicit profile preserves the index's ORIGINAL provenance and returns
//! the independently authenticated current source separately. It neither
//! rewrites a generation stamp nor relaxes the existing exact-source readers.

use crate::{
    ClosureSelectionSource, NodeRequestContext, NodeWorkspaceRefusal, OneNode,
    PackContextCheckpoint, checkpoint_pack_context,
};
use fgit_forge::source_browse::SourceBrowseError;
pub use fgit_graph::GenerationActivation;
use fgit_graph::lexical::{
    IndexError, LexicalError, LexicalIndexStore, LexicalNamespace, LexicalSelection,
};
// Re-export the owned graph types used by this public node boundary.
pub use fgit_graph::lexical::{
    IndexedLexicalReport, LexicalChannel, LexicalOmission, LexicalOmissionReason, LexicalQuery,
    LexicalQueryLimits, LexicalReadLimits, LexicalSource, LexicalTokenProfile, MAX_INDEX_BYTES,
    MAX_SOURCE_BYTES, OMISSION_PROFILE, RANKED_PROFILE, RARITY_SCALE, RankedLexicalReport,
    RankedLexicalScore,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitOid, RefName, RepositoryAuthorityHeadId};

pub const PROFILE: &str = "source-lexical-revalidated-v1";

mod ranked;
pub use ranked::RevalidatedRankedIndexReport;

/// Read permission must already cover the whole repository. Terms, path
/// prefixes, source pins and generation checkpoints never grant permission.
/// A continuation must repeat its query, exact current-source pins and original
/// generation; a head change between pages is still a typed refusal.
#[derive(Clone, Debug)]
pub struct RevalidatedIndexRequest<'a> {
    pub reference: &'a RefName,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub expected_commit: Option<GitOid>,
    pub generation: Option<&'a GenerationActivation>,
    pub minimum: Option<&'a GenerationActivation>,
    pub query: &'a LexicalQuery,
    pub after: Option<u64>,
    pub query_limits: LexicalQueryLimits,
    pub read_limits: LexicalReadLimits,
}

impl<'a> RevalidatedIndexRequest<'a> {
    #[must_use]
    pub fn new(reference: &'a RefName, query: &'a LexicalQuery) -> Self {
        Self {
            reference,
            expected_head: None,
            expected_commit: None,
            generation: None,
            minimum: None,
            query,
            after: None,
            query_limits: LexicalQueryLimits::default(),
            read_limits: LexicalReadLimits::default(),
        }
    }
}

/// One checked generation and two explicitly distinct source observations.
/// The source in `index()` is still exactly the one committed by the original
/// generation. `current_source()` is the authority basis used to authorize this
/// invocation and verify the same native commit/tree. It is not a promise of
/// freshness at response time, a retention pin, or a new generation activation.
#[derive(Clone, Debug)]
pub struct RevalidatedIndexReport {
    current_source: LexicalSource,
    index: IndexedLexicalReport,
}

impl RevalidatedIndexReport {
    #[must_use]
    pub const fn current_source(&self) -> &LexicalSource {
        &self.current_source
    }

    #[must_use]
    pub const fn index(&self) -> &IndexedLexicalReport {
        &self.index
    }

    #[must_use]
    pub fn has_distinct_provenance(&self) -> bool {
        self.current_source != self.index.source
    }
}

fn index_error(error: impl Into<IndexError>) -> NodeWorkspaceRefusal {
    NodeWorkspaceRefusal::SourceIndex(Box::new(error.into()))
}

fn live(request: &NodeRequestContext) -> Result<(), NodeWorkspaceRefusal> {
    match checkpoint_pack_context(request.authority()) {
        PackContextCheckpoint::Stopped { budget_exhaustion } => {
            Err(NodeWorkspaceRefusal::Cancelled {
                exhaustion: budget_exhaustion,
            })
        }
        _ => Ok(()),
    }
}

// Equality of a bare tree or repository ID is insufficient. In particular a
// recreated repository, another ref or another native hash domain cannot reuse
// the generation. Both sources have already been verified by their owners.
pub(crate) fn same_native_source(
    indexed: &LexicalSource,
    current: &LexicalSource,
) -> Result<(), NodeWorkspaceRefusal> {
    if indexed.namespace != current.namespace || indexed.reference != current.reference {
        return Err(index_error(IndexError::SourceMismatch));
    }
    if indexed.commit != current.commit || indexed.tree != current.tree {
        return Err(NodeWorkspaceRefusal::SourceIndexStale);
    }
    if indexed.source_head == current.source_head
        && (indexed.source_rcr != current.source_rcr
            || indexed.forge_position_root != current.forge_position_root)
    {
        // Equal head identities cannot legitimately select contradictory roots.
        return Err(index_error(IndexError::SourceMismatch));
    }
    Ok(())
}

impl OneNode {
    /// Query persisted postings for the currently authorized native commit even
    /// when unrelated repository metadata changed since index construction.
    /// This is an explicit trusted-local/independently-authorized transport
    /// boundary, NOT authentication or a grant derived from an old index.
    ///
    /// The current head/visibility are selected first. The existing native
    /// browser then verifies the commit and root tree under those EXACT pins,
    /// before any historical index metadata is read. A concurrent change
    /// between those observations refuses; neither observation is retried.
    /// Both reads share this request's budget and cancellation context.
    ///
    /// Only exact namespace/ref/commit/tree equality permits reuse. The selected
    /// generation, its ancestry/checkpoints, catalogs and visited posting
    /// payloads retain their ordinary commitment/resource checks. No source
    /// blobs are scanned, no generation is built, and nothing is published.
    pub async fn search_source_index_revalidated_local_in(
        &self,
        request: &NodeRequestContext,
        query: RevalidatedIndexRequest<'_>,
    ) -> Result<RevalidatedIndexReport, NodeWorkspaceRefusal> {
        let (current_source, selected_index, _pin) = match self
            .select_current_lexical_index_in(request, &query)
            .await
        {
            Ok(selected) => selected,
            Err(
                err @ (NodeWorkspaceRefusal::SourceIndexStale
                | NodeWorkspaceRefusal::SourceIndex(_)),
            ) => {
                let _ = self.evaluate_degradation(
                    crate::degradation_runtime::FailureClass::ProjectionGenerationLost,
                    crate::degradation_runtime::ServiceAction::Forbidden(
                        crate::degradation_runtime::ForbiddenBehavior::ClaimFreshGenerationOrPromoteProjection,
                    ),
                );
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        let derived_store = self.derived_index_store();
        let store = LexicalIndexStore::new(
            &derived_store,
            current_source.namespace,
            query.reference.clone(),
        )
        .map_err(index_error)?
        .with_read_cache(
            std::sync::Arc::clone(&self.service_config.lexical_read_cache),
            self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
        );
        let mut request_live = || live(request).is_ok();
        let index = store
            .search_async(
                request.authority(),
                &selected_index,
                query.query,
                query.after,
                query.read_limits,
                query.query_limits,
                &mut request_live,
            )
            .await
            .map_err(|err| {
                let _ = self.evaluate_degradation(
                    crate::degradation_runtime::FailureClass::ProjectionGenerationLost,
                    crate::degradation_runtime::ServiceAction::Forbidden(
                        crate::degradation_runtime::ForbiddenBehavior::ClaimFreshGenerationOrPromoteProjection,
                    ),
                );
                index_error(err)
            })?;
        live(request)?;
        Ok(RevalidatedIndexReport {
            current_source,
            index,
        })
    }

    // Both lexical profiles share exactly the same current authority,
    // visibility, native identity, generation and checkpoint admission.
    async fn select_current_lexical_index_in(
        &self,
        request: &NodeRequestContext,
        query: &RevalidatedIndexRequest<'_>,
    ) -> Result<
        (
            LexicalSource,
            LexicalSelection,
            Option<crate::storage_maintenance::IndexGenerationPin>,
        ),
        NodeWorkspaceRefusal,
    > {
        live(request)?;
        query.query_limits.validate().map_err(index_error)?;
        if query.after.is_some()
            && (query.generation.is_none()
                || query.expected_head.is_none()
                || query.expected_commit.is_none())
        {
            return Err(index_error(LexicalError::Invalid(
                "continuation requires exact source and generation",
            )));
        }
        if query
            .expected_commit
            .is_some_and(|id| id.is_zero() || id.algorithm() != self.object_format)
        {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
        live(request)?;
        if selected
            .snapshot()
            .hidden_refs
            .hides(query.reference.as_bytes())
        {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        let commit = *selected
            .snapshot()
            .refs
            .get(query.reference)
            .ok_or(NodeWorkspaceRefusal::RefUnavailable)?;
        let head = selected.basis().id();
        if query.expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                SourceBrowseError::SnapshotMoved,
            )));
        }
        if query
            .expected_commit
            .is_some_and(|expected| expected != commit)
        {
            return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                SourceBrowseError::CommitMoved,
            )));
        }
        let rcr = match selected.selected_closure().source() {
            ClosureSelectionSource::RepositoryCommit(rcr)
            | ClosureSelectionSource::CumulativeHistory { latest: rcr, .. }
            | ClosureSelectionSource::CapsuleCheckpoint {
                latest: Some(rcr), ..
            } => rcr,
            ClosureSelectionSource::EmptyGenesis
            | ClosureSelectionSource::CapsuleCheckpoint { latest: None, .. } => {
                return Err(NodeWorkspaceRefusal::RefUnavailable);
            }
        };
        let forge_position_root = selected.basis().body().forge_position_root;
        drop(selected);
        let (verified_head, verified_rcr, verified_commit, root_tree) = self
            .verify_current_root_tree_local_in(request, query.reference, head, commit)
            .await?;
        live(request)?;
        if verified_head != head
            || verified_commit != commit
            || verified_rcr != rcr
            || root_tree.is_zero()
            || root_tree.algorithm() != self.object_format
        {
            return Err(index_error(IndexError::SourceMismatch));
        }
        let current_source = LexicalSource {
            namespace: LexicalNamespace {
                tenant: self.tenant_id,
                repository: self.repository_id,
                incarnation: self.repository_incarnation_id(),
                object_format: self.object_format,
            },
            reference: query.reference.clone(),
            source_head: head,
            source_rcr: rcr,
            forge_position_root,
            commit,
            tree: root_tree,
        };
        let _initial_pin = if let Some(exact) = query.generation {
            Some(
                self.pin_index_generation(exact.generation_id)
                    .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?,
            )
        } else if let Some(head_key) = self.lexical_head_key_for(query.reference) {
            self.pin_active_index_head_in(request, &head_key)
                .await
                .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?
        } else {
            None
        };
        let derived_store = self.derived_index_store();
        let store = LexicalIndexStore::new(
            &derived_store,
            current_source.namespace,
            query.reference.clone(),
        )
        .map_err(index_error)?
        .with_read_cache(
            std::sync::Arc::clone(&self.service_config.lexical_read_cache),
            self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
        );
        let mut request_live = || live(request).is_ok();
        let selected_index = store
            .select_async(
                request.authority(),
                query.generation,
                query.minimum,
                query.read_limits,
                &mut request_live,
            )
            .await
            .map_err(index_error)?;
        // Pin the exact selected generation BEFORE `derived_store` drops so
        // callers executing `search_async` / `search_ranked_async` retain a
        // continuous GC pin even if the head advanced between `_initial_pin`
        // and `select_async`.
        let selected_pin = self
            .pin_index_generation(selected_index.activation().generation_id)
            .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?;
        same_native_source(selected_index.source(), &current_source)?;
        live(request)?;
        Ok((current_source, selected_index, Some(selected_pin)))
    }
}

#[cfg(test)]
mod tests;

/// Model-free multi-channel reads with current-source revalidation.
pub mod initial;
