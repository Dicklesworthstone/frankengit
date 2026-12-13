//! One bounded maintenance attempt, separate from reads and repository writes.
//!
//! Canonical source chooses the target; the verified index head chooses one
//! predecessor. Neither observation is refreshed after preparation starts.
use crate::source_retrieval::IndexCoverage;
use crate::{
    ClosureSelectionSource, NodeRequestContext, NodeWorkspaceRefusal, OneNode,
    PackContextCheckpoint, checkpoint_pack_context,
};
use fgit_forge::source_browse::SourceBrowseError;
use fgit_forge::source_search::SearchLimits;
use fgit_graph::lexical::{
    IndexError, LexicalError, LexicalIndexStore, LexicalReadLimits, LexicalSource,
    LexicalTokenProfile,
};
use fgit_graph::{GenerationActivation, GraphGenerationId};
use fgit_types::cell::{ReadMode, admits_read, admits_staging_intake};
use fgit_types::{RefName, RepositoryAuthorityHeadId};

use super::super::super::{search_error, workspace_request_live};
use super::super::index_error;

/// A stop observed before either builder runs, in the workspace's one
/// cancellation vocabulary. Nothing has been staged or published at these
/// points, so the attempt drained cleanly: a cancelled authority or index
/// READ is reported as `Cancelled`, never as an ambiguous store refusal.
fn stopped(request: &NodeRequestContext) -> Result<(), NodeWorkspaceRefusal> {
    match checkpoint_pack_context(request.authority()) {
        PackContextCheckpoint::Live => Ok(()),
        PackContextCheckpoint::Stopped { budget_exhaustion } => {
            Err(NodeWorkspaceRefusal::Cancelled {
                exhaustion: budget_exhaustion,
            })
        }
    }
}

impl OneNode {
    /// Ensure one visible reference has an index for the source selected by
    /// this invocation. This explicitly authorizes local maintenance, unlike
    /// an HTTP read or an explicit-predecessor `build`/`refresh` request.
    ///
    /// Returns the source and activation already current, or builds genesis
    /// or refreshes the exact observed predecessor. A current index performs
    /// no source-blob reads, posting scan, staging or generation advance. Its
    /// manifest/catalogs are verified; this no-op is not a full payload audit.
    ///
    /// `minimum` is an independently retained index checkpoint. It must be
    /// resolved before any build, so a missing or rolled-back index never
    /// silently becomes a new genesis. `expected_head` optionally pins the
    /// canonical source observation (for a controller processing a known head).
    ///
    /// This is ONE attempt: source movement, CAS races, corruption, resource
    /// exhaustion and cancellation are returned without selecting a new basis.
    /// Publication uncertainty retains the original candidate through
    /// `SourceIndexPublication`. A subsequent controller invocation is not
    /// evidence that an unresolved earlier publication failed.
    pub async fn reconcile_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        minimum: Option<&GenerationActivation>,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.reconcile_source_index_guarded_local_in(
            request,
            reference,
            expected_head,
            minimum,
            limits,
            read_limits,
            &mut |_| Ok(()),
        )
        .await
    }

    /// Reconcile through a durable candidate barrier. A current-index no-op
    /// never calls the barrier. Genesis and refresh delegate to the SAME
    /// guarded native builders; neither can publish before the callback returns
    /// Ok. Source/index pins, minimum checkpoints, and cancellation retain the
    /// unguarded entrypoint's semantics. No callback follows confirmed success.
    pub async fn reconcile_source_index_guarded_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        minimum: Option<&GenerationActivation>,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.reconcile_source_index_with_coverage_local_in(
            request,
            reference,
            expected_head,
            minimum,
            limits,
            read_limits,
            before_publish,
        )
        .await
        .map(|(source, activation, _)| (source, activation))
    }

    /// Same guarded attempt, including the omissions from the exact current
    /// or newly activated manifest. No second generation selection occurs.
    pub async fn reconcile_source_index_with_coverage_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        minimum: Option<&GenerationActivation>,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<(LexicalSource, GenerationActivation, IndexCoverage), NodeWorkspaceRefusal> {
        self.reconcile_source_index_with_metadata_local_in(
            request,
            reference,
            expected_head,
            minimum,
            limits,
            read_limits,
            None,
            before_publish,
        )
        .await
        .map(|(source, activation, coverage, _)| (source, activation, coverage))
    }

    /// An explicit profile selects genesis and constrains both no-op and refresh.
    /// Without a pin, preserve legacy ASCII genesis and inherit any predecessor.
    /// Only an explicit rebuild can migrate an existing index. Return metadata
    /// from this observation even if a subsequent rebuild races with the reply.
    pub async fn reconcile_source_index_with_metadata_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        minimum: Option<&GenerationActivation>,
        limits: SearchLimits,
        read_limits: LexicalReadLimits,
        required_profile: Option<LexicalTokenProfile>,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<
        (
            LexicalSource,
            GenerationActivation,
            IndexCoverage,
            LexicalTokenProfile,
        ),
        NodeWorkspaceRefusal,
    > {
        limits.validate().map_err(search_error)?;
        stopped(request)?;
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        admits_staging_intake(self.cell_state()).map_err(NodeWorkspaceRefusal::Cell)?;
        let selected = match self.materialize_admission_in(request).await {
            Ok(selected) => selected,
            Err(error) => {
                stopped(request)?;
                return Err(NodeWorkspaceRefusal::Authority(Box::new(error)));
            }
        };
        stopped(request)?;
        // Current canonical visibility is checked BEFORE any index metadata.
        if selected.snapshot().hidden_refs.hides(reference.as_bytes()) {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        let commit = *selected
            .snapshot()
            .refs
            .get(reference)
            .ok_or(NodeWorkspaceRefusal::RefUnavailable)?;
        let head = selected.basis().id();
        if expected_head.is_some_and(|expected| expected != head) {
            return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                SourceBrowseError::SnapshotMoved,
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
        let forge_position = selected.basis().body().forge_position_root;
        let _pin = if let Some(head_key) = self.lexical_head_key_for(reference) {
            self.pin_active_index_head_in(request, &head_key)
                .await
                .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?
        } else {
            None
        };
        let derived_store = self.derived_index_store();
        let store =
            LexicalIndexStore::new(&derived_store, self.lexical_namespace(), reference.clone())
                .map_err(index_error)?
                .with_read_cache(
                    std::sync::Arc::clone(&self.service_config.lexical_read_cache),
                    self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
                );
        let mut request_live = || workspace_request_live(request);
        let previous = match store
            .select_async(
                request.authority(),
                None,
                minimum,
                read_limits,
                &mut request_live,
            )
            .await
        {
            Ok(index) => Some(index),
            // Only a genuinely uninitialized index, without an unresolved
            // checkpoint, may select genesis. Corruption is never a cache miss.
            Err(IndexError::Uninitialized) if minimum.is_none() => None,
            Err(error) => {
                stopped(request)?;
                return Err(index_error(error));
            }
        };
        stopped(request)?;
        if let Some(index) = &previous {
            if required_profile.is_some_and(|profile| profile != index.token_profile()) {
                return Err(index_error(LexicalError::Invalid("token profile mismatch")));
            }
            let source = index.source();
            if source.source_head == head
                && source.commit == commit
                && source.source_rcr == rcr
                && source.forge_position_root == forge_position
            {
                let coverage = IndexCoverage::from_sizes(index.omitted_source_sizes());
                return Ok((
                    source.clone(),
                    index.activation().clone(),
                    coverage,
                    index.token_profile(),
                ));
            }
        }
        let predecessor = previous
            .as_ref()
            .map(|index| index.activation().generation_id);
        drop(previous);
        drop(selected);
        // Each native builder revalidates these pins inside its own complete
        // TreeFS selection. A write after the observation above cannot be
        // silently accepted as the target of this same attempt.
        match predecessor {
            None => {
                let profile = required_profile.unwrap_or(LexicalTokenProfile::AsciiWordV1);
                self.build_source_index_with_coverage_local_in(
                    request,
                    reference,
                    Some(head),
                    Some(commit),
                    None,
                    limits,
                    before_publish,
                    profile,
                )
                .await
                .map(|(source, activation, coverage)| (source, activation, coverage, profile))
            }
            Some(predecessor) => self
                .refresh_source_index_with_metadata_local_in(
                    request,
                    reference,
                    Some(head),
                    Some(commit),
                    predecessor,
                    limits,
                    read_limits,
                    before_publish,
                )
                .await
                .map(|(source, activation, _stats, coverage, profile)| {
                    (source, activation, coverage, profile)
                }),
        }
        // No cancellation probe after the builder confirms root publication.
    }
}
