//! Native path-scoped lexical indexing. Whole-repository index entrypoints
//! remain unchanged; these methods require explicit immutable coverage and
//! use separately identified generation heads. Caller must already have
//! trusted-local repository authority. Coverage never grants source access.
use super::{
    ClosureSelectionSource, Format, GenerationActivation, GenerationReadLimits, GenerationRecovery,
    GitOid, GraphGenerationId, InventoryRequest, LexicalError, LexicalQuery, LexicalQueryLimits,
    LexicalReadLimits, LexicalSource, LexicalTokenProfile, NodeRequestContext,
    NodeWorkspaceRefusal, OneNode, ReadMode, RefName, RepositoryAuthorityHeadId, SearchCase,
    SearchLimits, Sha1, Sha256, SourceQuery, admits_read, index_error, live, search_error,
    segments, workspace_request_live,
};
use crate::source_retrieval::IndexCoverage;
use fgit_graph::lexical::scoped::{
    LexicalScope, PreparedScopedLexicalIndex, ScopedLexicalIndexStore, ScopedLexicalReport,
};

impl OneNode {
    /// Build EVERY regular file in the explicit scope, not the entire tree.
    /// Separate scope identity prevents replacement of an unscoped index.
    /// None requires an uninitialized scoped head; a rebuild requires its exact
    /// predecessor. Source pins and finite build budgets retain their meaning.
    pub async fn build_scoped_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_scoped_source_index_guarded_local_in(
            request,
            reference,
            scope,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            &mut |_| Ok(()),
        )
        .await
    }

    /// Build with explicit token semantics; legacy entrypoints remain ASCII.
    pub async fn build_scoped_source_index_with_profile_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        token_profile: LexicalTokenProfile,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_scoped_source_index_guarded_with_profile_local_in(
            request,
            reference,
            scope,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            &mut |_| Ok(()),
            token_profile,
        )
        .await
    }

    /// Build with a caller-owned write-ahead publication barrier. After complete
    /// native preparation, call `before_publish` exactly once with the original
    /// candidate BEFORE this invocation stages any index payload or attempts a
    /// root write. An error from the barrier prevents those effects entirely.
    ///
    /// The callback owns durable recording and must finish it before returning
    /// Ok. It cannot change source, predecessor, or candidate. This synchronous
    /// local callback must be bounded; it is not a remote authorization grant.
    /// After Ok, interruptions require original-candidate recovery, even when
    /// cancellation or a backend refusal happens before the root write.
    pub async fn build_scoped_source_index_guarded_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_scoped_source_index_guarded_with_profile_local_in(
            request,
            reference,
            scope,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            before_publish,
            LexicalTokenProfile::AsciiWordV1,
        )
        .await
    }

    /// Explicit-profile counterpart of the same write-ahead publication boundary.
    pub async fn build_scoped_source_index_guarded_with_profile_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
        token_profile: LexicalTokenProfile,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_scoped_source_index_with_coverage_local_in(
            request,
            reference,
            scope,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            before_publish,
            token_profile,
        )
        .await
        .map(|(source, activation, _)| (source, activation))
    }

    /// Same guarded publication as [`Self::build_scoped_source_index_guarded_with_profile_local_in`],
    /// with omission totals from the exact generation that was activated.
    pub async fn build_scoped_source_index_with_coverage_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
        token_profile: LexicalTokenProfile,
    ) -> Result<(LexicalSource, GenerationActivation, IndexCoverage), NodeWorkspaceRefusal> {
        live(request)?;
        fgit_types::cell::admits_staging_intake(self.cell_state())
            .map_err(NodeWorkspaceRefusal::Cell)?;
        if expected_commit.is_some_and(|id| id.is_zero() || id.algorithm() != self.object_format) {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        // SourceQuery supplies explicit inventory coverage, not a literal scan.
        // No literal matcher runs and no search result limit truncates intake.
        let query = InventoryRequest(
            SourceQuery::new(b"index", SearchCase::Exact, scope.prefixes())
                .map_err(search_error)?,
        );
        let (head, forge_position_root, mut inventory) = match self.object_format {
            Format::Sha1 => {
                self.select_source_local_format::<Sha1, _>(
                    request,
                    reference,
                    expected_head,
                    expected_commit,
                    &query,
                    limits,
                )
                .await?
            }
            Format::Sha256 => {
                self.select_source_local_format::<Sha256, _>(
                    request,
                    reference,
                    expected_head,
                    expected_commit,
                    &query,
                    limits,
                )
                .await?
            }
        };
        live(request)?;
        let source = LexicalSource {
            namespace: self.lexical_namespace(),
            reference: reference.clone(),
            source_head: head,
            source_rcr: inventory.source.source_rcr,
            forge_position_root,
            commit: inventory.source.source_commit,
            tree: inventory.source.source_tree,
        };
        let mut request_live = || workspace_request_live(request);
        let mut omissions = std::mem::take(&mut inventory.omissions);
        let parts = segments(
            source.namespace,
            &inventory.documents,
            token_profile,
            &mut omissions,
            &mut request_live,
        )
        .map_err(index_error)?;
        let excluded = inventory.source.non_regular_entries;
        drop(inventory); // Source file buffers are not retained during async staging.
        let prepared = PreparedScopedLexicalIndex::with_profile(
            token_profile,
            source.clone(),
            scope.clone(),
            parts,
            excluded,
            omissions,
            &mut request_live,
        )
        .map_err(index_error)?;
        let derived_store = self.derived_index_store();
        let store = ScopedLexicalIndexStore::new(
            &derived_store,
            source.namespace,
            reference.clone(),
            scope.clone(),
        )
        .map_err(index_error)?
        .with_read_cache(
            std::sync::Arc::clone(&self.service_config.lexical_read_cache),
            self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
        );
        let coverage =
            IndexCoverage::from_sizes(prepared.omissions().iter().map(|row| row.source_bytes));
        let candidate = store
            .candidate_id(&prepared, predecessor)
            .map_err(index_error)?;
        live(request)?;
        before_publish(candidate)?; // No index staging has occurred in this invocation.
        let _build_fence = self
            .acquire_index_build_fence()
            .map_err(|_| index_error(LexicalError::Invalid("index build fence")))?;
        let activation = store
            .publish_async(
                request.authority(),
                &prepared,
                predecessor,
                &mut request_live,
            )
            .await
            .map_err(|error| NodeWorkspaceRefusal::SourceIndexPublication {
                candidate,
                error: Box::new(error),
            })?;
        // No await or cancellation probe after confirmed generation publication.
        Ok((source, activation, coverage))
    }

    /// Query only the explicit persisted coverage after selecting current source
    /// and visibility. An old generation is usable only when it describes that
    /// same exact source head/commit/RCR/forge position. No rebuild, old-source
    /// fallback, substring scan, arbitrary object read or repository write.
    pub async fn search_scoped_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        generation: Option<&GenerationActivation>,
        minimum: Option<&GenerationActivation>,
        query: &LexicalQuery,
        after: Option<u64>,
        query_limits: LexicalQueryLimits,
        read_limits: LexicalReadLimits,
    ) -> Result<ScopedLexicalReport, NodeWorkspaceRefusal> {
        live(request)?;
        // A bare document ID is not a stable continuation without its original
        // source and index. The query is repeated explicitly, not changed here.
        if after.is_some()
            && (generation.is_none() || expected_head.is_none() || expected_commit.is_none())
        {
            return Err(index_error(LexicalError::Invalid(
                "continuation requires exact source and generation",
            )));
        }
        if expected_commit.is_some_and(|id| id.is_zero() || id.algorithm() != self.object_format) {
            return Err(NodeWorkspaceRefusal::ObjectFormatMismatch);
        }
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
        live(request)?;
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
                fgit_forge::source_browse::SourceBrowseError::SnapshotMoved,
            )));
        }
        if expected_commit.is_some_and(|expected| expected != commit) {
            return Err(NodeWorkspaceRefusal::SourceBrowse(Box::new(
                fgit_forge::source_browse::SourceBrowseError::CommitMoved,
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
        let _pin = if let Some(exact) = generation {
            Some(
                self.pin_index_generation(exact.generation_id)
                    .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?,
            )
        } else if let Some(head_key) = self.scoped_lexical_head_key_for(reference, scope) {
            self.pin_active_index_head_in(request, &head_key)
                .await
                .map_err(|_| index_error(LexicalError::Invalid("index generation pin")))?
        } else {
            None
        };
        let derived_store = self.derived_index_store();
        let store = ScopedLexicalIndexStore::new(
            &derived_store,
            self.lexical_namespace(),
            reference.clone(),
            scope.clone(),
        )
        .map_err(index_error)?
        .with_read_cache(
            std::sync::Arc::clone(&self.service_config.lexical_read_cache),
            self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
        );
        let mut request_live = || workspace_request_live(request);
        let index = store
            .select_async(
                request.authority(),
                generation,
                minimum,
                read_limits,
                &mut request_live,
            )
            .await
            .map_err(index_error)?;
        let source = index.source();
        if source.source_head != head
            || source.commit != commit
            || source.source_rcr != rcr
            || source.forge_position_root != selected.basis().body().forge_position_root
        {
            return Err(NodeWorkspaceRefusal::SourceIndexStale);
        }
        let report = store
            .search_async(
                request.authority(),
                &index,
                query,
                after,
                read_limits,
                query_limits,
                &mut request_live,
            )
            .await
            .map_err(index_error)?;
        live(request)?;
        Ok(report)
    }

    /// Observe an interrupted SCOPED activation, without retrying the
    /// build or creating a repository transaction. Current ref visibility is
    /// checked before any historical index metadata can be returned.
    pub async fn recover_scoped_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        scope: &LexicalScope,
        candidate: GraphGenerationId,
        minimum: Option<&GenerationActivation>,
        limits: GenerationReadLimits,
    ) -> Result<GenerationRecovery, NodeWorkspaceRefusal> {
        live(request)?;
        admits_read(self.cell_state(), ReadMode::Current).map_err(NodeWorkspaceRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|error| NodeWorkspaceRefusal::Authority(Box::new(error)))?;
        live(request)?;
        if selected.snapshot().hidden_refs.hides(reference.as_bytes())
            || !selected.snapshot().refs.contains_key(reference)
        {
            return Err(NodeWorkspaceRefusal::RefUnavailable);
        }
        let derived_store = self.derived_index_store();
        let store = ScopedLexicalIndexStore::new(
            &derived_store,
            self.lexical_namespace(),
            reference.clone(),
            scope.clone(),
        )
        .map_err(index_error)?
        .with_read_cache(
            std::sync::Arc::clone(&self.service_config.lexical_read_cache),
            self.lexical_read_cache_scope.as_os_str().as_encoded_bytes(),
        );
        store
            .recover_async(request.authority(), candidate, minimum, limits, &mut || {
                workspace_request_live(request)
            })
            .await
            .map_err(index_error)
    }
}
