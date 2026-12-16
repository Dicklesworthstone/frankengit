//! Native lexical indexing of one authority-selected source tree. Only the
//! trusted local build entrypoint writes; queries and recovery never build.
mod inventory;
mod scoped;
use super::{
    ClosureSelectionSource, Format, GitOid, NodeRequestContext, NodeWorkspaceRefusal, OneNode,
    ReadMode, RefName, RepositoryAuthorityHeadId, SearchError, SearchLimits, Sha1, Sha256,
    SourceQuery, admits_read, search_error, workspace_request_live,
};
use crate::source_retrieval::IndexCoverage;
use fgit_forge::source_search::SearchCase;
use fgit_graph::lexical::{
    IndexError, IndexedLexicalReport, LexicalError, LexicalIndexStore, LexicalNamespace,
    LexicalOmission, LexicalQuery, LexicalQueryLimits, LexicalReadLimits, LexicalSegment,
    LexicalSource, LexicalTokenProfile, MAX_INDEX_BYTES, MAX_SEGMENT_BUILD_WORK,
    PreparedLexicalIndex, SegmentRefusal, SourceDocument, pack_segments_with_live,
};
use fgit_graph::{
    GenerationActivation, GenerationReadLimits, GenerationRecovery, GraphGenerationId,
};
use inventory::{Document, InventoryRequest};

fn index_error(error: impl Into<IndexError>) -> NodeWorkspaceRefusal {
    NodeWorkspaceRefusal::SourceIndex(Box::new(error.into()))
}
fn live(request: &NodeRequestContext) -> Result<(), NodeWorkspaceRefusal> {
    if workspace_request_live(request) {
        Ok(())
    } else {
        Err(search_error(SearchError::Cancelled))
    }
}

/// Pack the inventory with the same cancellable first-fit packer as refresh.
/// Only segment-capacity refusals cut a window, never malformed content or
/// missing source. Tree bytes are read once. Packing is deterministic; its
/// additional hashing/tokenization is bounded by MAX_SEGMENT_BUILD_WORK, charged
/// for a whole window before each attempt and refunded for the documents the
/// attempt did not reach, and is cancellable.
///
/// A single verified document that exceeds a segment's own capacity is added
/// to `omissions` as a typed receipt (frankengit-1v5k), and its ID stays
/// unused, so one file cannot fail the whole tree. `omissions` is left in path
/// order. Every other refusal still fails the build.
fn segments(
    namespace: LexicalNamespace,
    documents: &[Document],
    token_profile: LexicalTokenProfile,
    omissions: &mut Vec<LexicalOmission>,
    request_live: &mut impl FnMut() -> bool,
) -> Result<Vec<LexicalSegment>, IndexError> {
    if !request_live() {
        return Err(LexicalError::Cancelled.into());
    }
    let cost = |input: &Document| input.bytes.len() + input.path.len();
    let mut rescanned = 0usize;
    let packing = pack_segments_with_live(
        documents,
        |window, position, request_live| {
            let offered: usize = window.iter().map(cost).sum();
            rescanned = rescanned
                .checked_add(offered)
                .filter(|n| *n <= MAX_SEGMENT_BUILD_WORK)
                .ok_or(SegmentRefusal {
                    error: LexicalError::Limit("segment build byte work"),
                    admitted: 0,
                })?;
            let built = LexicalSegment::build_prefix_with_profile(
                token_profile,
                namespace,
                position as u64 + 1,
                window.iter().map(|input| SourceDocument {
                    path: &input.path,
                    blob: input.blob,
                    content: &input.bytes,
                }),
                request_live,
            );
            if let Err(refusal) = &built {
                // Refund the documents after the refused one: never read.
                let reached = (refusal.admitted + 1).min(window.len());
                rescanned -= window[reached..].iter().map(cost).sum::<usize>();
            }
            built
        },
        |input, error| {
            LexicalOmission::for_segment_capacity(error, &input.path, input.blob, input.bytes.len())
        },
        request_live,
    )?;
    omissions.extend(packing.omissions);
    omissions.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    let mut encoded_bytes = 0usize;
    for segment in &packing.segments {
        encoded_bytes = encoded_bytes
            .checked_add(segment.encode(request_live)?.len())
            .filter(|n| *n <= MAX_INDEX_BYTES)
            .ok_or(LexicalError::Limit("index bytes"))?;
    }
    Ok(packing.segments)
}

impl OneNode {
    const fn lexical_namespace(&self) -> LexicalNamespace {
        LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        }
    }

    /// Enumerate every regular file in one visible ref's verified tree and
    /// activate its index, recording verified over-limit files as omissions.
    /// Trusted-local operator API: not a remote read permission.
    /// No caller-supplied documents, source stamps, root keys or payloads enter.
    /// The predecessor is explicit; None requires an uninitialized index.
    ///
    /// Source can advance while this derived build runs. The receipt names the
    /// original source, never claims freshness at completion, and queries refuse
    /// an index not matching their own current source selection. A failed root
    /// publication preserves its candidate ID for read-only recovery.
    pub async fn build_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_source_index_guarded_local_in(
            request,
            reference,
            expected_head,
            expected_commit,
            predecessor,
            limits,
            &mut |_| Ok(()),
        )
        .await
    }

    /// Build with explicit token semantics; legacy entrypoints remain ASCII.
    pub async fn build_source_index_with_profile_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        token_profile: LexicalTokenProfile,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_source_index_guarded_with_profile_local_in(
            request,
            reference,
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
    pub async fn build_source_index_guarded_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_source_index_guarded_with_profile_local_in(
            request,
            reference,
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
    pub async fn build_source_index_guarded_with_profile_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        predecessor: Option<GraphGenerationId>,
        limits: SearchLimits,
        before_publish: &mut (impl FnMut(GraphGenerationId) -> Result<(), NodeWorkspaceRefusal> + Send),
        token_profile: LexicalTokenProfile,
    ) -> Result<(LexicalSource, GenerationActivation), NodeWorkspaceRefusal> {
        self.build_source_index_with_coverage_local_in(
            request,
            reference,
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

    /// Same guarded publication as [`Self::build_source_index_guarded_with_profile_local_in`],
    /// with omission totals from the exact generation that was activated.
    pub async fn build_source_index_with_coverage_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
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
        // SourceQuery is used only for its shared top-level scope selector.
        // No literal matcher runs and no search result limit truncates intake.
        let query = InventoryRequest(
            SourceQuery::new(b"index", SearchCase::Exact, &[]).map_err(search_error)?,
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
        let prepared = PreparedLexicalIndex::with_profile(
            token_profile,
            source.clone(),
            parts,
            excluded,
            omissions,
            &mut request_live,
        )
        .map_err(index_error)?;
        let derived_store = self.derived_index_store();
        let store = LexicalIndexStore::new(&derived_store, source.namespace, reference.clone())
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

    /// Query a persisted index only after selecting canonical current source
    /// and visibility. An old generation is usable only when it describes that
    /// same exact source head/commit/RCR/forge position. No rebuild, old-source
    /// fallback, substring scan, arbitrary object read or repository write.
    pub async fn search_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        generation: Option<&GenerationActivation>,
        minimum: Option<&GenerationActivation>,
        query: &LexicalQuery,
        after: Option<u64>,
        query_limits: LexicalQueryLimits,
        read_limits: LexicalReadLimits,
    ) -> Result<IndexedLexicalReport, NodeWorkspaceRefusal> {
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
        } else if let Some(head_key) = self.lexical_head_key_for(reference) {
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

    /// Observe an interrupted derived-index activation, without retrying the
    /// build or creating a repository transaction. Current ref visibility is
    /// checked before any historical index metadata can be returned.
    pub async fn recover_source_index_local_in(
        &self,
        request: &NodeRequestContext,
        reference: &RefName,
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
        let store =
            LexicalIndexStore::new(&derived_store, self.lexical_namespace(), reference.clone())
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

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_crypto::{GitObjectKind, git_object_id};
    fn namespace() -> LexicalNamespace {
        LexicalNamespace {
            tenant: fgit_types::TenantId::from_bytes([1; 16]),
            repository: fgit_types::RepositoryId::from_bytes([2; 16]),
            incarnation: fgit_types::RepositoryIncarnationId::from_bytes([3; 16]),
            object_format: fgit_types::GitHashAlgorithm::Sha256,
        }
    }
    fn document(path: &[u8], bytes: Vec<u8>) -> Document {
        Document {
            path: path.to_vec(),
            blob: git_object_id(namespace().object_format, GitObjectKind::Blob, &bytes),
            bytes,
        }
    }
    #[test]
    fn partitioning_preserves_every_document_and_absolute_id_under_dictionary_pressure() {
        let documents: Vec<_> = (0..3)
            .map(|n| {
                document(
                    format!("file{n}").as_bytes(),
                    (0..20_000)
                        .map(|i| format!("word{:05} ", n * 20_000 + i))
                        .collect::<String>()
                        .into_bytes(),
                )
            })
            .collect();
        let parts = segments(
            namespace(),
            &documents,
            LexicalTokenProfile::AsciiWordV1,
            &mut Vec::new(),
            &mut || true,
        )
        .unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(
            parts
                .iter()
                .flat_map(|p| p.documents())
                .map(|d| d.id)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        for (part, original) in parts.iter().zip(&documents) {
            assert_eq!(part.documents()[0].blob, original.blob);
            assert_eq!(part.documents()[0].path, original.path);
        }
        let again = segments(
            namespace(),
            &documents,
            LexicalTokenProfile::AsciiWordV1,
            &mut Vec::new(),
            &mut || true,
        )
        .unwrap();
        for (left, right) in parts.iter().zip(again) {
            assert_eq!(
                left.encode(&mut || true).unwrap(),
                right.encode(&mut || true).unwrap()
            );
        }
    }
    /// `count` distinct ASCII words of exactly `width` bytes.
    fn words(count: usize, width: usize) -> Vec<u8> {
        (0..count)
            .flat_map(|n| format!("w{n:0>pad$} ", pad = width - 1).into_bytes())
            .collect()
    }
    #[test]
    fn one_file_over_segment_capacity_is_omitted_and_its_twin_is_indexed() {
        use fgit_graph::lexical::{LexicalOmissionReason, MAX_TERMS};
        let format = namespace().object_format;
        let inventory = LexicalOmission {
            path: b"c".to_vec(),
            blob: git_object_id(format, GitObjectKind::Blob, b"oversized"),
            source_bytes: 9,
            reason: LexicalOmissionReason::FileBytes,
            limit: 2,
        };
        // 6-byte words reach the dictionary bound first, 100-byte words the
        // segment byte bound (the rust-artwork and beads_rust refusals).
        for (over, under, reason) in [
            (
                words(MAX_TERMS + 232, 6),
                words(MAX_TERMS - 768, 6),
                LexicalOmissionReason::SegmentTerms,
            ),
            (
                words(9_000, 100),
                words(8_000, 100),
                LexicalOmissionReason::SegmentBytes,
            ),
        ] {
            let tree = |big: Vec<u8>| {
                vec![
                    document(b"a", b"alpha".to_vec()),
                    document(b"big", big),
                    document(b"z", b"omega".to_vec()),
                ]
            };
            let documents = tree(over.clone());
            let mut omissions = vec![inventory.clone()];
            let parts = segments(
                namespace(),
                &documents,
                LexicalTokenProfile::AsciiWordV1,
                &mut omissions,
                &mut || true,
            )
            .unwrap();
            // The neighbours keep their absolute IDs; the omitted ID is unused.
            assert_eq!(
                parts
                    .iter()
                    .flat_map(|part| part.documents())
                    .map(|doc| (doc.id, doc.path.as_slice()))
                    .collect::<Vec<_>>(),
                [(1, b"a".as_slice()), (3, b"z".as_slice())]
            );
            // Merged with the inventory's receipt and left in path order.
            assert_eq!(
                omissions,
                [
                    LexicalOmission {
                        path: b"big".to_vec(),
                        blob: documents[1].blob,
                        source_bytes: over.len(),
                        reason,
                        limit: reason.segment_limit().unwrap(),
                    },
                    inventory.clone(),
                ]
            );
            let mut twin = vec![inventory.clone()];
            let parts = segments(
                namespace(),
                &tree(under),
                LexicalTokenProfile::AsciiWordV1,
                &mut twin,
                &mut || true,
            )
            .unwrap();
            assert_eq!(
                parts
                    .iter()
                    .flat_map(|part| part.documents())
                    .map(|doc| doc.id)
                    .collect::<Vec<_>>(),
                [1, 2, 3]
            );
            assert_eq!(twin, std::slice::from_ref(&inventory));
            // Over capacity but not the blob it names: the whole build refuses.
            let mut forged = tree(over);
            forged[1].blob = git_object_id(format, GitObjectKind::Blob, b"other");
            assert!(matches!(
                segments(
                    namespace(),
                    &forged,
                    LexicalTokenProfile::AsciiWordV1,
                    &mut Vec::new(),
                    &mut || true
                ),
                Err(IndexError::Lexical(LexicalError::NativeIdentityMismatch))
            ));
        }
    }
    #[test]
    fn long_words_keep_documents_but_invalid_native_content_still_refuses() {
        let docs = vec![
            document(b"a", b"small".to_vec()),
            document(b"b", vec![b'x'; 129]),
        ];
        let parts = segments(
            namespace(),
            &docs,
            LexicalTokenProfile::AsciiWordV1,
            &mut Vec::new(),
            &mut || true,
        )
        .unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].documents().len(), 2);
        for (indexed, original) in parts[0].documents().iter().zip(&docs) {
            assert_eq!(indexed.path, original.path);
            assert_eq!(indexed.blob, original.blob);
            assert_eq!(indexed.content_bytes as usize, original.bytes.len());
        }
        let mut docs = vec![document(b"a", b"small".to_vec())];
        docs[0].bytes[0] = b'S';
        assert!(matches!(
            segments(
                namespace(),
                &docs,
                LexicalTokenProfile::AsciiWordV1,
                &mut Vec::new(),
                &mut || true
            ),
            Err(IndexError::Lexical(LexicalError::NativeIdentityMismatch))
        ));
    }
    #[test]
    fn empty_inventory_is_distinct_from_cancelled_build() {
        assert!(
            segments(
                namespace(),
                &[],
                LexicalTokenProfile::AsciiWordV1,
                &mut Vec::new(),
                &mut || true
            )
            .unwrap()
            .is_empty()
        );
        let docs = vec![document(b"a", Vec::new())];
        assert!(matches!(
            segments(
                namespace(),
                &docs,
                LexicalTokenProfile::AsciiWordV1,
                &mut Vec::new(),
                &mut || false
            ),
            Err(IndexError::Lexical(LexicalError::Cancelled))
        ));
        assert_eq!(
            segments(
                namespace(),
                &docs,
                LexicalTokenProfile::AsciiWordV1,
                &mut Vec::new(),
                &mut || true
            )
            .unwrap()[0]
                .documents()
                .len(),
            1
        );
    }
}
