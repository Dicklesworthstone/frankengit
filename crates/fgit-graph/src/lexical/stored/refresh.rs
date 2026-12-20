//! Recompose a complete lexical generation without reading unchanged blobs.
//! Reuse is possible only after every payload of an authenticated selection
//! verifies. Source membership/completeness and authorization remain the native
//! tree owner's job; these derived postings are never an access capability.

use super::{
    AsyncAuthorityStore, AuthorityStore, BTreeMap, Entry, GenerationActivation, GitOid,
    ImmutableRead, IndexError, IndexedDocument, LexicalError, LexicalIndexStore, LexicalOmission,
    LexicalReadLimits, LexicalSegment, LexicalSelection, LexicalSource, LexicalTokenProfile,
    MAX_DOCUMENTS, MAX_FILE_BYTES, MAX_INDEX_BYTES, MAX_INDEX_DOCUMENTS, MAX_POSTINGS,
    MAX_SEGMENT_BUILD_WORK, MAX_SEGMENT_BYTES, MAX_SOURCE_BYTES, MAX_TERMS, Postings,
    PreparedLexicalIndex, SegmentRef, SourceDocument, StoreInstanceId, Term, before_read,
    bounded_add, check, omissions, path_valid, payload, payload_key,
};
#[cfg(test)]
use crate::lexical::pack_segments;
use crate::lexical::{
    SEGMENT_FRAME_BYTES, SegmentRefusal, document_frame_bytes, pack_segments_with_live,
    term_frame_bytes,
};

/// A complete new inventory row. `None` explicitly requests the exact prior
/// path/blob's postings. `Some(&[])` is a freshly read empty blob, not reuse.
#[derive(Clone, Copy, Debug)]
pub struct RefreshDocument<'a> {
    pub path: &'a [u8],
    pub blob: GitOid,
    pub content: Option<&'a [u8]>,
}

/// Counts for one completed preparation, not an activation or a CPU benchmark.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LexicalRefreshStats {
    pub reused_documents: usize,
    pub rebuilt_documents: usize,
    pub reused_source_bytes: usize,
    pub rebuilt_source_bytes: usize,
    /// Includes replaced and deleted old rows. It is not just a deletion count.
    pub prior_documents_not_reused: usize,
    pub previous_payload_bytes_read: usize,
    pub previous_generation_bytes_read: usize,
    /// Source/token-copy byte accounting across all attempts, including splits.
    pub build_work_bytes: usize,
}

#[derive(Debug)]
struct SavedDocument {
    blob: GitOid,
    content_bytes: usize,
    // Dictionary indices preserve the original channel/term and first offset.
    postings: Vec<(usize, u32, u16)>,
    copy_bytes: usize,
}

/// Verified immutable postings owned by one scoped selection. No public
/// constructor can turn arbitrary caller metadata into reusable postings.
#[derive(Debug)]
pub struct LexicalReuse {
    token_profile: LexicalTokenProfile,
    source: LexicalSource,
    activation: GenerationActivation,
    dictionary: Vec<Term>,
    term_ids: BTreeMap<Term, usize>,
    documents: BTreeMap<Vec<u8>, SavedDocument>,
    omissions: Vec<LexicalOmission>,
    non_regular_entries: usize,
    payload_bytes: usize,
    generation_bytes: usize,
    retained_bytes: usize,
}

impl LexicalReuse {
    fn empty(selection: &LexicalSelection) -> Self {
        Self {
            token_profile: selection.token_profile(),
            source: selection.source().clone(),
            activation: selection.activation().clone(),
            dictionary: Vec::new(),
            term_ids: BTreeMap::new(),
            documents: BTreeMap::new(),
            omissions: selection.manifest.omissions.clone(),
            non_regular_entries: selection.manifest.non_regular_entries,
            payload_bytes: selection.payload_bytes,
            generation_bytes: selection.generation_bytes,
            retained_bytes: 0,
        }
    }

    #[must_use]
    pub const fn source(&self) -> &LexicalSource {
        &self.source
    }
    #[must_use]
    pub const fn token_profile(&self) -> LexicalTokenProfile {
        self.token_profile
    }
    #[must_use]
    pub const fn activation(&self) -> &GenerationActivation {
        &self.activation
    }

    /// A same-path, same-native-blob match only. A new path, changed blob, or
    /// another hash format is not reusable. This does not authorize disclosure.
    #[must_use]
    pub fn document_bytes(&self, path: &[u8], blob: GitOid) -> Option<usize> {
        self.documents
            .get(path)
            .filter(|row| row.blob == blob)
            .map(|row| row.content_bytes)
    }

    /// Iterates verified prior `(raw_path, blob_oid, content_bytes)` entries in
    /// canonical raw-path order so IVM tree-diff refresh can apply signed deltas
    /// without re-traversing unchanged Git subtrees.
    pub fn reused_documents(&self) -> impl Iterator<Item = (&[u8], GitOid, usize)> {
        self.documents
            .iter()
            .map(|(path, row)| (path.as_slice(), row.blob, row.content_bytes))
    }

    /// Prior verified oversized-file omissions bound to `self.source()`.
    #[must_use]
    pub fn reused_omissions(&self) -> &[LexicalOmission] {
        &self.omissions
    }

    /// Exact count of non-regular entries recorded in the verified predecessor manifest.
    #[must_use]
    pub const fn prior_non_regular_entries(&self) -> usize {
        self.non_regular_entries
    }

    fn retain(&mut self, amount: usize) -> Result<(), LexicalError> {
        // Bound modeled metadata, not platform-dependent allocator/RSS bytes.
        bounded_add(
            &mut self.retained_bytes,
            amount,
            MAX_INDEX_BYTES * 2,
            "refresh metadata",
        )
    }

    fn append(
        &mut self,
        segment: LexicalSegment,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), IndexError> {
        check(live)?;
        if segment.namespace != self.source.namespace {
            return Err(IndexError::SourceMismatch);
        }
        if segment.token_profile != self.token_profile {
            return Err(LexicalError::Invalid("token profile mismatch").into());
        }
        omissions::disjoint(&self.omissions, segment.documents(), live)?;
        let mut rows: Vec<_> = segment
            .documents
            .iter()
            .map(|d| SavedDocument {
                blob: d.blob,
                content_bytes: d.content_bytes as usize,
                postings: Vec::new(),
                copy_bytes: 64 + d.path.len(),
            })
            .collect();
        let first_doc_id = segment.documents.first().map(|d| d.id);
        // Invert once, deduplicating terms across predecessor segments so
        // segment() can accumulate postings in an O(1) dense Vec by term_id.
        for (term, columns) in segment.terms {
            check(live)?;
            self.retain(13 + term.bytes.len())?;
            let term_bytes = term.bytes.len();
            let index = match self.term_ids.entry(term) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let idx = self.dictionary.len();
                    self.dictionary.push(entry.key().clone());
                    entry.insert(idx);
                    idx
                }
            };
            for ((id, offset), length) in columns
                .documents
                .into_iter()
                .zip(columns.offsets)
                .zip(columns.lengths)
            {
                check(live)?;
                let at = match first_doc_id
                    .and_then(|base| id.checked_sub(base))
                    .and_then(|delta| usize::try_from(delta).ok())
                    .filter(|&idx| segment.documents.get(idx).is_some_and(|d| d.id == id))
                {
                    Some(idx) => idx,
                    None => segment
                        .documents
                        .binary_search_by_key(&id, |d| d.id)
                        .map_err(|_| LexicalError::Invalid("refresh posting document"))?,
                };
                self.retain(14)?;
                rows[at].postings.push((index, offset, length));
                bounded_add(
                    &mut rows[at].copy_bytes,
                    27 + term_bytes,
                    MAX_INDEX_BYTES * 2,
                    "refresh document work",
                )?;
            }
        }
        for (document, row) in segment.documents.into_iter().zip(rows) {
            check(live)?;
            self.retain(64 + document.path.len())?;
            if self.documents.len() == MAX_INDEX_DOCUMENTS {
                return Err(LexicalError::Limit("indexed documents").into());
            }
            if self.documents.insert(document.path, row).is_some() {
                return Err(LexicalError::Invalid("duplicate refresh path").into());
            }
        }
        Ok(())
    }

    fn reused(&self, row: RefreshDocument<'_>) -> Result<&SavedDocument, LexicalError> {
        self.documents
            .get(row.path)
            .filter(|saved| saved.blob == row.blob)
            .ok_or(LexicalError::Invalid(
                "refresh requires exact prior path and blob",
            ))
    }

    /// Builds one segment from `rows`, recording in `admitted` how many leading
    /// rows were completely admitted when it refuses (all of them when the
    /// final encoding refuses), which is where packing cuts (frankengit-1v5k).
    fn segment(
        &self,
        rows: &[RefreshDocument<'_>],
        first: usize,
        work: &mut usize,
        live: &mut impl FnMut() -> bool,
        admitted: &mut usize,
    ) -> Result<LexicalSegment, LexicalError> {
        let mut result = LexicalSegment {
            namespace: self.source.namespace,
            token_profile: self.token_profile,
            documents: Vec::with_capacity(rows.len().min(MAX_DOCUMENTS)),
            terms: BTreeMap::new(),
        };
        let (mut source_bytes, mut postings, mut encoded_bytes) =
            (0usize, 0usize, SEGMENT_FRAME_BYTES);
        let posting_bytes = self.token_profile.posting_bytes();
        // Dense O(1) posting accumulator indexed by canonical `term_id` for
        // all predecessor dictionary terms; only genuinely new terms from fresh
        // documents enter `extra_terms`, preserving bit-identical output order.
        let mut dense_postings: Vec<Option<Postings>> = std::iter::repeat_with(|| None)
            .take(self.dictionary.len())
            .collect();
        let mut touched_terms: Vec<usize> = Vec::new();
        let mut extra_terms: BTreeMap<Term, Postings> = BTreeMap::new();
        let mut unique_terms: usize = 0;
        for (offset, &row) in rows.iter().enumerate() {
            *admitted = offset;
            check(live)?;
            if result.documents.len() == MAX_DOCUMENTS {
                return Err(LexicalError::Limit("documents"));
            }
            let id = (first + offset + 1) as u64;
            if let Some(content) = row.content {
                let cost = content.len() + row.path.len() + 64;
                bounded_add(work, cost, MAX_SEGMENT_BUILD_WORK, "refresh build work")?;
                bounded_add(
                    &mut source_bytes,
                    content.len(),
                    MAX_SOURCE_BYTES,
                    "source bytes",
                )?;
                let single = LexicalSegment::build_with_profile(
                    self.token_profile,
                    self.source.namespace,
                    id,
                    [SourceDocument {
                        path: row.path,
                        blob: row.blob,
                        content,
                    }],
                    live,
                )?;
                let document = single
                    .documents
                    .into_iter()
                    .next()
                    .ok_or(LexicalError::Invalid("empty refresh document"))?;
                bounded_add(
                    &mut encoded_bytes,
                    document_frame_bytes(&document.path, &document.blob),
                    MAX_SEGMENT_BYTES,
                    "segment bytes",
                )?;
                result.documents.push(document);
                for (term, columns) in single.terms {
                    check(live)?;
                    bounded_add(&mut postings, 1, MAX_POSTINGS, "postings")?;
                    let target = if let Some(&term_idx) = self.term_ids.get(&term) {
                        if let Some(existing) = dense_postings[term_idx].as_mut() {
                            existing
                        } else {
                            if unique_terms == MAX_TERMS {
                                return Err(LexicalError::Limit("dictionary terms"));
                            }
                            bounded_add(
                                &mut encoded_bytes,
                                term_frame_bytes(&term.bytes),
                                MAX_SEGMENT_BYTES,
                                "segment bytes",
                            )?;
                            unique_terms += 1;
                            touched_terms.push(term_idx);
                            dense_postings[term_idx].insert(Postings::default())
                        }
                    } else {
                        match extra_terms.entry(term) {
                            Entry::Occupied(entry) => entry.into_mut(),
                            Entry::Vacant(entry) => {
                                if unique_terms == MAX_TERMS {
                                    return Err(LexicalError::Limit("dictionary terms"));
                                }
                                bounded_add(
                                    &mut encoded_bytes,
                                    term_frame_bytes(&entry.key().bytes),
                                    MAX_SEGMENT_BYTES,
                                    "segment bytes",
                                )?;
                                unique_terms += 1;
                                entry.insert(Postings::default())
                            }
                        }
                    };
                    bounded_add(
                        &mut encoded_bytes,
                        posting_bytes,
                        MAX_SEGMENT_BYTES,
                        "segment bytes",
                    )?;
                    target.documents.extend(columns.documents);
                    target.offsets.extend(columns.offsets);
                    target.lengths.extend(columns.lengths);
                }
            } else {
                // Reused document fast path: O(1) dense Vec accumulation by
                // canonical `term_idx` with zero BTreeMap lookups per posting.
                let old = self.reused(row)?;
                bounded_add(
                    work,
                    old.copy_bytes,
                    MAX_SEGMENT_BUILD_WORK,
                    "refresh build work",
                )?;
                bounded_add(
                    &mut source_bytes,
                    old.content_bytes,
                    MAX_SOURCE_BYTES,
                    "source bytes",
                )?;
                bounded_add(
                    &mut encoded_bytes,
                    document_frame_bytes(row.path, &row.blob),
                    MAX_SEGMENT_BYTES,
                    "segment bytes",
                )?;
                result.documents.push(IndexedDocument {
                    id,
                    path: row.path.to_vec(),
                    blob: row.blob,
                    content_bytes: old.content_bytes as u32,
                });
                for &(term_idx, pos_offset, length) in &old.postings {
                    check(live)?;
                    bounded_add(&mut postings, 1, MAX_POSTINGS, "postings")?;
                    let target = if let Some(existing) = dense_postings[term_idx].as_mut() {
                        existing
                    } else {
                        if unique_terms == MAX_TERMS {
                            return Err(LexicalError::Limit("dictionary terms"));
                        }
                        bounded_add(
                            &mut encoded_bytes,
                            term_frame_bytes(&self.dictionary[term_idx].bytes),
                            MAX_SEGMENT_BYTES,
                            "segment bytes",
                        )?;
                        unique_terms += 1;
                        touched_terms.push(term_idx);
                        dense_postings[term_idx].insert(Postings::default())
                    };
                    bounded_add(
                        &mut encoded_bytes,
                        posting_bytes,
                        MAX_SEGMENT_BYTES,
                        "segment bytes",
                    )?;
                    target.documents.push(id);
                    target.offsets.push(pos_offset);
                    target.lengths.push(length);
                }
            }
        }
        result.terms = extra_terms;
        for term_idx in touched_terms {
            if let Some(cols) = dense_postings[term_idx].take() {
                result.terms.insert(self.dictionary[term_idx].clone(), cols);
            }
        }
        *admitted = rows.len();
        check(live)?;
        Ok(result)
    }

    /// Prepare a COMPLETE replacement inventory. Absent old rows are deleted;
    /// new IDs are assigned in this generation's raw-path order, including after
    /// insertion/deletion. No ID escapes its exact generation. Fresh and reused
    /// rows have identical encoding/token semantics. Nothing is published here.
    ///
    /// The source owner must supply a complete independently verified inventory.
    /// Namespace/ref must match this base; source position may advance. Work,
    /// corpus size, segments and deterministic first-fit packing are bounded.
    pub fn prepare(
        &self,
        source: LexicalSource,
        rows: &[RefreshDocument<'_>],
        excluded: usize,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(PreparedLexicalIndex, LexicalRefreshStats), IndexError> {
        self.prepare_with_omissions(source, rows, excluded, Vec::new(), live)
    }

    /// Rebuild from a newly verified inventory, including its current omissions.
    /// Prior omissions are never implicitly retained or treated as reusable
    /// postings, even when their native blob identities are unchanged.
    pub fn prepare_with_omissions(
        &self,
        source: LexicalSource,
        rows: &[RefreshDocument<'_>],
        excluded: usize,
        mut omissions: Vec<LexicalOmission>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(PreparedLexicalIndex, LexicalRefreshStats), IndexError> {
        check(live)?;
        if source.namespace != self.source.namespace || source.reference != self.source.reference {
            return Err(IndexError::SourceMismatch);
        }
        let omitted_bytes = omissions::validate(
            &omissions,
            source.namespace.object_format,
            rows.len(),
            0,
            live,
        )?;
        let mut stats = LexicalRefreshStats {
            previous_payload_bytes_read: self.payload_bytes,
            previous_generation_bytes_read: self.generation_bytes,
            ..Default::default()
        };
        let mut previous: Option<&[u8]> = None;
        let mut total_bytes = omitted_bytes;
        for &row in rows {
            check(live)?;
            if !path_valid(row.path) || previous.is_some_and(|path| path >= row.path) {
                return Err(LexicalError::Invalid("document path order").into());
            }
            if omissions
                .binary_search_by(|entry| entry.path.as_slice().cmp(row.path))
                .is_ok()
            {
                return Err(LexicalError::Invalid("omission overlaps indexed document").into());
            }
            previous = Some(row.path);
            let bytes = match row.content {
                Some(bytes) => {
                    stats.rebuilt_documents += 1;
                    bounded_add(
                        &mut stats.rebuilt_source_bytes,
                        bytes.len(),
                        MAX_SOURCE_BYTES,
                        "source bytes",
                    )?;
                    bytes.len()
                }
                None => {
                    let bytes = self.reused(row)?.content_bytes;
                    stats.reused_documents += 1;
                    bounded_add(
                        &mut stats.reused_source_bytes,
                        bytes,
                        MAX_SOURCE_BYTES,
                        "source bytes",
                    )?;
                    bytes
                }
            };
            if bytes > MAX_FILE_BYTES {
                return Err(IndexError::Lexical(LexicalError::Limit("file bytes")));
            }
            bounded_add(&mut total_bytes, bytes, MAX_SOURCE_BYTES, "source bytes")?;
        }
        stats.prior_documents_not_reused = self.documents.len() - stats.reused_documents;
        // First-fit packing shared with the full build, so a refresh cuts a
        // corpus exactly as a rebuild of it does (frankengit-1v5k).
        let packing = pack_segments_with_live(
            rows,
            |window, position, live| {
                let mut admitted = 0;
                self.segment(
                    window,
                    position,
                    &mut stats.build_work_bytes,
                    live,
                    &mut admitted,
                )
                .map_err(|error| SegmentRefusal { error, admitted })
            },
            // A fresh document over a segment's capacity by itself is a typed
            // omission and its ID stays unused. A reused document already fit a
            // predecessor segment, so its refusal, like every other, still
            // fails the build.
            |row, error| {
                row.content.and_then(|bytes| {
                    LexicalOmission::for_segment_capacity(error, row.path, row.blob, bytes.len())
                })
            },
            live,
        )?;
        omissions.extend(packing.omissions);
        let parts = packing.segments;
        omissions.sort_unstable_by(|left, right| left.path.cmp(&right.path));
        let prepared = PreparedLexicalIndex::with_profile(
            self.token_profile,
            source,
            parts,
            excluded,
            omissions,
            live,
        )?;
        check(live)?;
        Ok((prepared, stats))
    }
}

impl<S> LexicalIndexStore<'_, S> {
    fn start_refresh(
        &self,
        selection: &LexicalSelection,
        instance: StoreInstanceId,
        limits: LexicalReadLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<LexicalReuse, IndexError> {
        limits.validate()?;
        check(live)?;
        self.check_source(selection.source())?;
        if selection.store_instance != instance {
            return Err(IndexError::SourceMismatch);
        }
        if selection.payload_bytes > limits.max_payload_bytes
            || selection.manifest.segments.len() > limits.max_segments
        {
            return Err(LexicalError::Limit("refresh index reads").into());
        }
        Ok(LexicalReuse::empty(selection))
    }
}

fn observe(
    base: &mut LexicalReuse,
    reference: &SegmentRef,
    read: ImmutableRead,
    limits: LexicalReadLimits,
    live: &mut impl FnMut() -> bool,
) -> Result<(), IndexError> {
    check(live)?;
    let bytes = payload(read, reference.root, &mut base.payload_bytes, limits)?;
    let segment = LexicalSegment::decode(&bytes, reference.root, base.source.namespace, live)?;
    if SegmentRef::new(&segment, reference.root, bytes.len())? != *reference {
        return Err(LexicalError::CommitmentMismatch.into());
    }
    base.append(segment, live)
}

impl<S: AuthorityStore> LexicalIndexStore<'_, S> {
    /// Read/verify every segment of an already authenticated selection. The
    /// same metadata/payload allowance spans selection and these reads.
    pub fn load_refresh_base(
        &self,
        selection: &LexicalSelection,
        limits: LexicalReadLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<LexicalReuse, IndexError> {
        let mut base = self.start_refresh(selection, self.store.instance_id(), limits, live)?;
        for reference in &selection.manifest.segments {
            before_read(base.payload_bytes, limits, live)?;
            let read = self.store.read_immutable(&payload_key(
                self.namespace,
                "segment",
                reference.root,
            )?)?;
            observe(&mut base, reference, read, limits, live)?;
        }
        check(live)?;
        Ok(base)
    }
}

impl<S: AsyncAuthorityStore> LexicalIndexStore<'_, S> {
    /// Production counterpart: per-invocation context, no blocking adapter,
    /// head refresh, fallback, store listing, staging or generation write.
    pub async fn load_refresh_base_async(
        &self,
        cx: &S::Context,
        selection: &LexicalSelection,
        limits: LexicalReadLimits,
        live: &mut (impl FnMut() -> bool + Send),
    ) -> Result<LexicalReuse, IndexError> {
        let mut base = self.start_refresh(selection, self.store.instance_id(), limits, live)?;
        for reference in &selection.manifest.segments {
            before_read(base.payload_bytes, limits, live)?;
            let read = self
                .store
                .read_immutable(cx, &payload_key(self.namespace, "segment", reference.root)?)
                .await?;
            observe(&mut base, reference, read, limits, live)?;
        }
        check(live)?;
        Ok(base)
    }
}

#[cfg(test)]
mod tests;
