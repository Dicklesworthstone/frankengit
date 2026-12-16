//! Immutable document/term graphs for bounded, model-free source retrieval.
//!
//! `ascii-word-postings-v1` indexes complete ASCII alphanumeric/underscore
//! tokens of 1..=MAX_TERM_BYTES, folding A-Z only. Longer source words are
//! consumed in full without a posting: no legal query can name one, and neither
//! its prefix nor its suffix is a complete token. The document, original blob
//! identity and byte accounting are retained. Content and path are separate
//! channels. A posting
//! retains the first original byte span for a term in a document, not a claim
//! about symbol identity, substring matches or phrase positions. The explicit
//! `unicode-word-postings-v1` profile additionally supports Unicode 17.0.0
//! alphanumeric scalars, marks and underscore, with scalar lowercase expansion
//! and original source spans. No normalization, stemming or full case-folding
//! is implied. ASCII persisted bytes and default constructors remain unchanged.
//! Documents and results have increasing absolute IDs and raw-byte path order.
//! This derived graph cannot authorize a read or publish repository state.

mod encoding;
mod packing;
mod stored;
mod tokenizer;
pub use packing::{
    SegmentPacking, SegmentRefusal, is_segment_capacity_refusal, pack_segments,
    pack_segments_with_live,
};
pub use stored::scoped;
pub use stored::{
    DEFAULT_LEXICAL_CACHE_BYTES, IndexError, IndexedLexicalReport, LexicalIndexStore,
    LexicalOmission, LexicalOmissionReason, LexicalReadCache, LexicalReadLimits,
    LexicalRefreshStats, LexicalReuse, LexicalSelection, LexicalSource, MAX_INDEX_BYTES,
    MAX_SEGMENTS, PreparedLexicalIndex, RANKED_PROFILE, RARITY_SCALE, RankedLexicalReport,
    RankedLexicalScore, RefreshDocument, manifest_key, manifest_payload_keys, namespace_key_prefix,
};
pub use tokenizer::{
    LexicalTokenProfile, MAX_NORMALIZED_TERM_BYTES, MAX_UNICODE_SOURCE_TERM_BYTES,
    UNICODE_OMISSION_PROFILE, UNICODE_PROFILE, UNICODE_VERSION,
};
#[cfg(test)]
mod long_word_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod unicode_tests;

use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_types::{
    Digest, GitHashAlgorithm, GitOid, RepositoryId, RepositoryIncarnationId, TenantId,
};
use std::collections::{BTreeMap, btree_map::Entry};

pub const PROFILE: &str = "ascii-word-postings-v1";
pub const OMISSION_PROFILE: &str = "ascii-word-postings-omissions-v1";
pub const MAX_SEGMENT_BYTES: usize = 1024 * 1024;

// Segment admission charges the exact size of the canonical encoding, never an
// estimate, so a segment (or one file alone) is refused only when its real
// encoding would pass MAX_SEGMENT_BYTES (frankengit-1v5k). Every field is
// fixed-width (encoding.rs `frame` plus fgit-codec's frame header).
// `segment_size_accounting_is_the_exact_encoded_size` pins these against
// `encode` in both formats and token profiles.
//
// Outside its documents, terms and postings a segment spends 131 bytes: the
// codec frame (magic 4, codec version 4, domain tag 4 + 24, schema family
// 4 + 22, schema version 4, payload length 4) and the segment byte string's
// length 4, then three 16-byte namespace IDs, the format byte, and the document
// and term counts (4 + 4).
pub(crate) const SEGMENT_FRAME_BYTES: usize = 131;
/// One document: ID 8, length-prefixed path 4 + len, native blob 20 or 32,
/// content size 4.
pub(crate) const fn document_frame_bytes(path: &[u8], blob: &GitOid) -> usize {
    16 + path.len() + blob.as_bytes().len()
}
/// One dictionary term: channel 1, length-prefixed term 4 + len, posting
/// count 4. Each posting adds [`LexicalTokenProfile::posting_bytes`].
pub(crate) const fn term_frame_bytes(term: &[u8]) -> usize {
    9 + term.len()
}
pub const MAX_DOCUMENTS: usize = 2048;
pub const MAX_POSTINGS: usize = 65_536;
pub const MAX_TERMS: usize = 32_768;
pub const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SOURCE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_SEGMENT_BUILD_ATTEMPTS: usize = 1024;
pub const MAX_SEGMENT_BUILD_WORK: usize = 1024 * 1024 * 1024;
pub const MAX_TERM_BYTES: usize = 128;
pub const MAX_QUERY_TERMS: usize = 32;
pub const MAX_RESULTS: usize = 4096;
pub const MAX_WORK: u64 = 16 * 1024 * 1024;
pub const MAX_RESULT_BYTES: usize = 2 * 1024 * 1024;

/// Isolation binding of every immutable payload. The caller must authorize this
/// entire namespace before accessing index data; path filters only narrow it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LexicalNamespace {
    pub tenant: TenantId,
    pub repository: RepositoryId,
    pub incarnation: RepositoryIncarnationId,
    pub object_format: GitHashAlgorithm,
}

/// Bytes from an already authorized source selection. The builder independently
/// checks the native blob ID; it cannot prove that a caller enumerated a tree
/// completely or was authorized to read it.
pub struct SourceDocument<'a> {
    pub path: &'a [u8],
    pub blob: GitOid,
    pub content: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LexicalChannel {
    Content,
    Path,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexedDocument {
    pub id: u64,
    pub path: Vec<u8>,
    pub blob: GitOid,
    pub content_bytes: u32,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Term {
    channel: LexicalChannel,
    bytes: Vec<u8>,
}

/// Parallel, equally sized columns, strictly ordered by absolute document ID.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct Postings {
    documents: Vec<u64>,
    offsets: Vec<u32>,
    lengths: Vec<u16>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalSegment {
    namespace: LexicalNamespace,
    token_profile: LexicalTokenProfile,
    documents: Vec<IndexedDocument>,
    terms: BTreeMap<Term, Postings>,
}

#[derive(Debug)]
pub enum LexicalError {
    Invalid(&'static str),
    Limit(&'static str),
    Cancelled,
    NativeIdentityMismatch,
    NamespaceMismatch,
    CommitmentMismatch,
    Codec(fgit_codec::CodecRefusal),
}
impl From<fgit_codec::CodecRefusal> for LexicalError {
    fn from(error: fgit_codec::CodecRefusal) -> Self {
        Self::Codec(error)
    }
}
impl std::fmt::Display for LexicalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "lexical index refused: {self:?}")
    }
}
impl std::error::Error for LexicalError {}

fn check(live: &mut impl FnMut() -> bool) -> Result<(), LexicalError> {
    if live() {
        Ok(())
    } else {
        Err(LexicalError::Cancelled)
    }
}
fn bounded_add(
    value: &mut usize,
    added: usize,
    limit: usize,
    name: &'static str,
) -> Result<(), LexicalError> {
    *value = value
        .checked_add(added)
        .filter(|n| *n <= limit)
        .ok_or(LexicalError::Limit(name))?;
    Ok(())
}
fn path_valid(path: &[u8]) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains(&0)
        && path
            .split(|byte| *byte == b'/')
            .all(|part| !part.is_empty() && part != b"." && part != b"..")
}
fn under(path: &[u8], prefix: &[u8]) -> bool {
    path == prefix || (path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/'))
}
const fn word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}
fn tokens(
    bytes: &[u8],
    live: &mut impl FnMut() -> bool,
    mut consume: impl FnMut(&[u8], u32) -> Result<(), LexicalError>,
) -> Result<(), LexicalError> {
    let mut start = None;
    for (at, byte) in bytes.iter().copied().enumerate() {
        if at % 4096 == 0 {
            check(live)?;
        }
        if word(byte) {
            // Retain the ORIGINAL start until a real delimiter, even after the
            // word exceeds the query bound. Resetting at the bound would emit
            // false prefix/suffix matches. No word-sized buffer is allocated.
            if start.is_none() {
                start = Some(at);
            }
        } else if let Some(from) = start.take()
            && at - from <= MAX_TERM_BYTES
        {
            consume(&bytes[from..at], from as u32)?;
        }
    }
    if let Some(from) = start
        && bytes.len() - from <= MAX_TERM_BYTES
    {
        consume(&bytes[from..], from as u32)?;
    }
    check(live)
}

impl LexicalSegment {
    /// Build one complete segment from raw-path-sorted documents. IDs are
    /// assigned consecutively from `first_id`, never renumbered by compaction.
    /// File/segment resource violations refuse the whole segment, never omit
    /// a document. Overlong source words cannot be expressed by a legal query;
    /// consume them whole while indexing every representable complete token.
    pub fn build<'a>(
        namespace: LexicalNamespace,
        first_id: u64,
        documents: impl IntoIterator<Item = SourceDocument<'a>>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, LexicalError> {
        Self::build_with_profile(
            LexicalTokenProfile::AsciiWordV1,
            namespace,
            first_id,
            documents,
            live,
        )
    }

    /// Build with explicitly selected token semantics. Profiles cannot be mixed
    /// within a segment or persisted generation.
    pub fn build_with_profile<'a>(
        token_profile: LexicalTokenProfile,
        namespace: LexicalNamespace,
        first_id: u64,
        documents: impl IntoIterator<Item = SourceDocument<'a>>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, LexicalError> {
        Self::build_prefix_with_profile(token_profile, namespace, first_id, documents, live)
            .map_err(|refusal| refusal.error)
    }

    /// [`Self::build_with_profile`], reporting with a refusal how many leading
    /// documents were completely admitted before it. A capacity refusal with
    /// `admitted == k` means the first `k` documents fit one segment together;
    /// when the final encoding refuses, every document was admitted. This is
    /// what [`pack_segments`] cuts on (frankengit-1v5k).
    pub fn build_prefix_with_profile<'a>(
        token_profile: LexicalTokenProfile,
        namespace: LexicalNamespace,
        first_id: u64,
        documents: impl IntoIterator<Item = SourceDocument<'a>>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, SegmentRefusal> {
        let mut admitted = 0;
        Self::build_counting(
            token_profile,
            namespace,
            first_id,
            documents,
            live,
            &mut admitted,
        )
        .map_err(|error| SegmentRefusal { error, admitted })
    }

    fn build_counting<'a>(
        token_profile: LexicalTokenProfile,
        namespace: LexicalNamespace,
        first_id: u64,
        documents: impl IntoIterator<Item = SourceDocument<'a>>,
        live: &mut impl FnMut() -> bool,
        admitted: &mut usize,
    ) -> Result<Self, LexicalError> {
        check(live)?;
        token_profile.validate()?;
        if first_id == 0 {
            return Err(LexicalError::Invalid("zero document ID"));
        }
        let mut result = Self {
            namespace,
            token_profile,
            documents: Vec::new(),
            terms: BTreeMap::new(),
        };
        let (mut source_bytes, mut postings, mut encoded_bytes) =
            (0usize, 0usize, SEGMENT_FRAME_BYTES);
        for document in documents {
            *admitted = result.documents.len();
            check(live)?;
            if result.documents.len() == MAX_DOCUMENTS {
                return Err(LexicalError::Limit("documents"));
            }
            if !path_valid(document.path)
                || result
                    .documents
                    .last()
                    .is_some_and(|last| last.path.as_slice() >= document.path)
            {
                return Err(LexicalError::Invalid("document path order"));
            }
            if document.content.len() > MAX_FILE_BYTES {
                return Err(LexicalError::Limit("file bytes"));
            }
            bounded_add(
                &mut source_bytes,
                document.content.len(),
                MAX_SOURCE_BYTES,
                "source bytes",
            )?;
            if document.blob.algorithm() != namespace.object_format
                || document.blob.is_zero()
                || git_object_id(
                    namespace.object_format,
                    GitObjectKind::Blob,
                    document.content,
                ) != document.blob
            {
                return Err(LexicalError::NativeIdentityMismatch);
            }
            check(live)?;
            let id = first_id
                .checked_add(result.documents.len() as u64)
                .ok_or(LexicalError::Limit("document IDs"))?;
            bounded_add(
                &mut encoded_bytes,
                document_frame_bytes(document.path, &document.blob),
                MAX_SEGMENT_BYTES,
                "segment bytes",
            )?;
            result.documents.push(IndexedDocument {
                id,
                path: document.path.to_vec(),
                blob: document.blob,
                content_bytes: document.content.len() as u32,
            });
            for (channel, bytes) in [
                (LexicalChannel::Content, document.content),
                (LexicalChannel::Path, document.path),
            ] {
                token_profile.tokenize(bytes, live, |token, offset, length| {
                    let term = Term {
                        channel,
                        bytes: token,
                    };
                    let count = result.terms.len();
                    let list = match result.terms.entry(term) {
                        Entry::Occupied(entry) => entry.into_mut(),
                        Entry::Vacant(entry) => {
                            if count == MAX_TERMS {
                                return Err(LexicalError::Limit("dictionary terms"));
                            }
                            bounded_add(
                                &mut encoded_bytes,
                                term_frame_bytes(&entry.key().bytes),
                                MAX_SEGMENT_BYTES,
                                "segment bytes",
                            )?;
                            entry.insert(Postings::default())
                        }
                    };
                    if list.documents.last() != Some(&id) {
                        bounded_add(&mut postings, 1, MAX_POSTINGS, "postings")?;
                        bounded_add(
                            &mut encoded_bytes,
                            token_profile.posting_bytes(),
                            MAX_SEGMENT_BYTES,
                            "segment bytes",
                        )?;
                        list.documents.push(id);
                        list.offsets.push(offset);
                        list.lengths.push(length);
                    }
                    Ok(())
                })?;
            }
        }
        *admitted = result.documents.len();
        check(live)?;
        if result.documents.is_empty() {
            return Err(LexicalError::Invalid("empty segment"));
        }
        result.encode(live)?;
        Ok(result)
    }

    #[must_use]
    pub const fn namespace(&self) -> LexicalNamespace {
        self.namespace
    }
    #[must_use]
    pub const fn token_profile(&self) -> LexicalTokenProfile {
        self.token_profile
    }
    #[must_use]
    pub fn documents(&self) -> &[IndexedDocument] {
        &self.documents
    }
    #[must_use]
    pub fn term_count(&self) -> usize {
        self.terms.len()
    }
    #[must_use]
    pub fn posting_count(&self) -> usize {
        self.terms.values().map(|p| p.documents.len()).sum()
    }

    /// Concatenate disjoint ordered ID/path ranges without renumbering a single
    /// posting. Equal dictionary keys merge their already sorted columns. No
    /// document overwrite, deduplication, clock, or hash-map ordering is used.
    pub fn concatenate(
        segments: &[Self],
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, LexicalError> {
        check(live)?;
        let first = segments
            .first()
            .ok_or(LexicalError::Invalid("empty compaction"))?;
        let mut result = Self {
            namespace: first.namespace,
            token_profile: first.token_profile,
            documents: Vec::new(),
            terms: BTreeMap::new(),
        };
        let (mut postings, mut encoded_bytes) = (0usize, SEGMENT_FRAME_BYTES);
        for segment in segments {
            check(live)?;
            if segment.namespace != result.namespace {
                return Err(LexicalError::NamespaceMismatch);
            }
            if segment.token_profile != result.token_profile {
                return Err(LexicalError::Invalid("token profile mismatch"));
            }
            if result.documents.len() + segment.documents.len() > MAX_DOCUMENTS {
                return Err(LexicalError::Limit("documents"));
            }
            if let (Some(left), Some(right)) = (result.documents.last(), segment.documents.first())
                && (left.id >= right.id || left.path >= right.path)
            {
                return Err(LexicalError::Invalid("overlapping segment ranges"));
            }
            for document in &segment.documents {
                check(live)?;
                bounded_add(
                    &mut encoded_bytes,
                    document_frame_bytes(&document.path, &document.blob),
                    MAX_SEGMENT_BYTES,
                    "segment bytes",
                )?;
                result.documents.push(document.clone());
            }
            for (term, columns) in &segment.terms {
                check(live)?;
                bounded_add(
                    &mut postings,
                    columns.documents.len(),
                    MAX_POSTINGS,
                    "postings",
                )?;
                let count = result.terms.len();
                let into = match result.terms.entry(term.clone()) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        if count == MAX_TERMS {
                            return Err(LexicalError::Limit("dictionary terms"));
                        }
                        bounded_add(
                            &mut encoded_bytes,
                            term_frame_bytes(&term.bytes),
                            MAX_SEGMENT_BYTES,
                            "segment bytes",
                        )?;
                        entry.insert(Postings::default())
                    }
                };
                bounded_add(
                    &mut encoded_bytes,
                    result.token_profile.posting_bytes() * columns.documents.len(),
                    MAX_SEGMENT_BYTES,
                    "segment bytes",
                )?;
                into.documents.extend_from_slice(&columns.documents);
                into.offsets.extend_from_slice(&columns.offsets);
                into.lengths.extend_from_slice(&columns.lengths);
            }
        }
        result.encode(live)?;
        check(live)?;
        Ok(result)
    }

    /// Canonical frame and domain-separated root. The encoded body contains
    /// metadata and posting columns, not retained source file contents.
    pub fn encode(&self, live: &mut impl FnMut() -> bool) -> Result<Vec<u8>, LexicalError> {
        encoding::encode(self, live)
    }
    pub fn root(&self, live: &mut impl FnMut() -> bool) -> Result<Digest, LexicalError> {
        encoding::root(self, live)
    }
    pub fn decode(
        bytes: &[u8],
        expected_root: Digest,
        namespace: LexicalNamespace,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Self, LexicalError> {
        encoding::decode(bytes, expected_root, namespace, live)
    }

    pub fn search(
        &self,
        query: &LexicalQuery,
        after: Option<u64>,
        limits: LexicalQueryLimits,
        live: &mut impl FnMut() -> bool,
    ) -> Result<LexicalReport, LexicalError> {
        let mut budget = QueryBudget::new(limits)?;
        let mut hits = Vec::new();
        let more = self.search_into(query, after, &mut budget, &mut hits, live)?;
        check(live)?;
        Ok(LexicalReport {
            next_after: if more {
                hits.last().map(|hit| hit.document_id)
            } else {
                None
            },
            complete: !more,
            hits,
            work_units: budget.work,
        })
    }

    fn search_into(
        &self,
        query: &LexicalQuery,
        after: Option<u64>,
        budget: &mut QueryBudget,
        hits: &mut Vec<LexicalHit>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<bool, LexicalError> {
        check(live)?;
        if self.token_profile != query.token_profile {
            return Err(LexicalError::Invalid("token profile mismatch"));
        }
        let mut lists = Vec::with_capacity(query.terms.len());
        for bytes in &query.terms {
            budget.charge(1 + bytes.len() as u64, live)?;
            let Some(list) = self.terms.get(&Term {
                channel: query.channel,
                bytes: bytes.clone(),
            }) else {
                return Ok(false);
            };
            lists.push(list);
        }
        // Fixed tie break: smallest posting list, then normalized query index.
        let pivot = lists
            .iter()
            .enumerate()
            .min_by_key(|(i, list)| (list.documents.len(), *i))
            .map(|(i, _)| i)
            .ok_or(LexicalError::Invalid("empty query"))?;
        let mut cursor = lower_bound(&lists[pivot].documents, after.unwrap_or(0), budget, live)?;
        while cursor < lists[pivot].documents.len() {
            let id = lists[pivot].documents[cursor];
            cursor += 1;
            if after.is_some_and(|value| id <= value) {
                continue;
            }
            budget.charge(1, live)?;
            let mut spans = Vec::with_capacity(lists.len());
            for (query_index, list) in lists.iter().enumerate() {
                let at = lower_bound(&list.documents, id, budget, live)?;
                if list.documents.get(at) != Some(&id) {
                    break;
                }
                spans.push(LexicalSpan {
                    query_index,
                    byte_offset: list.offsets[at],
                    byte_length: list.lengths[at],
                });
            }
            if spans.len() != lists.len() {
                continue;
            }
            let document = self
                .documents
                .binary_search_by_key(&id, |d| d.id)
                .ok()
                .and_then(|at| self.documents.get(at))
                .ok_or(LexicalError::Invalid("posting document"))?;
            let mut included = query.prefixes.is_empty();
            for prefix in &query.prefixes {
                budget.charge(prefix.len() as u64 + 1, live)?;
                if under(&document.path, prefix) {
                    included = true;
                    break;
                }
            }
            if !included {
                continue;
            }
            if hits.len() == budget.limits.max_results {
                return Ok(true);
            }
            bounded_add(
                &mut budget.result_bytes,
                document.path.len() + spans.len() * 24 + 64,
                MAX_RESULT_BYTES,
                "result bytes",
            )?;
            hits.push(LexicalHit {
                document_id: id,
                path: document.path.clone(),
                blob: document.blob,
                content_bytes: document.content_bytes,
                spans,
            });
        }
        check(live)?;
        Ok(false)
    }
}

/// AND of 1-32 complete tokens, with a single content/path channel. Terms are
/// normalized according to the explicit token profile, sorted and deduplicated;
/// returned span indices refer to that list. Query prefixes confer no authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalQuery {
    token_profile: LexicalTokenProfile,
    channel: LexicalChannel,
    terms: Vec<Vec<u8>>,
    prefixes: Vec<Vec<u8>>,
}
impl LexicalQuery {
    pub fn new(
        channel: LexicalChannel,
        terms: &[Vec<u8>],
        prefixes: &[Vec<u8>],
    ) -> Result<Self, LexicalError> {
        Self::new_with_profile(LexicalTokenProfile::AsciiWordV1, channel, terms, prefixes)
    }

    pub fn new_with_profile(
        token_profile: LexicalTokenProfile,
        channel: LexicalChannel,
        terms: &[Vec<u8>],
        prefixes: &[Vec<u8>],
    ) -> Result<Self, LexicalError> {
        token_profile.validate()?;
        if terms.is_empty() || terms.len() > MAX_QUERY_TERMS {
            return Err(LexicalError::Invalid("query tokens"));
        }
        if prefixes.len() > 128
            || prefixes.iter().any(|p| !path_valid(p))
            || prefixes.iter().map(Vec::len).sum::<usize>() > 32 * 1024
        {
            return Err(LexicalError::Invalid("query prefixes"));
        }
        let mut terms: Vec<Vec<u8>> = terms
            .iter()
            .map(|term| token_profile.normalize(term))
            .collect::<Result<_, _>>()?;
        terms.sort();
        terms.dedup();
        let mut prefixes = prefixes.to_vec();
        prefixes.sort();
        prefixes.dedup();
        Ok(Self {
            token_profile,
            channel,
            terms,
            prefixes,
        })
    }
    #[must_use]
    pub const fn token_profile(&self) -> LexicalTokenProfile {
        self.token_profile
    }
    #[must_use]
    pub const fn channel(&self) -> LexicalChannel {
        self.channel
    }
    #[must_use]
    pub fn terms(&self) -> &[Vec<u8>] {
        &self.terms
    }
    #[must_use]
    pub fn prefixes(&self) -> &[Vec<u8>] {
        &self.prefixes
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LexicalQueryLimits {
    pub max_results: usize,
    pub max_work: u64,
}
impl Default for LexicalQueryLimits {
    fn default() -> Self {
        Self {
            max_results: 100,
            max_work: MAX_WORK,
        }
    }
}
impl LexicalQueryLimits {
    pub const fn validate(self) -> Result<(), LexicalError> {
        if self.max_results == 0
            || self.max_results > MAX_RESULTS
            || self.max_work == 0
            || self.max_work > MAX_WORK
        {
            return Err(LexicalError::Invalid("query limits"));
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalSpan {
    pub query_index: usize,
    pub byte_offset: u32,
    pub byte_length: u16,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalHit {
    pub document_id: u64,
    pub path: Vec<u8>,
    pub blob: GitOid,
    pub content_bytes: u32,
    pub spans: Vec<LexicalSpan>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LexicalReport {
    pub hits: Vec<LexicalHit>,
    pub complete: bool,
    pub next_after: Option<u64>,
    pub work_units: u64,
}
struct QueryBudget {
    limits: LexicalQueryLimits,
    work: u64,
    result_bytes: usize,
}
impl QueryBudget {
    fn new(limits: LexicalQueryLimits) -> Result<Self, LexicalError> {
        limits.validate()?;
        Ok(Self {
            limits,
            work: 0,
            result_bytes: 0,
        })
    }
    fn charge(&mut self, amount: u64, live: &mut impl FnMut() -> bool) -> Result<(), LexicalError> {
        check(live)?;
        self.work = self
            .work
            .checked_add(amount)
            .filter(|n| *n <= self.limits.max_work)
            .ok_or(LexicalError::Limit("query work"))?;
        Ok(())
    }
}
fn lower_bound(
    values: &[u64],
    wanted: u64,
    budget: &mut QueryBudget,
    live: &mut impl FnMut() -> bool,
) -> Result<usize, LexicalError> {
    let (mut low, mut high) = (0, values.len());
    while low < high {
        budget.charge(1, live)?;
        let mid = low + (high - low) / 2;
        if values[mid] < wanted {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Ok(low)
}
