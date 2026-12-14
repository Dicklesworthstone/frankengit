#![forbid(unsafe_code)]
//! Model-free Initial retrieval across persisted content, path and symbol
//! channels. One exact canonical source and one immutable generation vector
//! bind the response; a channel never silently selects a different snapshot.
//!
//! This is an authorized local read, not index maintenance or a retention pin.
//! Channel semantics remain separate: lexical spans address complete folded
//! tokens, while symbol spans address source-level declaration names.
use crate::{
    NodeRequestContext, NodeWorkspaceRefusal, OneNode, PackContextCheckpoint,
    checkpoint_pack_context,
};
use fgit_forge::source_search::SearchLimits;
use fgit_forge::source_symbols::index as symbols;
use fgit_forge::source_symbols::{SymbolKind, SymbolMatchMode, SymbolQuery};
use fgit_graph::lexical::{
    self, IndexedLexicalReport, LexicalChannel, LexicalQuery, LexicalQueryLimits,
    LexicalReadLimits, LexicalSource, LexicalTokenProfile,
};
use fgit_graph::{GenerationActivation, GenerationAuthorityError, GraphGenerationId};
use fgit_types::{GitOid, HeadGeneration, RefName, RepositoryAuthorityHeadId};

pub mod authorization;
use authorization::{InitialAuthorization, InitialLabelInput, SourceReadContext};

pub const PROFILE: &str = "source-initial-retrieval-v1";
const MAX_PAYLOAD_BYTES: usize = 32 * 1024 * 1024;
const MAX_RESULT_BYTES: usize = 2 * 1024 * 1024;

/// Whole-file omissions in one prepared index, returned only after its
/// activation is confirmed. The counts cover the selected corpus, including
/// repeated blobs at different paths. They do not describe query pagination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IndexCoverage {
    pub omitted_files: usize,
    pub omitted_source_bytes: usize,
}

impl IndexCoverage {
    /// Called on the final, validated manifest. Its aggregate source budget
    /// already bounds the sum. Never re-read a possibly newer index head.
    pub(crate) fn from_sizes(sizes: impl ExactSizeIterator<Item = usize>) -> Self {
        Self {
            omitted_files: sizes.len(),
            omitted_source_bytes: sizes.sum(),
        }
    }
}

/// Optional means ONLY uninitialized/stale symbol indexes may be omitted.
/// Corruption, cancellation, source movement and checkpoint failures are errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SymbolPolicy {
    Optional,
    Required,
}

#[derive(Clone, Debug)]
pub struct InitialQuery {
    content: LexicalQuery,
    path: LexicalQuery,
    symbol: Option<(SymbolQuery, SymbolPolicy)>,
}
impl InitialQuery {
    /// AND of complete tokens in each lexical channel. Both use the same
    /// canonicalized path scope. Tokens are not a regex or a natural-language
    /// tokenizer; the existing lexical profile owns normalization and limits.
    pub fn new(terms: &[Vec<u8>], prefixes: &[Vec<u8>]) -> Result<Self, RetrievalError> {
        Self::new_with_profile(LexicalTokenProfile::AsciiWordV1, terms, prefixes)
    }

    /// The same explicit token semantics bind content and path channels.
    pub fn new_with_profile(
        token_profile: LexicalTokenProfile,
        terms: &[Vec<u8>],
        prefixes: &[Vec<u8>],
    ) -> Result<Self, RetrievalError> {
        Ok(Self {
            content: LexicalQuery::new_with_profile(
                token_profile,
                LexicalChannel::Content,
                terms,
                prefixes,
            )
            .map_err(|_| RetrievalError::Invalid("lexical query"))?,
            path: LexicalQuery::new_with_profile(
                token_profile,
                LexicalChannel::Path,
                terms,
                prefixes,
            )
            .map_err(|_| RetrievalError::Invalid("lexical query"))?,
            symbol: None,
        })
    }
    /// Symbol name/mode are explicit: lexical case folding must never silently
    /// alter a case-sensitive declaration query. Its path scope cannot widen.
    pub fn with_symbols(
        mut self,
        name: &[u8],
        mode: SymbolMatchMode,
        kinds: &[SymbolKind],
        policy: SymbolPolicy,
    ) -> Result<Self, RetrievalError> {
        let query = SymbolQuery::new(
            name,
            mode,
            kinds,
            self.content.prefixes(),
            lexical::MAX_WORK,
        )
        .map_err(|_| RetrievalError::Invalid("symbol query"))?;
        self.symbol = Some((query, policy));
        Ok(self)
    }
    #[must_use]
    pub const fn token_profile(&self) -> LexicalTokenProfile {
        self.content.token_profile()
    }
    #[must_use]
    pub const fn content(&self) -> &LexicalQuery {
        &self.content
    }
    #[must_use]
    pub const fn path(&self) -> &LexicalQuery {
        &self.path
    }
    #[must_use]
    pub fn symbols(&self) -> Option<(&SymbolQuery, SymbolPolicy)> {
        self.symbol.as_ref().map(|(query, policy)| (query, *policy))
    }
    pub(crate) fn channels(&self) -> usize {
        2 + usize::from(self.symbol.is_some())
    }
}

/// Immutable generation floors retained independently by the caller. A symbol
/// floor requires a symbol query and cannot be discarded by optional mode.
#[derive(Clone, Debug, Default)]
pub struct Checkpoints {
    pub lexical: Option<GenerationActivation>,
    pub symbols: Option<GenerationActivation>,
}

/// Fixed pre-I/O partitioning bounds aggregate channel payload and lookup
/// allowances, including failed optional channels whose partial work is not
/// returned by their native owner. Authority/ancestry budgets remain separate.
/// Unused channel allowances are NOT borrowed or retried on a wider budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialLimits {
    pub max_results_per_channel: usize,
    pub max_work: u64,
    pub max_payload_bytes: usize,
    pub max_result_bytes: usize,
}
impl Default for InitialLimits {
    fn default() -> Self {
        Self {
            max_results_per_channel: 100,
            max_work: lexical::MAX_WORK,
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            max_result_bytes: MAX_RESULT_BYTES,
        }
    }
}
impl InitialLimits {
    pub fn validate(self, query: &InitialQuery) -> Result<(), RetrievalError> {
        let channels = query.channels();
        if self.max_results_per_channel == 0
            || self.max_results_per_channel > 1024
            || self.max_work < channels as u64
            || self.max_work > lexical::MAX_WORK
            || self.max_payload_bytes < channels
            || self.max_payload_bytes > MAX_PAYLOAD_BYTES
            || self.max_result_bytes == 0
            || self.max_result_bytes > MAX_RESULT_BYTES
        {
            return Err(RetrievalError::Invalid("initial retrieval limits"));
        }
        Ok(())
    }
}
pub(crate) fn share(total: u64, count: usize, ordinal: usize) -> u64 {
    total / count as u64 + u64::from((ordinal as u64) < total % count as u64)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SymbolUnavailable {
    Uninitialized,
    Stale,
}
#[derive(Clone, Debug)]
pub enum SymbolChannel {
    NotRequested,
    Unavailable(SymbolUnavailable),
    Available(Box<symbols::Report>),
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenerationVector {
    pub lexical: GenerationActivation,
    pub symbols: Option<GenerationActivation>,
}

/// Constructed only after all source/generation joins have been checked.
/// No raw result is exposed before the complete invocation is accepted.
#[derive(Clone, Debug)]
pub struct InitialReport {
    content: IndexedLexicalReport,
    path: IndexedLexicalReport,
    symbols: SymbolChannel,
    vector: GenerationVector,
    result_bytes: usize,
    max_result_bytes: usize,
    authorization: InitialAuthorization,
}
impl InitialReport {
    fn from_channels(
        read: &SourceReadContext,
        content: IndexedLexicalReport,
        path: IndexedLexicalReport,
        symbols: SymbolChannel,
        vector: GenerationVector,
        mut result_bytes: usize,
        maximum: usize,
        live: &mut impl FnMut() -> Result<(), RetrievalError>,
    ) -> Result<Self, RetrievalError> {
        let authorization = InitialAuthorization::bind(
            read,
            InitialLabelInput::exact(&content, &path, &symbols, &vector),
            &mut result_bytes,
            maximum,
            live,
        )?;
        Ok(Self {
            content,
            path,
            symbols,
            vector,
            result_bytes,
            max_result_bytes: maximum,
            authorization,
        })
    }
    #[must_use]
    pub const fn authorization(&self) -> &InitialAuthorization {
        &self.authorization
    }
    pub fn validate_authorization(
        &self,
        read: &SourceReadContext,
        live: &mut impl FnMut() -> Result<(), RetrievalError>,
    ) -> Result<(), RetrievalError> {
        self.authorization.validate(read, self, live)
    }
    pub(crate) fn check_context_metadata(&self, amount: usize) -> Result<(), RetrievalError> {
        // Context owns its added metadata. Preserve the independently retained
        // Initial accounting while checking both against the same allowance.
        let mut aggregate = self.result_bytes;
        add_result(&mut aggregate, amount, self.max_result_bytes)
    }
    #[must_use]
    pub const fn source(&self) -> &LexicalSource {
        &self.content.source
    }
    #[must_use]
    pub const fn content(&self) -> &IndexedLexicalReport {
        &self.content
    }
    #[must_use]
    pub const fn path(&self) -> &IndexedLexicalReport {
        &self.path
    }
    #[must_use]
    pub const fn symbols(&self) -> &SymbolChannel {
        &self.symbols
    }
    #[must_use]
    pub const fn generations(&self) -> &GenerationVector {
        &self.vector
    }
    #[must_use]
    pub const fn result_bytes(&self) -> usize {
        self.result_bytes
    }
    /// True only if every requested channel was available, fully covered and untruncated.
    #[must_use]
    pub fn complete(&self) -> bool {
        self.content.results.complete
            && self.path.results.complete
            && self.content.coverage_complete
            && self.path.coverage_complete
            && match &self.symbols {
                SymbolChannel::NotRequested => true,
                SymbolChannel::Unavailable(_) => false,
                SymbolChannel::Available(report) => report.complete && report.coverage_complete,
            }
    }
    /// Successful-channel receipts only. An unavailable channel may have read
    /// metadata before refusing; this is NOT a total physical-I/O measurement.
    #[must_use]
    pub fn completed_payload_bytes_read(&self) -> usize {
        self.content.payload_bytes_read
            + self.path.payload_bytes_read
            + match &self.symbols {
                SymbolChannel::Available(report) => report.payload_bytes_read,
                _ => 0,
            }
    }
    #[must_use]
    pub fn completed_work_units(&self) -> u64 {
        self.content.results.work_units
            + self.path.results.work_units
            + match &self.symbols {
                SymbolChannel::Available(report) => report.work_units,
                _ => 0,
            }
    }
}

type SymbolError = symbols::AccessError<NodeWorkspaceRefusal, GenerationAuthorityError>;
#[derive(Debug)]
pub enum RetrievalError {
    Source(NodeWorkspaceRefusal),
    Symbols(SymbolError),
    Invalid(&'static str),
    Limit(&'static str),
    MixedSource,
    MixedGeneration,
}
impl std::fmt::Display for RetrievalError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "initial source retrieval refused: {self:?}")
    }
}
impl std::error::Error for RetrievalError {}
pub(crate) fn live(request: &NodeRequestContext) -> Result<(), RetrievalError> {
    match checkpoint_pack_context(request.authority()) {
        PackContextCheckpoint::Stopped { budget_exhaustion } => {
            Err(RetrievalError::Source(NodeWorkspaceRefusal::Cancelled {
                exhaustion: budget_exhaustion,
            }))
        }
        _ => Ok(()),
    }
}
fn add_result(total: &mut usize, amount: usize, maximum: usize) -> Result<(), RetrievalError> {
    *total = total
        .checked_add(amount)
        .filter(|n| *n <= maximum)
        .ok_or(RetrievalError::Limit("retained result bytes"))?;
    Ok(())
}
fn lexical_result_bytes(
    report: &IndexedLexicalReport,
    total: &mut usize,
    maximum: usize,
) -> Result<(), RetrievalError> {
    report
        .validate_coverage()
        .map_err(|_| RetrievalError::Invalid("lexical coverage"))?;
    for hit in &report.results.hits {
        add_result(total, hit.path.len() + hit.spans.len() * 24 + 64, maximum)?;
    }
    for omission in &report.omissions {
        add_result(total, omission.path.len() + 96, maximum)?;
    }
    Ok(())
}
fn check_lexical_join(
    content: &IndexedLexicalReport,
    path: &IndexedLexicalReport,
) -> Result<(), RetrievalError> {
    if content.source != path.source {
        return Err(RetrievalError::MixedSource);
    }
    if content.generation != path.generation
        || content.query.token_profile() != path.query.token_profile()
        || content.indexed_documents != path.indexed_documents
        || content.indexed_source_bytes != path.indexed_source_bytes
        || content.non_regular_entries != path.non_regular_entries
        || content.coverage_complete != path.coverage_complete
        || content.omissions != path.omissions
    {
        return Err(RetrievalError::MixedGeneration);
    }
    Ok(())
}
// The two Initial pages are in raw path order. They also carry the same
// sorted, complete omission inventory, even on a miss. An omitted file can
// identify a declaration result without contributing a lexical match.
fn lexical_file(
    content: &IndexedLexicalReport,
    path: &IndexedLexicalReport,
    name: &[u8],
) -> Option<(GitOid, usize)> {
    for hits in [&content.results.hits, &path.results.hits] {
        if let Ok(i) = hits.binary_search_by(|hit| hit.path.as_slice().cmp(name)) {
            return Some((hits[i].blob, hits[i].content_bytes as usize));
        }
    }
    let i = content
        .omissions
        .binary_search_by(|row| row.path.as_slice().cmp(name))
        .ok()?;
    let row = &content.omissions[i];
    Some((row.blob, row.source_bytes))
}

fn check_joined_files(
    content: &IndexedLexicalReport,
    path: &IndexedLexicalReport,
    symbols: &SymbolChannel,
    live: &mut impl FnMut() -> Result<(), RetrievalError>,
) -> Result<(), RetrievalError> {
    // Merge the returned paths without allocating another copy of the pages.
    // A shared hit consumes one document in the corpus and two result rows.
    let mut last_id = 0;
    let mut remaining = content.indexed_documents;
    let mut bytes = content.indexed_source_bytes;
    let mut visit = |hit: &lexical::LexicalHit| {
        live()?;
        if hit.document_id <= last_id {
            return Err(RetrievalError::MixedGeneration);
        }
        last_id = hit.document_id;
        remaining = remaining
            .checked_sub(1)
            .ok_or(RetrievalError::MixedGeneration)?;
        bytes = bytes
            .checked_sub(hit.content_bytes as usize)
            .ok_or(RetrievalError::MixedGeneration)?;
        Ok(())
    };
    let mut paths = path.results.hits.iter().peekable();
    for hit in &content.results.hits {
        while let Some(earlier) = paths.next_if(|other| other.path < hit.path) {
            visit(earlier)?;
        }
        if let Some(other) = paths.next_if(|other| other.path == hit.path) {
            if other.document_id != hit.document_id {
                return Err(RetrievalError::MixedGeneration);
            }
            if other.blob != hit.blob || other.content_bytes != hit.content_bytes {
                return Err(RetrievalError::MixedSource);
            }
        }
        visit(hit)?;
    }
    for hit in paths {
        visit(hit)?;
    }
    check_symbol_bytes(symbols, |name| lexical_file(content, path, name), live)?;
    if let SymbolChannel::Available(symbols) = symbols {
        for row in &symbols.omissions {
            live()?;
            if let Some((blob, size)) = lexical_file(content, path, &row.path)
                && (row.blob != blob || row.source_bytes != size)
            {
                return Err(RetrievalError::MixedSource);
            }
        }
    }
    Ok(())
}

// Rows are ordered by raw path, then declaration offset. Count each file
// once, even when the same blob appears at several paths. Before a full
// length is known, the furthest returned byte is a lower bound.
fn check_symbol_bytes(
    channel: &SymbolChannel,
    mut known: impl FnMut(&[u8]) -> Option<(GitOid, usize)>,
    live: &mut impl FnMut() -> Result<(), RetrievalError>,
) -> Result<(), RetrievalError> {
    let SymbolChannel::Available(symbols) = channel else {
        return Ok(());
    };
    let mut remaining = symbols.indexed_source_bytes;
    let mut previous = None;
    let mut extent = 0;
    for row in &symbols.matches {
        live()?;
        let at = &row.location;
        let name = at.path.as_slice();
        if previous != Some(name) {
            previous = Some(name);
            extent = 0;
        }
        let end = at
            .excerpt_offset
            .checked_add(at.excerpt.len())
            .ok_or(RetrievalError::MixedSource)?;
        if at
            .byte_offset
            .checked_add(at.match_length)
            .is_none_or(|n| n > end)
        {
            return Err(RetrievalError::MixedSource);
        }
        let size = match known(name) {
            Some((blob, size)) if blob != at.blob || end > size => {
                return Err(RetrievalError::MixedSource);
            }
            Some((_, size)) => size,
            None => end,
        };
        if size > extent {
            remaining = remaining
                .checked_sub(size - extent)
                .ok_or(RetrievalError::MixedGeneration)?;
            extent = size;
        }
    }
    Ok(())
}

fn check_symbol_join(
    source: &LexicalSource,
    symbol: &symbols::Source,
) -> Result<(), RetrievalError> {
    if source.namespace.tenant != symbol.tenant
        || source.namespace.repository != symbol.repository
        || source.namespace.incarnation != symbol.incarnation
        || source.namespace.object_format != symbol.format
        || source.reference != symbol.reference
        || source.source_head != symbol.head
        || source.source_rcr != symbol.rcr
        || source.forge_position_root != symbol.forge
        || source.commit != symbol.commit
        || source.tree != symbol.tree
    {
        return Err(RetrievalError::MixedSource);
    }
    Ok(())
}

impl OneNode {
    /// Retrieve useful model-free Initial channels without mixing canonical
    /// observations or lexical generations. The host must already authorize
    /// whole-repository reads; query prefixes only narrow that authorization.
    ///
    /// Content selects one exact source and lexical generation. Path repeats
    /// that exact generation, even if maintenance publishes a successor. The
    /// symbol reader must select the SAME source head/commit and its own exact
    /// generation. Any source movement refuses the attempt, without retry.
    ///
    /// Optional unbuilt/stale symbols leave lexical results useful and carry a
    /// typed unavailable status, never a successful empty symbol result. All
    /// other failures abort the response. No channel builds or scans source.
    pub async fn search_source_initial_local_in(
        &self,
        request: &NodeRequestContext,
        read: &SourceReadContext,
        reference: &RefName,
        expected_head: Option<RepositoryAuthorityHeadId>,
        expected_commit: Option<GitOid>,
        checkpoints: &Checkpoints,
        query: &InitialQuery,
        limits: InitialLimits,
    ) -> Result<InitialReport, RetrievalError> {
        live(request)?;
        read.check_node(self)?;
        limits.validate(query)?;
        if query.symbol.is_none() && checkpoints.symbols.is_some() {
            return Err(RetrievalError::Invalid(
                "symbol checkpoint without symbol query",
            ));
        }
        let count = query.channels();
        let work = |ordinal| share(limits.max_work, count, ordinal);
        let payload = |ordinal| share(limits.max_payload_bytes as u64, count, ordinal) as usize;
        let lexical_limits = |ordinal| LexicalQueryLimits {
            max_results: limits.max_results_per_channel,
            max_work: work(ordinal),
        };
        let read_limits = |ordinal| LexicalReadLimits {
            max_payload_bytes: payload(ordinal),
            ..Default::default()
        };
        let content = self
            .search_source_index_local_in(
                request,
                reference,
                expected_head,
                expected_commit,
                None,
                checkpoints.lexical.as_ref(),
                &query.content,
                None,
                lexical_limits(0),
                read_limits(0),
            )
            .await
            .map_err(RetrievalError::Source)?;
        live(request)?;
        let mut result_bytes = 0;
        lexical_result_bytes(&content, &mut result_bytes, limits.max_result_bytes)?;
        let path = self
            .search_source_index_local_in(
                request,
                reference,
                Some(content.source.source_head),
                Some(content.source.commit),
                Some(&content.generation),
                checkpoints.lexical.as_ref(),
                &query.path,
                None,
                lexical_limits(1),
                read_limits(1),
            )
            .await
            .map_err(RetrievalError::Source)?;
        check_lexical_join(&content, &path)?;
        live(request)?;
        lexical_result_bytes(&path, &mut result_bytes, limits.max_result_bytes)?;
        let channel = if let Some((symbol, policy)) = &query.symbol {
            let bounded = SymbolQuery::new(
                symbol.name(),
                symbol.mode(),
                symbol.kinds(),
                query.content.prefixes(),
                work(2),
            )
            .map_err(|_| RetrievalError::Invalid("symbol work limit"))?;
            match self
                .search_source_symbols_index_snapshot_local_in(
                    request,
                    reference,
                    Some(content.source.source_head),
                    Some(content.source.commit),
                    checkpoints.symbols.as_ref(),
                    &bounded,
                    SearchLimits {
                        max_matches: limits.max_results_per_channel,
                        ..Default::default()
                    },
                    payload(2),
                )
                .await
            {
                Ok(report) => {
                    check_symbol_join(&content.source, &report.source)?;
                    for row in &report.matches {
                        live(request)?;
                        add_result(
                            &mut result_bytes,
                            row.location.path.len()
                                + row.name.len()
                                + row.location.excerpt.len()
                                + 96,
                            limits.max_result_bytes,
                        )?;
                    }
                    for omission in &report.omissions {
                        live(request)?;
                        add_result(
                            &mut result_bytes,
                            omission.path.len() + 96,
                            limits.max_result_bytes,
                        )?;
                    }
                    SymbolChannel::Available(Box::new(report))
                }
                Err(error) => SymbolChannel::Unavailable(symbol_unavailable(
                    error,
                    *policy,
                    checkpoints.symbols.is_some(),
                )?),
            }
        } else {
            SymbolChannel::NotRequested
        };
        let symbol_generation = match &channel {
            SymbolChannel::Available(report) => Some(GenerationActivation {
                generation_id: GraphGenerationId::from_internal_object_id(report.generation)
                    .map_err(|_| RetrievalError::MixedGeneration)?,
                authority_generation: HeadGeneration::try_new(report.generation_number)
                    .map_err(|_| RetrievalError::MixedGeneration)?,
            }),
            _ => None,
        };
        live(request)?;
        let vector = GenerationVector {
            lexical: content.generation.clone(),
            symbols: symbol_generation,
        };
        InitialReport::from_channels(
            read,
            content,
            path,
            channel,
            vector,
            result_bytes,
            limits.max_result_bytes,
            &mut || live(request),
        )
    }
}
fn symbol_unavailable(
    error: SymbolError,
    policy: SymbolPolicy,
    has_floor: bool,
) -> Result<SymbolUnavailable, RetrievalError> {
    if policy == SymbolPolicy::Optional && !has_floor {
        match error {
            symbols::AccessError::Uninitialized => return Ok(SymbolUnavailable::Uninitialized),
            symbols::AccessError::Stale => return Ok(SymbolUnavailable::Stale),
            other => return Err(RetrievalError::Symbols(other)),
        }
    }
    Err(RetrievalError::Symbols(error))
}

#[cfg(test)]
mod tests;

/// Agent Protocol bridge from authenticated native source context.
pub mod agent_context;

/// Complete authority-selected native graph inspection under a node request.
pub mod integrity;

/// Trusted-local source archive export, preflight and root-last recovery.
pub mod backup;

/// Trusted-local, pinned native-pointer LFS inventory and portable byte custody.
#[cfg(unix)]
pub mod lfs_transfer;

/// Read-only lexical reuse with separately retained current-source evidence.
pub mod current_index;

/// Exact-byte, read-only context assembly from joined retrieval evidence.
pub mod context;

/// Trusted-local, exact publication-state historical predicates.
pub mod bisection;

/// Trusted-local portable authority metadata export and restore CLI entrypoint.
#[path = "bin/fg-authority-backup.rs"]
pub mod authority_backup;

/// Trusted-local lexical source index build, refresh, recover, and query CLI entrypoint.
#[path = "bin/fg-index.rs"]
pub mod index_cli;

/// Bounded foreground lexical/symbol index maintenance worker CLI entrypoint.
/// This is [`crate::index_maintenance`], which the HTTP service also owns:
/// one module included once, so its tests and statics are not duplicated.
pub use crate::index_maintenance as index_maintain;

/// Explicit scoped lexical index build, refresh, search, and recover CLI entrypoint.
#[path = "bin/fg-index-scope.rs"]
pub mod index_scope;

/// Trusted-local symbol index build, refresh, recover, and query CLI entrypoint.
#[path = "bin/fg-symbol-index.rs"]
pub mod symbol_index;

/// Absolute time policy for trusted-local operator entrypoints.
pub mod command_budget;
