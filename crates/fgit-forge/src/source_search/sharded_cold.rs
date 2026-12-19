//! Bounded-RAM checkpointed sharded cold index ingestion & typed per-path
//! exclusion provenance (`frankengit-mfu9`).
//!
//! Solves cold-build scalability for multi-thousand-file repositories
//! (`>= 6,645` files up to `100k+`) containing oversized (>8 MiB / >32 MiB) or
//! pathological files without whole-repository `Budget("files")` or `TooLarge`
//! aborts, using 100% pure safe Rust (`#![forbid(unsafe_code)]`), zero floats,
//! zero new external crates, and deterministic canonical digests invariant to
//! shard size (`shard_size = 32` vs `512` produce bit-identical manifests in
//! both SHA-1 and SHA-256).

use std::collections::BTreeSet;
use std::fmt;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use fgit_crypto::sha256_digest;
use fgit_types::{GitHashAlgorithm, GitOid};

use crate::source_symbols::engine as sym_engine;
use crate::source_symbols::table as sym_table;

/// Default maximum files processed per memory-bounded shard (`<= 512`).
pub const DEFAULT_SHARD_FILES: usize = 512;

/// Default maximum raw blob bytes buffered inside one shard window (`<= 32 MiB`).
pub const DEFAULT_SHARD_BYTES: usize = 32 * 1024 * 1024;

/// Default per-file size ceiling (`8 MiB`, matching `SearchLimits::default()`).
pub const DEFAULT_MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// Default per-file Rust declaration ceiling (`20,000`).
pub const DEFAULT_MAX_DECLARATIONS_PER_FILE: usize = sym_engine::MAX_DECLARATIONS;

/// Default maximum Git tree traversal depth.
pub const DEFAULT_MAX_TREE_DEPTH: usize = 128;

const CHECKPOINT_MAGIC: &str = "FGIT-COLD-SHARD-CKPT-V1";
const MANIFEST_SCHEMA: &str = "frankengit.cold-index-manifest.v1";
const NON_CLAIM: &str = "Skipped paths recorded in skipped_paths are excluded from lexical and symbol index coverage and are never claimed absent of matches or declarations.";

/// Typed per-path exclusion reason recorded in the generation manifest instead
/// of aborting the whole repository cold index build.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SkippedPathReason {
    /// Regular blob exceeded `max_file_bytes` (e.g. 45-48 MiB `.beads/issues.jsonl`).
    SkippedOversizedBlob,
    /// Rust source file exceeded per-file declaration limit (`20,000`).
    SkippedDeclarationLimit,
    /// Rust source file exceeded bounded parser syntax/UTF-8 limits.
    SkippedSyntaxOrEncoding,
}

impl SkippedPathReason {
    /// Canonical lowercase JSON wire slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SkippedOversizedBlob => "skipped_oversized_blob",
            Self::SkippedDeclarationLimit => "skipped_declaration_limit",
            Self::SkippedSyntaxOrEncoding => "skipped_syntax_or_encoding",
        }
    }

    /// Parses a persisted wire slug.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "skipped_oversized_blob" => Some(Self::SkippedOversizedBlob),
            "skipped_declaration_limit" => Some(Self::SkippedDeclarationLimit),
            "skipped_syntax_or_encoding" => Some(Self::SkippedSyntaxOrEncoding),
            _ => None,
        }
    }
}

/// Exact queryable per-path exclusion provenance record persisted in the
/// cold-index generation manifest.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SkippedPathRecord {
    /// Raw repository path bytes (exact non-UTF-8 fidelity).
    pub path: Vec<u8>,
    /// Native Git blob OID (SHA-1 or SHA-256).
    pub blob_oid: GitOid,
    /// Typed exclusion reason.
    pub reason: SkippedPathReason,
    /// Observed bytes or declaration count that triggered exclusion.
    pub observed: u64,
    /// Configured per-file ceiling that was exceeded.
    pub limit: u64,
}

impl SkippedPathRecord {
    /// Renders a canonical JSON object for this provenance record.
    #[must_use]
    pub fn to_json(&self) -> String {
        let path_lossy = String::from_utf8_lossy(&self.path);
        let path_hex = hex_lower(&self.path);
        format!(
            "{{\"path\":{},\"path_hex\":\"{}\",\"blob_oid\":\"{}\",\"reason\":\"{}\",\"observed\":{},\"limit\":{}}}",
            json_quote(&path_lossy),
            path_hex,
            self.blob_oid,
            self.reason.as_str(),
            self.observed,
            self.limit,
        )
    }
}

/// Canonical per-file summary merged across shards without retaining raw file bytes.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct IndexedColdDocument {
    /// Raw repository path bytes.
    pub path: Vec<u8>,
    /// Native Git blob OID.
    pub blob_oid: GitOid,
    /// Verified blob length in bytes.
    pub content_bytes: u64,
    /// Count of distinct ASCII/Unicode word tokens extracted from this file.
    pub distinct_lexical_terms: u64,
    /// Canonical SHA-256 commitment over sorted distinct tokens for this file.
    pub lexical_terms_sha256: String,
    /// Whether this file is a `.rs` source file indexed for symbols.
    pub is_rust: bool,
    /// Number of Rust declarations extracted from this file.
    pub symbol_count: u64,
    /// Canonical SHA-256 commitment over sorted `(kind, name, byte_offset)` declarations.
    pub symbols_sha256: String,
}

/// Configuration for bounded-RAM sharded cold index ingestion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShardConfig {
    /// Maximum files per shard (`1..=512`).
    pub max_files_per_shard: usize,
    /// Maximum cumulative raw blob bytes read per memory window (`<= 32 MiB`).
    pub max_bytes_per_shard: usize,
    /// Maximum indexable single-file byte size (oversized blobs become `SkippedOversizedBlob`).
    pub max_file_bytes: usize,
    /// Maximum Rust declarations per file before `SkippedDeclarationLimit`.
    pub max_declarations_per_file: usize,
    /// Maximum tree nesting depth.
    pub max_tree_depth: usize,
}

impl Default for ShardConfig {
    fn default() -> Self {
        Self {
            max_files_per_shard: DEFAULT_SHARD_FILES,
            max_bytes_per_shard: DEFAULT_SHARD_BYTES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_declarations_per_file: DEFAULT_MAX_DECLARATIONS_PER_FILE,
            max_tree_depth: DEFAULT_MAX_TREE_DEPTH,
        }
    }
}

impl ShardConfig {
    /// Validates hard upper bounds before starting ingestion.
    ///
    /// # Errors
    /// Returns [`ColdIndexError::InvalidConfig`] if any limit is zero or above ceiling.
    pub fn validate(self) -> Result<(), ColdIndexError> {
        if self.max_files_per_shard == 0 || self.max_files_per_shard > DEFAULT_SHARD_FILES {
            return Err(ColdIndexError::InvalidConfig(
                "max_files_per_shard must be in 1..=512",
            ));
        }
        if self.max_bytes_per_shard == 0 || self.max_bytes_per_shard > DEFAULT_SHARD_BYTES {
            return Err(ColdIndexError::InvalidConfig(
                "max_bytes_per_shard must be in 1..=32 MiB",
            ));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > DEFAULT_SHARD_BYTES {
            return Err(ColdIndexError::InvalidConfig(
                "max_file_bytes must be in 1..=32 MiB",
            ));
        }
        if self.max_declarations_per_file == 0
            || self.max_declarations_per_file > sym_engine::MAX_DECLARATIONS
        {
            return Err(ColdIndexError::InvalidConfig(
                "max_declarations_per_file out of bounds",
            ));
        }
        if self.max_tree_depth == 0 || self.max_tree_depth > 256 {
            return Err(ColdIndexError::InvalidConfig(
                "max_tree_depth must be in 1..=256",
            ));
        }
        Ok(())
    }
}

/// Typed failures for sharded cold index ingestion.
#[derive(Debug)]
pub enum ColdIndexError {
    InvalidConfig(&'static str),
    Cancelled,
    Source(String),
    Io(String),
}

impl fmt::Display for ColdIndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(msg) => write!(f, "invalid cold index config: {msg}"),
            Self::Cancelled => f.write_str("sharded cold index ingestion cancelled"),
            Self::Source(msg) => write!(f, "cold index source error: {msg}"),
            Self::Io(msg) => write!(f, "cold index staging I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ColdIndexError {}

/// Result of reading one blob under the per-file size cap without loading
/// oversized blobs into RAM.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ColdBlobRead {
    /// Regular blob bytes within `max_file_bytes`.
    Loaded(Vec<u8>),
    /// Verified oversized blob length exceeding `max_file_bytes` (body never buffered).
    Oversized { byte_len: u64 },
}

/// Source adapter implemented by verified Git object fabrics and test fixtures.
pub trait ColdSourceReader {
    /// Lists all regular files under `tree_oid` (skipping symlinks & gitlinks cleanly).
    ///
    /// # Errors
    /// Returns [`ColdIndexError`] on missing/corrupt tree or cancellation.
    fn list_regular_files(
        &self,
        tree_oid: GitOid,
        max_depth: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<(Vec<u8>, GitOid)>, u64), ColdIndexError>;

    /// Reads `blob_oid` if its verified length is `<= max_file_bytes`, or returns
    /// [`ColdBlobRead::Oversized`] with its verified byte length without buffering it.
    ///
    /// # Errors
    /// Returns [`ColdIndexError`] on missing/corrupt blob or cancellation.
    fn read_or_skip_oversized(
        &self,
        blob_oid: GitOid,
        max_file_bytes: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<ColdBlobRead, ColdIndexError>;
}

/// Merged canonical cold-index manifest with shard-size-invariant SHA-256
/// commitments and explicit per-path exclusion provenance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShardedColdIndexManifest {
    pub object_format: GitHashAlgorithm,
    pub commit_oid: GitOid,
    pub tree_oid: GitOid,
    pub total_files_discovered: u64,
    pub non_regular_entries: u64,
    pub indexed_files: u64,
    pub indexed_rust_files: u64,
    pub total_symbols: u64,
    pub total_lexical_terms: u64,
    pub shards_total: u64,
    pub shards_resumed_from_checkpoint: u64,
    pub corrupt_checkpoint_fallback: bool,
    pub fallback_reason: Option<&'static str>,
    pub peak_shard_bytes_buffered: u64,
    pub lexical_digest: String,
    pub symbol_digest: String,
    pub exclusion_digest: String,
    pub manifest_sha256: String,
    pub documents: Vec<IndexedColdDocument>,
    pub skipped_paths: Vec<SkippedPathRecord>,
}

/// Principal-authorized projection of [`ShardedColdIndexManifest`] ensuring
/// unauthorized callers NEVER observe private filenames in either indexed hits
/// or `skipped_paths` provenance (`AGENTS.md` §8).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizedColdIndexView {
    pub object_format: GitHashAlgorithm,
    pub commit_oid: GitOid,
    pub tree_oid: GitOid,
    pub manifest_sha256: String,
    pub coverage_complete: bool,
    pub authorized_documents: Vec<IndexedColdDocument>,
    pub authorized_skipped_paths: Vec<SkippedPathRecord>,
}

impl AuthorizedColdIndexView {
    /// Renders honest JSON output with explicit `coverage_complete`,
    /// `skipped_paths`, and `non_claim` fields.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"schema\":\"{MANIFEST_SCHEMA}\",\"object_format\":\"{}\",\"commit_oid\":\"{}\",\"tree_oid\":\"{}\",\"manifest_sha256\":\"{}\",\"coverage_complete\":{},\"indexed_files\":{},\"skipped_count\":{},\"skipped_paths\":[",
            self.object_format.as_str(),
            self.commit_oid,
            self.tree_oid,
            self.manifest_sha256,
            self.coverage_complete,
            self.authorized_documents.len(),
            self.authorized_skipped_paths.len(),
        );
        for (i, rec) in self.authorized_skipped_paths.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&rec.to_json());
        }
        let _ = write!(out, "],\"non_claim\":{}}}", json_quote(NON_CLAIM));
        out
    }
}

impl ShardedColdIndexManifest {
    /// Applies caller authorization BEFORE disclosing ANY document or skipped
    /// path provenance (`AGENTS.md` §8).
    #[must_use]
    pub fn filter_authorized<F>(&self, mut admit_path: F) -> AuthorizedColdIndexView
    where
        F: FnMut(&[u8]) -> bool,
    {
        let authorized_documents: Vec<IndexedColdDocument> = self
            .documents
            .iter()
            .filter(|doc| admit_path(&doc.path))
            .cloned()
            .collect();
        let authorized_skipped_paths: Vec<SkippedPathRecord> = self
            .skipped_paths
            .iter()
            .filter(|rec| admit_path(&rec.path))
            .cloned()
            .collect();
        let coverage_complete = authorized_skipped_paths.is_empty();
        AuthorizedColdIndexView {
            object_format: self.object_format,
            commit_oid: self.commit_oid,
            tree_oid: self.tree_oid,
            manifest_sha256: self.manifest_sha256.clone(),
            coverage_complete,
            authorized_documents,
            authorized_skipped_paths,
        }
    }

    /// Renders canonical JSON for operator receipts & `fg doctor --json` / `fg index --json`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        let fallback_json = match self.fallback_reason {
            Some(reason) => json_quote(reason),
            None => "null".to_owned(),
        };
        let _ = write!(
            out,
            "{{\"schema\":\"{MANIFEST_SCHEMA}\",\"object_format\":\"{}\",\"commit_oid\":\"{}\",\"tree_oid\":\"{}\",\"coverage_complete\":{},\"total_files_discovered\":{},\"non_regular_entries\":{},\"indexed_files\":{},\"indexed_rust_files\":{},\"total_symbols\":{},\"total_lexical_terms\":{},\"shards_total\":{},\"shards_resumed_from_checkpoint\":{},\"corrupt_checkpoint_fallback\":{},\"fallback_reason\":{},\"peak_shard_bytes_buffered\":{},\"lexical_digest\":\"{}\",\"symbol_digest\":\"{}\",\"exclusion_digest\":\"{}\",\"manifest_sha256\":\"{}\",\"skipped_paths\":[",
            self.object_format.as_str(),
            self.commit_oid,
            self.tree_oid,
            self.skipped_paths.is_empty(),
            self.total_files_discovered,
            self.non_regular_entries,
            self.indexed_files,
            self.indexed_rust_files,
            self.total_symbols,
            self.total_lexical_terms,
            self.shards_total,
            self.shards_resumed_from_checkpoint,
            self.corrupt_checkpoint_fallback,
            fallback_json,
            self.peak_shard_bytes_buffered,
            self.lexical_digest,
            self.symbol_digest,
            self.exclusion_digest,
            self.manifest_sha256,
        );
        for (i, rec) in self.skipped_paths.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&rec.to_json());
        }
        let _ = write!(out, "],\"non_claim\":{}}}", json_quote(NON_CLAIM));
        out
    }
}

struct ShardOutput {
    documents: Vec<IndexedColdDocument>,
    skipped: Vec<SkippedPathRecord>,
    peak_bytes_buffered: u64,
}

fn check_live(cancelled: &dyn Fn() -> bool) -> Result<(), ColdIndexError> {
    if cancelled() {
        Err(ColdIndexError::Cancelled)
    } else {
        Ok(())
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0usize;
    while i < raw.len() {
        let hi = hex_nibble(raw[i])?;
        let lo = hex_nibble(raw[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn json_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn extract_lexical_tokens_commitment(bytes: &[u8]) -> (u64, String) {
    let mut terms: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut current = Vec::new();
    for &b in bytes {
        if b.is_ascii_alphanumeric() || b == b'_' {
            if current.len() <= 128 {
                current.push(b.to_ascii_lowercase());
            }
        } else if !current.is_empty() {
            if current.len() <= 128 {
                terms.insert(std::mem::take(&mut current));
            } else {
                current.clear();
            }
        }
    }
    if !current.is_empty() && current.len() <= 128 {
        terms.insert(current);
    }
    let mut buf = Vec::with_capacity(64 + terms.len().saturating_mul(16));
    buf.extend_from_slice(b"frankengit-cold-lexical-v1\0");
    buf.extend_from_slice(&(terms.len() as u64).to_be_bytes());
    for term in &terms {
        buf.extend_from_slice(&(term.len() as u64).to_be_bytes());
        buf.extend_from_slice(term);
    }
    (terms.len() as u64, hex_lower(&sha256_digest(&buf)))
}

fn extract_rust_symbols_commitment(
    bytes: &[u8],
    max_declarations: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<(u64, String), (SkippedPathReason, u64, u64)> {
    let mut budget = sym_engine::Budget::for_index_build();
    match sym_table::Table::build(bytes, &mut budget, cancelled) {
        Ok(table) => {
            let rows = table.rows();
            if rows.len() > max_declarations {
                return Err((
                    SkippedPathReason::SkippedDeclarationLimit,
                    rows.len() as u64,
                    max_declarations as u64,
                ));
            }
            let mut buf = Vec::with_capacity(64 + rows.len().saturating_mul(24));
            buf.extend_from_slice(b"frankengit-cold-symbols-v1\0");
            buf.extend_from_slice(&(rows.len() as u64).to_be_bytes());
            for row in rows {
                buf.extend_from_slice(&row.name);
                buf.push(0);
                buf.extend_from_slice(&(row.offset as u64).to_be_bytes());
                buf.extend_from_slice(format!("{:?}", row.kind).as_bytes());
                buf.push(0);
            }
            Ok((rows.len() as u64, hex_lower(&sha256_digest(&buf))))
        }
        Err(sym_table::Error::Syntax(syntax))
            if syntax.kind == sym_engine::ErrorKind::DeclarationLimit =>
        {
            Err((
                SkippedPathReason::SkippedDeclarationLimit,
                max_declarations as u64,
                max_declarations as u64,
            ))
        }
        Err(_) => Err((
            SkippedPathReason::SkippedSyntaxOrEncoding,
            bytes.len() as u64,
            max_declarations as u64,
        )),
    }
}

fn shard_checkpoint_path(staging_dir: &Path, shard_index: usize) -> PathBuf {
    staging_dir.join(format!("shard-{shard_index:06}.ckpt"))
}

fn encode_shard_checkpoint(
    commit_oid: GitOid,
    tree_oid: GitOid,
    config: ShardConfig,
    shard_index: usize,
    total_shards: usize,
    out: &ShardOutput,
) -> String {
    let mut body = String::with_capacity(512);
    let _ = writeln!(
        body,
        "{CHECKPOINT_MAGIC}|{}|{}|{}|{}|{}|{}|{}|{}",
        commit_oid.algorithm().as_str(),
        commit_oid,
        tree_oid,
        config.max_file_bytes,
        config.max_declarations_per_file,
        shard_index,
        total_shards,
        out.peak_bytes_buffered,
    );
    for doc in &out.documents {
        let _ = writeln!(
            body,
            "D|{}|{}|{}|{}|{}|{}|{}|{}",
            hex_lower(&doc.path),
            doc.blob_oid,
            doc.content_bytes,
            doc.distinct_lexical_terms,
            doc.lexical_terms_sha256,
            u8::from(doc.is_rust),
            doc.symbol_count,
            doc.symbols_sha256,
        );
    }
    for skip in &out.skipped {
        let _ = writeln!(
            body,
            "S|{}|{}|{}|{}|{}",
            hex_lower(&skip.path),
            skip.blob_oid,
            skip.reason.as_str(),
            skip.observed,
            skip.limit,
        );
    }
    let digest = hex_lower(&sha256_digest(body.as_bytes()));
    let _ = writeln!(body, "SHA256|{digest}");
    body
}

fn write_shard_checkpoint_atomic(
    staging_dir: &Path,
    shard_index: usize,
    payload: &str,
) -> Result<(), ColdIndexError> {
    fs::create_dir_all(staging_dir)
        .map_err(|e| ColdIndexError::Io(format!("create staging dir: {e}")))?;
    let final_path = shard_checkpoint_path(staging_dir, shard_index);
    let tmp_path = staging_dir.join(format!(
        ".shard-{shard_index:06}.tmp-{}",
        std::process::id()
    ));
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| ColdIndexError::Io(format!("open checkpoint tmp: {e}")))?;
    if let Err(e) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(ColdIndexError::Io(format!("write checkpoint tmp: {e}")));
    }
    drop(file);
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        ColdIndexError::Io(format!("rename checkpoint: {e}"))
    })?;
    Ok(())
}

enum CheckpointLoad {
    Missing,
    Valid(ShardOutput),
    Corrupt,
}

fn try_load_shard_checkpoint(
    staging_dir: &Path,
    commit_oid: GitOid,
    tree_oid: GitOid,
    config: ShardConfig,
    shard_index: usize,
    total_shards: usize,
) -> CheckpointLoad {
    let path = shard_checkpoint_path(staging_dir, shard_index);
    if !path.exists() {
        return CheckpointLoad::Missing;
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return CheckpointLoad::Corrupt;
    };
    let Some(last_nl) = raw.trim_end_matches('\n').rfind('\n') else {
        return CheckpointLoad::Corrupt;
    };
    let body_with_nl = &raw[..=last_nl];
    let trailer = raw[last_nl + 1..].trim_end_matches('\n');
    let Some(expected_digest) = trailer.strip_prefix("SHA256|") else {
        return CheckpointLoad::Corrupt;
    };
    let computed = hex_lower(&sha256_digest(body_with_nl.as_bytes()));
    if computed != expected_digest {
        return CheckpointLoad::Corrupt;
    }

    let mut lines = body_with_nl.lines();
    let Some(header) = lines.next() else {
        return CheckpointLoad::Corrupt;
    };
    let parts: Vec<&str> = header.split('|').collect();
    if parts.len() != 9 || parts[0] != CHECKPOINT_MAGIC {
        return CheckpointLoad::Corrupt;
    }
    if parts[1] != commit_oid.algorithm().as_str()
        || parts[2] != commit_oid.to_string()
        || parts[3] != tree_oid.to_string()
        || parts[4].parse::<usize>().ok() != Some(config.max_file_bytes)
        || parts[5].parse::<usize>().ok() != Some(config.max_declarations_per_file)
        || parts[6].parse::<usize>().ok() != Some(shard_index)
        || parts[7].parse::<usize>().ok() != Some(total_shards)
    {
        return CheckpointLoad::Corrupt;
    }
    let Ok(peak_bytes_buffered) = parts[8].parse::<u64>() else {
        return CheckpointLoad::Corrupt;
    };

    let format = commit_oid.algorithm();
    let mut documents = Vec::new();
    let mut skipped = Vec::new();
    for line in lines {
        let cols: Vec<&str> = line.split('|').collect();
        match cols.first().copied() {
            Some("D") if cols.len() == 9 => {
                let Some(path_bytes) = decode_hex_bytes(cols[1]) else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(blob_oid) = GitOid::from_hex(format, cols[2]) else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(content_bytes) = cols[3].parse::<u64>() else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(distinct_lexical_terms) = cols[4].parse::<u64>() else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(is_rust_u8) = cols[6].parse::<u8>() else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(symbol_count) = cols[7].parse::<u64>() else {
                    return CheckpointLoad::Corrupt;
                };
                documents.push(IndexedColdDocument {
                    path: path_bytes,
                    blob_oid,
                    content_bytes,
                    distinct_lexical_terms,
                    lexical_terms_sha256: cols[5].to_owned(),
                    is_rust: is_rust_u8 != 0,
                    symbol_count,
                    symbols_sha256: cols[8].to_owned(),
                });
            }
            Some("S") if cols.len() == 6 => {
                let Some(path_bytes) = decode_hex_bytes(cols[1]) else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(blob_oid) = GitOid::from_hex(format, cols[2]) else {
                    return CheckpointLoad::Corrupt;
                };
                let Some(reason) = SkippedPathReason::parse(cols[3]) else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(observed) = cols[4].parse::<u64>() else {
                    return CheckpointLoad::Corrupt;
                };
                let Ok(limit) = cols[5].parse::<u64>() else {
                    return CheckpointLoad::Corrupt;
                };
                skipped.push(SkippedPathRecord {
                    path: path_bytes,
                    blob_oid,
                    reason,
                    observed,
                    limit,
                });
            }
            _ => return CheckpointLoad::Corrupt,
        }
    }

    CheckpointLoad::Valid(ShardOutput {
        documents,
        skipped,
        peak_bytes_buffered,
    })
}

fn cleanup_staging_files(staging_dir: &Path) {
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.ends_with(".ckpt") || name_str.contains(".tmp-") {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn process_shard_files<R: ColdSourceReader>(
    files: &[(Vec<u8>, GitOid)],
    reader: &R,
    config: ShardConfig,
    cancelled: &dyn Fn() -> bool,
) -> Result<ShardOutput, ColdIndexError> {
    let mut documents = Vec::with_capacity(files.len());
    let mut skipped = Vec::new();
    let mut window_bytes: usize = 0;
    let mut peak_bytes_buffered: u64 = 0;

    for (raw_path, blob_oid) in files {
        check_live(cancelled)?;
        match reader.read_or_skip_oversized(*blob_oid, config.max_file_bytes, cancelled)? {
            ColdBlobRead::Oversized { byte_len } => {
                skipped.push(SkippedPathRecord {
                    path: raw_path.clone(),
                    blob_oid: *blob_oid,
                    reason: SkippedPathReason::SkippedOversizedBlob,
                    observed: byte_len,
                    limit: config.max_file_bytes as u64,
                });
            }
            ColdBlobRead::Loaded(bytes) => {
                if bytes.len() > config.max_file_bytes {
                    skipped.push(SkippedPathRecord {
                        path: raw_path.clone(),
                        blob_oid: *blob_oid,
                        reason: SkippedPathReason::SkippedOversizedBlob,
                        observed: bytes.len() as u64,
                        limit: config.max_file_bytes as u64,
                    });
                    continue;
                }
                // Flush raw-byte memory window accounting cleanly when crossing shard cap.
                if window_bytes.saturating_add(bytes.len()) > config.max_bytes_per_shard {
                    window_bytes = 0;
                }
                window_bytes = window_bytes.saturating_add(bytes.len());
                peak_bytes_buffered = peak_bytes_buffered.max(window_bytes as u64);

                let (distinct_lexical_terms, lexical_terms_sha256) =
                    extract_lexical_tokens_commitment(&bytes);
                let is_rust = raw_path.ends_with(b".rs");
                let (symbol_count, symbols_sha256) = if is_rust {
                    match extract_rust_symbols_commitment(
                        &bytes,
                        config.max_declarations_per_file,
                        cancelled,
                    ) {
                        Ok(pair) => pair,
                        Err((reason, observed, limit)) => {
                            skipped.push(SkippedPathRecord {
                                path: raw_path.clone(),
                                blob_oid: *blob_oid,
                                reason,
                                observed,
                                limit,
                            });
                            // Drop raw file bytes before continuing to next file!
                            drop(bytes);
                            continue;
                        }
                    }
                } else {
                    (0, String::new())
                };

                let content_bytes = bytes.len() as u64;
                // Explicitly drop raw file bytes immediately after extraction so RAM
                // never scales with total repository size!
                drop(bytes);

                documents.push(IndexedColdDocument {
                    path: raw_path.clone(),
                    blob_oid: *blob_oid,
                    content_bytes,
                    distinct_lexical_terms,
                    lexical_terms_sha256,
                    is_rust,
                    symbol_count,
                    symbols_sha256,
                });
            }
        }
    }

    Ok(ShardOutput {
        documents,
        skipped,
        peak_bytes_buffered,
    })
}

struct ManifestMeta {
    commit_oid: GitOid,
    tree_oid: GitOid,
    total_files_discovered: u64,
    non_regular_entries: u64,
    shards_total: u64,
    shards_resumed_from_checkpoint: u64,
    corrupt_checkpoint_fallback: bool,
    peak_shard_bytes_buffered: u64,
}

fn finalize_manifest(
    meta: ManifestMeta,
    mut documents: Vec<IndexedColdDocument>,
    mut skipped_paths: Vec<SkippedPathRecord>,
) -> ShardedColdIndexManifest {
    let ManifestMeta {
        commit_oid,
        tree_oid,
        total_files_discovered,
        non_regular_entries,
        shards_total,
        shards_resumed_from_checkpoint,
        corrupt_checkpoint_fallback,
        peak_shard_bytes_buffered,
    } = meta;
    documents.sort_by(|a, b| a.path.cmp(&b.path));
    skipped_paths.sort_by(|a, b| a.path.cmp(&b.path));

    let mut lex_buf = Vec::with_capacity(64 + documents.len().saturating_mul(64));
    lex_buf.extend_from_slice(b"frankengit-cold-manifest-lexical-v1\0");
    let mut sym_buf = Vec::with_capacity(64 + documents.len().saturating_mul(48));
    sym_buf.extend_from_slice(b"frankengit-cold-manifest-symbols-v1\0");

    let mut indexed_rust_files = 0u64;
    let mut total_symbols = 0u64;
    let mut total_lexical_terms = 0u64;

    for doc in &documents {
        lex_buf.extend_from_slice(&(doc.path.len() as u64).to_be_bytes());
        lex_buf.extend_from_slice(&doc.path);
        lex_buf.extend_from_slice(doc.blob_oid.as_bytes());
        lex_buf.extend_from_slice(&doc.content_bytes.to_be_bytes());
        lex_buf.extend_from_slice(&doc.distinct_lexical_terms.to_be_bytes());
        lex_buf.extend_from_slice(doc.lexical_terms_sha256.as_bytes());
        total_lexical_terms = total_lexical_terms.saturating_add(doc.distinct_lexical_terms);

        if doc.is_rust {
            indexed_rust_files = indexed_rust_files.saturating_add(1);
            total_symbols = total_symbols.saturating_add(doc.symbol_count);
            sym_buf.extend_from_slice(&(doc.path.len() as u64).to_be_bytes());
            sym_buf.extend_from_slice(&doc.path);
            sym_buf.extend_from_slice(doc.blob_oid.as_bytes());
            sym_buf.extend_from_slice(&doc.symbol_count.to_be_bytes());
            sym_buf.extend_from_slice(doc.symbols_sha256.as_bytes());
        }
    }

    let mut excl_buf = Vec::with_capacity(64 + skipped_paths.len().saturating_mul(64));
    excl_buf.extend_from_slice(b"frankengit-cold-manifest-exclusions-v1\0");
    for rec in &skipped_paths {
        excl_buf.extend_from_slice(&(rec.path.len() as u64).to_be_bytes());
        excl_buf.extend_from_slice(&rec.path);
        excl_buf.extend_from_slice(rec.blob_oid.as_bytes());
        excl_buf.extend_from_slice(rec.reason.as_str().as_bytes());
        excl_buf.extend_from_slice(&rec.observed.to_be_bytes());
        excl_buf.extend_from_slice(&rec.limit.to_be_bytes());
    }

    let lexical_digest = hex_lower(&sha256_digest(&lex_buf));
    let symbol_digest = hex_lower(&sha256_digest(&sym_buf));
    let exclusion_digest = hex_lower(&sha256_digest(&excl_buf));

    let mut root_buf = Vec::with_capacity(256);
    root_buf.extend_from_slice(b"frankengit-cold-manifest-root-v1\0");
    root_buf.extend_from_slice(commit_oid.algorithm().as_str().as_bytes());
    root_buf.push(0);
    root_buf.extend_from_slice(commit_oid.as_bytes());
    root_buf.extend_from_slice(tree_oid.as_bytes());
    root_buf.extend_from_slice(lexical_digest.as_bytes());
    root_buf.extend_from_slice(symbol_digest.as_bytes());
    root_buf.extend_from_slice(exclusion_digest.as_bytes());
    let manifest_sha256 = hex_lower(&sha256_digest(&root_buf));

    ShardedColdIndexManifest {
        object_format: commit_oid.algorithm(),
        commit_oid,
        tree_oid,
        total_files_discovered,
        non_regular_entries,
        indexed_files: documents.len() as u64,
        indexed_rust_files,
        total_symbols,
        total_lexical_terms,
        shards_total,
        shards_resumed_from_checkpoint,
        corrupt_checkpoint_fallback,
        fallback_reason: if corrupt_checkpoint_fallback {
            Some("corrupt_staging_checkpoint_single_shard_fallback")
        } else {
            None
        },
        peak_shard_bytes_buffered,
        lexical_digest,
        symbol_digest,
        exclusion_digest,
        manifest_sha256,
        documents,
        skipped_paths,
    }
}

/// Runs bounded-RAM checkpointed sharded cold index ingestion with resumable
/// staging checkpoints and deterministic fallback to a clean single-shard
/// conservative scan whenever any staging checkpoint is corrupted.
///
/// # Errors
/// Returns [`ColdIndexError`] on invalid configuration, cancellation, source
/// read failure, or staging I/O failure.
pub fn run_sharded_cold_ingestion<R: ColdSourceReader>(
    commit_oid: GitOid,
    tree_oid: GitOid,
    reader: &R,
    config: ShardConfig,
    staging_dir: Option<&Path>,
    cancelled: &dyn Fn() -> bool,
) -> Result<ShardedColdIndexManifest, ColdIndexError> {
    config.validate()?;
    check_live(cancelled)?;

    let (mut files, non_regular_entries) =
        reader.list_regular_files(tree_oid, config.max_tree_depth, cancelled)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total_files_discovered = files.len() as u64;

    if files.is_empty() {
        if let Some(dir) = staging_dir {
            cleanup_staging_files(dir);
        }
        return Ok(finalize_manifest(
            ManifestMeta {
                commit_oid,
                tree_oid,
                total_files_discovered: 0,
                non_regular_entries,
                shards_total: 0,
                shards_resumed_from_checkpoint: 0,
                corrupt_checkpoint_fallback: false,
                peak_shard_bytes_buffered: 0,
            },
            Vec::new(),
            Vec::new(),
        ));
    }

    let chunks: Vec<&[(Vec<u8>, GitOid)]> = files.chunks(config.max_files_per_shard).collect();
    let total_shards = chunks.len();

    let mut all_docs = Vec::with_capacity(files.len());
    let mut all_skipped = Vec::new();
    let mut shards_resumed = 0u64;
    let mut peak_bytes = 0u64;
    let mut corrupt_detected = false;

    for (shard_index, slice) in chunks.iter().enumerate() {
        check_live(cancelled)?;
        if let Some(dir) = staging_dir {
            match try_load_shard_checkpoint(
                dir,
                commit_oid,
                tree_oid,
                config,
                shard_index,
                total_shards,
            ) {
                CheckpointLoad::Valid(loaded) => {
                    shards_resumed = shards_resumed.saturating_add(1);
                    peak_bytes = peak_bytes.max(loaded.peak_bytes_buffered);
                    all_docs.extend(loaded.documents);
                    all_skipped.extend(loaded.skipped);
                    continue;
                }
                CheckpointLoad::Corrupt => {
                    corrupt_detected = true;
                    break;
                }
                CheckpointLoad::Missing => {}
            }
        }

        let shard_out = process_shard_files(slice, reader, config, cancelled)?;
        if let Some(dir) = staging_dir {
            let encoded = encode_shard_checkpoint(
                commit_oid,
                tree_oid,
                config,
                shard_index,
                total_shards,
                &shard_out,
            );
            write_shard_checkpoint_atomic(dir, shard_index, &encoded)?;
        }
        peak_bytes = peak_bytes.max(shard_out.peak_bytes_buffered);
        all_docs.extend(shard_out.documents);
        all_skipped.extend(shard_out.skipped);
    }

    if corrupt_detected {
        // Fail-closed deterministic fallback: purge corrupt staging checkpoints
        // and execute one clean conservative scan over the full sorted file list.
        if let Some(dir) = staging_dir {
            cleanup_staging_files(dir);
        }
        let fallback_out = process_shard_files(&files, reader, config, cancelled)?;
        return Ok(finalize_manifest(
            ManifestMeta {
                commit_oid,
                tree_oid,
                total_files_discovered,
                non_regular_entries,
                shards_total: 1,
                shards_resumed_from_checkpoint: 0,
                corrupt_checkpoint_fallback: true,
                peak_shard_bytes_buffered: fallback_out.peak_bytes_buffered,
            },
            fallback_out.documents,
            fallback_out.skipped,
        ));
    }

    if let Some(dir) = staging_dir {
        cleanup_staging_files(dir);
    }

    Ok(finalize_manifest(
        ManifestMeta {
            commit_oid,
            tree_oid,
            total_files_discovered,
            non_regular_entries,
            shards_total: total_shards as u64,
            shards_resumed_from_checkpoint: shards_resumed,
            corrupt_checkpoint_fallback: false,
            peak_shard_bytes_buffered: peak_bytes,
        },
        all_docs,
        all_skipped,
    ))
}

/// Persists a completed [`ShardedColdIndexManifest`] JSON atomically (`tmp -> fsync -> rename`)
/// for read-only inspection by `fg doctor --json` and `fg index --json`.
///
/// # Errors
/// Returns [`ColdIndexError::Io`] on filesystem failure.
pub fn write_manifest_json_atomic(
    path: &Path,
    manifest: &ShardedColdIndexManifest,
) -> Result<(), ColdIndexError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ColdIndexError::Io(format!("create manifest dir: {e}")))?;
    }
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let json = manifest.to_json();
    let mut file =
        File::create(&tmp).map_err(|e| ColdIndexError::Io(format!("create manifest tmp: {e}")))?;
    if let Err(e) = file
        .write_all(json.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp);
        return Err(ColdIndexError::Io(format!("write manifest tmp: {e}")));
    }
    drop(file);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ColdIndexError::Io(format!("rename manifest: {e}"))
    })?;
    Ok(())
}
