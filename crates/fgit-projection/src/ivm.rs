//! Unified Watermarked Z-Set Incremental View Maintenance (IVM) engine
//! (`frankengit-fqxs`, Alien CS Graveyard §8.15 + A11 `IVM_MAINTENANCE_MATRIX`).
//!
//! Represents every derived state transition as deterministic signed weighted
//! tuples [`ZSetDelta`] (`+1` insert, `-1` retract, `0` annihilated) keyed
//! monotonically by `(RepositoryAuthorityHeadId, generation_seq)` and persisted
//! atomically on `sqlmodel-frankensqlite` atop the existing [`Watermark`],
//! [`WatermarkState`], [`WatermarkRefusal`], and [`ProjectionPosition`]
//! state machine (never duplicating watermark semantics).
//!
//! # Constitutional invariants (`AGENTS.md` §5.1, §6, §8)
//! - Pure safe Rust (`#![forbid(unsafe_code)]`), Asupersync-only, zero floats.
//! - Projections are strictly derived read accelerators: this module never
//!   publishes canonical authority, decides retention, or grants access.
//! - Every read surface accepts a caller-supplied authorization filter that
//!   runs BEFORE disclosing projected rows.
//! - Mode selection (`incremental_delta` vs `full_rebuild`) evaluates the
//!   compiled A11 [`IVM_MAINTENANCE_MATRIX`] and emits a reproducible
//!   [`GalaxyBrainCard`] (`CardKind::PosteriorCore`) plus `frankengit.e2e.v1`
//!   structured telemetry.
//! - Force-push/non-ancestor jumps, retraction underflow (`weight < 0`),
//!   corrupt SQLite state, schema-generation drift, or delta budget overflow
//!   deterministically fail closed to clean full rebuild from canonical truth.

use std::collections::BTreeMap;
use std::fmt;
use std::fmt::Write as _;
use std::path::Path;

use asupersync::Cx;
use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, GalaxyBrainCard, GalaxyBrainRefusal,
};
use fgit_statistics::decision_core::{
    DecisionInput, DecisionOutcome, IVM_MAINTENANCE_MATRIX, PPM_SCALE,
};
use fgit_types::{Digest, DigestAlgorithmId, DigestBytes, GitOid};
use sqlmodel_core::{Connection, TransactionOps, Value};
use sqlmodel_frankensqlite::FrankenConnection;

use crate::identity::ProjectionPosition;
use crate::session::{ProjectionError, flatten};
use crate::watermark::{Watermark, WatermarkRefusal, WatermarkState};

/// Current IVM projection schema generation. Bumping this triggers deterministic
/// full-rebuild fallback rather than silently reading stale table layouts.
pub const IVM_SCHEMA_GENERATION: u32 = 1;

/// Default maximum blob size (`32 MiB`) matching `frankengit-v3wo` oversized
/// blob classification so delta and full builds agree identically.
pub const DEFAULT_MAX_INDEXABLE_BLOB_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum Git tree depth accepted during tree-diff traversal.
pub const DEFAULT_MAX_TREE_DEPTH: usize = 128;

/// Default maximum signed Z-set tuples admitted in a single incremental batch
/// before failing closed to a clean full rebuild.
pub const DEFAULT_MAX_DELTA_TUPLES: usize = 65_536;

/// Default chunk size between Asupersync cancellation checkpoints during a
/// forge delta transaction.
pub const IVM_CANCEL_CHECK_STRIDE: usize = 64;

const ZSET_DIGEST_DOMAIN: &[u8] = b"frankengit-ivm-zset-state-v1\0";
const TREE_DIGEST_DOMAIN: &[u8] = b"frankengit-ivm-tree-state-v1\0";
const BATCH_DIGEST_DOMAIN: &[u8] = b"frankengit-ivm-batch-v1\0";

fn sha256_tagged_digest(bytes: &[u8]) -> Digest {
    let raw = sha256_digest(bytes);
    Digest::new(
        DigestAlgorithmId::try_new(2).expect("sha256 digest algorithm id 2 is non-zero"),
        DigestBytes::try_new(&raw).expect("sha256 digest length 32 is within bounds"),
    )
}

/// Typed errors returned by the Z-Set IVM algebra, tree-diff extractor, and
/// watermarked `sqlmodel-frankensqlite` projection store.
#[derive(Debug)]
pub enum IvmError {
    /// Signed weight addition or negation overflowed `i64`/`u64`.
    WeightOverflow { context: &'static str },
    /// Applying a negative delta tuple would push multiplicity below zero.
    /// Signals projection drift and triggers fail-closed full rebuild fallback.
    RetractionUnderflow {
        key: String,
        held_weight: u64,
        delta: i64,
    },
    /// Tree-diff or batch exceeded a declared pre-allocation budget ceiling.
    BudgetExceeded {
        field: &'static str,
        limit: usize,
        observed: usize,
    },
    /// Cooperative cancellation was observed before publication; predecessor
    /// watermark and derived state remain untouched.
    Cancelled,
    /// Two trees or OIDs disagreed on Git hash domain (SHA-1 vs SHA-256).
    HashDomainMismatch { expected: String, observed: String },
    /// Re-delivery at an already applied sequence carried a different digest.
    DigestConflict {
        seq: ProjectionPosition,
        applied_digest: String,
        offered_digest: String,
    },
    /// Stored schema generation differs from the active [`IVM_SCHEMA_GENERATION`].
    SchemaGenerationMismatch { stored: u32, expected: u32 },
    /// Watermark state machine refused transition (gap, regression, or head mismatch).
    Watermark(WatermarkRefusal),
    /// Underlying `sqlmodel-frankensqlite` or Asupersync session failure.
    Storage(ProjectionError),
    /// Failed to construct a valid A11 Galaxy-Brain Transparency Card.
    Card(GalaxyBrainRefusal),
    /// Tree reader or caller-supplied source read error.
    Source(String),
    /// Stored SQLite row violated expected schema types or invariants.
    CorruptStore(String),
}

impl fmt::Display for IvmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WeightOverflow { context } => write!(f, "ivm weight overflow in {context}"),
            Self::RetractionUnderflow {
                key,
                held_weight,
                delta,
            } => write!(
                f,
                "ivm retraction underflow for {key}: held={held_weight}, delta={delta}"
            ),
            Self::BudgetExceeded {
                field,
                limit,
                observed,
            } => write!(
                f,
                "ivm budget exceeded for {field}: observed={observed} > limit={limit}"
            ),
            Self::Cancelled => f.write_str("ivm operation cancelled"),
            Self::HashDomainMismatch { expected, observed } => write!(
                f,
                "ivm hash domain mismatch: expected {expected}, observed {observed}"
            ),
            Self::DigestConflict {
                seq,
                applied_digest,
                offered_digest,
            } => write!(
                f,
                "ivm digest conflict at seq {seq}: applied={applied_digest}, offered={offered_digest}"
            ),
            Self::SchemaGenerationMismatch { stored, expected } => write!(
                f,
                "ivm schema generation mismatch: stored={stored}, expected={expected}"
            ),
            Self::Watermark(refusal) => write!(f, "ivm watermark refusal: {refusal}"),
            Self::Storage(error) => write!(f, "ivm storage error: {error}"),
            Self::Card(refusal) => write!(f, "ivm galaxy-brain card error: {refusal}"),
            Self::Source(message) => write!(f, "ivm source error: {message}"),
            Self::CorruptStore(message) => write!(f, "ivm corrupt store: {message}"),
        }
    }
}

impl std::error::Error for IvmError {}

impl From<WatermarkRefusal> for IvmError {
    fn from(value: WatermarkRefusal) -> Self {
        Self::Watermark(value)
    }
}

impl From<ProjectionError> for IvmError {
    fn from(value: ProjectionError) -> Self {
        Self::Storage(value)
    }
}

impl From<GalaxyBrainRefusal> for IvmError {
    fn from(value: GalaxyBrainRefusal) -> Self {
        Self::Card(value)
    }
}

/// Deterministic canonical byte encoding required for exact SHA-256
/// reconciliation digests across Z-set states.
pub trait CanonicalKeyBytes {
    /// Appends a length-delimited, injective canonical byte representation.
    fn write_canonical_bytes(&self, out: &mut Vec<u8>);
}

impl CanonicalKeyBytes for Vec<u8> {
    fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_be_bytes());
        out.extend_from_slice(self);
    }
}

impl CanonicalKeyBytes for String {
    fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_be_bytes());
        out.extend_from_slice(self.as_bytes());
    }
}

impl CanonicalKeyBytes for GitOid {
    fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        let algo = self.algorithm().as_str().as_bytes();
        out.extend_from_slice(&(algo.len() as u64).to_be_bytes());
        out.extend_from_slice(algo);
        let raw = self.as_bytes();
        out.extend_from_slice(&(raw.len() as u64).to_be_bytes());
        out.extend_from_slice(raw);
    }
}

// ============================================================================
// 1. Canonical Z-Set Algebra (DBSP signed weighted tuples, zero floats)
// ============================================================================

/// Deterministic signed Z-set delta (`+1` insert, `-1` retract, `0` annihilated).
///
/// Backed strictly by `BTreeMap<(K, V), i64>` so iteration order, serialization,
/// and digest commitments never depend on hash randomization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZSetDelta<K, V> {
    entries: BTreeMap<(K, V), i64>,
}

impl<K: Ord, V: Ord> Default for ZSetDelta<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord, V: Ord> ZSetDelta<K, V> {
    /// Creates an empty zero delta.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Adds signed weight `delta` to `(key, value)`, annihilating exact zero.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] if signed weight addition overflows.
    pub fn add_weight(&mut self, key: K, value: V, delta: i64) -> Result<(), IvmError> {
        if delta == 0 {
            return Ok(());
        }
        let pair = (key, value);
        let current = self.entries.get(&pair).copied().unwrap_or(0);
        let next = current.checked_add(delta).ok_or(IvmError::WeightOverflow {
            context: "zset_delta_add_weight",
        })?;
        if next == 0 {
            self.entries.remove(&pair);
        } else {
            self.entries.insert(pair, next);
        }
        Ok(())
    }

    /// Inserts one copy (`+1`) of `(key, value)`.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] on `i64::MAX` overflow.
    pub fn insert(&mut self, key: K, value: V) -> Result<(), IvmError> {
        self.add_weight(key, value, 1)
    }

    /// Retracts one copy (`-1`) of `(key, value)`.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] on `i64::MIN` overflow.
    pub fn retract(&mut self, key: K, value: V) -> Result<(), IvmError> {
        self.add_weight(key, value, -1)
    }

    /// Composes two sequential deltas (`self + other`), annihilating opposite
    /// signed pairs deterministically.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] if any tuple weight overflows.
    pub fn compose(&self, other: &Self) -> Result<Self, IvmError>
    where
        K: Clone,
        V: Clone,
    {
        let mut combined = self.clone();
        for ((k, v), &w) in &other.entries {
            combined.add_weight(k.clone(), v.clone(), w)?;
        }
        Ok(combined)
    }

    /// Returns the additive inverse (`-self`) of this delta.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] if any entry equals `i64::MIN`.
    pub fn negate(&self) -> Result<Self, IvmError>
    where
        K: Clone,
        V: Clone,
    {
        let mut inverted = Self::new();
        for ((k, v), &w) in &self.entries {
            let neg = w.checked_neg().ok_or(IvmError::WeightOverflow {
                context: "zset_delta_negate",
            })?;
            inverted.add_weight(k.clone(), v.clone(), neg)?;
        }
        Ok(inverted)
    }

    /// Whether the delta contains zero non-annihilated tuples.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of distinct non-zero `(key, value)` tuples in this delta.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Count of tuples carrying positive weights.
    #[must_use]
    pub fn insert_tuple_count(&self) -> usize {
        self.entries.values().filter(|&&w| w > 0).count()
    }

    /// Count of tuples carrying negative weights.
    #[must_use]
    pub fn retract_tuple_count(&self) -> usize {
        self.entries.values().filter(|&&w| w < 0).count()
    }

    /// Canonical sorted iterator over `((&K, &V), i64)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (&(K, V), &i64)> {
        self.entries.iter()
    }

    /// Canonical SHA-256 digest committing to every signed tuple in sorted order.
    #[must_use]
    pub fn canonical_digest(&self) -> Digest
    where
        K: CanonicalKeyBytes,
        V: CanonicalKeyBytes,
    {
        let mut buf = Vec::with_capacity(64 + self.entries.len().saturating_mul(48));
        buf.extend_from_slice(BATCH_DIGEST_DOMAIN);
        buf.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        for ((k, v), &w) in &self.entries {
            k.write_canonical_bytes(&mut buf);
            v.write_canonical_bytes(&mut buf);
            buf.extend_from_slice(&w.to_be_bytes());
        }
        sha256_tagged_digest(&buf)
    }
}

/// Materialized non-negative Z-set relation (`BTreeMap<(K, V), u64>`).
///
/// Enforces atomic fail-closed delta application: if any retraction would drop
/// multiplicity below zero, the state is left untouched and [`IvmError::RetractionUnderflow`]
/// is returned so callers trigger a clean full rebuild.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ZSetState<K, V> {
    entries: BTreeMap<(K, V), u64>,
}

impl<K: Ord, V: Ord> Default for ZSetState<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord, V: Ord> ZSetState<K, V> {
    /// Creates an empty materialized Z-set state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Inserts `count` copies (`count > 0`) into the state.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] on `u64` overflow.
    pub fn insert_multiplicity(&mut self, key: K, value: V, count: u64) -> Result<(), IvmError> {
        if count == 0 {
            return Ok(());
        }
        let pair = (key, value);
        let current = self.entries.get(&pair).copied().unwrap_or(0);
        let next = current.checked_add(count).ok_or(IvmError::WeightOverflow {
            context: "zset_state_insert_multiplicity",
        })?;
        self.entries.insert(pair, next);
        Ok(())
    }

    /// Atomically applies `delta` to `self`.
    ///
    /// Pre-validates EVERY tuple before mutating `self`, guaranteeing zero
    /// partial state corruption when a retraction underflows or overflows.
    ///
    /// # Errors
    /// Returns [`IvmError::RetractionUnderflow`] if any tuple would drop below
    /// zero, or [`IvmError::WeightOverflow`] on arithmetic overflow.
    pub fn apply_delta(&mut self, delta: &ZSetDelta<K, V>) -> Result<(), IvmError>
    where
        K: Clone + fmt::Debug,
        V: Clone,
    {
        let mut planned: Vec<((K, V), u64)> = Vec::with_capacity(delta.len());
        for ((k, v), &w) in &delta.entries {
            let held = self
                .entries
                .get(&(k.clone(), v.clone()))
                .copied()
                .unwrap_or(0);
            let next = if w >= 0 {
                let add = u64::try_from(w).map_err(|_| IvmError::WeightOverflow {
                    context: "zset_apply_pos",
                })?;
                held.checked_add(add).ok_or(IvmError::WeightOverflow {
                    context: "zset_apply_add",
                })?
            } else {
                let sub = w.unsigned_abs();
                if held < sub {
                    return Err(IvmError::RetractionUnderflow {
                        key: format!("{k:?}"),
                        held_weight: held,
                        delta: w,
                    });
                }
                held - sub
            };
            planned.push(((k.clone(), v.clone()), next));
        }
        for (pair, next) in planned {
            if next == 0 {
                self.entries.remove(&pair);
            } else {
                self.entries.insert(pair, next);
            }
        }
        Ok(())
    }

    /// Computes exact signed delta `target - self` such that
    /// `self.apply_delta(&self.diff(target)?) == target`.
    ///
    /// # Errors
    /// Returns [`IvmError::WeightOverflow`] if a multiplicity exceeds `i64::MAX`.
    pub fn diff(&self, target: &Self) -> Result<ZSetDelta<K, V>, IvmError>
    where
        K: Clone,
        V: Clone,
    {
        let mut delta = ZSetDelta::new();
        for ((k, v), &w) in &self.entries {
            let signed = i64::try_from(w).map_err(|_| IvmError::WeightOverflow {
                context: "zset_diff_retract",
            })?;
            let neg = signed.checked_neg().ok_or(IvmError::WeightOverflow {
                context: "zset_diff_negate",
            })?;
            delta.add_weight(k.clone(), v.clone(), neg)?;
        }
        for ((k, v), &w) in &target.entries {
            let signed = i64::try_from(w).map_err(|_| IvmError::WeightOverflow {
                context: "zset_diff_insert",
            })?;
            delta.add_weight(k.clone(), v.clone(), signed)?;
        }
        Ok(delta)
    }

    /// Number of distinct active `(key, value)` tuples (`weight > 0`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the materialized state has zero active tuples.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Canonical sorted iterator over `(&(K, V), &u64)`.
    pub fn iter(&self) -> impl Iterator<Item = (&(K, V), &u64)> {
        self.entries.iter()
    }

    /// Deterministic SHA-256 reconciliation digest over the entire state.
    #[must_use]
    pub fn reconciliation_digest(&self) -> Digest
    where
        K: CanonicalKeyBytes,
        V: CanonicalKeyBytes,
    {
        let mut buf = Vec::with_capacity(64 + self.entries.len().saturating_mul(48));
        buf.extend_from_slice(ZSET_DIGEST_DOMAIN);
        buf.extend_from_slice(&(self.entries.len() as u64).to_be_bytes());
        for ((k, v), &w) in &self.entries {
            k.write_canonical_bytes(&mut buf);
            v.write_canonical_bytes(&mut buf);
            buf.extend_from_slice(&w.to_be_bytes());
        }
        sha256_tagged_digest(&buf)
    }
}

// ============================================================================
// 2. Git Tree-Diff Delta Extractor (O(|changed subtrees|), SHA-1 & SHA-256)
// ============================================================================

/// Exact Git tree entry mode classification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TreeEntryMode {
    /// Regular non-executable file (`100644`).
    RegularFile,
    /// Regular executable file (`100755`).
    ExecutableFile,
    /// Nested Git tree (`040000`).
    Directory,
    /// Symbolic link (`120000`) — NEVER dereferenced; skipped identically to full build.
    Symlink,
    /// Submodule gitlink (`160000`) — skipped identically to full build.
    Gitlink,
    /// Any other Git mode bit pattern (recorded as excluded, never panics).
    Other(u32),
}

impl TreeEntryMode {
    /// Decodes a numeric Git tree entry mode.
    #[must_use]
    pub const fn from_git_mode(mode: u32) -> Self {
        match mode {
            0o100_644 => Self::RegularFile,
            0o100_755 => Self::ExecutableFile,
            0o040_000 => Self::Directory,
            0o120_000 => Self::Symlink,
            0o160_000 => Self::Gitlink,
            other => Self::Other(other),
        }
    }

    /// Decodes an ASCII octal mode slice (e.g. `b"100644"`, `b"160000"`).
    #[must_use]
    pub fn from_octal_bytes(bytes: &[u8]) -> Self {
        let mut mode: u32 = 0;
        for &b in bytes {
            if !matches!(b, b'0'..=b'7') {
                return Self::Other(0);
            }
            mode = mode.saturating_mul(8).saturating_add(u32::from(b - b'0'));
        }
        Self::from_git_mode(mode)
    }

    /// Whether this entry is an indexable regular file (`100644` or `100755`).
    #[must_use]
    pub const fn is_regular_file(self) -> bool {
        matches!(self, Self::RegularFile | Self::ExecutableFile)
    }
}

/// Raw Git tree entry preserving exact non-UTF-8 entry name bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawTreeEntry {
    /// Exact single path segment bytes (never lossily UTF-8 decoded).
    pub name: Vec<u8>,
    /// Git tree mode.
    pub mode: TreeEntryMode,
    /// Native Git OID (SHA-1 or SHA-256).
    pub oid: GitOid,
}

/// Lossless canonical lowercase-hex encoding of arbitrary raw Git path bytes
/// so non-UTF-8 paths survive SQLite and NDJSON serialization without loss.
#[must_use]
pub fn canonical_raw_path_hex(raw_path: &[u8]) -> String {
    let mut out = String::with_capacity(raw_path.len() * 2);
    for &b in raw_path {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Blob admission classification shared identically by full-build and
/// incremental tree-diff indexing (`frankengit-v3wo` >32 MiB & binary parity).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlobClassification {
    /// Regular text/source blob within `max_file_bytes`.
    Indexable { byte_len: usize },
    /// Oversized blob exceeding `max_file_bytes` (omitted cleanly, recorded).
    Oversized { byte_len: usize },
    /// Binary blob (e.g. NUL byte in prefix) omitted identically to full build.
    Binary { byte_len: usize },
}

/// Deterministic helper to classify blob bytes identically for full & delta paths.
#[must_use]
pub fn classify_blob_bytes(
    bytes: &[u8],
    max_file_bytes: usize,
    skip_binary: bool,
) -> BlobClassification {
    if bytes.len() > max_file_bytes {
        return BlobClassification::Oversized {
            byte_len: bytes.len(),
        };
    }
    if skip_binary {
        let probe_len = bytes.len().min(8192);
        if bytes[..probe_len].contains(&0) {
            return BlobClassification::Binary {
                byte_len: bytes.len(),
            };
        }
    }
    BlobClassification::Indexable {
        byte_len: bytes.len(),
    }
}

/// Policy limits for [`diff_git_trees`] and [`full_build_git_tree`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TreeDiffPolicy {
    /// Maximum indexable file size in bytes (default `32 MiB`).
    pub max_file_bytes: usize,
    /// Whether NUL-containing binary blobs are omitted from index Z-sets.
    pub skip_binary: bool,
    /// Maximum recursive tree nesting depth.
    pub max_depth: usize,
    /// Maximum delta tuples allowed before triggering fail-closed fallback.
    pub max_delta_tuples: usize,
}

impl Default for TreeDiffPolicy {
    fn default() -> Self {
        Self {
            max_file_bytes: DEFAULT_MAX_INDEXABLE_BLOB_BYTES,
            skip_binary: true,
            max_depth: DEFAULT_MAX_TREE_DEPTH,
            max_delta_tuples: DEFAULT_MAX_DELTA_TUPLES,
        }
    }
}

/// Source-tree lookup boundary implemented by native Git object stores,
/// TreeFS `BaseView`, and deterministic test fixtures.
pub trait TreeReader {
    /// Lists all direct entries of `tree_oid`.
    ///
    /// # Errors
    /// Returns [`IvmError`] on missing/corrupt tree or cancellation.
    fn read_tree(&self, tree_oid: GitOid) -> Result<Vec<RawTreeEntry>, IvmError>;

    /// Classifies `blob_oid` as indexable, oversized (`> max_file_bytes`), or binary.
    ///
    /// # Errors
    /// Returns [`IvmError`] on missing/corrupt blob or cancellation.
    fn classify_blob(
        &self,
        blob_oid: GitOid,
        policy: &TreeDiffPolicy,
    ) -> Result<BlobClassification, IvmError>;
}

/// Canonical indexed blob descriptor stored as the value in tree Z-sets.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct IndexedBlobRef {
    /// Native blob OID (SHA-1 or SHA-256).
    pub blob_oid: GitOid,
    /// Verified blob length in bytes.
    pub byte_len: u64,
    /// Whether the entry carried the executable bit (`100755`).
    pub executable: bool,
}

impl CanonicalKeyBytes for IndexedBlobRef {
    fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        self.blob_oid.write_canonical_bytes(out);
        out.extend_from_slice(&self.byte_len.to_be_bytes());
        out.push(u8::from(self.executable));
    }
}

/// Explicit typed omission record for an oversized or binary file encountered
/// during tree diff or full build.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TreeOmissionRecord {
    /// Raw non-UTF-8-safe repository path bytes.
    pub raw_path: Vec<u8>,
    /// Native blob OID.
    pub blob_oid: GitOid,
    /// Verified byte length.
    pub byte_len: u64,
    /// Reason string (`"oversized"` or `"binary"`).
    pub reason: &'static str,
}

/// Complete output of [`diff_git_trees`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeDeltaOutcome {
    /// Signed Z-set delta over `(raw_path_bytes, IndexedBlobRef)`.
    pub delta: ZSetDelta<Vec<u8>, IndexedBlobRef>,
    /// Number of distinct file paths added, removed, or modified.
    pub changed_files: u64,
    /// Number of Git tree objects actually read during traversal.
    pub subtrees_visited: u64,
    /// Number of identical subtrees skipped in O(1) via equal tree OIDs!
    pub subtrees_skipped_unchanged: u64,
    /// Number of oversized regular files (`> max_file_bytes`) newly skipped.
    pub skipped_oversized: u64,
    /// Number of binary regular files newly skipped.
    pub skipped_binary: u64,
    /// Number of symlinks (`120000`) encountered and never dereferenced.
    pub skipped_symlinks: u64,
    /// Number of submodule gitlinks (`160000`) encountered and skipped.
    pub skipped_gitlinks: u64,
    /// Detailed omission records observed in the next tree's changed subtrees.
    pub omissions: Vec<TreeOmissionRecord>,
}

/// Complete output of [`full_build_git_tree`] (oracle & fallback path).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullTreeBuildOutcome {
    /// Materialized Z-set state of all indexable regular files in the tree.
    pub state: ZSetState<Vec<u8>, IndexedBlobRef>,
    /// Number of Git tree objects read.
    pub subtrees_visited: u64,
    /// Count of oversized blobs omitted (`> max_file_bytes`).
    pub skipped_oversized: u64,
    /// Count of binary blobs omitted.
    pub skipped_binary: u64,
    /// Count of symlinks (`120000`) skipped without dereferencing.
    pub skipped_symlinks: u64,
    /// Count of submodule gitlinks (`160000`) skipped.
    pub skipped_gitlinks: u64,
    /// Detailed omission records in sorted raw-path order.
    pub omissions: Vec<TreeOmissionRecord>,
    /// Deterministic SHA-256 reconciliation digest of `state`.
    pub reconciliation_digest: Digest,
}

fn check_cancelled(is_cancelled: &mut dyn FnMut() -> bool) -> Result<(), IvmError> {
    if is_cancelled() {
        Err(IvmError::Cancelled)
    } else {
        Ok(())
    }
}

fn join_raw_path(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut joined = Vec::with_capacity(prefix.len() + 1 + name.len());
        joined.extend_from_slice(prefix);
        joined.push(b'/');
        joined.extend_from_slice(name);
        joined
    }
}

fn index_entries_by_name(entries: Vec<RawTreeEntry>) -> BTreeMap<Vec<u8>, RawTreeEntry> {
    let mut map = BTreeMap::new();
    for entry in entries {
        map.insert(entry.name.clone(), entry);
    }
    map
}

fn ensure_delta_budget(
    delta: &ZSetDelta<Vec<u8>, IndexedBlobRef>,
    policy: &TreeDiffPolicy,
) -> Result<(), IvmError> {
    if delta.len() > policy.max_delta_tuples {
        return Err(IvmError::BudgetExceeded {
            field: "tree_delta_tuples",
            limit: policy.max_delta_tuples,
            observed: delta.len(),
        });
    }
    Ok(())
}

struct TreeDeltaWalker<'a, R: TreeReader> {
    reader: &'a R,
    policy: &'a TreeDiffPolicy,
    is_cancelled: &'a mut dyn FnMut() -> bool,
    out: TreeDeltaOutcome,
}

impl<R: TreeReader> TreeDeltaWalker<'_, R> {
    fn collect_subtree(
        &mut self,
        tree_oid: GitOid,
        prefix: &[u8],
        depth: usize,
        sign: i64,
    ) -> Result<(), IvmError> {
        check_cancelled(self.is_cancelled)?;
        if depth > self.policy.max_depth {
            return Err(IvmError::BudgetExceeded {
                field: "tree_depth",
                limit: self.policy.max_depth,
                observed: depth,
            });
        }
        self.out.subtrees_visited = self.out.subtrees_visited.saturating_add(1);
        let entries = index_entries_by_name(self.reader.read_tree(tree_oid)?);
        for (name, entry) in entries {
            check_cancelled(self.is_cancelled)?;
            let path = join_raw_path(prefix, &name);
            match entry.mode {
                TreeEntryMode::Directory => {
                    self.collect_subtree(entry.oid, &path, depth + 1, sign)?;
                }
                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                    apply_single_file_delta(
                        self.reader,
                        &path,
                        &entry,
                        sign,
                        self.policy,
                        &mut self.out,
                    )?;
                    self.out.changed_files = self.out.changed_files.saturating_add(1);
                }
                TreeEntryMode::Symlink => {
                    if sign > 0 {
                        self.out.skipped_symlinks = self.out.skipped_symlinks.saturating_add(1);
                    }
                }
                TreeEntryMode::Gitlink => {
                    if sign > 0 {
                        self.out.skipped_gitlinks = self.out.skipped_gitlinks.saturating_add(1);
                    }
                }
                TreeEntryMode::Other(_) => {}
            }
        }
        Ok(())
    }

    fn diff_subtrees(
        &mut self,
        prev_oid: GitOid,
        next_oid: GitOid,
        prefix: &[u8],
        depth: usize,
    ) -> Result<(), IvmError> {
        check_cancelled(self.is_cancelled)?;
        if prev_oid == next_oid {
            // O(1) subtree skip: identical Git tree OID proves every descendant
            // path, mode, and blob OID is bit-for-bit unchanged.
            self.out.subtrees_skipped_unchanged =
                self.out.subtrees_skipped_unchanged.saturating_add(1);
            return Ok(());
        }
        if depth > self.policy.max_depth {
            return Err(IvmError::BudgetExceeded {
                field: "tree_depth",
                limit: self.policy.max_depth,
                observed: depth,
            });
        }
        self.out.subtrees_visited = self.out.subtrees_visited.saturating_add(2);
        let prev_map = index_entries_by_name(self.reader.read_tree(prev_oid)?);
        let next_map = index_entries_by_name(self.reader.read_tree(next_oid)?);

        for (name, prev_entry) in &prev_map {
            check_cancelled(self.is_cancelled)?;
            let path = join_raw_path(prefix, name);
            match next_map.get(name) {
                None => match prev_entry.mode {
                    TreeEntryMode::Directory => {
                        self.collect_subtree(prev_entry.oid, &path, depth + 1, -1)?;
                    }
                    TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                        apply_single_file_delta(
                            self.reader,
                            &path,
                            prev_entry,
                            -1,
                            self.policy,
                            &mut self.out,
                        )?;
                        self.out.changed_files = self.out.changed_files.saturating_add(1);
                    }
                    TreeEntryMode::Symlink | TreeEntryMode::Gitlink | TreeEntryMode::Other(_) => {}
                },
                Some(next_entry) => {
                    if prev_entry.mode == next_entry.mode && prev_entry.oid == next_entry.oid {
                        if prev_entry.mode == TreeEntryMode::Directory {
                            self.out.subtrees_skipped_unchanged =
                                self.out.subtrees_skipped_unchanged.saturating_add(1);
                        }
                        continue;
                    }
                    match (prev_entry.mode, next_entry.mode) {
                        (TreeEntryMode::Directory, TreeEntryMode::Directory) => {
                            self.diff_subtrees(prev_entry.oid, next_entry.oid, &path, depth + 1)?;
                        }
                        _ => {
                            match prev_entry.mode {
                                TreeEntryMode::Directory => {
                                    self.collect_subtree(prev_entry.oid, &path, depth + 1, -1)?;
                                }
                                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                                    apply_single_file_delta(
                                        self.reader,
                                        &path,
                                        prev_entry,
                                        -1,
                                        self.policy,
                                        &mut self.out,
                                    )?;
                                }
                                TreeEntryMode::Symlink
                                | TreeEntryMode::Gitlink
                                | TreeEntryMode::Other(_) => {}
                            }
                            match next_entry.mode {
                                TreeEntryMode::Directory => {
                                    self.collect_subtree(next_entry.oid, &path, depth + 1, 1)?;
                                }
                                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                                    apply_single_file_delta(
                                        self.reader,
                                        &path,
                                        next_entry,
                                        1,
                                        self.policy,
                                        &mut self.out,
                                    )?;
                                }
                                TreeEntryMode::Symlink => {
                                    self.out.skipped_symlinks =
                                        self.out.skipped_symlinks.saturating_add(1);
                                }
                                TreeEntryMode::Gitlink => {
                                    self.out.skipped_gitlinks =
                                        self.out.skipped_gitlinks.saturating_add(1);
                                }
                                TreeEntryMode::Other(_) => {}
                            }
                            if prev_entry.mode.is_regular_file()
                                || next_entry.mode.is_regular_file()
                            {
                                self.out.changed_files = self.out.changed_files.saturating_add(1);
                            }
                        }
                    }
                }
            }
        }

        for (name, next_entry) in &next_map {
            if prev_map.contains_key(name) {
                continue;
            }
            check_cancelled(self.is_cancelled)?;
            let path = join_raw_path(prefix, name);
            match next_entry.mode {
                TreeEntryMode::Directory => {
                    self.collect_subtree(next_entry.oid, &path, depth + 1, 1)?;
                }
                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                    apply_single_file_delta(
                        self.reader,
                        &path,
                        next_entry,
                        1,
                        self.policy,
                        &mut self.out,
                    )?;
                    self.out.changed_files = self.out.changed_files.saturating_add(1);
                }
                TreeEntryMode::Symlink => {
                    self.out.skipped_symlinks = self.out.skipped_symlinks.saturating_add(1);
                }
                TreeEntryMode::Gitlink => {
                    self.out.skipped_gitlinks = self.out.skipped_gitlinks.saturating_add(1);
                }
                TreeEntryMode::Other(_) => {}
            }
        }

        Ok(())
    }
}

fn apply_single_file_delta<R: TreeReader>(
    reader: &R,
    path: &[u8],
    entry: &RawTreeEntry,
    sign: i64,
    policy: &TreeDiffPolicy,
    out: &mut TreeDeltaOutcome,
) -> Result<(), IvmError> {
    match reader.classify_blob(entry.oid, policy)? {
        BlobClassification::Indexable { byte_len } => {
            let blob_ref = IndexedBlobRef {
                blob_oid: entry.oid,
                byte_len: byte_len as u64,
                executable: entry.mode == TreeEntryMode::ExecutableFile,
            };
            out.delta.add_weight(path.to_vec(), blob_ref, sign)?;
            ensure_delta_budget(&out.delta, policy)?;
        }
        BlobClassification::Oversized { byte_len } => {
            if sign > 0 {
                out.skipped_oversized = out.skipped_oversized.saturating_add(1);
                out.omissions.push(TreeOmissionRecord {
                    raw_path: path.to_vec(),
                    blob_oid: entry.oid,
                    byte_len: byte_len as u64,
                    reason: "oversized",
                });
            }
        }
        BlobClassification::Binary { byte_len } => {
            if sign > 0 {
                out.skipped_binary = out.skipped_binary.saturating_add(1);
                out.omissions.push(TreeOmissionRecord {
                    raw_path: path.to_vec(),
                    blob_oid: entry.oid,
                    byte_len: byte_len as u64,
                    reason: "binary",
                });
            }
        }
    }
    Ok(())
}

/// Computes the exact signed [`ZSetDelta`] between `prev_tree` and `next_tree`
/// in `O(|changed subtrees|)` time, skipping every unchanged subtree in `O(1)`.
///
/// Works identically for SHA-1 and SHA-256 Git trees and enforces exact parity
/// on gitlinks (`160000`), symlinks (`120000`), raw non-UTF-8 paths, binary
/// blobs, and oversized blobs (`> max_file_bytes`).
///
/// # Errors
/// Returns [`IvmError::HashDomainMismatch`] if `prev_tree` and `next_tree`
/// belong to different hash algorithms, [`IvmError::BudgetExceeded`] on depth
/// or delta-tuple ceiling overflow, or [`IvmError::Cancelled`] on stop.
pub fn diff_git_trees<R: TreeReader>(
    prev_tree: Option<GitOid>,
    next_tree: GitOid,
    reader: &R,
    policy: &TreeDiffPolicy,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<TreeDeltaOutcome, IvmError> {
    if let Some(prev) = prev_tree
        && prev.algorithm() != next_tree.algorithm()
    {
        return Err(IvmError::HashDomainMismatch {
            expected: prev.algorithm().as_str().to_owned(),
            observed: next_tree.algorithm().as_str().to_owned(),
        });
    }
    let mut walker = TreeDeltaWalker {
        reader,
        policy,
        is_cancelled,
        out: TreeDeltaOutcome {
            delta: ZSetDelta::new(),
            changed_files: 0,
            subtrees_visited: 0,
            subtrees_skipped_unchanged: 0,
            skipped_oversized: 0,
            skipped_binary: 0,
            skipped_symlinks: 0,
            skipped_gitlinks: 0,
            omissions: Vec::new(),
        },
    };
    match prev_tree {
        Some(prev) => walker.diff_subtrees(prev, next_tree, b"", 0)?,
        None => walker.collect_subtree(next_tree, b"", 0, 1)?,
    }
    walker.out.omissions.sort();
    Ok(walker.out)
}

struct FullTreeWalker<'a, R: TreeReader> {
    reader: &'a R,
    policy: &'a TreeDiffPolicy,
    is_cancelled: &'a mut dyn FnMut() -> bool,
    state: ZSetState<Vec<u8>, IndexedBlobRef>,
    subtrees_visited: u64,
    skipped_oversized: u64,
    skipped_binary: u64,
    skipped_symlinks: u64,
    skipped_gitlinks: u64,
    omissions: Vec<TreeOmissionRecord>,
}

impl<R: TreeReader> FullTreeWalker<'_, R> {
    fn walk(&mut self, tree_oid: GitOid, prefix: &[u8], depth: usize) -> Result<(), IvmError> {
        check_cancelled(self.is_cancelled)?;
        if depth > self.policy.max_depth {
            return Err(IvmError::BudgetExceeded {
                field: "tree_depth",
                limit: self.policy.max_depth,
                observed: depth,
            });
        }
        self.subtrees_visited = self.subtrees_visited.saturating_add(1);
        let entries = index_entries_by_name(self.reader.read_tree(tree_oid)?);
        for (name, entry) in entries {
            check_cancelled(self.is_cancelled)?;
            let path = join_raw_path(prefix, &name);
            match entry.mode {
                TreeEntryMode::Directory => {
                    self.walk(entry.oid, &path, depth + 1)?;
                }
                TreeEntryMode::RegularFile | TreeEntryMode::ExecutableFile => {
                    match self.reader.classify_blob(entry.oid, self.policy)? {
                        BlobClassification::Indexable { byte_len } => {
                            let blob_ref = IndexedBlobRef {
                                blob_oid: entry.oid,
                                byte_len: byte_len as u64,
                                executable: entry.mode == TreeEntryMode::ExecutableFile,
                            };
                            self.state.insert_multiplicity(path, blob_ref, 1)?;
                        }
                        BlobClassification::Oversized { byte_len } => {
                            self.skipped_oversized = self.skipped_oversized.saturating_add(1);
                            self.omissions.push(TreeOmissionRecord {
                                raw_path: path,
                                blob_oid: entry.oid,
                                byte_len: byte_len as u64,
                                reason: "oversized",
                            });
                        }
                        BlobClassification::Binary { byte_len } => {
                            self.skipped_binary = self.skipped_binary.saturating_add(1);
                            self.omissions.push(TreeOmissionRecord {
                                raw_path: path,
                                blob_oid: entry.oid,
                                byte_len: byte_len as u64,
                                reason: "binary",
                            });
                        }
                    }
                }
                TreeEntryMode::Symlink => {
                    self.skipped_symlinks = self.skipped_symlinks.saturating_add(1);
                }
                TreeEntryMode::Gitlink => {
                    self.skipped_gitlinks = self.skipped_gitlinks.saturating_add(1);
                }
                TreeEntryMode::Other(_) => {}
            }
        }
        Ok(())
    }
}

/// Full-tree canonical traversal sharing the EXACT same admission rules as
/// [`diff_git_trees`] so incremental maintenance can be proved algebraically
/// isomorphic (`apply_delta(full_build(t), diff(t, t+1)) == full_build(t+1)`).
///
/// # Errors
/// Returns [`IvmError`] on depth overflow, cancellation, or source read error.
pub fn full_build_git_tree<R: TreeReader>(
    tree_oid: GitOid,
    reader: &R,
    policy: &TreeDiffPolicy,
    is_cancelled: &mut dyn FnMut() -> bool,
) -> Result<FullTreeBuildOutcome, IvmError> {
    let mut walker = FullTreeWalker {
        reader,
        policy,
        is_cancelled,
        state: ZSetState::new(),
        subtrees_visited: 0,
        skipped_oversized: 0,
        skipped_binary: 0,
        skipped_symlinks: 0,
        skipped_gitlinks: 0,
        omissions: Vec::new(),
    };
    walker.walk(tree_oid, b"", 0)?;
    walker.omissions.sort();

    let reconciliation_digest = tree_state_reconciliation_digest(&walker.state);

    Ok(FullTreeBuildOutcome {
        state: walker.state,
        subtrees_visited: walker.subtrees_visited,
        skipped_oversized: walker.skipped_oversized,
        skipped_binary: walker.skipped_binary,
        skipped_symlinks: walker.skipped_symlinks,
        skipped_gitlinks: walker.skipped_gitlinks,
        omissions: walker.omissions,
        reconciliation_digest,
    })
}

/// Computes the same domain-separated tree reconciliation digest from any
/// [`ZSetState`] so incremental states compare bit-for-bit with [`full_build_git_tree`].
#[must_use]
pub fn tree_state_reconciliation_digest(state: &ZSetState<Vec<u8>, IndexedBlobRef>) -> Digest {
    let mut digest_buf = Vec::with_capacity(64);
    digest_buf.extend_from_slice(TREE_DIGEST_DOMAIN);
    digest_buf.extend_from_slice(state.reconciliation_digest().bytes().as_bytes());
    sha256_tagged_digest(&digest_buf)
}

// ============================================================================
// 3. Compiled A11 IVM Expected-Loss Decision & Galaxy-Brain Transparency Card
// ============================================================================

/// Selected execution mode for one IVM maintenance pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IvmExecutionMode {
    /// Apply signed Z-set delta incrementally over the intact watermarked state.
    IncrementalDelta,
    /// Clean full rebuild chosen directly by the compiled expected-loss matrix.
    FullRebuild,
    /// Fail-closed fallback to clean full rebuild after an integrity, ancestry,
    /// underflow, schema, or budget refusal.
    FullRebuildFallback,
}

impl IvmExecutionMode {
    /// Canonical lowercase wire slug emitted in `frankengit.e2e.v1` NDJSON logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IncrementalDelta => "incremental_delta",
            Self::FullRebuild => "full_rebuild",
            Self::FullRebuildFallback => "full_rebuild_fallback",
        }
    }
}

/// Explicit typed reason why an IVM pass chose or fell back to full rebuild.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IvmFallbackReason {
    /// Force-push or non-ancestor history jump broke parent-commit lineage.
    NonAncestorOrForcePush,
    /// Stored watermark/schema binding was missing, stale, or corrupted.
    WatermarkCorruptOrSchemaMismatch,
    /// Retraction underflow (`weight < 0`) proved derived-state drift.
    RetractionUnderflow,
    /// Delta cardinality exceeded the configured pre-allocation budget ceiling.
    DeltaBudgetExceeded,
    /// Compiled `IVM_MAINTENANCE_MATRIX` expected loss preferred `full_rebuild`.
    ExpectedLossPrefersFullRebuild,
    /// Calibration sample count fell below `min_calibration_samples` (conservative fallback).
    CalibrationFallback,
    /// No prior watermark existed (clean initial cold build).
    InitialColdBuild,
}

impl IvmFallbackReason {
    /// Stable lowercase machine-readable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NonAncestorOrForcePush => "non_ancestor_or_force_push",
            Self::WatermarkCorruptOrSchemaMismatch => "watermark_corrupt_or_schema_mismatch",
            Self::RetractionUnderflow => "retraction_underflow",
            Self::DeltaBudgetExceeded => "delta_budget_exceeded",
            Self::ExpectedLossPrefersFullRebuild => "expected_loss_prefers_full_rebuild",
            Self::CalibrationFallback => "calibration_fallback",
            Self::InitialColdBuild => "initial_cold_build",
        }
    }
}

/// Pure-integer empirical inputs to the compiled A11 [`IVM_MAINTENANCE_MATRIX`]
/// controller (states `{small_valid, large_or_skewed, corrupted}`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IvmModeDecisionInput {
    /// Number of changed paths or forge entities in this delta.
    pub changed_items: u64,
    /// Total active paths or forge entities in the previous snapshot (`0` = cold build).
    pub total_items: u64,
    /// Signed Z-set tuple count (`delta.len()`).
    pub delta_tuples: u64,
    /// Hard pre-allocation budget ceiling on delta tuples.
    pub max_delta_tuples: u64,
    /// Whether the new authority head/commit is a strict linear successor of the watermark.
    pub is_strict_ancestor: bool,
    /// Whether the stored watermark, schema generation, and SQLite state are intact.
    pub watermark_intact: bool,
    /// Whether a prior incremental attempt detected retraction underflow (`weight < 0`).
    pub retraction_underflow_detected: bool,
    /// Calibration observation count backing the empirical posterior.
    pub calibration_samples: u64,
    /// Minimum required calibration observations before admitting `incremental_delta`.
    pub min_calibration_samples: u64,
    /// Object format (`"sha1"` or `"sha256"`) for Artifact Graph card binding.
    pub object_format: String,
    /// Commit or head hex digest (40 hex for sha1, 64 hex for sha256).
    pub git_sha: String,
    /// Artifact Graph claim ID (e.g. `"CLAIM-IVM-001"`).
    pub claim_id: String,
    /// Artifact Graph evidence ID.
    pub evidence_id: String,
    /// Deterministic trace ID.
    pub trace_id: String,
}

/// Compiled A11 decision result + verified [`GalaxyBrainCard`] (`CardKind::PosteriorCore`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IvmModeDecision {
    /// Chosen execution mode (`incremental_delta`, `full_rebuild`, or `full_rebuild_fallback`).
    pub mode: IvmExecutionMode,
    /// Explicit fallback reason when `mode != IncrementalDelta`.
    pub fallback_reason: Option<IvmFallbackReason>,
    /// Exact normalized integer posterior `[p_small_valid, p_large_or_skewed, p_corrupted]`.
    pub posterior_ppm: [u64; 3],
    /// Raw [`DecisionOutcome`] from [`IVM_MAINTENANCE_MATRIX`].
    pub outcome: DecisionOutcome,
    /// Verified reproducible [`GalaxyBrainCard`] (`CardKind::PosteriorCore`).
    pub card: GalaxyBrainCard,
}

/// Evaluates the compiled A11 [`IVM_MAINTENANCE_MATRIX`] using strictly integer
/// arithmetic and emits a reproducible `posterior_core` [`GalaxyBrainCard`].
///
/// # Errors
/// Returns [`IvmError::Card`] only if caller-supplied Artifact Graph identifiers
/// or `git_sha` fail strict card validation.
pub fn decide_ivm_mode(input: &IvmModeDecisionInput) -> Result<IvmModeDecision, IvmError> {
    let hard_fallback = if input.retraction_underflow_detected {
        Some(IvmFallbackReason::RetractionUnderflow)
    } else if !input.watermark_intact {
        Some(IvmFallbackReason::WatermarkCorruptOrSchemaMismatch)
    } else if !input.is_strict_ancestor {
        Some(IvmFallbackReason::NonAncestorOrForcePush)
    } else if input.total_items == 0 {
        Some(IvmFallbackReason::InitialColdBuild)
    } else if input.delta_tuples > input.max_delta_tuples {
        Some(IvmFallbackReason::DeltaBudgetExceeded)
    } else {
        None
    };

    // Derive exact integer ppm posterior summing to PPM_SCALE (1_000_000).
    let posterior_ppm: [u64; 3] = match hard_fallback {
        Some(
            IvmFallbackReason::RetractionUnderflow
            | IvmFallbackReason::WatermarkCorruptOrSchemaMismatch
            | IvmFallbackReason::NonAncestorOrForcePush,
        ) => [0, 0, PPM_SCALE],
        Some(IvmFallbackReason::DeltaBudgetExceeded | IvmFallbackReason::InitialColdBuild) => {
            [0, PPM_SCALE, 0]
        }
        None => {
            // Map changed/total ratio monotonically into P(large_or_skewed):
            // 2 * (changed / total) capped at PPM_SCALE places the 25% churn
            // crossover cleanly past the exact 444_444 ppm matrix boundary while
            // keeping small deltas (e.g. 1/4000 = 500 ppm) firmly in small_valid.
            let numerator =
                u128::from(input.changed_items).saturating_mul(u128::from(PPM_SCALE) * 2);
            let denom = u128::from(input.total_items.max(1));
            let p_large_u128 = (numerator / denom).min(u128::from(PPM_SCALE));
            let p_large = u64::try_from(p_large_u128).unwrap_or(PPM_SCALE);
            let p_small = PPM_SCALE.saturating_sub(p_large);
            [p_small, p_large, 0]
        }
        Some(
            IvmFallbackReason::ExpectedLossPrefersFullRebuild
            | IvmFallbackReason::CalibrationFallback,
        ) => [0, PPM_SCALE, 0],
    };

    let decision_input = DecisionInput::calibrated(
        &posterior_ppm,
        input.calibration_samples,
        input.min_calibration_samples,
    );
    let outcome = IVM_MAINTENANCE_MATRIX.evaluate(decision_input);

    let (mode, fallback_reason) = if let Some(reason) = hard_fallback {
        // Hard integrity/ancestry/budget faults ALWAYS fail closed to full rebuild.
        let m = if reason == IvmFallbackReason::InitialColdBuild {
            IvmExecutionMode::FullRebuild
        } else {
            IvmExecutionMode::FullRebuildFallback
        };
        (m, Some(reason))
    } else if outcome.fallback_triggered {
        (
            IvmExecutionMode::FullRebuildFallback,
            Some(IvmFallbackReason::CalibrationFallback),
        )
    } else if outcome.action_name == "incremental_delta" {
        (IvmExecutionMode::IncrementalDelta, None)
    } else {
        (
            IvmExecutionMode::FullRebuild,
            Some(IvmFallbackReason::ExpectedLossPrefersFullRebuild),
        )
    };

    let links = ArtifactGraphLinks::try_new(
        input.claim_id.clone(),
        input.evidence_id.clone(),
        outcome.policy_id_hex(),
        input.trace_id.clone(),
        input.git_sha.clone(),
        input.object_format.clone(),
    )?;

    let extra_assumptions: [&str; 2] = [
        "derived_projection_is_non_authoritative_read_accelerator",
        "retraction_underflow_or_non_ancestor_fails_closed_to_full_rebuild",
    ];
    let card = GalaxyBrainCard::from_decision_outcome(
        CardKind::PosteriorCore,
        &outcome,
        &posterior_ppm,
        links,
        &extra_assumptions,
    )?;

    Ok(IvmModeDecision {
        mode,
        fallback_reason,
        posterior_ppm,
        outcome,
        card,
    })
}

/// Structured `frankengit.e2e.v1`-compatible telemetry receipt emitted on every
/// tree-diff or forge-projection IVM maintenance pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IvmTelemetryReceipt {
    pub ivm_mode: IvmExecutionMode,
    pub changed_files: u64,
    pub subtrees_visited: u64,
    pub subtrees_skipped_unchanged: u64,
    pub skipped_oversized: u64,
    pub skipped_binary: u64,
    pub skipped_symlinks: u64,
    pub skipped_gitlinks: u64,
    pub delta_tuples_applied: u64,
    pub watermark_before: u64,
    pub watermark_after: u64,
    pub fallback_reason: Option<IvmFallbackReason>,
    pub elapsed_us: u64,
    pub reconciliation_digest: String,
    pub galaxy_brain_card_sha256: String,
    pub galaxy_brain_card_json: String,
}

impl IvmTelemetryReceipt {
    /// Renders a deterministic single-line JSON object suitable for NDJSON logs.
    #[must_use]
    pub fn to_ndjson_line(&self) -> String {
        let fallback = match self.fallback_reason {
            Some(reason) => format!("\"{}\"", reason.code()),
            None => "null".to_owned(),
        };
        format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"kind\":\"ivm_maintenance\",\"ivm_mode\":\"{}\",\"changed_files\":{},\"subtrees_visited\":{},\"subtrees_skipped_unchanged\":{},\"skipped_oversized\":{},\"skipped_binary\":{},\"skipped_symlinks\":{},\"skipped_gitlinks\":{},\"delta_tuples_applied\":{},\"watermark_before\":{},\"watermark_after\":{},\"fallback_reason\":{},\"elapsed_us\":{},\"reconciliation_digest\":\"{}\",\"galaxy_brain_card_sha256\":\"{}\"}}",
            self.ivm_mode.as_str(),
            self.changed_files,
            self.subtrees_visited,
            self.subtrees_skipped_unchanged,
            self.skipped_oversized,
            self.skipped_binary,
            self.skipped_symlinks,
            self.skipped_gitlinks,
            self.delta_tuples_applied,
            self.watermark_before,
            self.watermark_after,
            fallback,
            self.elapsed_us,
            self.reconciliation_digest,
            self.galaxy_brain_card_sha256,
        )
    }
}

// ============================================================================
// 4. Unified Watermarked Forge-Event Z-Set Store (`sqlmodel-frankensqlite`)
// ============================================================================

/// Canonical forge read-model domains maintained incrementally by [`IvmProjectionStore`].
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ForgeViewDomain {
    /// Repository issues read model.
    Issues,
    /// Repository pull requests read model.
    PullRequests,
    /// Pull request reviews & review state read model.
    Reviews,
    /// Recipient-scoped notification inbox read model.
    Notifications,
    /// `GRAPH-007` agent coordination read model (strictly non-authoritative).
    Graph007Coordination,
}

impl ForgeViewDomain {
    /// All five forge projection domains in canonical order.
    pub const ALL: [Self; 5] = [
        Self::Issues,
        Self::PullRequests,
        Self::Reviews,
        Self::Notifications,
        Self::Graph007Coordination,
    ];

    /// Stable lowercase table/wire tag.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Issues => "issues",
            Self::PullRequests => "pull_requests",
            Self::Reviews => "reviews",
            Self::Notifications => "notifications",
            Self::Graph007Coordination => "graph_007_coordination",
        }
    }

    /// Parses a stored domain tag.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "issues" => Some(Self::Issues),
            "pull_requests" => Some(Self::PullRequests),
            "reviews" => Some(Self::Reviews),
            "notifications" => Some(Self::Notifications),
            "graph_007_coordination" => Some(Self::Graph007Coordination),
            _ => None,
        }
    }
}

/// Composite Z-set key for one projected forge entity row.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ForgeRowKey {
    /// Owning forge projection domain.
    pub domain: ForgeViewDomain,
    /// Canonical entity identifier (e.g. `"issue:42"`, `"pr:7"`, `"lease:run-1"`).
    pub entity_id: String,
    /// Optional sub-scope key (e.g. recipient principal hex for notifications, `"*"` for repo-wide).
    pub scope_key: String,
}

impl CanonicalKeyBytes for ForgeRowKey {
    fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        let domain_bytes = self.domain.as_str().as_bytes();
        out.extend_from_slice(&(domain_bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(domain_bytes);
        self.entity_id.write_canonical_bytes(out);
        self.scope_key.write_canonical_bytes(out);
    }
}

/// Materialized Z-set payload value for one projected forge row.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ForgeRowValue {
    /// Deterministic SHA-256 commitment over the canonical source payload.
    pub payload_digest: String,
    /// Domain state tag (e.g. `"open"`, `"closed"`, `"merged"`, `"approved"`, `"unread"`, `"active"`).
    pub state_tag: String,
    /// Monotonic aggregate or stream version.
    pub version: u64,
    /// Optional owner/recipient principal hex for strict read-time authorization checks.
    pub visibility_principal: String,
    /// Compact non-secret summary metadata (never credentials or tokens).
    pub summary: String,
}

impl CanonicalKeyBytes for ForgeRowValue {
    fn write_canonical_bytes(&self, out: &mut Vec<u8>) {
        self.payload_digest.write_canonical_bytes(out);
        self.state_tag.write_canonical_bytes(out);
        out.extend_from_slice(&self.version.to_be_bytes());
        self.visibility_principal.write_canonical_bytes(out);
        self.summary.write_canonical_bytes(out);
    }
}

/// One materialized projected row returned after caller authorization filtering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProjectedForgeRow {
    pub key: ForgeRowKey,
    pub value: ForgeRowValue,
    pub weight: u64,
}

/// Canonical forge delta batch keyed monotonically by `(authority_head, seq)`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeDeltaBatch {
    /// One-based monotonic decision sequence position.
    pub seq: ProjectionPosition,
    /// Repository incarnation identifier.
    pub source_incarnation: String,
    /// Authenticated canonical `RepositoryAuthorityHeadId` hex.
    pub authority_head: String,
    /// Authority head generation number.
    pub authority_head_generation: u64,
    /// Signed Z-set delta tuples emitted strictly from newly committed events.
    pub delta: ZSetDelta<ForgeRowKey, ForgeRowValue>,
}

/// Persisted IVM watermark row read from `fgit_ivm_watermark`, paired directly
/// with the crate's canonical [`Watermark`] state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IvmWatermarkRecord {
    pub source_incarnation: String,
    pub authority_head: String,
    pub authority_head_generation: u64,
    pub last_position: Option<ProjectionPosition>,
    pub state_text: String,
    pub schema_generation: u32,
    pub reconciliation_digest: String,
}

impl IvmWatermarkRecord {
    /// Materializes a live [`Watermark`] state machine validated against this row.
    ///
    /// # Errors
    /// Returns [`IvmError::Watermark`] if the persisted position cannot be folded.
    pub fn to_watermark(&self) -> Result<Watermark, IvmError> {
        let mut wm = Watermark::fresh(self.authority_head.clone());
        if let Some(pos) = self.last_position
            && pos.get() > 0
        {
            // Advance cleanly to the persisted live position without fabricating gaps.
            wm.become_live(pos, pos)?;
        }
        Ok(wm)
    }
}

/// Outcome of applying one incremental [`ForgeDeltaBatch`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeDeltaApplyReport {
    pub applied: bool,
    pub idempotent_replay: bool,
    pub tuples_applied: u64,
    pub watermark_before: u64,
    pub watermark_after: u64,
    pub reconciliation_digest: String,
}

/// Result of reconciling an incremental SQLite projection against a canonical
/// full recompute (used by `fg doctor --check-projections`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationReport {
    pub matched: bool,
    pub stored_digest: String,
    pub canonical_digest: String,
    pub stored_rows: u64,
    pub canonical_rows: u64,
    pub per_domain_counts: BTreeMap<ForgeViewDomain, u64>,
    pub watermark_position: u64,
    pub authority_head: String,
    pub schema_generation: u32,
}

/// Canonical DDL statements for the derived IVM SQLite read-model tables.
#[must_use]
pub fn ivm_install_schema_statements() -> Vec<(&'static str, Vec<Value>)> {
    vec![
        (
            "CREATE TABLE IF NOT EXISTS fgit_ivm_watermark (\
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),\
             source_incarnation TEXT NOT NULL,\
             authority_head TEXT NOT NULL,\
             authority_head_generation INTEGER NOT NULL,\
             last_position INTEGER NOT NULL,\
             state_text TEXT NOT NULL,\
             schema_generation INTEGER NOT NULL,\
             reconciliation_digest TEXT NOT NULL)",
            vec![],
        ),
        (
            "CREATE TABLE IF NOT EXISTS fgit_ivm_applied_batch (\
             seq INTEGER PRIMARY KEY,\
             authority_head TEXT NOT NULL,\
             batch_digest TEXT NOT NULL,\
             ivm_mode TEXT NOT NULL,\
             tuples_applied INTEGER NOT NULL) WITHOUT ROWID",
            vec![],
        ),
        (
            "CREATE TABLE IF NOT EXISTS fgit_ivm_zset_rows (\
             domain TEXT NOT NULL,\
             entity_id TEXT NOT NULL,\
             scope_key TEXT NOT NULL,\
             payload_digest TEXT NOT NULL,\
             state_tag TEXT NOT NULL,\
             version INTEGER NOT NULL,\
             visibility_principal TEXT NOT NULL,\
             summary TEXT NOT NULL,\
             weight INTEGER NOT NULL CHECK (weight > 0),\
             PRIMARY KEY (domain, entity_id, scope_key, payload_digest)) WITHOUT ROWID",
            vec![],
        ),
    ]
}

fn check_cx_live(cx: &Cx) -> Result<(), IvmError> {
    if cx.is_cancel_requested() {
        Err(IvmError::Cancelled)
    } else {
        Ok(())
    }
}

fn to_sql_i64(field: &'static str, value: u64) -> Result<i64, IvmError> {
    i64::try_from(value).map_err(|_| {
        IvmError::Storage(ProjectionError::OutOfRange {
            field,
            value,
            maximum: i64::MAX as u64,
        })
    })
}

fn digest_hex(digest: &Digest) -> String {
    let mut out = String::with_capacity(64);
    for &b in digest.bytes().as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_ivm_watermark(row: &sqlmodel_core::Row) -> Result<IvmWatermarkRecord, IvmError> {
    let text = |col: &'static str| -> Result<String, IvmError> {
        row.get_by_name(col)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| IvmError::CorruptStore(format!("missing text column {col}")))
    };
    let int = |col: &'static str| -> Result<i64, IvmError> {
        row.get_by_name(col)
            .and_then(Value::as_i64)
            .ok_or_else(|| IvmError::CorruptStore(format!("missing int column {col}")))
    };
    let source_incarnation = text("source_incarnation")?;
    let authority_head = text("authority_head")?;
    let gen_raw = int("authority_head_generation")?;
    let authority_head_generation = u64::try_from(gen_raw)
        .map_err(|_| IvmError::CorruptStore(format!("negative head generation {gen_raw}")))?;
    let pos_raw = int("last_position")?;
    let last_position = match pos_raw {
        0 => None,
        pos if pos > 0 => Some(ProjectionPosition::new(pos as u64)),
        neg => {
            return Err(IvmError::CorruptStore(format!(
                "negative watermark position {neg}"
            )));
        }
    };
    let state_text = text("state_text")?;
    let schema_raw = int("schema_generation")?;
    let schema_generation = u32::try_from(schema_raw)
        .map_err(|_| IvmError::CorruptStore(format!("invalid schema_generation {schema_raw}")))?;
    let reconciliation_digest = text("reconciliation_digest")?;
    Ok(IvmWatermarkRecord {
        source_incarnation,
        authority_head,
        authority_head_generation,
        last_position,
        state_text,
        schema_generation,
        reconciliation_digest,
    })
}

fn decode_projected_row(row: &sqlmodel_core::Row) -> Result<ProjectedForgeRow, IvmError> {
    let text = |col: &'static str| -> Result<String, IvmError> {
        row.get_by_name(col)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| IvmError::CorruptStore(format!("missing text column {col}")))
    };
    let int = |col: &'static str| -> Result<i64, IvmError> {
        row.get_by_name(col)
            .and_then(Value::as_i64)
            .ok_or_else(|| IvmError::CorruptStore(format!("missing int column {col}")))
    };
    let domain_str = text("domain")?;
    let domain = ForgeViewDomain::parse(&domain_str)
        .ok_or_else(|| IvmError::CorruptStore(format!("unknown domain {domain_str}")))?;
    let version_raw = int("version")?;
    let version = u64::try_from(version_raw)
        .map_err(|_| IvmError::CorruptStore(format!("negative version {version_raw}")))?;
    let weight_raw = int("weight")?;
    let weight = u64::try_from(weight_raw)
        .ok()
        .filter(|&w| w > 0)
        .ok_or_else(|| IvmError::CorruptStore(format!("non-positive weight {weight_raw}")))?;
    Ok(ProjectedForgeRow {
        key: ForgeRowKey {
            domain,
            entity_id: text("entity_id")?,
            scope_key: text("scope_key")?,
        },
        value: ForgeRowValue {
            payload_digest: text("payload_digest")?,
            state_tag: text("state_tag")?,
            version,
            visibility_principal: text("visibility_principal")?,
            summary: text("summary")?,
        },
        weight,
    })
}

async fn rollback_ivm<T: TransactionOps>(tx: T, cx: &Cx, cause: IvmError) -> IvmError {
    match flatten(tx.rollback(cx).await, "ivm_rollback") {
        Ok(()) => cause,
        Err(cleanup) => IvmError::Storage(ProjectionError::RollbackFailed {
            cause: Some(Box::new(ProjectionError::Interrupted("ivm_tx_failed"))),
            failure: Box::new(cleanup),
        }),
    }
}

async fn compute_tx_reconciliation_digest<T: TransactionOps>(
    tx: &T,
    cx: &Cx,
) -> Result<String, IvmError> {
    let rows = flatten(
        tx.query(
            cx,
            "SELECT domain, entity_id, scope_key, payload_digest, state_tag, version, \
             visibility_principal, summary, weight \
             FROM fgit_ivm_zset_rows \
             ORDER BY domain ASC, entity_id ASC, scope_key ASC, payload_digest ASC",
            &[],
        )
        .await,
        "ivm_select_all_for_digest",
    )?;
    let mut state = ZSetState::<ForgeRowKey, ForgeRowValue>::new();
    for row in &rows {
        let decoded = decode_projected_row(row)?;
        state.insert_multiplicity(decoded.key, decoded.value, decoded.weight)?;
    }
    Ok(digest_hex(&state.reconciliation_digest()))
}

/// Watermarked `sqlmodel-frankensqlite` Z-set projection store for Issues,
/// Pull Requests, Reviews, Notifications, and `GRAPH-007` Coordination views.
///
/// Strictly non-authoritative: never mints grants, never replaces canonical
/// authority checks, and always awaits explicit [`Self::close`].
pub struct IvmProjectionStore<C: Connection = FrankenConnection> {
    connection: C,
    watermark: Watermark,
}

impl IvmProjectionStore<FrankenConnection> {
    /// Opens an in-memory IVM projection store bound to `initial_head_binding`.
    ///
    /// # Errors
    /// Returns [`IvmError::Storage`] on driver open failure.
    pub fn open_memory(initial_head_binding: impl Into<String>) -> Result<Self, IvmError> {
        let connection = FrankenConnection::open_memory().map_err(ProjectionError::Sql)?;
        Ok(Self {
            connection,
            watermark: Watermark::fresh(initial_head_binding),
        })
    }

    /// Opens or creates a durable file-backed `sqlmodel-frankensqlite` IVM store.
    ///
    /// # Errors
    /// Returns [`IvmError::Storage`] on driver open failure.
    pub fn open_file(
        path: &Path,
        initial_head_binding: impl Into<String>,
    ) -> Result<Self, IvmError> {
        let path_str = path
            .to_str()
            .ok_or_else(|| IvmError::Source("non-utf8 projection path".to_owned()))?;
        let connection = FrankenConnection::open_file(path_str).map_err(ProjectionError::Sql)?;
        Ok(Self {
            connection,
            watermark: Watermark::fresh(initial_head_binding),
        })
    }
}

impl<C: Connection> IvmProjectionStore<C> {
    /// Wraps an already-opened SQLModel connection.
    #[must_use]
    pub fn new(connection: C, initial_head_binding: impl Into<String>) -> Self {
        Self {
            connection,
            watermark: Watermark::fresh(initial_head_binding),
        }
    }

    /// Current in-memory [`WatermarkState`] mirror.
    #[must_use]
    pub const fn watermark_state(&self) -> &WatermarkState {
        self.watermark.state()
    }

    /// Explicitly awaits connection teardown (`Drop` is never shutdown evidence).
    ///
    /// # Errors
    /// Preserves driver close errors.
    pub async fn close(self, cx: &Cx) -> Result<(), IvmError> {
        self.connection
            .close(cx)
            .await
            .map_err(|e| IvmError::Storage(ProjectionError::Sql(e)))
    }

    /// Idempotently installs the derived IVM SQLite schema.
    ///
    /// # Errors
    /// Returns [`IvmError::Storage`] or [`IvmError::Cancelled`].
    pub async fn install_schema(&self, cx: &Cx) -> Result<(), IvmError> {
        check_cx_live(cx)?;
        let statements = ivm_install_schema_statements()
            .into_iter()
            .map(|(sql, params)| (sql.to_owned(), params))
            .collect::<Vec<_>>();
        flatten(
            self.connection.batch(cx, &statements).await,
            "ivm_install_schema",
        )?;
        Ok(())
    }

    /// Loads the persisted singleton IVM watermark row, if installed.
    ///
    /// # Errors
    /// Returns [`IvmError::Storage`] or [`IvmError::CorruptStore`].
    pub async fn load_watermark(&self, cx: &Cx) -> Result<Option<IvmWatermarkRecord>, IvmError> {
        check_cx_live(cx)?;
        let row = flatten(
            self.connection
                .query_one(
                    cx,
                    "SELECT source_incarnation, authority_head, authority_head_generation, \
                     last_position, state_text, schema_generation, reconciliation_digest \
                     FROM fgit_ivm_watermark WHERE singleton = 1",
                    &[],
                )
                .await,
            "ivm_load_watermark",
        )?;
        match row {
            Some(r) => Ok(Some(decode_ivm_watermark(&r)?)),
            None => Ok(None),
        }
    }

    /// Rebind a derived image after the caller verified a chain of
    /// state-preserving checkpoints. Checkpoints have no decision sequence
    /// of their own. Keep every row and the applied batch ledger unchanged.
    ///
    /// # Errors
    /// Rejects a stale predecessor, schema mismatch, non-advance, cancellation
    /// or storage failure. An unacknowledged commit needs a fresh read.
    pub async fn advance_checkpoint(
        &mut self,
        cx: &Cx,
        prior: &IvmWatermarkRecord,
        head: &str,
        generation: u64,
    ) -> Result<(), IvmError> {
        check_cx_live(cx)?;
        if prior.schema_generation != IVM_SCHEMA_GENERATION {
            return Err(IvmError::SchemaGenerationMismatch {
                stored: prior.schema_generation,
                expected: IVM_SCHEMA_GENERATION,
            });
        }
        if head.is_empty()
            || head == prior.authority_head
            || generation <= prior.authority_head_generation
        {
            return Err(IvmError::Source(
                "checkpoint must advance the projection head".to_owned(),
            ));
        }
        let mut next = prior.clone();
        next.authority_head = head.to_owned();
        next.authority_head_generation = generation;
        let next_watermark = next.to_watermark()?;
        let bindings = [
            Value::Text(head.to_owned()),
            Value::BigInt(to_sql_i64("authority_head_generation", generation)?),
            Value::Text(prior.source_incarnation.clone()),
            Value::Text(prior.authority_head.clone()),
            Value::BigInt(to_sql_i64(
                "authority_head_generation",
                prior.authority_head_generation,
            )?),
            Value::BigInt(to_sql_i64(
                "last_position",
                prior.last_position.map_or(0, ProjectionPosition::get),
            )?),
            Value::Text(prior.state_text.clone()),
            Value::BigInt(i64::from(prior.schema_generation)),
            Value::Text(prior.reconciliation_digest.clone()),
        ];
        let tx = flatten(self.connection.begin(cx).await, "ivm_checkpoint_begin")?;
        let updated = flatten(
            tx.execute(
                cx,
                "UPDATE fgit_ivm_watermark SET authority_head = ?1, authority_head_generation = ?2 \
                 WHERE singleton = 1 AND source_incarnation = ?3 AND authority_head = ?4 \
                 AND authority_head_generation = ?5 AND last_position = ?6 AND state_text = ?7 \
                 AND schema_generation = ?8 AND reconciliation_digest = ?9",
                &bindings,
            )
            .await,
            "ivm_checkpoint_advance",
        );
        let result = match updated {
            Ok(1) => check_cx_live(cx),
            Ok(_) => Err(IvmError::Source(
                "checkpoint predecessor changed".to_owned(),
            )),
            Err(error) => Err(error.into()),
        };
        if let Err(error) = result {
            return Err(rollback_ivm(tx, cx, error).await);
        }
        flatten(tx.commit(cx).await, "ivm_checkpoint_commit").map_err(|failure| {
            IvmError::Storage(ProjectionError::CommitUncertain {
                failure: Box::new(failure),
            })
        })?;
        self.watermark = next_watermark;
        Ok(())
    }

    /// Returns all currently active `(ForgeRowValue, weight)` entries for one
    /// `(domain, entity_id, scope_key)` so incremental delta extractors can emit
    /// exact `-1` retractions without replaying prior canonical history.
    ///
    /// # Errors
    /// Returns [`IvmError`] on cancellation, SQLite failure, or corrupt row data.
    pub async fn lookup_active_rows_for_key(
        &self,
        cx: &Cx,
        key: &ForgeRowKey,
    ) -> Result<Vec<(ForgeRowValue, u64)>, IvmError> {
        check_cx_live(cx)?;
        let rows = flatten(
            self.connection
                .query(
                    cx,
                    "SELECT domain, entity_id, scope_key, payload_digest, state_tag, version, \
                     visibility_principal, summary, weight \
                     FROM fgit_ivm_zset_rows \
                     WHERE domain = ?1 AND entity_id = ?2 AND scope_key = ?3 \
                     ORDER BY payload_digest ASC",
                    &[
                        Value::Text(key.domain.as_str().to_owned()),
                        Value::Text(key.entity_id.clone()),
                        Value::Text(key.scope_key.clone()),
                    ],
                )
                .await,
            "ivm_lookup_active_rows_for_key",
        )?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let decoded = decode_projected_row(row)?;
            out.push((decoded.value, decoded.weight));
        }
        Ok(out)
    }

    /// Counts currently active materialized rows across all forge domains.
    ///
    /// # Errors
    /// Returns [`IvmError`] on cancellation or SQLite failure.
    pub async fn total_row_count(&self, cx: &Cx) -> Result<u64, IvmError> {
        check_cx_live(cx)?;
        let row = flatten(
            self.connection
                .query_one(cx, "SELECT COUNT(*) AS cnt FROM fgit_ivm_zset_rows", &[])
                .await,
            "ivm_total_row_count",
        )?;
        let count = row
            .as_ref()
            .and_then(|r| r.get_by_name("cnt"))
            .and_then(Value::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);
        Ok(count)
    }

    /// Applies one incremental [`ForgeDeltaBatch`] and advances the watermark in
    /// ONE atomic `sqlmodel-frankensqlite` transaction.
    ///
    /// - Re-delivering an already applied `(seq, authority_head, batch_digest)`
    ///   succeeds as an idempotent no-op.
    /// - Conflicting digests at an applied `seq` refuse with [`IvmError::DigestConflict`].
    /// - Gaps or regressions refuse via [`WatermarkRefusal`].
    /// - Retraction underflow rolls back cleanly with [`IvmError::RetractionUnderflow`]
    ///   leaving the exact predecessor watermark intact.
    /// - Cancellation checkpoints run before start and every [`IVM_CANCEL_CHECK_STRIDE`]
    ///   tuples, rolling back cleanly on cancellation.
    ///
    /// # Errors
    /// Returns typed [`IvmError`] on any refusal, underflow, conflict, or driver failure.
    pub async fn apply_forge_delta_batch(
        &mut self,
        cx: &Cx,
        batch: &ForgeDeltaBatch,
    ) -> Result<ForgeDeltaApplyReport, IvmError> {
        self.apply_forge_delta_batch_with_pre_commit_hook(cx, batch, || Ok(()))
            .await
    }

    /// Applies one incremental [`ForgeDeltaBatch`] and invokes `before_commit`
    /// right after staging all row/watermark mutations inside the SQLite
    /// transaction and immediately before `COMMIT` (used by crash-recovery
    /// tests to prove atomic rollback under real `SIGKILL` mid-transaction).
    ///
    /// # Errors
    /// Returns typed [`IvmError`] on any refusal, hook error, underflow,
    /// conflict, or driver failure.
    pub async fn apply_forge_delta_batch_with_pre_commit_hook<F>(
        &mut self,
        cx: &Cx,
        batch: &ForgeDeltaBatch,
        mut before_commit: F,
    ) -> Result<ForgeDeltaApplyReport, IvmError>
    where
        F: FnMut() -> Result<(), IvmError>,
    {
        check_cx_live(cx)?;
        if batch.seq == ProjectionPosition::genesis() {
            return Err(WatermarkRefusal::Gap {
                expected: ProjectionPosition::new(1),
                offered: batch.seq,
            }
            .into());
        }
        let seq_sql = to_sql_i64("seq", batch.seq.get())?;
        let head_gen_sql =
            to_sql_i64("authority_head_generation", batch.authority_head_generation)?;
        let batch_digest = digest_hex(&batch.delta.canonical_digest());

        let tx = flatten(self.connection.begin(cx).await, "ivm_begin")?;

        macro_rules! tx_try {
            ($expr:expr) => {
                match $expr {
                    Ok(v) => v,
                    Err(e) => return Err(rollback_ivm(tx, cx, e.into()).await),
                }
            };
        }

        let stored_wm = tx_try!(flatten(
            tx.query_one(
                cx,
                "SELECT source_incarnation, authority_head, authority_head_generation, \
                 last_position, state_text, schema_generation, reconciliation_digest \
                 FROM fgit_ivm_watermark WHERE singleton = 1",
                &[],
            )
            .await,
            "ivm_tx_load_watermark"
        ));

        let held_record = match stored_wm {
            Some(row) => Some(tx_try!(decode_ivm_watermark(&row))),
            None => None,
        };

        if let Some(ref rec) = held_record {
            if rec.schema_generation != IVM_SCHEMA_GENERATION {
                return Err(rollback_ivm(
                    tx,
                    cx,
                    IvmError::SchemaGenerationMismatch {
                        stored: rec.schema_generation,
                        expected: IVM_SCHEMA_GENERATION,
                    },
                )
                .await);
            }
            if rec.source_incarnation != batch.source_incarnation {
                return Err(rollback_ivm(
                    tx,
                    cx,
                    WatermarkRefusal::HeadBindingMismatch {
                        folded: rec.source_incarnation.clone(),
                        observed: batch.source_incarnation.clone(),
                    }
                    .into(),
                )
                .await);
            }
        }

        // Check idempotent replay or conflict at `batch.seq` FIRST.
        let existing_batch = tx_try!(flatten(
            tx.query_one(
                cx,
                "SELECT authority_head, batch_digest FROM fgit_ivm_applied_batch WHERE seq = ?1",
                &[Value::BigInt(seq_sql)],
            )
            .await,
            "ivm_tx_select_batch"
        ));
        if let Some(row) = existing_batch {
            let applied_head = row
                .get_by_name("authority_head")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let applied_digest = row
                .get_by_name("batch_digest")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if applied_digest == batch_digest && applied_head == batch.authority_head {
                let held_pos = held_record
                    .as_ref()
                    .and_then(|r| r.last_position)
                    .map_or(0, ProjectionPosition::get);
                let held_digest = held_record
                    .as_ref()
                    .map_or_else(String::new, |r| r.reconciliation_digest.clone());
                flatten(tx.rollback(cx).await, "ivm_replay_rollback")?;
                return Ok(ForgeDeltaApplyReport {
                    applied: false,
                    idempotent_replay: true,
                    tuples_applied: 0,
                    watermark_before: held_pos,
                    watermark_after: held_pos,
                    reconciliation_digest: held_digest,
                });
            }
            return Err(rollback_ivm(
                tx,
                cx,
                IvmError::DigestConflict {
                    seq: batch.seq,
                    applied_digest,
                    offered_digest: batch_digest,
                },
            )
            .await);
        }

        // Validate exact contiguity through the crate's canonical Watermark state machine!
        let mut next_wm = match held_record {
            Some(ref rec) => tx_try!(rec.to_watermark()),
            None => Watermark::fresh(batch.authority_head.clone()),
        };
        let watermark_before = held_record
            .as_ref()
            .and_then(|r| r.last_position)
            .map_or(0, ProjectionPosition::get);
        tx_try!(next_wm.catch_up(batch.seq));
        tx_try!(next_wm.become_live(batch.seq, batch.seq));

        // Apply every signed tuple atomically inside this transaction.
        let mut applied_tuples: u64 = 0;
        for (idx, ((key, val), &delta_w)) in batch.delta.iter().enumerate() {
            if idx % IVM_CANCEL_CHECK_STRIDE == 0 && cx.is_cancel_requested() {
                return Err(rollback_ivm(tx, cx, IvmError::Cancelled).await);
            }
            let existing_row = tx_try!(flatten(
                tx.query_one(
                    cx,
                    "SELECT weight FROM fgit_ivm_zset_rows \
                     WHERE domain = ?1 AND entity_id = ?2 AND scope_key = ?3 AND payload_digest = ?4",
                    &[
                        Value::Text(key.domain.as_str().to_owned()),
                        Value::Text(key.entity_id.clone()),
                        Value::Text(key.scope_key.clone()),
                        Value::Text(val.payload_digest.clone()),
                    ],
                )
                .await,
                "ivm_tx_select_row"
            ));
            let held_w: u64 = match existing_row {
                Some(r) => {
                    let raw = r.get_by_name("weight").and_then(Value::as_i64).unwrap_or(0);
                    tx_try!(u64::try_from(raw).map_err(|_| {
                        IvmError::CorruptStore(format!("negative stored weight {raw}"))
                    }))
                }
                None => 0,
            };
            let next_w = if delta_w >= 0 {
                let add = u64::try_from(delta_w).unwrap_or(0);
                tx_try!(held_w.checked_add(add).ok_or(IvmError::WeightOverflow {
                    context: "ivm_sql_add_weight",
                }))
            } else {
                let sub = delta_w.unsigned_abs();
                if held_w < sub {
                    return Err(rollback_ivm(
                        tx,
                        cx,
                        IvmError::RetractionUnderflow {
                            key: format!(
                                "{}:{}:{}",
                                key.domain.as_str(),
                                key.entity_id,
                                key.scope_key
                            ),
                            held_weight: held_w,
                            delta: delta_w,
                        },
                    )
                    .await);
                }
                held_w - sub
            };

            if next_w == 0 {
                tx_try!(flatten(
                    tx.execute(
                        cx,
                        "DELETE FROM fgit_ivm_zset_rows \
                         WHERE domain = ?1 AND entity_id = ?2 AND scope_key = ?3 AND payload_digest = ?4",
                        &[
                            Value::Text(key.domain.as_str().to_owned()),
                            Value::Text(key.entity_id.clone()),
                            Value::Text(key.scope_key.clone()),
                            Value::Text(val.payload_digest.clone()),
                        ],
                    )
                    .await,
                    "ivm_tx_delete_row"
                ));
            } else {
                let version_sql = tx_try!(to_sql_i64("version", val.version));
                let weight_sql = tx_try!(to_sql_i64("weight", next_w));
                tx_try!(flatten(
                    tx.execute(
                        cx,
                        "INSERT INTO fgit_ivm_zset_rows \
                         (domain, entity_id, scope_key, payload_digest, state_tag, version, \
                          visibility_principal, summary, weight) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) \
                         ON CONFLICT(domain, entity_id, scope_key, payload_digest) DO UPDATE SET \
                           state_tag = excluded.state_tag, \
                           version = excluded.version, \
                           visibility_principal = excluded.visibility_principal, \
                           summary = excluded.summary, \
                           weight = excluded.weight",
                        &[
                            Value::Text(key.domain.as_str().to_owned()),
                            Value::Text(key.entity_id.clone()),
                            Value::Text(key.scope_key.clone()),
                            Value::Text(val.payload_digest.clone()),
                            Value::Text(val.state_tag.clone()),
                            Value::BigInt(version_sql),
                            Value::Text(val.visibility_principal.clone()),
                            Value::Text(val.summary.clone()),
                            Value::BigInt(weight_sql),
                        ],
                    )
                    .await,
                    "ivm_tx_upsert_row"
                ));
            }
            applied_tuples = applied_tuples.saturating_add(1);
        }

        if cx.is_cancel_requested() {
            return Err(rollback_ivm(tx, cx, IvmError::Cancelled).await);
        }

        let reconciliation_digest = tx_try!(compute_tx_reconciliation_digest(&tx, cx).await);
        let tuples_sql = tx_try!(to_sql_i64("tuples_applied", applied_tuples));

        tx_try!(flatten(
            tx.execute(
                cx,
                "INSERT INTO fgit_ivm_applied_batch \
                 (seq, authority_head, batch_digest, ivm_mode, tuples_applied) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                &[
                    Value::BigInt(seq_sql),
                    Value::Text(batch.authority_head.clone()),
                    Value::Text(batch_digest),
                    Value::Text(IvmExecutionMode::IncrementalDelta.as_str().to_owned()),
                    Value::BigInt(tuples_sql),
                ],
            )
            .await,
            "ivm_tx_insert_batch"
        ));

        tx_try!(flatten(
            tx.execute(
                cx,
                "INSERT INTO fgit_ivm_watermark \
                 (singleton, source_incarnation, authority_head, authority_head_generation, \
                  last_position, state_text, schema_generation, reconciliation_digest) \
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(singleton) DO UPDATE SET \
                   source_incarnation = excluded.source_incarnation, \
                   authority_head = excluded.authority_head, \
                   authority_head_generation = excluded.authority_head_generation, \
                   last_position = excluded.last_position, \
                   state_text = excluded.state_text, \
                   schema_generation = excluded.schema_generation, \
                   reconciliation_digest = excluded.reconciliation_digest",
                &[
                    Value::Text(batch.source_incarnation.clone()),
                    Value::Text(batch.authority_head.clone()),
                    Value::BigInt(head_gen_sql),
                    Value::BigInt(seq_sql),
                    Value::Text("live".to_owned()),
                    Value::BigInt(i64::from(IVM_SCHEMA_GENERATION)),
                    Value::Text(reconciliation_digest.clone()),
                ],
            )
            .await,
            "ivm_tx_upsert_watermark"
        ));

        if let Err(err) = before_commit() {
            return Err(rollback_ivm(tx, cx, err).await);
        }

        match flatten(tx.commit(cx).await, "ivm_commit") {
            Ok(()) => {
                self.watermark = next_wm;
                Ok(ForgeDeltaApplyReport {
                    applied: true,
                    idempotent_replay: false,
                    tuples_applied: applied_tuples,
                    watermark_before,
                    watermark_after: batch.seq.get(),
                    reconciliation_digest,
                })
            }
            Err(failure) => Err(IvmError::Storage(ProjectionError::CommitUncertain {
                failure: Box::new(failure),
            })),
        }
    }
}

/// Target metadata for [`IvmProjectionStore::full_rebuild_from_canonical`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FullRebuildTarget<'a> {
    pub source_incarnation: &'a str,
    pub authority_head: &'a str,
    pub authority_head_generation: u64,
    pub target_position: ProjectionPosition,
    pub mode: IvmExecutionMode,
}

impl<C: Connection> IvmProjectionStore<C> {
    /// Cleanly rebuilds ALL derived IVM rows from an exact canonical snapshot
    /// in ONE atomic transaction (used for initial cold build and fail-closed
    /// fallback on force-push, underflow, corruption, schema bump, or budget).
    ///
    /// # Errors
    /// Returns [`IvmError`] on cancellation, overflow, or SQLite failure.
    pub async fn full_rebuild_from_canonical(
        &mut self,
        cx: &Cx,
        target: &FullRebuildTarget<'_>,
        canonical_state: &ZSetState<ForgeRowKey, ForgeRowValue>,
    ) -> Result<ForgeDeltaApplyReport, IvmError> {
        let source_incarnation = target.source_incarnation;
        let authority_head = target.authority_head;
        let authority_head_generation = target.authority_head_generation;
        let target_position = target.target_position;
        let mode = target.mode;
        check_cx_live(cx)?;
        let pos_sql = to_sql_i64("last_position", target_position.get())?;
        let head_gen_sql = to_sql_i64("authority_head_generation", authority_head_generation)?;

        let tx = flatten(self.connection.begin(cx).await, "ivm_rebuild_begin")?;

        macro_rules! tx_try {
            ($expr:expr) => {
                match $expr {
                    Ok(v) => v,
                    Err(e) => return Err(rollback_ivm(tx, cx, e.into()).await),
                }
            };
        }

        let prev_wm = tx_try!(flatten(
            tx.query_one(
                cx,
                "SELECT last_position FROM fgit_ivm_watermark WHERE singleton = 1",
                &[],
            )
            .await,
            "ivm_rebuild_prev_wm"
        ));
        let watermark_before = prev_wm
            .as_ref()
            .and_then(|r| r.get_by_name("last_position"))
            .and_then(Value::as_i64)
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(0);

        tx_try!(flatten(
            tx.execute(cx, "DELETE FROM fgit_ivm_zset_rows", &[]).await,
            "ivm_rebuild_clear_rows"
        ));
        tx_try!(flatten(
            tx.execute(cx, "DELETE FROM fgit_ivm_applied_batch", &[])
                .await,
            "ivm_rebuild_clear_batches"
        ));

        let mut inserted_rows: u64 = 0;
        for (idx, ((key, val), &weight)) in canonical_state.iter().enumerate() {
            if idx % IVM_CANCEL_CHECK_STRIDE == 0 && cx.is_cancel_requested() {
                return Err(rollback_ivm(tx, cx, IvmError::Cancelled).await);
            }
            if weight == 0 {
                continue;
            }
            let version_sql = tx_try!(to_sql_i64("version", val.version));
            let weight_sql = tx_try!(to_sql_i64("weight", weight));
            tx_try!(flatten(
                tx.execute(
                    cx,
                    "INSERT INTO fgit_ivm_zset_rows \
                     (domain, entity_id, scope_key, payload_digest, state_tag, version, \
                      visibility_principal, summary, weight) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    &[
                        Value::Text(key.domain.as_str().to_owned()),
                        Value::Text(key.entity_id.clone()),
                        Value::Text(key.scope_key.clone()),
                        Value::Text(val.payload_digest.clone()),
                        Value::Text(val.state_tag.clone()),
                        Value::BigInt(version_sql),
                        Value::Text(val.visibility_principal.clone()),
                        Value::Text(val.summary.clone()),
                        Value::BigInt(weight_sql),
                    ],
                )
                .await,
                "ivm_rebuild_insert_row"
            ));
            inserted_rows = inserted_rows.saturating_add(1);
        }

        if cx.is_cancel_requested() {
            return Err(rollback_ivm(tx, cx, IvmError::Cancelled).await);
        }

        let reconciliation_digest = digest_hex(&canonical_state.reconciliation_digest());
        if target_position.get() > 0 {
            let tuples_sql = tx_try!(to_sql_i64("tuples_applied", inserted_rows));
            tx_try!(flatten(
                tx.execute(
                    cx,
                    "INSERT INTO fgit_ivm_applied_batch \
                     (seq, authority_head, batch_digest, ivm_mode, tuples_applied) \
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    &[
                        Value::BigInt(pos_sql),
                        Value::Text(authority_head.to_owned()),
                        Value::Text(reconciliation_digest.clone()),
                        Value::Text(mode.as_str().to_owned()),
                        Value::BigInt(tuples_sql),
                    ],
                )
                .await,
                "ivm_rebuild_insert_batch"
            ));
        }

        let state_text = if target_position.get() == 0 {
            "fresh"
        } else {
            "live"
        };
        tx_try!(flatten(
            tx.execute(
                cx,
                "INSERT INTO fgit_ivm_watermark \
                 (singleton, source_incarnation, authority_head, authority_head_generation, \
                  last_position, state_text, schema_generation, reconciliation_digest) \
                 VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                 ON CONFLICT(singleton) DO UPDATE SET \
                   source_incarnation = excluded.source_incarnation, \
                   authority_head = excluded.authority_head, \
                   authority_head_generation = excluded.authority_head_generation, \
                   last_position = excluded.last_position, \
                   state_text = excluded.state_text, \
                   schema_generation = excluded.schema_generation, \
                   reconciliation_digest = excluded.reconciliation_digest",
                &[
                    Value::Text(source_incarnation.to_owned()),
                    Value::Text(authority_head.to_owned()),
                    Value::BigInt(head_gen_sql),
                    Value::BigInt(pos_sql),
                    Value::Text(state_text.to_owned()),
                    Value::BigInt(i64::from(IVM_SCHEMA_GENERATION)),
                    Value::Text(reconciliation_digest.clone()),
                ],
            )
            .await,
            "ivm_rebuild_upsert_watermark"
        ));

        let mut new_wm = Watermark::fresh(authority_head.to_owned());
        if target_position.get() > 0 {
            tx_try!(new_wm.become_live(target_position, target_position));
        }

        match flatten(tx.commit(cx).await, "ivm_rebuild_commit") {
            Ok(()) => {
                self.watermark = new_wm;
                Ok(ForgeDeltaApplyReport {
                    applied: true,
                    idempotent_replay: false,
                    tuples_applied: inserted_rows,
                    watermark_before,
                    watermark_after: target_position.get(),
                    reconciliation_digest,
                })
            }
            Err(failure) => Err(IvmError::Storage(ProjectionError::CommitUncertain {
                failure: Box::new(failure),
            })),
        }
    }

    /// Queries one [`ForgeViewDomain`] strictly AFTER verifying the bound
    /// `expected_authority_head` via [`Watermark::admit_read`] and applying the
    /// caller-supplied `admit_row` authorization predicate before disclosure.
    ///
    /// # Errors
    /// Refuses head-binding mismatch, corrupt rows, cancellation, or SQLite errors.
    pub async fn query_domain_authorized<F>(
        &self,
        cx: &Cx,
        expected_authority_head: &str,
        domain: ForgeViewDomain,
        limit: usize,
        mut admit_row: F,
    ) -> Result<Vec<ProjectedForgeRow>, IvmError>
    where
        F: FnMut(&ForgeRowKey, &ForgeRowValue) -> bool,
    {
        check_cx_live(cx)?;
        let Some(wm_row) = self.load_watermark(cx).await? else {
            return Ok(Vec::new());
        };
        if wm_row.schema_generation != IVM_SCHEMA_GENERATION {
            return Err(IvmError::SchemaGenerationMismatch {
                stored: wm_row.schema_generation,
                expected: IVM_SCHEMA_GENERATION,
            });
        }
        let wm = wm_row.to_watermark()?;
        wm.admit_read(expected_authority_head)?;

        let rows = flatten(
            self.connection
                .query(
                    cx,
                    "SELECT domain, entity_id, scope_key, payload_digest, state_tag, version, \
                     visibility_principal, summary, weight \
                     FROM fgit_ivm_zset_rows \
                     WHERE domain = ?1 \
                     ORDER BY entity_id ASC, scope_key ASC, payload_digest ASC",
                    &[Value::Text(domain.as_str().to_owned())],
                )
                .await,
            "ivm_query_domain",
        )?;

        let mut out = Vec::with_capacity(rows.len().min(limit));
        for row in &rows {
            if out.len() >= limit {
                break;
            }
            let decoded = decode_projected_row(row)?;
            // AGENTS.md §8: Authorization filter runs BEFORE disclosure.
            if admit_row(&decoded.key, &decoded.value) {
                out.push(decoded);
            }
        }
        Ok(out)
    }

    /// Computes the exact live reconciliation digest of `fgit_ivm_zset_rows`
    /// without mutating storage, enabling fail-closed corruption detection even
    /// when the authority head has not advanced.
    ///
    /// # Errors
    /// Returns [`IvmError`] on storage or row-decoding corruption.
    pub async fn stored_reconciliation_digest(&self, cx: &Cx) -> Result<String, IvmError> {
        check_cx_live(cx)?;
        let rows = flatten(
            self.connection
                .query(
                    cx,
                    "SELECT domain, entity_id, scope_key, payload_digest, state_tag, version, \
                     visibility_principal, summary, weight \
                     FROM fgit_ivm_zset_rows \
                     ORDER BY domain ASC, entity_id ASC, scope_key ASC, payload_digest ASC",
                    &[],
                )
                .await,
            "ivm_stored_digest_select",
        )?;
        let mut stored_state = ZSetState::<ForgeRowKey, ForgeRowValue>::new();
        for row in &rows {
            let decoded = decode_projected_row(row)?;
            stored_state.insert_multiplicity(decoded.key, decoded.value, decoded.weight)?;
        }
        Ok(digest_hex(&stored_state.reconciliation_digest()))
    }

    /// Reconciles the stored incremental SQLite state against a caller-supplied
    /// canonical [`ZSetState`] full recompute (backing `fg doctor --check-projections`).
    ///
    /// # Errors
    /// Returns [`IvmError`] on storage or row-decoding corruption.
    pub async fn reconcile_against_canonical(
        &self,
        cx: &Cx,
        canonical_state: &ZSetState<ForgeRowKey, ForgeRowValue>,
    ) -> Result<ReconciliationReport, IvmError> {
        check_cx_live(cx)?;
        let wm = self.load_watermark(cx).await?;
        let rows = flatten(
            self.connection
                .query(
                    cx,
                    "SELECT domain, entity_id, scope_key, payload_digest, state_tag, version, \
                     visibility_principal, summary, weight \
                     FROM fgit_ivm_zset_rows \
                     ORDER BY domain ASC, entity_id ASC, scope_key ASC, payload_digest ASC",
                    &[],
                )
                .await,
            "ivm_reconcile_select",
        )?;

        let mut stored_state = ZSetState::<ForgeRowKey, ForgeRowValue>::new();
        let mut per_domain_counts = BTreeMap::new();
        for domain in ForgeViewDomain::ALL {
            per_domain_counts.insert(domain, 0u64);
        }
        for row in &rows {
            let decoded = decode_projected_row(row)?;
            *per_domain_counts.entry(decoded.key.domain).or_insert(0) += 1;
            stored_state.insert_multiplicity(decoded.key, decoded.value, decoded.weight)?;
        }

        let stored_digest = digest_hex(&stored_state.reconciliation_digest());
        let canonical_digest = digest_hex(&canonical_state.reconciliation_digest());
        let wm_matches_stored = wm
            .as_ref()
            .is_some_and(|w| w.reconciliation_digest == stored_digest);
        let matched = stored_digest == canonical_digest
            && (wm.is_none() && canonical_state.is_empty() || wm_matches_stored);

        Ok(ReconciliationReport {
            matched,
            stored_digest,
            canonical_digest,
            stored_rows: stored_state.len() as u64,
            canonical_rows: canonical_state.len() as u64,
            per_domain_counts,
            watermark_position: wm
                .as_ref()
                .and_then(|w| w.last_position)
                .map_or(0, ProjectionPosition::get),
            authority_head: wm
                .as_ref()
                .map_or_else(String::new, |w| w.authority_head.clone()),
            schema_generation: wm.as_ref().map_or(0, |w| w.schema_generation),
        })
    }
}
