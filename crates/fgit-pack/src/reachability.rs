//! Generation-pinned dual-hash (`SHA-1` & `SHA-256`) Roaring-Bitmap Commit-Graph
//! Reachability Index & `O(N/64)` `want \ have` closure solver with automatic
//! fail-closed BFS fallback (`frankengit-yjtl`, `A1`).
//!
//! # Constitutional Invariants (`AGENTS.md §5.1`, `§6`, `§7`, `§8`)
//!
//! - **Derived acceleration only:** A [`ReachabilityBitmapIndexV2`] is strictly a
//!   derived projection anchored to one exact `(format, bitmap_generation,
//!   authority_head_digest)` coordinate. It is NEVER canonical authority, NEVER
//!   decides GC deletion, and NEVER widens authorization or discloses hidden refs.
//! - **Exact OID-set isomorphism:** For every `(wants, haves, filter, hidden_refs)`
//!   query across SHA-1 and SHA-256, [`compute_upload_pack_closure`] returns the
//!   exact mathematical OID set identical to [`bfs_reference_closure`].
//! - **Fail-closed fallback:** Stale generation, mismatched authority-head digest,
//!   cross-format (`SHA-1` vs `SHA-256`) query, corrupt checksum, memory ceiling
//!   breach, shallow cutoff, hidden-ref boundary conflict, or `closure_bitmap_enabled
//!   = false` immediately and deterministically falls back to canonical BFS and
//!   records the exact reason in [`ClosureTelemetry`].
//! - **Atomic persistence:** On-disk container `FGRBM2\0\0` carries an ADR-0003
//!   `fgit_crypto::sha256_digest` footer checksum and publishes via sibling temp
//!   file + `sync_all()` + atomic `rename()`.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::Path;
use std::time::Instant;

use fgit_crypto::sha256_digest;
use fgit_git_object::ObjectType;

use crate::fst_table::{FstRefPathTable, FstRefusal, FstTableBuilder, MAX_FST_BYTES};
use crate::roaring::{MAX_ROARING_BYTES, RoaringBitmap, RoaringRefusal};
use crate::{ObjectFormat, ObjectId, object_id_from_bytes};

const INDEX_MAGIC: &[u8; 8] = b"FGRBM2\0\0";
const INDEX_FORMAT_VERSION: u16 = 2;
const SHA256_BYTES: usize = 32;

/// Default maximum memory / wire footprint for one reachability bitmap index (`64 MiB`).
pub const MAX_BITMAP_MEMORY_BYTES: usize = MAX_ROARING_BYTES;

/// Default maximum number of selected commits materialized with explicit bitmaps.
pub const MAX_COMMIT_SELECT_COUNT: usize = 16_384;

/// Default wall-clock build budget for one background bitmap generation (`30_000 ms`).
pub const MAX_BITMAP_BUILD_TIME_MS: u64 = 30_000;

/// Pre-allocation and build budgets enforced BEFORE constructing or loading a bitmap index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReachabilityBitmapLimits {
    /// Hard memory & wire byte cap (`default: 64 MiB`).
    pub max_memory_bytes: usize,
    /// Hard build-time budget in milliseconds (`default: 30_000 ms`).
    pub max_build_time_ms: u64,
    /// Hard limit on selected commits storing explicit reachability bitmaps.
    pub max_commit_select_count: usize,
    /// Stride controlling automatic landmark commit selection (1 = every commit,
    /// e.g. 8 = every 8th topological commit plus tips).
    pub landmark_stride: usize,
}

impl Default for ReachabilityBitmapLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: MAX_BITMAP_MEMORY_BYTES,
            max_build_time_ms: MAX_BITMAP_BUILD_TIME_MS,
            max_commit_select_count: MAX_COMMIT_SELECT_COUNT,
            landmark_stride: 1,
        }
    }
}

/// Typed refusal returned when building, encoding, or loading a [`ReachabilityBitmapIndexV2`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReachabilityIndexRefusal {
    /// Pre-allocation memory, commit-count, or build-time budget exceeded.
    BudgetExceeded {
        /// Bounded resource name.
        field: &'static str,
        /// Configured ceiling.
        limit: usize,
        /// Observed size.
        observed: usize,
    },
    /// Graph contained an object whose hash algorithm disagreed with the index format.
    HashFormatMismatch {
        /// Expected index hash algorithm.
        expected: ObjectFormat,
        /// Observed object hash algorithm.
        observed: ObjectFormat,
    },
    /// Invalid header magic, version, or hash-algorithm tag.
    InvalidHeader,
    /// Input truncated before end of declared structure.
    TruncatedInput,
    /// Trailing SHA-256 footer checksum failed verification.
    ChecksumMismatch,
    /// Underlying Roaring container decode/encode refusal.
    Roaring(RoaringRefusal),
    /// Underlying FST table decode/encode refusal.
    Fst(FstRefusal),
    /// Filesystem I/O failure during atomic persistence or load.
    Io(String),
}

impl fmt::Display for ReachabilityIndexRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BudgetExceeded {
                field,
                limit,
                observed,
            } => write!(
                f,
                "reachability bitmap budget exceeded ({field}): {observed} > {limit}"
            ),
            Self::HashFormatMismatch { expected, observed } => {
                write!(
                    f,
                    "reachability bitmap hash format mismatch: expected {expected:?}, got {observed:?}"
                )
            }
            Self::InvalidHeader => f.write_str("reachability bitmap invalid header or version"),
            Self::TruncatedInput => f.write_str("reachability bitmap truncated binary input"),
            Self::ChecksumMismatch => f.write_str("reachability bitmap sha256 checksum mismatch"),
            Self::Roaring(err) => write!(f, "reachability roaring error: {err}"),
            Self::Fst(err) => write!(f, "reachability fst error: {err}"),
            Self::Io(msg) => write!(f, "reachability io error: {msg}"),
        }
    }
}

impl std::error::Error for ReachabilityIndexRefusal {}

impl From<RoaringRefusal> for ReachabilityIndexRefusal {
    fn from(value: RoaringRefusal) -> Self {
        Self::Roaring(value)
    }
}

impl From<FstRefusal> for ReachabilityIndexRefusal {
    fn from(value: FstRefusal) -> Self {
        Self::Fst(value)
    }
}

/// One node in a Git object graph supplied to the reachability builder or BFS oracle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReachabilityGraphNode {
    /// Native Git OID (SHA-1 or SHA-256).
    pub oid: ObjectId,
    /// Object kind (`Commit`, `Tree`, `Blob`, `Tag`).
    pub kind: ObjectType,
    /// Logical uncompressed payload size in bytes (used for `--filter=blob:limit=N`).
    pub size_bytes: u64,
    /// Direct child object references in canonical order:
    /// - for `Commit`: parent commits + root tree OID
    /// - for `Tree`: child tree/blob OIDs
    /// - for `Tag`: target OID
    /// - for `Blob`: empty
    pub children: Vec<ObjectId>,
    /// Commit parent OIDs only (empty for non-commit objects); enables shallow depth cutoffs.
    pub commit_parents: Vec<ObjectId>,
}

/// Abstract read-only object DAG queried by both the bitmap builder and BFS oracle.
pub trait ReachabilityObjectGraph {
    /// Object format (`Sha1` or `Sha256`) of this repository graph.
    fn format(&self) -> ObjectFormat;
    /// Looks up one object node by OID.
    fn node(&self, oid: &ObjectId) -> Option<&ReachabilityGraphNode>;
}

/// Simple deterministic in-memory [`ReachabilityObjectGraph`] backed by a `BTreeMap`.
#[derive(Clone, Debug)]
pub struct MemoryObjectGraph {
    format: ObjectFormat,
    nodes: BTreeMap<ObjectId, ReachabilityGraphNode>,
}

impl MemoryObjectGraph {
    /// Creates an empty object graph for `format`.
    #[must_use]
    pub const fn new(format: ObjectFormat) -> Self {
        Self {
            format,
            nodes: BTreeMap::new(),
        }
    }

    /// Inserts a node into the graph.
    pub fn insert(&mut self, node: ReachabilityGraphNode) {
        self.nodes.insert(node.oid, node);
    }

    /// Number of stored objects.
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Whether the graph is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl ReachabilityObjectGraph for MemoryObjectGraph {
    fn format(&self) -> ObjectFormat {
        self.format
    }

    fn node(&self, oid: &ObjectId) -> Option<&ReachabilityGraphNode> {
        self.nodes.get(oid)
    }
}

/// Partial-clone / shallow filter applied to an `upload-pack` closure query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosureFilter {
    /// Full object closure (`--filter` and `--depth` inactive).
    None,
    /// Omit all blobs (`--filter=blob:none`).
    BlobNone,
    /// Omit blobs strictly larger than `max_bytes` (`--filter=blob:limit=N`).
    BlobLimit(u64),
    /// Shallow commit-depth cutoff (`--depth N`, 1-based depth from wants).
    ShallowDepth(u32),
}

impl ClosureFilter {
    /// Whether this filter forces deterministic BFS bypass (shallow cutoffs).
    #[must_use]
    pub const fn requires_bfs_bypass(self) -> bool {
        matches!(self, Self::ShallowDepth(_))
    }

    /// Whether an object with `(kind, size_bytes)` is admitted under this filter.
    #[must_use]
    pub const fn admits_object(self, kind: ObjectType, size_bytes: u64) -> bool {
        match self {
            Self::None | Self::ShallowDepth(_) => true,
            Self::BlobNone => !matches!(kind, ObjectType::Blob),
            Self::BlobLimit(max_bytes) => {
                !matches!(kind, ObjectType::Blob) || size_bytes <= max_bytes
            }
        }
    }
}

/// Exact fail-closed reason why canonical BFS ran instead of Roaring bitmap acceleration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosureFallbackReason {
    /// Rollback switch `closure_bitmap_enabled = false`.
    DisabledByConfig,
    /// No derived bitmap index was supplied.
    MissingIndex,
    /// Bitmap index was built against a different authority generation or head digest.
    StaleAuthorityGeneration,
    /// Bitmap index hash algorithm disagreed with query repository format (`SHA-1` vs `SHA-256`).
    HashDomainMismatch,
    /// On-disk bitmap failed magic, checksum, or bounded decode verification.
    ChecksumOrDecodeCorrupt,
    /// Bitmap exceeded configured memory budget.
    MemoryBudgetExceeded,
    /// Query intersected a hidden-ref boundary excluded from shared bitmaps.
    HiddenRefBoundaryGuard,
    /// Active shallow depth (`--depth N`) bypassed bitmaps to preserve shallow boundaries.
    ShallowOrFilterBypass,
}

impl ClosureFallbackReason {
    /// Stable lowercase telemetry slug.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisabledByConfig => "disabled_by_config",
            Self::MissingIndex => "missing_index",
            Self::StaleAuthorityGeneration => "stale_authority_generation",
            Self::HashDomainMismatch => "hash_domain_mismatch",
            Self::ChecksumOrDecodeCorrupt => "checksum_or_decode_corrupt",
            Self::MemoryBudgetExceeded => "memory_budget_exceeded",
            Self::HiddenRefBoundaryGuard => "hidden_ref_boundary_guard",
            Self::ShallowOrFilterBypass => "shallow_or_filter_bypass",
        }
    }
}

/// Selected execution mode recorded in [`ClosureTelemetry`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClosureMode {
    /// Accelerated via generation-pinned Roaring Bitmaps (`O(N/64)` `OR`/`ANDNOT`).
    RoaringAccelerated,
    /// Deterministic canonical BFS fallback with explicit trigger reason.
    BfsFallback(ClosureFallbackReason),
}

impl ClosureMode {
    /// Stable telemetry mode string (`"roaring_accelerated"` or `"bfs_fallback"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoaringAccelerated => "roaring_accelerated",
            Self::BfsFallback(_) => "bfs_fallback",
        }
    }

    /// Fallback reason code, when in fallback mode.
    #[must_use]
    pub const fn fallback_reason(self) -> Option<ClosureFallbackReason> {
        match self {
            Self::RoaringAccelerated => None,
            Self::BfsFallback(r) => Some(r),
        }
    }
}

/// Structured telemetry emitted for every `upload-pack` closure computation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosureTelemetry {
    /// Accelerated vs fallback execution mode.
    pub closure_mode: ClosureMode,
    /// Authority generation pinned by the bitmap (or `0` when absent).
    pub bitmap_generation: u64,
    /// Number of unbitmapped frontier commits walked during this query.
    pub frontier_commits_walked: usize,
    /// Encoded Roaring bitmap footprint in bytes.
    pub roaring_bytes: usize,
    /// Exact count of OIDs emitted in the `want \ have` closure.
    pub closure_oids: usize,
    /// Whether shallow/filter bypass forced BFS.
    pub filter_bypass: bool,
    /// Measured wall-clock latency in microseconds.
    pub elapsed_us: u64,
}

impl ClosureTelemetry {
    /// Renders one structured NDJSON telemetry line compatible with `frankengit.e2e.v1` logs.
    #[must_use]
    pub fn to_ndjson_line(&self) -> String {
        let reason_json = self
            .closure_mode
            .fallback_reason()
            .map_or_else(|| "null".to_owned(), |r| format!("\"{}\"", r.as_str()));
        format!(
            "{{\"type\":\"upload_pack_closure\",\"schema_version\":1,\"closure_mode\":\"{}\",\"fallback_reason\":{},\"bitmap_generation\":{},\"frontier_commits_walked\":{},\"roaring_bytes\":{},\"closure_oids\":{},\"filter_bypass\":{},\"elapsed_us\":{}}}",
            self.closure_mode.as_str(),
            reason_json,
            self.bitmap_generation,
            self.frontier_commits_walked,
            self.roaring_bytes,
            self.closure_oids,
            self.filter_bypass,
            self.elapsed_us
        )
    }
}

/// Query parameters for computing an `upload-pack` `want \ have` closure.
#[derive(Clone, Debug)]
pub struct ClosureQuery<'a> {
    /// Requested tip OIDs (`wants`).
    pub wants: &'a [ObjectId],
    /// Client-known OIDs (`haves`).
    pub haves: &'a [ObjectId],
    /// Hidden-ref tip OIDs that MUST NOT be disclosed unless independently reachable
    /// from an authorized visible want.
    pub hidden_tips: &'a [ObjectId],
    /// Current authenticated repository authority generation.
    pub current_authority_generation: u64,
    /// Current authenticated `RepositoryAuthorityHead` 32-byte digest commitment.
    pub current_authority_head_digest: [u8; 32],
    /// Active partial-clone / shallow filter.
    pub filter: ClosureFilter,
    /// Rollback toggle (`false` forces canonical BFS immediately).
    pub closure_bitmap_enabled: bool,
    /// Hard memory ceiling enforced before trusting a bitmap index.
    pub max_bitmap_memory_bytes: usize,
}

/// Exact output of [`compute_upload_pack_closure`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClosureResult {
    /// Exact sorted OID set in `want \ have` satisfying `filter` and hidden-ref rules.
    pub oids: BTreeSet<ObjectId>,
    /// Structured execution telemetry.
    pub telemetry: ClosureTelemetry,
}

impl ClosureResult {
    /// Deterministic SHA-256 golden digest over the sorted OID closure set
    /// (used for isomorphism verification against [`bfs_reference_closure`]).
    #[must_use]
    pub fn sorted_oid_sha256_hex(&self) -> String {
        sorted_oids_sha256_hex(&self.oids)
    }
}

/// Generation-pinned dual-hash (`SHA-1` & `SHA-256`) Roaring-Bitmap Reachability Index
/// paired with an [`FstRefPathTable`] for deterministic ref/path clustering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReachabilityBitmapIndexV2 {
    format: ObjectFormat,
    bitmap_generation: u64,
    authority_head_digest: [u8; 32],
    oid_table: Vec<ObjectId>,
    oid_to_dense: BTreeMap<ObjectId, u32>,
    object_kinds: Vec<ObjectType>,
    blob_sizes: Vec<u64>,
    commit_bitmaps: BTreeMap<u32, RoaringBitmap>,
    hidden_excluded_commits: BTreeSet<ObjectId>,
    path_fst: FstRefPathTable,
    roaring_bytes_total: usize,
}

impl ReachabilityBitmapIndexV2 {
    /// Builds a generation-pinned [`ReachabilityBitmapIndexV2`] from visible ref tips
    /// (`visible_tips`), explicitly excluding `hidden_tips` from all shared bitmaps!
    ///
    /// Also compresses sorted `(ref_or_path, dense_id)` entries into the embedded
    /// [`FstRefPathTable`] for deterministic name-hash clustering.
    ///
    /// # Errors
    ///
    /// Refuses if any object has a mismatched hash algorithm or if memory, commit-count,
    /// or build-time ceilings are exceeded.
    pub fn build<G: ReachabilityObjectGraph>(
        graph: &G,
        bitmap_generation: u64,
        authority_head_digest: [u8; 32],
        visible_tips: &[ObjectId],
        hidden_tips: &[ObjectId],
        ref_and_path_keys: &[(Vec<u8>, ObjectId)],
        limits: ReachabilityBitmapLimits,
    ) -> Result<Self, ReachabilityIndexRefusal> {
        let build_start = Instant::now();
        let format = graph.format();
        let hidden_set: BTreeSet<ObjectId> = hidden_tips.iter().copied().collect();

        // 1. Collect all objects reachable from `visible_tips` (NEVER walking `hidden_tips`!).
        let mut reachable_oids: BTreeSet<ObjectId> = BTreeSet::new();
        let mut queue: VecDeque<ObjectId> = VecDeque::new();
        for &tip in visible_tips {
            if hidden_set.contains(&tip) {
                continue;
            }
            if tip.algorithm() != format {
                return Err(ReachabilityIndexRefusal::HashFormatMismatch {
                    expected: format,
                    observed: tip.algorithm(),
                });
            }
            if reachable_oids.insert(tip) {
                queue.push_back(tip);
            }
        }

        let mut commits_in_order: Vec<ObjectId> = Vec::new();
        while let Some(oid) = queue.pop_front() {
            let Some(node) = graph.node(&oid) else {
                continue;
            };
            if node.oid.algorithm() != format {
                return Err(ReachabilityIndexRefusal::HashFormatMismatch {
                    expected: format,
                    observed: node.oid.algorithm(),
                });
            }
            if matches!(node.kind, ObjectType::Commit) {
                commits_in_order.push(oid);
            }
            for &child in &node.children {
                if reachable_oids.insert(child) {
                    queue.push_back(child);
                }
            }
        }

        // 2. Assign canonical dense topological `u32` IDs (oldest commits first via post-order
        //    so ancestor closures form compact contiguous RLE runs in Roaring containers!).
        let mut oid_table: Vec<ObjectId> = Vec::with_capacity(reachable_oids.len());
        let mut oid_to_dense: BTreeMap<ObjectId, u32> = BTreeMap::new();
        let mut object_kinds: Vec<ObjectType> = Vec::with_capacity(reachable_oids.len());
        let mut blob_sizes: Vec<u64> = Vec::with_capacity(reachable_oids.len());

        // Topological post-order over reachable objects (children before parents).
        let mut visited_topo: BTreeSet<ObjectId> = BTreeSet::new();
        let mut topo_roots: Vec<ObjectId> = visible_tips
            .iter()
            .copied()
            .filter(|o| !hidden_set.contains(o))
            .collect();
        topo_roots.sort();
        topo_roots.dedup();

        let mut stack: Vec<(ObjectId, bool)> = Vec::new();
        for root in topo_roots {
            if !visited_topo.contains(&root) {
                stack.push((root, false));
            }
            while let Some((cur, expanded)) = stack.pop() {
                if expanded {
                    if !oid_to_dense.contains_key(&cur) {
                        let dense_id = oid_table.len() as u32;
                        let (kind, size_bytes) = graph
                            .node(&cur)
                            .map_or((ObjectType::Blob, 0), |n| (n.kind, n.size_bytes));
                        oid_table.push(cur);
                        oid_to_dense.insert(cur, dense_id);
                        object_kinds.push(kind);
                        blob_sizes.push(size_bytes);
                    }
                    continue;
                }
                if !visited_topo.insert(cur) {
                    continue;
                }
                stack.push((cur, true));
                if let Some(node) = graph.node(&cur) {
                    for &child in node.children.iter().rev() {
                        if !visited_topo.contains(&child) {
                            stack.push((child, false));
                        }
                    }
                }
            }
        }

        // 3. Select landmark commits (always including visible commit tips, then every
        //    `landmark_stride`-th commit in reverse-topological order, capped by
        //    `max_commit_select_count`).
        let stride = limits.landmark_stride.max(1);
        let visible_tip_set: BTreeSet<ObjectId> = visible_tips.iter().copied().collect();
        let mut selected_commits: BTreeSet<u32> = BTreeSet::new();
        for (idx, oid) in commits_in_order.iter().enumerate() {
            let Some(&dense) = oid_to_dense.get(oid) else {
                continue;
            };
            if visible_tip_set.contains(oid) || idx % stride == 0 {
                if selected_commits.len() >= limits.max_commit_select_count {
                    return Err(ReachabilityIndexRefusal::BudgetExceeded {
                        field: "max_commit_select_count",
                        limit: limits.max_commit_select_count,
                        observed: selected_commits.len() + 1,
                    });
                }
                selected_commits.insert(dense);
            }
        }

        // 4. Bottom-up DP over topological dense IDs (`0..oid_table.len()`):
        //    Because children strictly precede parents in `oid_table`, each commit's
        //    exact reachable RoaringBitmap is built by unioning its own dense ID plus
        //    already-computed parent bitmaps (or walking non-selected subgraphs once)!
        let mut commit_bitmaps: BTreeMap<u32, RoaringBitmap> = BTreeMap::new();
        let mut roaring_bytes_total: usize = 0;

        for &commit_dense in &selected_commits {
            if build_start.elapsed().as_millis() as u64 > limits.max_build_time_ms {
                return Err(ReachabilityIndexRefusal::BudgetExceeded {
                    field: "max_build_time_ms",
                    limit: limits.max_build_time_ms as usize,
                    observed: build_start.elapsed().as_millis() as usize,
                });
            }
            let commit_oid = oid_table[commit_dense as usize];
            let mut bm = RoaringBitmap::new();
            let mut walk_q: VecDeque<ObjectId> = VecDeque::new();
            let mut seen_walk: BTreeSet<ObjectId> = BTreeSet::new();
            walk_q.push_back(commit_oid);
            seen_walk.insert(commit_oid);

            while let Some(cur_oid) = walk_q.pop_front() {
                let Some(&cur_dense) = oid_to_dense.get(&cur_oid) else {
                    continue;
                };
                // Reuse already-built ancestor commit bitmap in O(N/64)!
                if cur_dense != commit_dense {
                    if let Some(ancestor_bm) = commit_bitmaps.get(&cur_dense) {
                        bm.union_assign(ancestor_bm);
                        continue;
                    }
                }
                bm.insert(cur_dense);
                if let Some(node) = graph.node(&cur_oid) {
                    for &child in &node.children {
                        if seen_walk.insert(child) {
                            walk_q.push_back(child);
                        }
                    }
                }
            }
            bm.optimize_runs();
            let bm_bytes = bm.encoded_bytes_len();
            roaring_bytes_total = roaring_bytes_total.saturating_add(bm_bytes);
            if roaring_bytes_total > limits.max_memory_bytes {
                return Err(ReachabilityIndexRefusal::BudgetExceeded {
                    field: "max_memory_bytes",
                    limit: limits.max_memory_bytes,
                    observed: roaring_bytes_total,
                });
            }
            commit_bitmaps.insert(commit_dense, bm);
        }

        // 5. Build compressed FST ref/path prefix table over sorted unique keys.
        let mut sorted_fst: BTreeMap<Vec<u8>, u32> = BTreeMap::new();
        for (key, oid) in ref_and_path_keys {
            if let Some(&dense) = oid_to_dense.get(oid) {
                sorted_fst.insert(key.clone(), dense);
            }
        }
        let mut fst_builder = FstTableBuilder::new(limits.max_memory_bytes.min(MAX_FST_BYTES));
        for (k, dense) in sorted_fst {
            fst_builder.insert(&k, dense)?;
        }
        let path_fst = fst_builder.finish()?;

        let index = Self {
            format,
            bitmap_generation,
            authority_head_digest,
            oid_table,
            oid_to_dense,
            object_kinds,
            blob_sizes,
            commit_bitmaps,
            hidden_excluded_commits: hidden_set,
            path_fst,
            roaring_bytes_total,
        };

        let wire_estimate = index.encoded_bytes_len_estimate();
        if wire_estimate > limits.max_memory_bytes {
            return Err(ReachabilityIndexRefusal::BudgetExceeded {
                field: "max_memory_bytes",
                limit: limits.max_memory_bytes,
                observed: wire_estimate,
            });
        }
        Ok(index)
    }

    /// Object format (`Sha1` or `Sha256`) pinned by this index.
    #[must_use]
    pub const fn format(&self) -> ObjectFormat {
        self.format
    }

    /// Authority generation pinned by this index.
    #[must_use]
    pub const fn bitmap_generation(&self) -> u64 {
        self.bitmap_generation
    }

    /// Authenticated `RepositoryAuthorityHead` 32-byte digest pinned by this index.
    #[must_use]
    pub const fn authority_head_digest(&self) -> &[u8; 32] {
        &self.authority_head_digest
    }

    /// Total objects indexed in topological dense ID order.
    #[must_use]
    pub fn object_count(&self) -> usize {
        self.oid_table.len()
    }

    /// Number of commits carrying precomputed Roaring reachability bitmaps.
    #[must_use]
    pub fn bitmapped_commit_count(&self) -> usize {
        self.commit_bitmaps.len()
    }

    /// Total encoded Roaring bitmap bytes across all selected commits.
    #[must_use]
    pub const fn roaring_bytes(&self) -> usize {
        self.roaring_bytes_total
    }

    /// Reference to the embedded compressed FST ref/path table.
    #[must_use]
    pub const fn path_fst(&self) -> &FstRefPathTable {
        &self.path_fst
    }

    /// Resolves a dense ID back to its native Git OID.
    #[must_use]
    pub fn oid_for_dense(&self, dense: u32) -> Option<ObjectId> {
        self.oid_table.get(dense as usize).copied()
    }

    /// Looks up a dense ID by native Git OID.
    #[must_use]
    pub fn dense_for_oid(&self, oid: &ObjectId) -> Option<u32> {
        self.oid_to_dense.get(oid).copied()
    }

    /// Estimated total serialized size in bytes.
    #[must_use]
    pub fn encoded_bytes_len_estimate(&self) -> usize {
        let oid_len = self.format.digest_len();
        INDEX_MAGIC.len()
            + 2
            + 1
            + 8
            + 32
            + 4
            + self.oid_table.len() * (oid_len + 1 + 8)
            + 4
            + self.commit_bitmaps.len() * 4
            + self.roaring_bytes_total
            + 4
            + self.hidden_excluded_commits.len() * oid_len
            + 4
            + self.path_fst.encoded_bytes_len()
            + SHA256_BYTES
    }

    /// Encodes into the versioned `FGRBM2\0\0` binary format with trailing SHA-256 checksum.
    ///
    /// # Errors
    ///
    /// Refuses if encoded size exceeds `max_bytes`.
    pub fn encode_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, ReachabilityIndexRefusal> {
        let est = self.encoded_bytes_len_estimate();
        if est > max_bytes {
            return Err(ReachabilityIndexRefusal::BudgetExceeded {
                field: "encode_bytes",
                limit: max_bytes,
                observed: est,
            });
        }
        let mut out = Vec::with_capacity(est);
        out.extend_from_slice(INDEX_MAGIC);
        out.extend_from_slice(&INDEX_FORMAT_VERSION.to_le_bytes());
        out.push(match self.format {
            ObjectFormat::Sha1 => 1,
            ObjectFormat::Sha256 => 2,
        });
        out.extend_from_slice(&self.bitmap_generation.to_le_bytes());
        out.extend_from_slice(&self.authority_head_digest);

        // Object table
        out.extend_from_slice(&(self.oid_table.len() as u32).to_le_bytes());
        for idx in 0..self.oid_table.len() {
            out.extend_from_slice(self.oid_table[idx].as_bytes());
            out.push(encode_object_type(self.object_kinds[idx]));
            out.extend_from_slice(&self.blob_sizes[idx].to_le_bytes());
        }

        // Commit bitmaps
        out.extend_from_slice(&(self.commit_bitmaps.len() as u32).to_le_bytes());
        for (&dense, bm) in &self.commit_bitmaps {
            out.extend_from_slice(&dense.to_le_bytes());
            bm.encode_bounded(&mut out, max_bytes)?;
            if out.len() + SHA256_BYTES > max_bytes {
                return Err(ReachabilityIndexRefusal::BudgetExceeded {
                    field: "encode_bytes",
                    limit: max_bytes,
                    observed: out.len() + SHA256_BYTES,
                });
            }
        }

        // Hidden-ref exclusions recorded explicitly so loaded indexes enforce the same boundary
        out.extend_from_slice(&(self.hidden_excluded_commits.len() as u32).to_le_bytes());
        for oid in &self.hidden_excluded_commits {
            out.extend_from_slice(oid.as_bytes());
        }

        // Embedded FST table
        let fst_bytes = self.path_fst.encode_bounded(max_bytes)?;
        out.extend_from_slice(&(fst_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&fst_bytes);

        if out.len() + SHA256_BYTES > max_bytes {
            return Err(ReachabilityIndexRefusal::BudgetExceeded {
                field: "encode_bytes",
                limit: max_bytes,
                observed: out.len() + SHA256_BYTES,
            });
        }
        let footer = sha256_digest(&out);
        out.extend_from_slice(&footer);
        Ok(out)
    }

    /// Decodes and verifies checksum, header, hash format, Roaring containers, and FST.
    ///
    /// # Errors
    ///
    /// Fails closed on any corruption, truncation, checksum mismatch, or budget breach.
    pub fn decode_bounded(
        bytes: &[u8],
        max_bytes: usize,
    ) -> Result<Self, ReachabilityIndexRefusal> {
        if bytes.len() > max_bytes {
            return Err(ReachabilityIndexRefusal::BudgetExceeded {
                field: "decode_bytes",
                limit: max_bytes,
                observed: bytes.len(),
            });
        }
        let min_len = INDEX_MAGIC.len() + 2 + 1 + 8 + 32 + 4 + SHA256_BYTES;
        if bytes.len() < min_len {
            return Err(ReachabilityIndexRefusal::TruncatedInput);
        }
        let payload_len = bytes.len() - SHA256_BYTES;
        let expected_footer = sha256_digest(&bytes[..payload_len]);
        if expected_footer.as_slice() != &bytes[payload_len..] {
            return Err(ReachabilityIndexRefusal::ChecksumMismatch);
        }
        let body = &bytes[..payload_len];
        if &body[..8] != INDEX_MAGIC {
            return Err(ReachabilityIndexRefusal::InvalidHeader);
        }
        let mut cur = 8;
        let version = read_u16(body, &mut cur)?;
        if version != INDEX_FORMAT_VERSION {
            return Err(ReachabilityIndexRefusal::InvalidHeader);
        }
        let format = match read_u8(body, &mut cur)? {
            1 => ObjectFormat::Sha1,
            2 => ObjectFormat::Sha256,
            _ => return Err(ReachabilityIndexRefusal::InvalidHeader),
        };
        let oid_len = format.digest_len();
        let bitmap_generation = read_u64(body, &mut cur)?;
        let mut authority_head_digest = [0u8; 32];
        if cur + 32 > body.len() {
            return Err(ReachabilityIndexRefusal::TruncatedInput);
        }
        authority_head_digest.copy_from_slice(&body[cur..cur + 32]);
        cur += 32;

        let obj_count = read_u32(body, &mut cur)? as usize;
        let obj_record_bytes = oid_len + 1 + 8;
        if obj_count.saturating_mul(obj_record_bytes) > body.len().saturating_sub(cur) {
            return Err(ReachabilityIndexRefusal::TruncatedInput);
        }
        let mut oid_table = Vec::with_capacity(obj_count);
        let mut oid_to_dense = BTreeMap::new();
        let mut object_kinds = Vec::with_capacity(obj_count);
        let mut blob_sizes = Vec::with_capacity(obj_count);
        for dense in 0..obj_count {
            let oid = object_id_from_bytes(format, &body[cur..cur + oid_len])
                .map_err(|_| ReachabilityIndexRefusal::InvalidHeader)?;
            cur += oid_len;
            let kind = decode_object_type(read_u8(body, &mut cur)?)?;
            let size = read_u64(body, &mut cur)?;
            oid_table.push(oid);
            oid_to_dense.insert(oid, dense as u32);
            object_kinds.push(kind);
            blob_sizes.push(size);
        }

        let bm_count = read_u32(body, &mut cur)? as usize;
        let mut commit_bitmaps = BTreeMap::new();
        let mut roaring_bytes_total = 0usize;
        for _ in 0..bm_count {
            let dense = read_u32(body, &mut cur)?;
            if (dense as usize) >= obj_count {
                return Err(ReachabilityIndexRefusal::InvalidHeader);
            }
            let bm = RoaringBitmap::decode_bounded(body, &mut cur, max_bytes)?;
            roaring_bytes_total = roaring_bytes_total.saturating_add(bm.encoded_bytes_len());
            commit_bitmaps.insert(dense, bm);
        }

        let hidden_count = read_u32(body, &mut cur)? as usize;
        if hidden_count.saturating_mul(oid_len) > body.len().saturating_sub(cur) {
            return Err(ReachabilityIndexRefusal::TruncatedInput);
        }
        let mut hidden_excluded_commits = BTreeSet::new();
        for _ in 0..hidden_count {
            let oid = object_id_from_bytes(format, &body[cur..cur + oid_len])
                .map_err(|_| ReachabilityIndexRefusal::InvalidHeader)?;
            cur += oid_len;
            hidden_excluded_commits.insert(oid);
        }

        let fst_len = read_u32(body, &mut cur)? as usize;
        if cur + fst_len > body.len() {
            return Err(ReachabilityIndexRefusal::TruncatedInput);
        }
        let path_fst = FstRefPathTable::decode_bounded(&body[cur..cur + fst_len], max_bytes)?;
        cur += fst_len;
        if cur != body.len() {
            return Err(ReachabilityIndexRefusal::TruncatedInput);
        }

        Ok(Self {
            format,
            bitmap_generation,
            authority_head_digest,
            oid_table,
            oid_to_dense,
            object_kinds,
            blob_sizes,
            commit_bitmaps,
            hidden_excluded_commits,
            path_fst,
            roaring_bytes_total,
        })
    }

    /// Atomically persists this bitmap index to `target_path` via sibling temp-file,
    /// `sync_all()`, and atomic `rename()` so mid-build cancellation NEVER exposes a
    /// half-written file.
    ///
    /// # Errors
    ///
    /// Refuses on budget overflow or filesystem I/O error (cleaning up the temp file).
    pub fn write_atomic(
        &self,
        target_path: &Path,
        max_bytes: usize,
    ) -> Result<usize, ReachabilityIndexRefusal> {
        let wire = self.encode_bounded(max_bytes)?;
        let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("reachability.rbm");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

        let write_result = (|| -> Result<(), std::io::Error> {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&wire)?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp_path, target_path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(ReachabilityIndexRefusal::Io(err.to_string()));
        }
        Ok(wire.len())
    }

    /// Loads and cryptographically verifies a persisted bitmap index from `path`.
    ///
    /// # Errors
    ///
    /// Fails closed on I/O error, truncation, budget overflow, or SHA-256 mismatch.
    pub fn read_and_verify(
        path: &Path,
        max_bytes: usize,
    ) -> Result<Self, ReachabilityIndexRefusal> {
        let meta = fs::metadata(path).map_err(|e| ReachabilityIndexRefusal::Io(e.to_string()))?;
        if meta.len() as usize > max_bytes {
            return Err(ReachabilityIndexRefusal::BudgetExceeded {
                field: "file_bytes",
                limit: max_bytes,
                observed: meta.len() as usize,
            });
        }
        let bytes = fs::read(path).map_err(|e| ReachabilityIndexRefusal::Io(e.to_string()))?;
        Self::decode_bounded(&bytes, max_bytes)
    }
}

/// Canonical BFS reference oracle computing exact `want \ have` object closure.
///
/// Serves BOTH as the mathematical isomorphism ground truth AND as the
/// deterministic fail-closed fallback whenever Roaring bitmaps are disabled,
/// absent, stale, corrupt, filtered by `--depth`, or guarded on hidden refs.
#[must_use]
pub fn bfs_reference_closure<G: ReachabilityObjectGraph>(
    graph: &G,
    wants: &[ObjectId],
    haves: &[ObjectId],
    filter: ClosureFilter,
) -> BTreeSet<ObjectId> {
    let mut have_set: BTreeSet<ObjectId> = BTreeSet::new();
    let mut have_q: VecDeque<ObjectId> = VecDeque::new();
    for &h in haves {
        if have_set.insert(h) {
            have_q.push_back(h);
        }
    }
    while let Some(oid) = have_q.pop_front() {
        if let Some(node) = graph.node(&oid) {
            for &child in &node.children {
                if have_set.insert(child) {
                    have_q.push_back(child);
                }
            }
        }
    }

    let mut result: BTreeSet<ObjectId> = BTreeSet::new();
    match filter {
        ClosureFilter::ShallowDepth(max_depth) => {
            if max_depth == 0 {
                return result;
            }
            // Walk commits bounded strictly by commit depth `1..=max_depth`,
            // then include non-commit tree/blob closures of admitted commits.
            let mut admitted_commits: BTreeSet<ObjectId> = BTreeSet::new();
            let mut c_queue: VecDeque<(ObjectId, u32)> = VecDeque::new();
            for &w in wants {
                if have_set.contains(&w) {
                    continue;
                }
                if let Some(node) = graph.node(&w) {
                    if matches!(node.kind, ObjectType::Commit) {
                        if admitted_commits.insert(w) {
                            c_queue.push_back((w, 1));
                        }
                    } else {
                        collect_non_commit_closure(graph, w, &have_set, filter, &mut result);
                    }
                }
            }
            while let Some((c_oid, depth)) = c_queue.pop_front() {
                result.insert(c_oid);
                if let Some(node) = graph.node(&c_oid) {
                    let parent_set: BTreeSet<ObjectId> =
                        node.commit_parents.iter().copied().collect();
                    for &child in &node.children {
                        if !parent_set.contains(&child) {
                            collect_non_commit_closure(
                                graph,
                                child,
                                &have_set,
                                filter,
                                &mut result,
                            );
                        }
                    }
                    if depth < max_depth {
                        for &parent in &node.commit_parents {
                            if !have_set.contains(&parent) && admitted_commits.insert(parent) {
                                c_queue.push_back((parent, depth + 1));
                            }
                        }
                    }
                }
            }
        }
        _ => {
            let mut visited: BTreeSet<ObjectId> = BTreeSet::new();
            let mut q: VecDeque<ObjectId> = VecDeque::new();
            for &w in wants {
                if !have_set.contains(&w) && visited.insert(w) {
                    q.push_back(w);
                }
            }
            while let Some(oid) = q.pop_front() {
                if let Some(node) = graph.node(&oid) {
                    if filter.admits_object(node.kind, node.size_bytes) {
                        result.insert(oid);
                    }
                    for &child in &node.children {
                        if !have_set.contains(&child) && visited.insert(child) {
                            q.push_back(child);
                        }
                    }
                }
            }
        }
    }
    result
}

fn collect_non_commit_closure<G: ReachabilityObjectGraph>(
    graph: &G,
    start: ObjectId,
    have_set: &BTreeSet<ObjectId>,
    filter: ClosureFilter,
    out: &mut BTreeSet<ObjectId>,
) {
    let mut visited: BTreeSet<ObjectId> = BTreeSet::new();
    let mut q: VecDeque<ObjectId> = VecDeque::new();
    if !have_set.contains(&start) && visited.insert(start) {
        q.push_back(start);
    }
    while let Some(oid) = q.pop_front() {
        if let Some(node) = graph.node(&oid) {
            if filter.admits_object(node.kind, node.size_bytes) {
                out.insert(oid);
            }
            for &child in &node.children {
                if !have_set.contains(&child) && visited.insert(child) {
                    q.push_back(child);
                }
            }
        }
    }
}

/// Computes `want \ have` upload-pack closure using `index` when valid and admitted,
/// or falls back deterministically to [`bfs_reference_closure`] with structured telemetry.
#[must_use]
pub fn compute_upload_pack_closure<G: ReachabilityObjectGraph>(
    graph: &G,
    index: Option<&ReachabilityBitmapIndexV2>,
    query: &ClosureQuery<'_>,
) -> ClosureResult {
    let t0 = Instant::now();

    let fallback =
        |reason: ClosureFallbackReason, bitmap_gen: u64, rbytes: usize, filter_bypass: bool| {
            let oids = bfs_reference_closure(graph, query.wants, query.haves, query.filter);
            let elapsed_us = t0.elapsed().as_micros() as u64;
            ClosureResult {
                telemetry: ClosureTelemetry {
                    closure_mode: ClosureMode::BfsFallback(reason),
                    bitmap_generation: bitmap_gen,
                    frontier_commits_walked: 0,
                    roaring_bytes: rbytes,
                    closure_oids: oids.len(),
                    filter_bypass,
                    elapsed_us,
                },
                oids,
            }
        };

    if !query.closure_bitmap_enabled {
        return fallback(
            ClosureFallbackReason::DisabledByConfig,
            index.map_or(0, ReachabilityBitmapIndexV2::bitmap_generation),
            index.map_or(0, ReachabilityBitmapIndexV2::roaring_bytes),
            false,
        );
    }
    let Some(idx) = index else {
        return fallback(ClosureFallbackReason::MissingIndex, 0, 0, false);
    };
    if idx.format != graph.format() {
        return fallback(
            ClosureFallbackReason::HashDomainMismatch,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            false,
        );
    }
    if idx.bitmap_generation != query.current_authority_generation
        || idx.authority_head_digest != query.current_authority_head_digest
    {
        return fallback(
            ClosureFallbackReason::StaleAuthorityGeneration,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            false,
        );
    }
    if idx.encoded_bytes_len_estimate() > query.max_bitmap_memory_bytes {
        return fallback(
            ClosureFallbackReason::MemoryBudgetExceeded,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            false,
        );
    }
    if query.filter.requires_bfs_bypass() {
        return fallback(
            ClosureFallbackReason::ShallowOrFilterBypass,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            true,
        );
    }

    // Hidden-ref guard: if any query hidden_tip is absent from the index's excluded set
    // or if any want/have touches a hidden commit, fall back cleanly to scoped BFS!
    let query_hidden: BTreeSet<ObjectId> = query.hidden_tips.iter().copied().collect();
    for h in &query_hidden {
        if !idx.hidden_excluded_commits.contains(h) && idx.oid_to_dense.contains_key(h) {
            return fallback(
                ClosureFallbackReason::HiddenRefBoundaryGuard,
                idx.bitmap_generation,
                idx.roaring_bytes_total,
                false,
            );
        }
    }
    if query
        .wants
        .iter()
        .chain(query.haves.iter())
        .any(|o| query_hidden.contains(o) || idx.hidden_excluded_commits.contains(o))
    {
        return fallback(
            ClosureFallbackReason::HiddenRefBoundaryGuard,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            false,
        );
    }

    // Fast path: walk ONLY unbitmapped frontier commits; OR precomputed Roaring bitmaps
    // for every bitmapped commit hit, then compute exact `want_bits \ have_bits` (ANDNOT)!
    let mut frontier_commits_walked = 0usize;
    let Some((want_bits, want_extra)) =
        collect_roaring_with_frontier(graph, idx, query.wants, &mut frontier_commits_walked)
    else {
        return fallback(
            ClosureFallbackReason::HiddenRefBoundaryGuard,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            false,
        );
    };
    let Some((have_bits, have_extra)) =
        collect_roaring_with_frontier(graph, idx, query.haves, &mut frontier_commits_walked)
    else {
        return fallback(
            ClosureFallbackReason::HiddenRefBoundaryGuard,
            idx.bitmap_generation,
            idx.roaring_bytes_total,
            false,
        );
    };

    let diff_bits = want_bits.difference(&have_bits);
    let mut oids: BTreeSet<ObjectId> = BTreeSet::new();
    for dense in diff_bits.to_vec() {
        let d = dense as usize;
        if query
            .filter
            .admits_object(idx.object_kinds[d], idx.blob_sizes[d])
        {
            oids.insert(idx.oid_table[d]);
        }
    }
    for extra_oid in want_extra {
        if have_extra.contains(&extra_oid) {
            continue;
        }
        if let Some(node) = graph.node(&extra_oid) {
            if query.filter.admits_object(node.kind, node.size_bytes) {
                oids.insert(extra_oid);
            }
        }
    }

    let elapsed_us = t0.elapsed().as_micros() as u64;
    ClosureResult {
        telemetry: ClosureTelemetry {
            closure_mode: ClosureMode::RoaringAccelerated,
            bitmap_generation: idx.bitmap_generation,
            frontier_commits_walked,
            roaring_bytes: idx.roaring_bytes_total,
            closure_oids: oids.len(),
            filter_bypass: false,
            elapsed_us,
        },
        oids,
    }
}

/// Helper that loads persisted bitmap bytes from `path` (falling back to BFS with
/// `ChecksumOrDecodeCorrupt` or `MissingIndex` if corrupt/missing!) and runs
/// [`compute_upload_pack_closure`].
#[must_use]
pub fn compute_upload_pack_closure_from_file<G: ReachabilityObjectGraph>(
    graph: &G,
    bitmap_path: &Path,
    query: &ClosureQuery<'_>,
) -> ClosureResult {
    if !query.closure_bitmap_enabled {
        return compute_upload_pack_closure(graph, None, query);
    }
    if !bitmap_path.exists() {
        return compute_upload_pack_closure(graph, None, query);
    }
    match ReachabilityBitmapIndexV2::read_and_verify(bitmap_path, query.max_bitmap_memory_bytes) {
        Ok(idx) => compute_upload_pack_closure(graph, Some(&idx), query),
        Err(ReachabilityIndexRefusal::BudgetExceeded { .. }) => {
            let t0 = Instant::now();
            let oids = bfs_reference_closure(graph, query.wants, query.haves, query.filter);
            ClosureResult {
                telemetry: ClosureTelemetry {
                    closure_mode: ClosureMode::BfsFallback(
                        ClosureFallbackReason::MemoryBudgetExceeded,
                    ),
                    bitmap_generation: 0,
                    frontier_commits_walked: 0,
                    roaring_bytes: 0,
                    closure_oids: oids.len(),
                    filter_bypass: false,
                    elapsed_us: t0.elapsed().as_micros() as u64,
                },
                oids,
            }
        }
        Err(_) => {
            let t0 = Instant::now();
            let oids = bfs_reference_closure(graph, query.wants, query.haves, query.filter);
            ClosureResult {
                telemetry: ClosureTelemetry {
                    closure_mode: ClosureMode::BfsFallback(
                        ClosureFallbackReason::ChecksumOrDecodeCorrupt,
                    ),
                    bitmap_generation: 0,
                    frontier_commits_walked: 0,
                    roaring_bytes: 0,
                    closure_oids: oids.len(),
                    filter_bypass: false,
                    elapsed_us: t0.elapsed().as_micros() as u64,
                },
                oids,
            }
        }
    }
}

fn collect_roaring_with_frontier<G: ReachabilityObjectGraph>(
    graph: &G,
    idx: &ReachabilityBitmapIndexV2,
    seeds: &[ObjectId],
    frontier_commits_walked: &mut usize,
) -> Option<(RoaringBitmap, BTreeSet<ObjectId>)> {
    let mut bits = RoaringBitmap::new();
    let mut extra = BTreeSet::new();
    let mut seen: BTreeSet<ObjectId> = BTreeSet::new();
    let mut q: VecDeque<ObjectId> = VecDeque::new();

    for &seed in seeds {
        if seed.algorithm() != idx.format {
            return None;
        }
        if seen.insert(seed) {
            q.push_back(seed);
        }
    }

    while let Some(oid) = q.pop_front() {
        if let Some(dense) = idx.dense_for_oid(&oid) {
            if let Some(precomputed) = idx.commit_bitmaps.get(&dense) {
                bits.union_assign(precomputed);
                continue;
            }
            if !bits.insert(dense) {
                continue;
            }
        } else if !extra.insert(oid) {
            continue;
        }
        if let Some(node) = graph.node(&oid) {
            if matches!(node.kind, ObjectType::Commit) {
                *frontier_commits_walked += 1;
            }
            for &child in &node.children {
                if seen.insert(child) {
                    q.push_back(child);
                }
            }
        }
    }
    Some((bits, extra))
}

/// Computes a deterministic SHA-256 checksum over a sorted OID set.
#[must_use]
pub fn sorted_oids_sha256_hex(oids: &BTreeSet<ObjectId>) -> String {
    let mut buf = Vec::with_capacity(oids.len() * 32 + 16);
    buf.extend_from_slice(b"frankengit/closure-oids/v1\0");
    buf.extend_from_slice(&(oids.len() as u64).to_le_bytes());
    for oid in oids {
        buf.extend_from_slice(oid.as_bytes());
    }
    let digest = sha256_digest(&buf);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

const fn encode_object_type(kind: ObjectType) -> u8 {
    match kind {
        ObjectType::Commit => 1,
        ObjectType::Tree => 2,
        ObjectType::Blob => 3,
        ObjectType::Tag => 4,
    }
}

fn decode_object_type(tag: u8) -> Result<ObjectType, ReachabilityIndexRefusal> {
    match tag {
        1 => Ok(ObjectType::Commit),
        2 => Ok(ObjectType::Tree),
        3 => Ok(ObjectType::Blob),
        4 => Ok(ObjectType::Tag),
        _ => Err(ReachabilityIndexRefusal::InvalidHeader),
    }
}

fn read_u8(bytes: &[u8], cur: &mut usize) -> Result<u8, ReachabilityIndexRefusal> {
    if *cur + 1 > bytes.len() {
        return Err(ReachabilityIndexRefusal::TruncatedInput);
    }
    let v = bytes[*cur];
    *cur += 1;
    Ok(v)
}

fn read_u16(bytes: &[u8], cur: &mut usize) -> Result<u16, ReachabilityIndexRefusal> {
    if *cur + 2 > bytes.len() {
        return Err(ReachabilityIndexRefusal::TruncatedInput);
    }
    let v = u16::from_le_bytes([bytes[*cur], bytes[*cur + 1]]);
    *cur += 2;
    Ok(v)
}

fn read_u32(bytes: &[u8], cur: &mut usize) -> Result<u32, ReachabilityIndexRefusal> {
    if *cur + 4 > bytes.len() {
        return Err(ReachabilityIndexRefusal::TruncatedInput);
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&bytes[*cur..*cur + 4]);
    *cur += 4;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(bytes: &[u8], cur: &mut usize) -> Result<u64, ReachabilityIndexRefusal> {
    if *cur + 8 > bytes.len() {
        return Err(ReachabilityIndexRefusal::TruncatedInput);
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&bytes[*cur..*cur + 8]);
    *cur += 8;
    Ok(u64::from_le_bytes(arr))
}
