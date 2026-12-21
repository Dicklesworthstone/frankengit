//! Canonical Merkle-Interval Anti-Entropy Engine (`frankengit-k1hfq`, Alien CS
//! Graveyard §13.14).
//!
//! Reconciles divergent sorted keyspaces (Git refs, placement manifests, object
//! digests across BOTH SHA-1 and SHA-256 domains) between cells in
//! `O(d log(N/d))` messages and bytes instead of `O(N)` full-manifest exchange.
//!
//! # Canonical construction & shift-independence
//!
//! * Entries are ordered strictly in **raw-byte lexicographic order** so
//!   arbitrary non-UTF-8 Git ref names sort identically on every platform.
//! * Leaf digests use the repository's single Merkle convention
//!   (`fgit_crypto::merkle::merkle_leaf` -> `IdentityDomain::MerkleLeaf`) with
//!   explicit domain tags (`hash_algorithm`, `keyspace_kind`), big-endian
//!   length-delimited keys, and value digests (preventing preimage ambiguity).
//! * Range fingerprints use a deterministic hash-prioritized Merkle Cartesian
//!   tree (`IdentityDomain::MerkleNode` via `internal_digest_over_parts`).
//!   Because each node's priority is a deterministic function of its leaf
//!   digest, **every contiguous key range `[lo, hi)` has a unique,
//!   history-independent, shift-independent digest** that can be computed in
//!   `O(log N)` even after arbitrary insertions or deletions outside `[lo, hi)`.
//! * Anti-rollback constitutional guardrail (`AGENTS.md §5.5`): reconciliation
//!   NEVER overwrites a higher acknowledged [`HeadGeneration`] with an older
//!   remote interval and NEVER silently resolves same-generation divergence;
//!   both fail closed with [`AntiEntropyRefusal::HigherRootRollbackRefused`].

use core::cmp::Ordering;
use core::fmt;
use std::collections::BTreeMap;

use fgit_crypto::{IdentityDomain, empty_merkle_root, internal_digest_over_parts, merkle_leaf};
use fgit_types::hash::DigestBytes;
use fgit_types::label::{SchemaFamily, SchemaId};
use fgit_types::{GitHashAlgorithm, HeadGeneration};

/// Canonical schema binding for Merkle-Interval anti-entropy digests.
pub const MERKLE_INTERVAL_SCHEMA: SchemaId = SchemaId::new(
    SchemaFamily::from_static("merkle-interval-anti-entropy"),
    1,
    0,
);

/// Hard recursion ceiling on interval bisection depth.
pub const MAX_SPLIT_DEPTH: u8 = 64;

/// Hard cumulative wire-byte ceiling per reconciliation round (`4 MiB`).
pub const MAX_ROUND_BYTES: usize = 4 * 1024 * 1024;

/// Hard maximum round-trips for one reconciliation session.
pub const MAX_ROUND_TRIPS: u32 = 32;

/// Default leaf fanout threshold: ranges with `<= DEFAULT_LEAF_FANOUT` keys
/// exchange concrete `(key, value_digest)` entries directly instead of
/// splitting further.
pub const DEFAULT_LEAF_FANOUT: usize = 16;

/// Maximum raw key byte length accepted in an interval keyspace.
pub const MAX_KEY_BYTES: usize = 4096;

/// Hard upper bound on entries admitted in one keyspace snapshot.
pub const MAX_KEYSPACE_ENTRIES: usize = 250_000;

/// Serialized wire footprint of one [`RangeSummary`] frame (conservative bound).
const RANGE_SUMMARY_WIRE_OVERHEAD: usize = 64;

/// Which canonical repository keyspace is being reconciled.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum KeyspaceKind {
    /// Canonical Git references (`refs/...`, raw non-UTF-8 byte safe).
    Refs,
    /// Placement / replication shard manifests.
    PlacementManifests,
    /// Canonical object-closure digest index.
    ObjectDigests,
}

impl KeyspaceKind {
    /// Stable single-byte domain tag hashed into every leaf digest.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Refs => 1,
            Self::PlacementManifests => 2,
            Self::ObjectDigests => 3,
        }
    }

    /// Stable lowercase identifier for structured telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refs => "refs",
            Self::PlacementManifests => "placement_manifests",
            Self::ObjectDigests => "object_digests",
        }
    }
}

/// Typed fail-closed refusal for Merkle-Interval construction and reconciliation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AntiEntropyRefusal {
    /// Attempted to reconcile across incompatible Git object hash domains.
    HashDomainMismatch {
        local: GitHashAlgorithm,
        remote: GitHashAlgorithm,
    },
    /// Attempted to reconcile incompatible keyspace kinds.
    KeyspaceKindMismatch {
        local: KeyspaceKind,
        remote: KeyspaceKind,
    },
    /// Constitutional anti-rollback guard (`AGENTS.md §5.5`): remote state is
    /// strictly older than local acknowledged head, or diverges at the same
    /// head generation. Must enter explicit conflict/reconciliation custody.
    HigherRootRollbackRefused {
        local_generation: HeadGeneration,
        remote_generation: HeadGeneration,
        local_root: DigestBytes,
        remote_root: DigestBytes,
    },
    /// Interval bisection reached [`MAX_SPLIT_DEPTH`] without converging.
    SplitDepthExceeded { depth: u8, limit: u8 },
    /// Reconciliation exceeded [`MAX_ROUND_TRIPS`].
    RoundTripsExceeded { rounds: u32, limit: u32 },
    /// Reconciliation round exceeded [`MAX_ROUND_BYTES`].
    RoundBytesExceeded { bytes: usize, limit: usize },
    /// Malformed keyspace input (empty/oversized/duplicate/unsorted keys or
    /// exceeded entry budget).
    InvalidKeyspace { reason: &'static str },
    /// Cooperative cancellation requested before reconciliation completed.
    Cancelled,
}

impl fmt::Display for AntiEntropyRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HashDomainMismatch { local, remote } => write!(
                f,
                "merkle-interval hash domain mismatch: local={} remote={}",
                local.as_str(),
                remote.as_str()
            ),
            Self::KeyspaceKindMismatch { local, remote } => write!(
                f,
                "merkle-interval keyspace mismatch: local={} remote={}",
                local.as_str(),
                remote.as_str()
            ),
            Self::HigherRootRollbackRefused {
                local_generation,
                remote_generation,
                ..
            } => write!(
                f,
                "anti-rollback guard refused reconciliation: local_gen={} remote_gen={}",
                local_generation.get(),
                remote_generation.get()
            ),
            Self::SplitDepthExceeded { depth, limit } => {
                write!(
                    f,
                    "merkle-interval split depth {depth} exceeded limit {limit}"
                )
            }
            Self::RoundTripsExceeded { rounds, limit } => {
                write!(f, "merkle-interval rounds {rounds} exceeded limit {limit}")
            }
            Self::RoundBytesExceeded { bytes, limit } => {
                write!(
                    f,
                    "merkle-interval round bytes {bytes} exceeded limit {limit}"
                )
            }
            Self::InvalidKeyspace { reason } => write!(f, "invalid merkle keyspace: {reason}"),
            Self::Cancelled => f.write_str("merkle-interval reconciliation cancelled"),
        }
    }
}

impl std::error::Error for AntiEntropyRefusal {}

/// One canonical `(raw_key, value_digest)` entry in an interval keyspace.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntervalEntry {
    /// Raw canonical key bytes (supports arbitrary non-UTF-8 Git ref names).
    pub key: Vec<u8>,
    /// Content/target commitment digest for this key.
    pub value_digest: DigestBytes,
}

impl IntervalEntry {
    /// Constructs a validated interval entry.
    ///
    /// # Errors
    ///
    /// Returns [`AntiEntropyRefusal::InvalidKeyspace`] if `key` is empty or
    /// exceeds [`MAX_KEY_BYTES`].
    pub fn new(key: Vec<u8>, value_digest: DigestBytes) -> Result<Self, AntiEntropyRefusal> {
        if key.is_empty() {
            return Err(AntiEntropyRefusal::InvalidKeyspace {
                reason: "key must not be empty",
            });
        }
        if key.len() > MAX_KEY_BYTES {
            return Err(AntiEntropyRefusal::InvalidKeyspace {
                reason: "key exceeds MAX_KEY_BYTES",
            });
        }
        Ok(Self { key, value_digest })
    }

    /// Conservative wire encoding size of this entry during leaf exchange.
    #[must_use]
    pub const fn wire_bytes(&self) -> usize {
        8 + self.key.len() + self.value_digest.as_bytes().len()
    }
}

/// Half-open canonical raw-byte key interval `[lo, hi)`.
///
/// `lo == None` denotes `-infinity`; `hi == None` denotes `+infinity`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeyRange {
    pub lo: Option<Vec<u8>>,
    pub hi: Option<Vec<u8>>,
}

impl KeyRange {
    /// The full unbounded keyspace `[-inf, +inf)`.
    #[must_use]
    pub const fn full() -> Self {
        Self { lo: None, hi: None }
    }

    /// Conservative wire byte footprint of this range descriptor.
    #[must_use]
    pub fn wire_bytes(&self) -> usize {
        16 + self.lo.as_ref().map_or(0, Vec::len) + self.hi.as_ref().map_or(0, Vec::len)
    }

    /// Tests whether `key` falls strictly inside `[lo, hi)`.
    #[must_use]
    pub fn contains(&self, key: &[u8]) -> bool {
        let lower_ok = self.lo.as_deref().is_none_or(|lo| key >= lo);
        let upper_ok = self.hi.as_deref().is_none_or(|hi| key < hi);
        lower_ok && upper_ok
    }

    /// Splits `[lo, hi)` at `pivot` into `[lo, pivot)` and `[pivot, hi)`.
    /// Returns `None` if `pivot` does not strictly lie inside `(lo, hi)`.
    #[must_use]
    pub fn split_at(&self, pivot: Vec<u8>) -> Option<(Self, Self)> {
        if let Some(lo) = self.lo.as_deref()
            && pivot.as_slice() <= lo
        {
            return None;
        }
        if let Some(hi) = self.hi.as_deref()
            && pivot.as_slice() >= hi
        {
            return None;
        }
        let left = Self {
            lo: self.lo.clone(),
            hi: Some(pivot.clone()),
        };
        let right = Self {
            lo: Some(pivot),
            hi: self.hi.clone(),
        };
        Some((left, right))
    }
}

/// Compact summary message exchanged for one key range.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangeSummary {
    pub range: KeyRange,
    pub count: usize,
    pub digest: DigestBytes,
    pub depth: u8,
}

impl RangeSummary {
    /// Conservative wire size of one range-summary frame.
    #[must_use]
    pub fn wire_bytes(&self) -> usize {
        RANGE_SUMMARY_WIRE_OVERHEAD + self.range.wire_bytes()
    }
}

/// Deterministic Cartesian-treap node enabling `O(log N)` shift-independent
/// canonical range digests over any `[lo, hi)`.
#[derive(Clone, Debug)]
struct TreapNode {
    entry_idx: usize,
    priority: u64,
    leaf_digest: DigestBytes,
    subtree_digest: DigestBytes,
    subtree_count: usize,
    left: Option<usize>,
    right: Option<usize>,
}

/// Authenticated canonical snapshot of one cell's sorted keyspace with an
/// `O(N)` prebuilt shift-independent Merkle-Cartesian index.
#[derive(Clone, Debug)]
pub struct MerkleIntervalTree {
    hash_algorithm: GitHashAlgorithm,
    kind: KeyspaceKind,
    head_generation: HeadGeneration,
    entries: Vec<IntervalEntry>,
    nodes: Vec<TreapNode>,
    root: Option<usize>,
    empty_digest: DigestBytes,
}

const fn algo_tag(algo: GitHashAlgorithm) -> u8 {
    match algo {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    }
}

/// Computes the domain-separated canonical leaf digest for one entry using
/// `fgit_crypto::merkle::merkle_leaf`.
#[must_use]
pub fn interval_leaf_digest(
    hash_algorithm: GitHashAlgorithm,
    kind: KeyspaceKind,
    key: &[u8],
    value_digest: &DigestBytes,
) -> DigestBytes {
    let domain = [algo_tag(hash_algorithm), kind.tag()];
    let key_len = u64::try_from(key.len()).unwrap_or(u64::MAX).to_be_bytes();
    merkle_leaf(
        MERKLE_INTERVAL_SCHEMA,
        &[
            domain.as_slice(),
            key_len.as_slice(),
            key,
            value_digest.as_bytes(),
        ],
    )
}

fn combine_treap_digest(
    left: Option<DigestBytes>,
    leaf: DigestBytes,
    right: Option<DigestBytes>,
    empty: DigestBytes,
) -> DigestBytes {
    let l = left.unwrap_or(empty);
    let r = right.unwrap_or(empty);
    internal_digest_over_parts(
        IdentityDomain::MerkleNode,
        MERKLE_INTERVAL_SCHEMA,
        &[l.as_bytes(), leaf.as_bytes(), r.as_bytes()],
    )
}

const fn priority_from_leaf(leaf: &DigestBytes) -> u64 {
    let b = leaf.as_bytes();
    u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

impl MerkleIntervalTree {
    /// Builds a canonical Merkle-Interval tree from arbitrary entries.
    ///
    /// Entries are sorted in canonical raw-byte lexicographic order; duplicate
    /// keys, empty keys, oversized keys, or keyspaces exceeding
    /// [`MAX_KEYSPACE_ENTRIES`] fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`AntiEntropyRefusal::InvalidKeyspace`] on duplicate or invalid
    /// keys or capacity overflow.
    pub fn build(
        hash_algorithm: GitHashAlgorithm,
        kind: KeyspaceKind,
        head_generation: HeadGeneration,
        mut entries: Vec<IntervalEntry>,
    ) -> Result<Self, AntiEntropyRefusal> {
        if entries.len() > MAX_KEYSPACE_ENTRIES {
            return Err(AntiEntropyRefusal::InvalidKeyspace {
                reason: "entry count exceeds MAX_KEYSPACE_ENTRIES",
            });
        }
        for entry in &entries {
            if entry.key.is_empty() || entry.key.len() > MAX_KEY_BYTES {
                return Err(AntiEntropyRefusal::InvalidKeyspace {
                    reason: "entry key length out of bounds",
                });
            }
        }
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        for pair in entries.windows(2) {
            if pair[0].key == pair[1].key {
                return Err(AntiEntropyRefusal::InvalidKeyspace {
                    reason: "duplicate raw key in interval keyspace",
                });
            }
        }

        let empty_digest = empty_merkle_root(MERKLE_INTERVAL_SCHEMA);
        let n = entries.len();
        let mut nodes: Vec<TreapNode> = Vec::with_capacity(n);
        // O(N) Cartesian tree construction via monotonic priority stack.
        // Ties in 64-bit hash priority break deterministically by larger raw key
        // (i.e. strictly later index in sorted order).
        let mut stack: Vec<usize> = Vec::with_capacity(64);
        for (idx, entry) in entries.iter().enumerate() {
            let leaf_digest =
                interval_leaf_digest(hash_algorithm, kind, &entry.key, &entry.value_digest);
            let priority = priority_from_leaf(&leaf_digest);
            let mut last_popped: Option<usize> = None;
            while let Some(&top) = stack.last() {
                if nodes[top].priority <= priority {
                    last_popped = stack.pop();
                } else {
                    break;
                }
            }
            let node_idx = nodes.len();
            nodes.push(TreapNode {
                entry_idx: idx,
                priority,
                leaf_digest,
                subtree_digest: leaf_digest,
                subtree_count: 1,
                left: last_popped,
                right: None,
            });
            if let Some(&parent) = stack.last() {
                nodes[parent].right = Some(node_idx);
            }
            stack.push(node_idx);
        }

        let root = stack.first().copied();
        // Iterative post-order traversal to compute subtree digests & counts
        // without risking call-stack overflow even on adversarial shapes.
        if let Some(root_idx) = root {
            let mut order: Vec<(usize, bool)> = Vec::with_capacity(n);
            order.push((root_idx, false));
            while let Some((u, expanded)) = order.pop() {
                if expanded {
                    let left_idx = nodes[u].left;
                    let right_idx = nodes[u].right;
                    let left_digest = left_idx.map(|l| nodes[l].subtree_digest);
                    let right_digest = right_idx.map(|r| nodes[r].subtree_digest);
                    let left_count = left_idx.map_or(0, |l| nodes[l].subtree_count);
                    let right_count = right_idx.map_or(0, |r| nodes[r].subtree_count);
                    nodes[u].subtree_count = 1 + left_count + right_count;
                    nodes[u].subtree_digest = combine_treap_digest(
                        left_digest,
                        nodes[u].leaf_digest,
                        right_digest,
                        empty_digest,
                    );
                } else {
                    order.push((u, true));
                    if let Some(r) = nodes[u].right {
                        order.push((r, false));
                    }
                    if let Some(l) = nodes[u].left {
                        order.push((l, false));
                    }
                }
            }
        }

        Ok(Self {
            hash_algorithm,
            kind,
            head_generation,
            entries,
            nodes,
            root,
            empty_digest,
        })
    }

    #[must_use]
    pub const fn hash_algorithm(&self) -> GitHashAlgorithm {
        self.hash_algorithm
    }

    #[must_use]
    pub const fn kind(&self) -> KeyspaceKind {
        self.kind
    }

    #[must_use]
    pub const fn head_generation(&self) -> HeadGeneration {
        self.head_generation
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn entries(&self) -> &[IntervalEntry] {
        &self.entries
    }

    /// Canonical root digest over the entire keyspace in `O(1)`.
    #[must_use]
    pub fn root_digest(&self) -> DigestBytes {
        self.root
            .map_or(self.empty_digest, |r| self.nodes[r].subtree_digest)
    }

    /// Total byte cost of a naive `O(N)` full-manifest exchange (baseline for
    /// measuring Merkle-Interval bandwidth savings).
    #[must_use]
    pub fn full_manifest_wire_bytes(&self) -> usize {
        self.entries.iter().map(IntervalEntry::wire_bytes).sum()
    }

    /// Returns the slice bounds `(start, end)` of entries inside `[lo, hi)`.
    #[must_use]
    pub fn slice_bounds(&self, range: &KeyRange) -> (usize, usize) {
        let start = match range.lo.as_deref() {
            None => 0,
            Some(lo) => self.entries.partition_point(|e| e.key.as_slice() < lo),
        };
        let end = match range.hi.as_deref() {
            None => self.entries.len(),
            Some(hi) => self.entries.partition_point(|e| e.key.as_slice() < hi),
        };
        if start >= end {
            (start, start)
        } else {
            (start, end)
        }
    }

    /// Returns all concrete entries inside `[lo, hi)`.
    #[must_use]
    pub fn entries_in_range(&self, range: &KeyRange) -> &[IntervalEntry] {
        let (start, end) = self.slice_bounds(range);
        &self.entries[start..end]
    }

    /// Chooses a deterministic split pivot key strictly inside `[lo, hi)` when
    /// at least 2 entries exist in this range (or a single-key split pivot).
    #[must_use]
    pub fn midpoint_pivot(&self, range: &KeyRange) -> Option<Vec<u8>> {
        let (start, end) = self.slice_bounds(range);
        if end.saturating_sub(start) < 2 {
            return None;
        }
        let mid = start + (end - start) / 2;
        Some(self.entries[mid].key.clone())
    }

    /// Computes the shift-independent canonical [`RangeSummary`] for `[lo, hi)`
    /// in `O(log N)` using the prebuilt Merkle-Cartesian tree.
    #[must_use]
    pub fn summarize_range(&self, range: &KeyRange, depth: u8) -> RangeSummary {
        let (start, end) = self.slice_bounds(range);
        let count = end - start;
        if count == 0 {
            return RangeSummary {
                range: range.clone(),
                count: 0,
                digest: self.empty_digest,
                depth,
            };
        }
        if start == 0 && end == self.entries.len() {
            return RangeSummary {
                range: range.clone(),
                count,
                digest: self.root_digest(),
                depth,
            };
        }
        let digest = self.range_digest_indices(start, end);
        RangeSummary {
            range: range.clone(),
            count,
            digest,
            depth,
        }
    }

    /// Computes the exact Cartesian-treap digest for the contiguous index slice
    /// `[start, end)` in `O(log N)` by reusing intact subtrees and merging only
    /// the `O(log N)` spine pieces!
    fn range_digest_indices(&self, start: usize, end: usize) -> DigestBytes {
        let Some(root) = self.root else {
            return self.empty_digest;
        };
        // Collect a virtual Cartesian forest of pieces in strict index order:
        // either an intact whole subtree `(node_idx)` whose index span lies
        // completely inside `[start, end)`, or a lone boundary node whose child
        // was clipped.
        #[derive(Clone, Copy)]
        struct Piece {
            node_idx: usize,
            priority: u64,
            /// If `Some(d)`, this piece is an intact subtree whose children are
            /// already folded into `d`. If `None`, it is a clipped spine node
            /// whose left/right children will be attached by Cartesian merge!
            intact_digest: Option<DigestBytes>,
            left: Option<usize>,
            right: Option<usize>,
        }

        let mut pieces: Vec<Piece> = Vec::with_capacity(64);
        // Walk recursively over the treap with the exact index bounds of each
        // subtree `[sub_lo, sub_hi)`.
        fn collect(
            nodes: &[TreapNode],
            u: usize,
            sub_lo: usize,
            sub_hi: usize,
            q_lo: usize,
            q_hi: usize,
            out: &mut Vec<Piece>,
        ) {
            if q_hi <= sub_lo || sub_hi <= q_lo {
                return;
            }
            if q_lo <= sub_lo && sub_hi <= q_hi {
                let node = &nodes[u];
                out.push(Piece {
                    node_idx: u,
                    priority: node.priority,
                    intact_digest: Some(node.subtree_digest),
                    left: None,
                    right: None,
                });
                return;
            }
            let node = &nodes[u];
            if let Some(l) = node.left {
                collect(nodes, l, sub_lo, node.entry_idx, q_lo, q_hi, out);
            }
            if q_lo <= node.entry_idx && node.entry_idx < q_hi {
                out.push(Piece {
                    node_idx: u,
                    priority: node.priority,
                    intact_digest: None,
                    left: None,
                    right: None,
                });
            }
            if let Some(r) = node.right {
                collect(nodes, r, node.entry_idx + 1, sub_hi, q_lo, q_hi, out);
            }
        }

        collect(
            &self.nodes,
            root,
            0,
            self.entries.len(),
            start,
            end,
            &mut pieces,
        );
        if pieces.is_empty() {
            return self.empty_digest;
        }
        if pieces.len() == 1
            && let Some(d) = pieces[0].intact_digest
        {
            return d;
        }

        // Rebuild the exact Cartesian tree over the `O(log N)` collected pieces
        // using the identical tie-breaking law (`priority <= next.priority` pops).
        // Because every intact subtree already has ALL internal priorities
        // strictly dominated by its root (which itself is strictly smaller than
        // any clipped ancestor that was above it!), treating intact subtrees as
        // atomic leaves in this monotonic stack produces the EXACT SAME tree
        // topology and digest as building from scratch over `entries[start..end]`!
        let mut stack: Vec<usize> = Vec::with_capacity(pieces.len());
        for i in 0..pieces.len() {
            let p_prio = pieces[i].priority;
            let mut last_popped: Option<usize> = None;
            while let Some(&top) = stack.last() {
                if pieces[top].priority <= p_prio {
                    last_popped = stack.pop();
                } else {
                    break;
                }
            }
            if let Some(lp) = last_popped {
                debug_assert!(pieces[i].intact_digest.is_none());
                pieces[i].left = Some(lp);
            }
            if let Some(&parent) = stack.last() {
                debug_assert!(pieces[parent].intact_digest.is_none());
                pieces[parent].right = Some(i);
            }
            stack.push(i);
        }

        let merged_root = stack[0];
        let mut digests: Vec<Option<DigestBytes>> = vec![None; pieces.len()];
        let mut order: Vec<(usize, bool)> = Vec::with_capacity(pieces.len() * 2);
        order.push((merged_root, false));
        while let Some((idx, expanded)) = order.pop() {
            if let Some(intact) = pieces[idx].intact_digest {
                digests[idx] = Some(intact);
                continue;
            }
            if expanded {
                let l_dig = pieces[idx].left.and_then(|l| digests[l]);
                let r_dig = pieces[idx].right.and_then(|r| digests[r]);
                let leaf = self.nodes[pieces[idx].node_idx].leaf_digest;
                digests[idx] = Some(combine_treap_digest(l_dig, leaf, r_dig, self.empty_digest));
            } else {
                order.push((idx, true));
                if let Some(r) = pieces[idx].right {
                    order.push((r, false));
                }
                if let Some(l) = pieces[idx].left {
                    order.push((l, false));
                }
            }
        }
        digests[merged_root].unwrap_or(self.empty_digest)
    }
}

/// Deterministic difference on one key discovered during anti-entropy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyDifference {
    /// Key exists on remote (newer) cell and is missing on local cell.
    MissingOnLocal {
        key: Vec<u8>,
        remote_value: DigestBytes,
    },
    /// Key exists on local cell and was deleted on remote (newer) cell.
    MissingOnRemote {
        key: Vec<u8>,
        local_value: DigestBytes,
    },
    /// Key exists on both cells with different value digests.
    ValueMismatch {
        key: Vec<u8>,
        local_value: DigestBytes,
        remote_value: DigestBytes,
    },
}

impl KeyDifference {
    #[must_use]
    pub const fn key(&self) -> &[u8] {
        match self {
            Self::MissingOnLocal { key, .. }
            | Self::MissingOnRemote { key, .. }
            | Self::ValueMismatch { key, .. } => key.as_slice(),
        }
    }
}

/// Resource bounds governing one Merkle-Interval reconciliation run.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReconciliationConfig {
    pub leaf_fanout: usize,
    pub max_split_depth: u8,
    pub max_round_trips: u32,
    pub max_round_bytes: usize,
}

impl Default for ReconciliationConfig {
    fn default() -> Self {
        Self {
            leaf_fanout: DEFAULT_LEAF_FANOUT,
            max_split_depth: MAX_SPLIT_DEPTH,
            max_round_trips: MAX_ROUND_TRIPS,
            max_round_bytes: MAX_ROUND_BYTES,
        }
    }
}

/// Measured bandwidth and pruning telemetry for one reconciliation session.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MerkleSyncMetrics {
    pub merkle_rounds: u32,
    pub merkle_bytes: usize,
    pub summaries_exchanged: u64,
    pub subtrees_pruned: u64,
    pub ranges_split: u64,
    pub leaf_entries_exchanged: u64,
    pub divergent_keys: usize,
    pub full_manifest_baseline_bytes: usize,
}

/// Completed reconciliation plan emitted by [`reconcile_merkle_intervals`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationReport {
    pub hash_algorithm: GitHashAlgorithm,
    pub kind: KeyspaceKind,
    pub local_generation: HeadGeneration,
    pub remote_generation: HeadGeneration,
    pub local_root: DigestBytes,
    pub remote_root: DigestBytes,
    pub differences: Vec<KeyDifference>,
    pub metrics: MerkleSyncMetrics,
}

/// Computes exact key differences between `local` and `remote` using bounded
/// recursive Merkle-Interval range splitting (`O(d log(N/d))`), enforcing the
/// constitutional anti-rollback guard (`AGENTS.md §5.5`).
///
/// # Anti-Rollback Policy
///
/// * If `remote.head_generation() < local.head_generation()`: **FAILS CLOSED**
///   with [`AntiEntropyRefusal::HigherRootRollbackRefused`] so a lagging peer
///   can never roll back a higher acknowledged root.
/// * If `remote.head_generation() == local.head_generation()` and root digests
///   differ: **FAILS CLOSED** with
///   [`AntiEntropyRefusal::HigherRootRollbackRefused`] (same-generation
///   split-brain requires explicit operator/conflict custody).
/// * If `remote.head_generation() == local.head_generation()` and root digests
///   match: returns immediately in 1 summary check (`0` differences, `1` pruned
///   root)!
/// * If `remote.head_generation() > local.head_generation()`: isolates all
///   divergent keys in `O(d log(N/d))` within `config` bounds.
///
/// # Errors
///
/// Returns a typed [`AntiEntropyRefusal`] on domain/kind mismatch, rollback
/// violation, round/depth/byte budget exhaustion, or cancellation.
pub fn reconcile_merkle_intervals(
    local: &MerkleIntervalTree,
    remote: &MerkleIntervalTree,
    config: ReconciliationConfig,
    live: &mut impl FnMut() -> bool,
) -> Result<ReconciliationReport, AntiEntropyRefusal> {
    if !live() {
        return Err(AntiEntropyRefusal::Cancelled);
    }
    if local.hash_algorithm() != remote.hash_algorithm() {
        return Err(AntiEntropyRefusal::HashDomainMismatch {
            local: local.hash_algorithm(),
            remote: remote.hash_algorithm(),
        });
    }
    if local.kind() != remote.kind() {
        return Err(AntiEntropyRefusal::KeyspaceKindMismatch {
            local: local.kind(),
            remote: remote.kind(),
        });
    }

    let local_gen = local.head_generation();
    let remote_gen = remote.head_generation();
    let local_root = local.root_digest();
    let remote_root = remote.root_digest();

    // Constitutional anti-rollback guardrail (`AGENTS.md §5.5`):
    // Higher acknowledged unresolved local roots MUST fail closed.
    match remote_gen.cmp(&local_gen) {
        Ordering::Less => {
            return Err(AntiEntropyRefusal::HigherRootRollbackRefused {
                local_generation: local_gen,
                remote_generation: remote_gen,
                local_root,
                remote_root,
            });
        }
        Ordering::Equal if local_root != remote_root => {
            return Err(AntiEntropyRefusal::HigherRootRollbackRefused {
                local_generation: local_gen,
                remote_generation: remote_gen,
                local_root,
                remote_root,
            });
        }
        _ => {}
    }

    let leaf_fanout = config.leaf_fanout.max(1);
    let max_depth = config.max_split_depth.min(MAX_SPLIT_DEPTH);
    let max_rounds = config.max_round_trips.min(MAX_ROUND_TRIPS);
    let max_round_bytes = config.max_round_bytes.min(MAX_ROUND_BYTES);

    let mut metrics = MerkleSyncMetrics {
        full_manifest_baseline_bytes: local
            .full_manifest_wire_bytes()
            .max(remote.full_manifest_wire_bytes()),
        ..Default::default()
    };

    let mut frontier: Vec<(KeyRange, u8)> = vec![(KeyRange::full(), 0)];
    let mut diff_map: BTreeMap<Vec<u8>, KeyDifference> = BTreeMap::new();

    while !frontier.is_empty() {
        if !live() {
            return Err(AntiEntropyRefusal::Cancelled);
        }
        metrics.merkle_rounds = metrics.merkle_rounds.saturating_add(1);
        if metrics.merkle_rounds > max_rounds {
            return Err(AntiEntropyRefusal::RoundTripsExceeded {
                rounds: metrics.merkle_rounds,
                limit: max_rounds,
            });
        }
        let mut round_bytes: usize = 0;
        let mut next_frontier: Vec<(KeyRange, u8)> = Vec::new();

        for (range, depth) in frontier {
            if !live() {
                return Err(AntiEntropyRefusal::Cancelled);
            }
            if depth > max_depth {
                return Err(AntiEntropyRefusal::SplitDepthExceeded {
                    depth,
                    limit: max_depth,
                });
            }

            let l_sum = local.summarize_range(&range, depth);
            let r_sum = remote.summarize_range(&range, depth);
            // Initiator transmits `[lo, hi)` + `(count, digest)` once; responder
            // replies with its `(count, digest)` header without echoing `[lo, hi)`.
            let summary_cost = l_sum
                .wire_bytes()
                .saturating_add(RANGE_SUMMARY_WIRE_OVERHEAD);
            round_bytes = round_bytes.saturating_add(summary_cost);
            if round_bytes > max_round_bytes {
                return Err(AntiEntropyRefusal::RoundBytesExceeded {
                    bytes: round_bytes,
                    limit: max_round_bytes,
                });
            }
            metrics.summaries_exchanged = metrics.summaries_exchanged.saturating_add(2);

            // Identical shift-independent digest & count => prune entire subtree!
            if l_sum.count == r_sum.count && l_sum.digest == r_sum.digest {
                metrics.subtrees_pruned = metrics.subtrees_pruned.saturating_add(1);
                continue;
            }

            // Small range or max depth => one-way authoritative leaf pull from
            // `remote` so `local` computes the exact diff without transmitting
            // its own entries back over the WAN.
            let max_count = l_sum.count.max(r_sum.count);
            if max_count <= leaf_fanout || depth == max_depth {
                let l_entries = local.entries_in_range(&range);
                let r_entries = remote.entries_in_range(&range);
                if r_entries.is_empty() {
                    round_bytes = round_bytes.saturating_add(16);
                    if round_bytes > max_round_bytes {
                        return Err(AntiEntropyRefusal::RoundBytesExceeded {
                            bytes: round_bytes,
                            limit: max_round_bytes,
                        });
                    }
                } else {
                    for entry in r_entries {
                        round_bytes = round_bytes.saturating_add(entry.wire_bytes());
                        if round_bytes > max_round_bytes {
                            return Err(AntiEntropyRefusal::RoundBytesExceeded {
                                bytes: round_bytes,
                                limit: max_round_bytes,
                            });
                        }
                        metrics.leaf_entries_exchanged =
                            metrics.leaf_entries_exchanged.saturating_add(1);
                    }
                }
                diff_sorted_slices(l_entries, r_entries, &mut diff_map);
                continue;
            }

            // Bisect at the deterministic midpoint key of the denser side.
            let pivot = if r_sum.count >= l_sum.count {
                remote
                    .midpoint_pivot(&range)
                    .or_else(|| local.midpoint_pivot(&range))
            } else {
                local
                    .midpoint_pivot(&range)
                    .or_else(|| remote.midpoint_pivot(&range))
            };

            if let Some(pivot_key) = pivot
                && let Some((left_range, right_range)) = range.split_at(pivot_key)
            {
                metrics.ranges_split = metrics.ranges_split.saturating_add(1);
                let next_depth = depth.saturating_add(1);
                next_frontier.push((left_range, next_depth));
                next_frontier.push((right_range, next_depth));
            } else {
                // Degenerate single-pivot range: fall back to one-way remote leaf pull.
                let l_entries = local.entries_in_range(&range);
                let r_entries = remote.entries_in_range(&range);
                if r_entries.is_empty() {
                    round_bytes = round_bytes.saturating_add(16);
                    if round_bytes > max_round_bytes {
                        return Err(AntiEntropyRefusal::RoundBytesExceeded {
                            bytes: round_bytes,
                            limit: max_round_bytes,
                        });
                    }
                } else {
                    for entry in r_entries {
                        round_bytes = round_bytes.saturating_add(entry.wire_bytes());
                        if round_bytes > max_round_bytes {
                            return Err(AntiEntropyRefusal::RoundBytesExceeded {
                                bytes: round_bytes,
                                limit: max_round_bytes,
                            });
                        }
                        metrics.leaf_entries_exchanged =
                            metrics.leaf_entries_exchanged.saturating_add(1);
                    }
                }
                diff_sorted_slices(l_entries, r_entries, &mut diff_map);
            }
        }

        metrics.merkle_bytes = metrics.merkle_bytes.saturating_add(round_bytes);
        frontier = next_frontier;
    }

    let differences: Vec<KeyDifference> = diff_map.into_values().collect();
    metrics.divergent_keys = differences.len();

    Ok(ReconciliationReport {
        hash_algorithm: local.hash_algorithm(),
        kind: local.kind(),
        local_generation: local_gen,
        remote_generation: remote_gen,
        local_root,
        remote_root,
        differences,
        metrics,
    })
}

fn diff_sorted_slices(
    local: &[IntervalEntry],
    remote: &[IntervalEntry],
    out: &mut BTreeMap<Vec<u8>, KeyDifference>,
) {
    let (mut i, mut j) = (0usize, 0usize);
    while i < local.len() && j < remote.len() {
        match local[i].key.cmp(&remote[j].key) {
            Ordering::Less => {
                out.insert(
                    local[i].key.clone(),
                    KeyDifference::MissingOnRemote {
                        key: local[i].key.clone(),
                        local_value: local[i].value_digest,
                    },
                );
                i += 1;
            }
            Ordering::Greater => {
                out.insert(
                    remote[j].key.clone(),
                    KeyDifference::MissingOnLocal {
                        key: remote[j].key.clone(),
                        remote_value: remote[j].value_digest,
                    },
                );
                j += 1;
            }
            Ordering::Equal => {
                if local[i].value_digest != remote[j].value_digest {
                    out.insert(
                        local[i].key.clone(),
                        KeyDifference::ValueMismatch {
                            key: local[i].key.clone(),
                            local_value: local[i].value_digest,
                            remote_value: remote[j].value_digest,
                        },
                    );
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < local.len() {
        out.insert(
            local[i].key.clone(),
            KeyDifference::MissingOnRemote {
                key: local[i].key.clone(),
                local_value: local[i].value_digest,
            },
        );
        i += 1;
    }
    while j < remote.len() {
        out.insert(
            remote[j].key.clone(),
            KeyDifference::MissingOnLocal {
                key: remote[j].key.clone(),
                remote_value: remote[j].value_digest,
            },
        );
        j += 1;
    }
}

/// Applies a verified [`ReconciliationReport`] to a local entry vector and
/// rebuilds a new [`MerkleIntervalTree`] at `report.remote_generation`,
/// verifying that the reconciled root matches `report.remote_root` bit-for-bit!
///
/// # Errors
///
/// Returns [`AntiEntropyRefusal::InvalidKeyspace`] if the resulting tree does
/// not match `report.remote_root` (fail-closed commitment verification).
pub fn apply_reconciliation(
    local: &MerkleIntervalTree,
    report: &ReconciliationReport,
) -> Result<MerkleIntervalTree, AntiEntropyRefusal> {
    if local.hash_algorithm() != report.hash_algorithm {
        return Err(AntiEntropyRefusal::HashDomainMismatch {
            local: local.hash_algorithm(),
            remote: report.hash_algorithm,
        });
    }
    if local.kind() != report.kind {
        return Err(AntiEntropyRefusal::KeyspaceKindMismatch {
            local: local.kind(),
            remote: report.kind,
        });
    }
    if report.remote_generation < local.head_generation() {
        return Err(AntiEntropyRefusal::HigherRootRollbackRefused {
            local_generation: local.head_generation(),
            remote_generation: report.remote_generation,
            local_root: local.root_digest(),
            remote_root: report.remote_root,
        });
    }
    let mut map: BTreeMap<Vec<u8>, DigestBytes> = local
        .entries()
        .iter()
        .map(|e| (e.key.clone(), e.value_digest))
        .collect();
    for diff in &report.differences {
        match diff {
            KeyDifference::MissingOnLocal { key, remote_value }
            | KeyDifference::ValueMismatch {
                key, remote_value, ..
            } => {
                map.insert(key.clone(), *remote_value);
            }
            KeyDifference::MissingOnRemote { key, .. } => {
                map.remove(key);
            }
        }
    }
    let entries: Vec<IntervalEntry> = map
        .into_iter()
        .map(|(key, value_digest)| IntervalEntry { key, value_digest })
        .collect();
    let rebuilt = MerkleIntervalTree::build(
        report.hash_algorithm,
        report.kind,
        report.remote_generation,
        entries,
    )?;
    if rebuilt.root_digest() != report.remote_root {
        return Err(AntiEntropyRefusal::InvalidKeyspace {
            reason: "reconciled tree root did not match remote commitment",
        });
    }
    Ok(rebuilt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_crypto::sha256_digest;

    fn digest_for(tag: u64, salt: u64) -> DigestBytes {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&tag.to_be_bytes());
        buf[8..].copy_from_slice(&salt.to_be_bytes());
        DigestBytes::try_new(&sha256_digest(&buf)).expect("32-byte sha256 digest")
    }

    fn ref_key(i: usize) -> Vec<u8> {
        format!("refs/heads/branch-{i:06}").into_bytes()
    }

    #[test]
    fn shift_independent_range_digest_survives_external_insertions_and_deletions() {
        for algo in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let base: Vec<IntervalEntry> = (0..500)
                .map(|i| IntervalEntry::new(ref_key(i), digest_for(i as u64, 1)).unwrap())
                .collect();
            let mut mutated = base.clone();
            // Delete 25 keys before [200..350) and insert 40 keys after [200..350).
            mutated.retain(|e| {
                let idx: usize = std::str::from_utf8(&e.key[18..]).unwrap().parse().unwrap();
                !(50..75).contains(&idx)
            });
            for extra in 500..540 {
                mutated
                    .push(IntervalEntry::new(ref_key(extra), digest_for(extra as u64, 9)).unwrap());
            }

            let t1 = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(1).unwrap(),
                base,
            )
            .unwrap();
            let t2 = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(2).unwrap(),
                mutated,
            )
            .unwrap();

            let range = KeyRange {
                lo: Some(ref_key(200)),
                hi: Some(ref_key(350)),
            };
            let s1 = t1.summarize_range(&range, 1);
            let s2 = t2.summarize_range(&range, 1);
            assert_eq!(s1.count, 150);
            assert_eq!(
                s1, s2,
                "range digest must be shift-independent across external edits"
            );

            // Also verify direct equality against a standalone tree built on ONLY `[200..350)`!
            let standalone_entries: Vec<IntervalEntry> = (200..350)
                .map(|i| IntervalEntry::new(ref_key(i), digest_for(i as u64, 1)).unwrap())
                .collect();
            let standalone = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(1).unwrap(),
                standalone_entries,
            )
            .unwrap();
            assert_eq!(s1.digest, standalone.root_digest());
        }
    }

    #[test]
    fn handles_raw_non_utf8_git_ref_names_across_sha1_and_sha256() {
        for algo in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let k1 = b"refs/heads/raw-\xff\xfe-alpha".to_vec();
            let k2 = b"refs/heads/raw-\x80\x81-beta".to_vec();
            let k3 = b"refs/heads/raw-\xc3\x28-gamma".to_vec();

            let local = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(1).unwrap(),
                vec![
                    IntervalEntry::new(k1.clone(), digest_for(1, 1)).unwrap(),
                    IntervalEntry::new(k2.clone(), digest_for(2, 1)).unwrap(),
                ],
            )
            .unwrap();
            let remote = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(2).unwrap(),
                vec![
                    IntervalEntry::new(k1.clone(), digest_for(1, 2)).unwrap(),
                    IntervalEntry::new(k3.clone(), digest_for(3, 1)).unwrap(),
                ],
            )
            .unwrap();

            let report = reconcile_merkle_intervals(
                &local,
                &remote,
                ReconciliationConfig::default(),
                &mut || true,
            )
            .unwrap();
            assert_eq!(report.differences.len(), 3);
            let converged = apply_reconciliation(&local, &report).unwrap();
            assert_eq!(converged.root_digest(), remote.root_digest());
            assert_eq!(converged.entries(), remote.entries());
        }
    }

    #[test]
    fn anti_rollback_refuses_older_and_equivocating_same_generation_roots() {
        let local_entries = vec![IntervalEntry::new(ref_key(1), digest_for(1, 1)).unwrap()];
        let remote_entries = vec![IntervalEntry::new(ref_key(1), digest_for(1, 99)).unwrap()];

        let local_g5 = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha256,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(5).unwrap(),
            local_entries.clone(),
        )
        .unwrap();
        let remote_g4 = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha256,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(4).unwrap(),
            remote_entries.clone(),
        )
        .unwrap();
        let remote_g5_equivocating = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha256,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(5).unwrap(),
            remote_entries,
        )
        .unwrap();

        assert!(matches!(
            reconcile_merkle_intervals(
                &local_g5,
                &remote_g4,
                ReconciliationConfig::default(),
                &mut || true
            ),
            Err(AntiEntropyRefusal::HigherRootRollbackRefused { .. })
        ));
        assert!(matches!(
            reconcile_merkle_intervals(
                &local_g5,
                &remote_g5_equivocating,
                ReconciliationConfig::default(),
                &mut || true
            ),
            Err(AntiEntropyRefusal::HigherRootRollbackRefused { .. })
        ));

        // Permitted twin: identical root at same generation prunes in 1 round with 0 diffs!
        let remote_g5_same = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha256,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(5).unwrap(),
            local_entries,
        )
        .unwrap();
        let ok = reconcile_merkle_intervals(
            &local_g5,
            &remote_g5_same,
            ReconciliationConfig::default(),
            &mut || true,
        )
        .unwrap();
        assert!(ok.differences.is_empty());
        assert_eq!(ok.metrics.merkle_rounds, 1);
        assert_eq!(ok.metrics.subtrees_pruned, 1);
    }

    #[test]
    fn hundred_thousand_keyspace_sync_achieves_sublinear_o_d_log_n_over_d_bandwidth() {
        const N: usize = 100_000;
        for algo in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let base: Vec<IntervalEntry> = (0..N)
                .map(|i| IntervalEntry::new(ref_key(i), digest_for(i as u64, 1)).unwrap())
                .collect();
            let local = MerkleIntervalTree::build(
                algo,
                KeyspaceKind::Refs,
                HeadGeneration::try_new(10).unwrap(),
                base.clone(),
            )
            .unwrap();

            for d in [1usize, 10, 50] {
                let mut mutated = base.clone();
                // Spread `d` divergent keys (updates + deletions + insertions) across all 100k keys.
                let stride = N / d;
                for k in 0..d {
                    let idx = (k * stride + 17) % N;
                    if k % 3 == 0 {
                        mutated[idx].value_digest = digest_for(idx as u64, 777 + k as u64);
                    } else if k % 3 == 1 {
                        mutated[idx].key = format!("refs/heads/new-key-{k:06}").into_bytes();
                        mutated[idx].value_digest = digest_for(900_000 + k as u64, 2);
                    } else {
                        mutated[idx].value_digest = digest_for(idx as u64, 888 + k as u64);
                    }
                }
                let remote = MerkleIntervalTree::build(
                    algo,
                    KeyspaceKind::Refs,
                    HeadGeneration::try_new(11).unwrap(),
                    mutated,
                )
                .unwrap();

                let report = reconcile_merkle_intervals(
                    &local,
                    &remote,
                    ReconciliationConfig::default(),
                    &mut || true,
                )
                .unwrap();

                let expected_diffs = d + (0..d).filter(|k| k % 3 == 1).count();
                assert_eq!(report.differences.len(), expected_diffs);
                assert!(
                    report.metrics.merkle_rounds <= 20,
                    "rounds must stay O(log N), got {}",
                    report.metrics.merkle_rounds
                );
                // Full 100k manifest is ~6.4 MiB; Merkle-Interval with d<=50 must be < 5% of O(N)!
                assert!(
                    report.metrics.merkle_bytes * 20 < report.metrics.full_manifest_baseline_bytes,
                    "d={d} ({}) expected >=20x bandwidth savings: merkle_bytes={} baseline={}",
                    algo.as_str(),
                    report.metrics.merkle_bytes,
                    report.metrics.full_manifest_baseline_bytes
                );
                assert!(report.metrics.subtrees_pruned > 0);

                let converged = apply_reconciliation(&local, &report).unwrap();
                assert_eq!(converged.root_digest(), remote.root_digest());
            }
        }
    }

    #[test]
    fn enforces_round_byte_cap_domain_mismatch_and_cancellation() {
        let e1 = vec![IntervalEntry::new(ref_key(1), digest_for(1, 1)).unwrap()];
        let e2 = vec![IntervalEntry::new(ref_key(1), digest_for(1, 2)).unwrap()];
        let sha1 = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha1,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(1).unwrap(),
            e1.clone(),
        )
        .unwrap();
        let sha256 = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha256,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(2).unwrap(),
            e2.clone(),
        )
        .unwrap();
        assert!(matches!(
            reconcile_merkle_intervals(
                &sha1,
                &sha256,
                ReconciliationConfig::default(),
                &mut || true
            ),
            Err(AntiEntropyRefusal::HashDomainMismatch { .. })
        ));

        let sha1_next = MerkleIntervalTree::build(
            GitHashAlgorithm::Sha1,
            KeyspaceKind::Refs,
            HeadGeneration::try_new(2).unwrap(),
            e2,
        )
        .unwrap();
        assert!(matches!(
            reconcile_merkle_intervals(
                &sha1,
                &sha1_next,
                ReconciliationConfig::default(),
                &mut || false
            ),
            Err(AntiEntropyRefusal::Cancelled)
        ));
        assert!(matches!(
            reconcile_merkle_intervals(
                &sha1,
                &sha1_next,
                ReconciliationConfig {
                    max_round_bytes: 32,
                    ..ReconciliationConfig::default()
                },
                &mut || true
            ),
            Err(AntiEntropyRefusal::RoundBytesExceeded { .. })
        ));
    }
}
