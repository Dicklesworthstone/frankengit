#![forbid(unsafe_code)]

//! Pure-Rust LOUDS `SuRF-Mixed` Succinct Range Filter (`frankengit-zewke`, `A12`,
//! Alien CS Graveyard §8.13; Zhang et al. SIGMOD 2018 §3.2).
//!
//! Builds a compact level-ordered LOUDS-Sparse minimal distinguishing prefix trie
//! over sorted pack/delta OID keys (SHA-1, SHA-256, or arbitrary byte keys) with
//! 8-bit `SuRF-Mixed` leaf suffixes:
//! - **High 4 bits:** order-preserving **real next-key-byte upper nibble**
//!   (`key[depth] >> 4`, or `0` if the key terminates at `depth`).
//! - **Low 4 bits:** canonical ADR-0003 **`fgit_crypto::sha256_digest(key)[0] & 0x0F`**
//!   hash suffix checked **STRICTLY on point lookups** (`contains_point`) and
//!   **STRICTLY IGNORED on range queries** (`range_may_contain`) so range probes
//!   NEVER suffer hash-induced false negatives!
//!
//! # Guarantees
//! - **Zero false negatives** for ALL point lookups (`contains_point`) and ALL
//!   closed range queries (`range_may_contain(low, high)`) across SHA-1, SHA-256,
//!   and variable-length keys.
//! - **Memory-safe Rust only**, **integer-only arithmetic**, **zero new deps**
//!   (reuses `fgit-crypto::sha256_digest`).
//! - **Pre-allocation ceilings** (`MAX_SURF_BYTES`, `MAX_SURF_KEYS`) enforced
//!   before decoding/allocating, with trailing SHA-256 integrity checksum and
//!   deterministic exact-index fallback (`--surf-filter off` or corrupt filter).

use std::cmp::Ordering;
use std::collections::VecDeque;
use std::fmt;

use fgit_crypto::sha256_digest;

/// Wire magic for versioned `SuRF-Mixed` succinct range filters.
pub const SURF_MAGIC: &[u8; 8] = b"FGSURF01";

/// Wire format version.
pub const SURF_VERSION: u16 = 1;

/// Hard pre-allocation byte ceiling for encoded or decoded filters (`16 MiB`).
pub const MAX_SURF_BYTES: usize = 16 * 1024 * 1024;

/// Hard pre-allocation key count ceiling (`1_000_000` sorted keys).
pub const MAX_SURF_KEYS: usize = 1_000_000;

/// Maximum length of a single key admitted into the filter (`4 KiB`).
pub const MAX_SURF_KEY_BYTES: usize = 4096;

const SHA256_BYTES: usize = 32;

/// Typed refusal returned when building or decoding a [`SurfRangeFilter`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SurfRefusal {
    /// Input keys were not in strictly ascending order (unsorted or duplicate).
    KeysNotStrictlySorted { index: usize },
    /// Input key count exceeded [`MAX_SURF_KEYS`].
    TooManyKeys { observed: usize, max: usize },
    /// Individual key byte length exceeded [`MAX_SURF_KEY_BYTES`].
    KeyTooLong {
        index: usize,
        observed: usize,
        max: usize,
    },
    /// Encoded or decoded byte length exceeded budget ceiling.
    BudgetExceeded {
        field: &'static str,
        limit: usize,
        observed: usize,
    },
    /// Wire input truncated before required fields or footer.
    TruncatedInput,
    /// Invalid wire header magic, version, or structural LOUDS invariant.
    InvalidStructure(&'static str),
    /// Trailing SHA-256 checksum mismatch (corrupt/bit-flipped filter).
    ChecksumMismatch,
}

impl fmt::Display for SurfRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeysNotStrictlySorted { index } => {
                write!(f, "SuRF input keys not strictly sorted at index {index}")
            }
            Self::TooManyKeys { observed, max } => {
                write!(f, "SuRF key count {observed} exceeds MAX_SURF_KEYS ({max})")
            }
            Self::KeyTooLong {
                index,
                observed,
                max,
            } => write!(
                f,
                "SuRF key at index {index} length {observed} exceeds MAX_SURF_KEY_BYTES ({max})"
            ),
            Self::BudgetExceeded {
                field,
                limit,
                observed,
            } => write!(
                f,
                "SuRF budget exceeded for {field}: observed {observed} > limit {limit}"
            ),
            Self::TruncatedInput => f.write_str("SuRF wire bytes truncated"),
            Self::InvalidStructure(reason) => write!(f, "invalid SuRF structure: {reason}"),
            Self::ChecksumMismatch => f.write_str("SuRF trailing SHA-256 checksum mismatch"),
        }
    }
}

impl std::error::Error for SurfRefusal {}

/// Compact 64-bit-word bitvector with `O(1)` rank and `O(log W)` select.
#[derive(Clone, Debug, Eq, PartialEq)]
struct RankSelectBitVec {
    bit_len: usize,
    words: Vec<u64>,
    /// Prefix popcount strictly before word `i` (`rank_prefix.len() == words.len() + 1`).
    rank_prefix: Vec<u32>,
}

impl RankSelectBitVec {
    fn from_bools(bits: &[bool]) -> Self {
        let bit_len = bits.len();
        let word_count = bit_len.div_ceil(64);
        let mut words = vec![0u64; word_count];
        for (idx, &bit) in bits.iter().enumerate() {
            if bit {
                words[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        Self::from_words(bit_len, words)
    }

    fn from_words(bit_len: usize, mut words: Vec<u64>) -> Self {
        // Mask off any trailing unused bits in the final word for canonical hashing & rank.
        let rem = bit_len % 64;
        if rem != 0
            && let Some(last) = words.last_mut()
        {
            *last &= (1u64 << rem) - 1;
        }
        let mut rank_prefix = Vec::with_capacity(words.len() + 1);
        let mut acc: u32 = 0;
        rank_prefix.push(0);
        for &w in &words {
            acc = acc.saturating_add(w.count_ones());
            rank_prefix.push(acc);
        }
        Self {
            bit_len,
            words,
            rank_prefix,
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> bool {
        if idx >= self.bit_len {
            return false;
        }
        ((self.words[idx / 64] >> (idx % 64)) & 1) != 0
    }

    /// Number of `1` bits strictly before index `idx` (`0..idx`).
    #[inline]
    fn rank1_before(&self, idx: usize) -> usize {
        let clamped = idx.min(self.bit_len);
        let word_idx = clamped / 64;
        let bit_idx = clamped % 64;
        let base = self.rank_prefix[word_idx] as usize;
        if bit_idx == 0 {
            base
        } else {
            let mask = (1u64 << bit_idx) - 1;
            base + (self.words[word_idx] & mask).count_ones() as usize
        }
    }

    /// Number of `0` bits strictly before index `idx` (`0..idx`).
    #[inline]
    fn rank0_before(&self, idx: usize) -> usize {
        let clamped = idx.min(self.bit_len);
        clamped - self.rank1_before(clamped)
    }

    /// Total number of `1` bits in the bitvector.
    #[inline]
    fn total_ones(&self) -> usize {
        *self.rank_prefix.last().unwrap_or(&0) as usize
    }

    /// Total number of `0` bits in the bitvector.
    #[inline]
    fn total_zeros(&self) -> usize {
        self.bit_len - self.total_ones()
    }

    /// Returns the bit position of the `k`-th `1` bit (`0`-indexed).
    fn select1(&self, k: usize) -> Option<usize> {
        if k >= self.total_ones() {
            return None;
        }
        let target = (k as u32) + 1;
        // Binary search the first word whose cumulative ones >= target.
        let mut lo = 0usize;
        let mut hi = self.words.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.rank_prefix[mid + 1] < target {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut rem = (target - self.rank_prefix[lo]) as usize;
        let mut word = self.words[lo];
        while word != 0 {
            let tz = word.trailing_zeros() as usize;
            rem -= 1;
            if rem == 0 {
                let pos = lo * 64 + tz;
                return (pos < self.bit_len).then_some(pos);
            }
            word &= word - 1;
        }
        None
    }

    fn encoded_bytes_len(&self) -> usize {
        4 + self.words.len() * 8
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.bit_len as u32).to_be_bytes());
        for &w in &self.words {
            out.extend_from_slice(&w.to_be_bytes());
        }
    }

    fn decode_from(buf: &[u8], cur: &mut usize) -> Result<Self, SurfRefusal> {
        let bit_len = read_u32(buf, cur)? as usize;
        let word_count = bit_len.div_ceil(64);
        let needed = word_count
            .checked_mul(8)
            .ok_or(SurfRefusal::InvalidStructure(
                "bitvector word count overflow",
            ))?;
        if *cur + needed > buf.len() {
            return Err(SurfRefusal::TruncatedInput);
        }
        let mut words = Vec::with_capacity(word_count);
        for _ in 0..word_count {
            let w = u64::from_be_bytes(
                buf[*cur..*cur + 8]
                    .try_into()
                    .map_err(|_| SurfRefusal::TruncatedInput)?,
            );
            *cur += 8;
            words.push(w);
        }
        Ok(Self::from_words(bit_len, words))
    }
}

/// Pure-Rust LOUDS-Sparse `SuRF-Mixed` succinct range filter.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SurfRangeFilter {
    key_count: u32,
    num_nodes: u32,
    /// True iff the empty key `b""` was inserted as the root prefix key.
    has_empty_key: bool,
    /// Edge byte labels in level-order across all internal nodes.
    labels: Vec<u8>,
    /// `1` iff edge `i` descends to an internal child node; `0` iff edge `i` is a leaf.
    has_child: RankSelectBitVec,
    /// `1` iff edge `i` is the first outgoing edge of its internal node.
    louds: RankSelectBitVec,
    /// `1` iff internal node `v` itself terminates a stored prefix key.
    is_prefix_key: RankSelectBitVec,
    /// 4-bit hash suffixes for prefix keys (`prefix_hashes.len() == is_prefix_key.total_ones()`).
    prefix_hashes: Vec<u8>,
    /// 8-bit `SuRF-Mixed` suffixes for leaves: `(real_nibble << 4) | hash_nibble`.
    leaf_suffixes: Vec<u8>,
}

/// Temporary pointer-based trie node used strictly during construction before
/// level-order LOUDS flattening.
struct BuildNode {
    is_prefix_key: bool,
    prefix_hash_nibble: u8,
    edges: Vec<(u8, BuildEdge)>,
}

enum BuildEdge {
    Child(usize),
    Leaf { mixed_suffix: u8 },
}

impl SurfRangeFilter {
    /// Builds a `SuRF-Mixed` filter over strictly ascending unique keys, enforcing
    /// `MAX_SURF_KEYS` and `max_bytes` pre-allocation ceilings.
    pub fn build<K: AsRef<[u8]>>(sorted_keys: &[K], max_bytes: usize) -> Result<Self, SurfRefusal> {
        let cap = max_bytes.min(MAX_SURF_BYTES);
        if sorted_keys.len() > MAX_SURF_KEYS {
            return Err(SurfRefusal::TooManyKeys {
                observed: sorted_keys.len(),
                max: MAX_SURF_KEYS,
            });
        }
        for (i, key) in sorted_keys.iter().enumerate() {
            let bytes = key.as_ref();
            if bytes.len() > MAX_SURF_KEY_BYTES {
                return Err(SurfRefusal::KeyTooLong {
                    index: i,
                    observed: bytes.len(),
                    max: MAX_SURF_KEY_BYTES,
                });
            }
            if i > 0 && bytes <= sorted_keys[i - 1].as_ref() {
                return Err(SurfRefusal::KeysNotStrictlySorted { index: i });
            }
        }

        if sorted_keys.is_empty() {
            let filter = Self {
                key_count: 0,
                num_nodes: 0,
                has_empty_key: false,
                labels: Vec::new(),
                has_child: RankSelectBitVec::from_bools(&[]),
                louds: RankSelectBitVec::from_bools(&[]),
                is_prefix_key: RankSelectBitVec::from_bools(&[]),
                prefix_hashes: Vec::new(),
                leaf_suffixes: Vec::new(),
            };
            filter.check_size_cap(cap)?;
            return Ok(filter);
        }

        // Special single-empty-key case (`sorted_keys == [b""]`).
        if sorted_keys.len() == 1 && sorted_keys[0].as_ref().is_empty() {
            let filter = Self {
                key_count: 1,
                num_nodes: 0,
                has_empty_key: true,
                labels: Vec::new(),
                has_child: RankSelectBitVec::from_bools(&[]),
                louds: RankSelectBitVec::from_bools(&[]),
                is_prefix_key: RankSelectBitVec::from_bools(&[]),
                prefix_hashes: Vec::new(),
                leaf_suffixes: Vec::new(),
            };
            filter.check_size_cap(cap)?;
            return Ok(filter);
        }

        let slices: Vec<&[u8]> = sorted_keys.iter().map(AsRef::as_ref).collect();
        let has_empty_key = slices[0].is_empty();
        let non_empty: &[&[u8]] = if has_empty_key {
            &slices[1..]
        } else {
            &slices[..]
        };

        let mut build_nodes: Vec<BuildNode> = Vec::new();
        let root_id = build_subtree(non_empty, 0, &mut build_nodes);

        // Flatten via BFS into LOUDS-Sparse arrays.
        let mut labels = Vec::new();
        let mut has_child_bits = Vec::new();
        let mut louds_bits = Vec::new();
        let mut is_prefix_bits = Vec::with_capacity(build_nodes.len());
        let mut prefix_hashes = Vec::new();
        let mut leaf_suffixes = Vec::new();

        let mut queue = VecDeque::with_capacity(build_nodes.len());
        queue.push_back(root_id);
        let mut num_nodes: u32 = 0;

        while let Some(node_id) = queue.pop_front() {
            let node = &build_nodes[node_id];
            num_nodes = num_nodes.saturating_add(1);
            is_prefix_bits.push(node.is_prefix_key);
            if node.is_prefix_key {
                prefix_hashes.push(node.prefix_hash_nibble);
            }
            for (edge_idx, (label, edge)) in node.edges.iter().enumerate() {
                labels.push(*label);
                louds_bits.push(edge_idx == 0);
                match edge {
                    BuildEdge::Child(child_id) => {
                        has_child_bits.push(true);
                        queue.push_back(*child_id);
                    }
                    BuildEdge::Leaf { mixed_suffix } => {
                        has_child_bits.push(false);
                        leaf_suffixes.push(*mixed_suffix);
                    }
                }
            }
        }

        let filter = Self {
            key_count: sorted_keys.len() as u32,
            num_nodes,
            has_empty_key,
            labels,
            has_child: RankSelectBitVec::from_bools(&has_child_bits),
            louds: RankSelectBitVec::from_bools(&louds_bits),
            is_prefix_key: RankSelectBitVec::from_bools(&is_prefix_bits),
            prefix_hashes,
            leaf_suffixes,
        };
        filter.check_size_cap(cap)?;
        Ok(filter)
    }

    /// Number of keys indexed in this filter.
    #[must_use]
    pub const fn key_count(&self) -> usize {
        self.key_count as usize
    }

    /// Exact serialized byte length (including header and trailing SHA-256 footer).
    #[must_use]
    pub fn encoded_bytes_len(&self) -> usize {
        SURF_MAGIC.len()
            + 2
            + 4
            + 4
            + 1
            + 4
            + self.labels.len()
            + self.has_child.encoded_bytes_len()
            + self.louds.encoded_bytes_len()
            + self.is_prefix_key.encoded_bytes_len()
            + 4
            + self.prefix_hashes.len()
            + 4
            + self.leaf_suffixes.len()
            + SHA256_BYTES
    }

    fn check_size_cap(&self, max_bytes: usize) -> Result<(), SurfRefusal> {
        let len = self.encoded_bytes_len();
        if len > max_bytes {
            return Err(SurfRefusal::BudgetExceeded {
                field: "surf_bytes",
                limit: max_bytes,
                observed: len,
            });
        }
        Ok(())
    }

    /// Point-lookup probe (`O(key_prefix)`): checks trie path, 4-bit real next-byte
    /// nibble, AND 4-bit ADR-0003 SHA-256 hash suffix.
    ///
    /// Guarantees **0% false negatives**: returns `true` for every inserted key.
    #[must_use]
    pub fn contains_point(&self, key: &[u8]) -> bool {
        if self.key_count == 0 {
            return false;
        }
        if key.is_empty() {
            return self.has_empty_key;
        }
        if self.num_nodes == 0 {
            return false;
        }

        let mut node = 0usize;
        let mut depth = 0usize;
        loop {
            if depth == key.len() {
                if !self.is_prefix_key.get(node) {
                    return false;
                }
                let p_idx = self.is_prefix_key.rank1_before(node);
                return self.prefix_hashes.get(p_idx).copied() == Some(hash_nibble(key));
            }
            let (start, end) = self.node_edge_range(node);
            let target_byte = key[depth];
            let Ok(offset) = self.labels[start..end].binary_search(&target_byte) else {
                return false;
            };
            let pos = start + offset;
            if self.has_child.get(pos) {
                node = self.has_child.rank1_before(pos) + 1;
                depth += 1;
            } else {
                let leaf_idx = self.has_child.rank0_before(pos);
                let Some(&mixed) = self.leaf_suffixes.get(leaf_idx) else {
                    return false;
                };
                let expected_real = next_real_nibble(key, depth + 1);
                let expected_hash = hash_nibble(key);
                let expected_mixed = (expected_real << 4) | expected_hash;
                return mixed == expected_mixed;
            }
        }
    }

    /// Closed-interval range probe `[low, high]` (`O(key_prefix)`): uses ONLY the
    /// order-preserving trie path and 4-bit real next-byte suffix nibble (STRICTLY
    /// ignoring hash suffix bits per Zhang et al. SIGMOD 2018 §3.2!).
    ///
    /// Guarantees **0% false negatives**: returns `true` whenever at least one
    /// inserted key `k` satisfies `low <= k <= high`.
    #[must_use]
    pub fn range_may_contain(&self, low: &[u8], high: &[u8]) -> bool {
        if self.key_count == 0 || low > high {
            return false;
        }
        if self.has_empty_key && low.is_empty() {
            // Empty key `b""` satisfies `b"" <= high` for every `high`.
            return true;
        }
        if self.num_nodes == 0 {
            return false;
        }

        let Some(candidate) = self.first_entry_could_be_ge(low) else {
            return false;
        };
        entry_could_be_le(&candidate, high)
    }

    /// Encodes this filter into versioned `FGSURF01` wire bytes with a trailing
    /// canonical SHA-256 integrity footer.
    pub fn encode_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, SurfRefusal> {
        let cap = max_bytes.min(MAX_SURF_BYTES);
        self.check_size_cap(cap)?;
        let total = self.encoded_bytes_len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(SURF_MAGIC);
        out.extend_from_slice(&SURF_VERSION.to_be_bytes());
        out.extend_from_slice(&self.key_count.to_be_bytes());
        out.extend_from_slice(&self.num_nodes.to_be_bytes());
        out.push(u8::from(self.has_empty_key));
        out.extend_from_slice(&(self.labels.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.labels);
        self.has_child.encode_into(&mut out);
        self.louds.encode_into(&mut out);
        self.is_prefix_key.encode_into(&mut out);
        out.extend_from_slice(&(self.prefix_hashes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.prefix_hashes);
        out.extend_from_slice(&(self.leaf_suffixes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.leaf_suffixes);
        let footer = sha256_digest(&out);
        out.extend_from_slice(&footer);
        Ok(out)
    }

    /// Decodes and validates a `FGSURF01` wire filter, failing closed on checksum
    /// mismatch, truncation, budget overflow, or corrupt LOUDS invariants.
    pub fn decode_bounded(bytes: &[u8], max_bytes: usize) -> Result<Self, SurfRefusal> {
        let cap = max_bytes.min(MAX_SURF_BYTES);
        if bytes.len() > cap {
            return Err(SurfRefusal::BudgetExceeded {
                field: "decode_bytes",
                limit: cap,
                observed: bytes.len(),
            });
        }
        let min_len = SURF_MAGIC.len() + 2 + 4 + 4 + 1 + SHA256_BYTES;
        if bytes.len() < min_len {
            return Err(SurfRefusal::TruncatedInput);
        }
        let payload_len = bytes.len() - SHA256_BYTES;
        let expected_footer = sha256_digest(&bytes[..payload_len]);
        if expected_footer.as_slice() != &bytes[payload_len..] {
            return Err(SurfRefusal::ChecksumMismatch);
        }
        let body = &bytes[..payload_len];
        if &body[..8] != SURF_MAGIC {
            return Err(SurfRefusal::InvalidStructure("bad magic"));
        }
        let mut cur = 8usize;
        let version = read_u16(body, &mut cur)?;
        if version != SURF_VERSION {
            return Err(SurfRefusal::InvalidStructure("unsupported version"));
        }
        let key_count = read_u32(body, &mut cur)?;
        if key_count as usize > MAX_SURF_KEYS {
            return Err(SurfRefusal::TooManyKeys {
                observed: key_count as usize,
                max: MAX_SURF_KEYS,
            });
        }
        let num_nodes = read_u32(body, &mut cur)?;
        let has_empty_byte = read_u8(body, &mut cur)?;
        let has_empty_key = match has_empty_byte {
            0 => false,
            1 => true,
            _ => return Err(SurfRefusal::InvalidStructure("invalid has_empty_key flag")),
        };
        let labels_len = read_u32(body, &mut cur)? as usize;
        if cur + labels_len > body.len() {
            return Err(SurfRefusal::TruncatedInput);
        }
        let labels = body[cur..cur + labels_len].to_vec();
        cur += labels_len;

        let has_child = RankSelectBitVec::decode_from(body, &mut cur)?;
        let louds = RankSelectBitVec::decode_from(body, &mut cur)?;
        let is_prefix_key = RankSelectBitVec::decode_from(body, &mut cur)?;

        let prefix_hashes_len = read_u32(body, &mut cur)? as usize;
        if cur + prefix_hashes_len > body.len() {
            return Err(SurfRefusal::TruncatedInput);
        }
        let prefix_hashes = body[cur..cur + prefix_hashes_len].to_vec();
        cur += prefix_hashes_len;

        let leaf_suffixes_len = read_u32(body, &mut cur)? as usize;
        if cur + leaf_suffixes_len > body.len() {
            return Err(SurfRefusal::TruncatedInput);
        }
        let leaf_suffixes = body[cur..cur + leaf_suffixes_len].to_vec();
        cur += leaf_suffixes_len;

        if cur != body.len() {
            return Err(SurfRefusal::InvalidStructure("trailing unparsed bytes"));
        }

        // Validate LOUDS structural consistency so queries can never panic or index OOB.
        if has_child.bit_len != labels.len() || louds.bit_len != labels.len() {
            return Err(SurfRefusal::InvalidStructure(
                "has_child/louds length mismatch with labels",
            ));
        }
        if is_prefix_key.bit_len != num_nodes as usize {
            return Err(SurfRefusal::InvalidStructure(
                "is_prefix_key length mismatch with num_nodes",
            ));
        }
        if louds.total_ones() != num_nodes as usize {
            return Err(SurfRefusal::InvalidStructure(
                "louds ones count mismatch with num_nodes",
            ));
        }
        if num_nodes > 0 && !louds.get(0) {
            return Err(SurfRefusal::InvalidStructure(
                "louds[0] must be 1 for non-empty trie",
            ));
        }
        if num_nodes > 0 && has_child.total_ones() + 1 != num_nodes as usize {
            return Err(SurfRefusal::InvalidStructure(
                "has_child internal edge count mismatch with num_nodes",
            ));
        }
        if has_child.total_zeros() != leaf_suffixes.len() {
            return Err(SurfRefusal::InvalidStructure(
                "leaf_suffixes count mismatch with leaf edges",
            ));
        }
        if is_prefix_key.total_ones() != prefix_hashes.len() {
            return Err(SurfRefusal::InvalidStructure(
                "prefix_hashes count mismatch with is_prefix_key",
            ));
        }

        // Verify per-node labels are strictly sorted so binary_search is always sound.
        for node in 0..(num_nodes as usize) {
            let start = louds
                .select1(node)
                .ok_or(SurfRefusal::InvalidStructure("missing louds node start"))?;
            let end = if node + 1 < num_nodes as usize {
                louds
                    .select1(node + 1)
                    .ok_or(SurfRefusal::InvalidStructure("missing louds node end"))?
            } else {
                labels.len()
            };
            if start >= end {
                return Err(SurfRefusal::InvalidStructure("empty internal node"));
            }
            if !labels[start..end].windows(2).all(|w| w[0] < w[1]) {
                return Err(SurfRefusal::InvalidStructure(
                    "node edge labels not strictly ascending",
                ));
            }
        }

        Ok(Self {
            key_count,
            num_nodes,
            has_empty_key,
            labels,
            has_child,
            louds,
            is_prefix_key,
            prefix_hashes,
            leaf_suffixes,
        })
    }

    fn node_edge_range(&self, node: usize) -> (usize, usize) {
        let start = self
            .louds
            .select1(node)
            .expect("valid LOUDS internal node index");
        let end = if node + 1 < self.num_nodes as usize {
            self.louds
                .select1(node + 1)
                .expect("valid LOUDS next node index")
        } else {
            self.labels.len()
        };
        (start, end)
    }

    /// Finds the lexicographically smallest trie entry (exact prefix key or leaf)
    /// whose interval of possible keys could contain a key `>= low`.
    fn first_entry_could_be_ge(&self, low: &[u8]) -> Option<TrieEntry> {
        // Stack entries store `(next_sibling_pos, end_pos, prefix_len_at_node)` for backtracking.
        let mut backtrack: Vec<(usize, usize, usize)> = Vec::with_capacity(low.len() + 1);
        let mut prefix: Vec<u8> = Vec::with_capacity(low.len() + 8);
        let mut node = 0usize;
        let mut depth = 0usize;

        loop {
            if depth == low.len() {
                if self.is_prefix_key.get(node) {
                    return Some(TrieEntry {
                        prefix,
                        kind: TrieEntryKind::ExactPrefixKey,
                    });
                }
                let (start, _end) = self.node_edge_range(node);
                return self.descend_leftmost_from_edge(start, prefix);
            }

            let (start, end) = self.node_edge_range(node);
            let target = low[depth];
            match self.labels[start..end].binary_search(&target) {
                Ok(offset) => {
                    let pos = start + offset;
                    if pos + 1 < end {
                        backtrack.push((pos + 1, end, prefix.len()));
                    }
                    prefix.push(target);
                    if self.has_child.get(pos) {
                        node = self.has_child.rank1_before(pos) + 1;
                        depth += 1;
                    } else {
                        let leaf_idx = self.has_child.rank0_before(pos);
                        let real_nibble = self.leaf_suffixes[leaf_idx] >> 4;
                        let candidate = TrieEntry {
                            prefix: prefix.clone(),
                            kind: TrieEntryKind::Leaf { real_nibble },
                        };
                        if entry_could_be_ge(&candidate, low) {
                            return Some(candidate);
                        }
                        // This leaf is strictly `< low`; backtrack to nearest right sibling.
                        if let Some((sib_pos, _sib_end, trunc_len)) = backtrack.pop() {
                            prefix.truncate(trunc_len);
                            return self.descend_leftmost_from_edge(sib_pos, prefix);
                        }
                        return None;
                    }
                }
                Err(ins) => {
                    let pos = start + ins;
                    if pos < end {
                        return self.descend_leftmost_from_edge(pos, prefix);
                    }
                    if let Some((sib_pos, _sib_end, trunc_len)) = backtrack.pop() {
                        prefix.truncate(trunc_len);
                        return self.descend_leftmost_from_edge(sib_pos, prefix);
                    }
                    return None;
                }
            }
        }
    }

    fn descend_leftmost_from_edge(
        &self,
        mut edge_pos: usize,
        mut prefix: Vec<u8>,
    ) -> Option<TrieEntry> {
        loop {
            prefix.push(self.labels[edge_pos]);
            if !self.has_child.get(edge_pos) {
                let leaf_idx = self.has_child.rank0_before(edge_pos);
                let real_nibble = self.leaf_suffixes[leaf_idx] >> 4;
                return Some(TrieEntry {
                    prefix,
                    kind: TrieEntryKind::Leaf { real_nibble },
                });
            }
            let child_node = self.has_child.rank1_before(edge_pos) + 1;
            if self.is_prefix_key.get(child_node) {
                return Some(TrieEntry {
                    prefix,
                    kind: TrieEntryKind::ExactPrefixKey,
                });
            }
            let (start, _end) = self.node_edge_range(child_node);
            edge_pos = start;
        }
    }
}

/// Deterministic point lookup over a sorted pack/delta index using an optional
/// [`SurfRangeFilter`] with exact binary-search fallback (also supports `--surf-filter off`
/// when `filter` is `None`).
#[must_use]
pub fn point_lookup_with_exact_fallback<K: AsRef<[u8]>>(
    filter: Option<&SurfRangeFilter>,
    sorted_keys: &[K],
    target: &[u8],
) -> Option<usize> {
    if let Some(surf) = filter
        && !surf.contains_point(target)
    {
        return None;
    }
    sorted_keys
        .binary_search_by(|k| k.as_ref().cmp(target))
        .ok()
}

/// Deterministic closed-range existence check over a sorted pack/delta index
/// using an optional [`SurfRangeFilter`] with exact binary-search fallback.
#[must_use]
pub fn range_exists_with_exact_fallback<K: AsRef<[u8]>>(
    filter: Option<&SurfRangeFilter>,
    sorted_keys: &[K],
    low: &[u8],
    high: &[u8],
) -> bool {
    if low > high {
        return false;
    }
    if let Some(surf) = filter
        && !surf.range_may_contain(low, high)
    {
        return false;
    }
    let idx = sorted_keys.partition_point(|k| k.as_ref() < low);
    sorted_keys.get(idx).is_some_and(|k| k.as_ref() <= high)
}

#[derive(Clone, Debug)]
struct TrieEntry {
    prefix: Vec<u8>,
    kind: TrieEntryKind,
}

#[derive(Clone, Copy, Debug)]
enum TrieEntryKind {
    ExactPrefixKey,
    Leaf { real_nibble: u8 },
}

/// True iff the true stored key represented by `entry` could satisfy `K >= low`.
fn entry_could_be_ge(entry: &TrieEntry, low: &[u8]) -> bool {
    let d = entry.prefix.len();
    let cmp_len = d.min(low.len());
    match entry.prefix[..cmp_len].cmp(&low[..cmp_len]) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => match entry.kind {
            TrieEntryKind::ExactPrefixKey => d >= low.len(),
            TrieEntryKind::Leaf { real_nibble } => {
                if low.len() <= d {
                    true
                } else {
                    let low_nib = low[d] >> 4;
                    real_nibble >= low_nib
                }
            }
        },
    }
}

/// True iff the true stored key represented by `entry` could satisfy `K <= high`.
fn entry_could_be_le(entry: &TrieEntry, high: &[u8]) -> bool {
    let d = entry.prefix.len();
    let cmp_len = d.min(high.len());
    match entry.prefix[..cmp_len].cmp(&high[..cmp_len]) {
        Ordering::Less => true,
        Ordering::Greater => false,
        Ordering::Equal => match entry.kind {
            TrieEntryKind::ExactPrefixKey => d <= high.len(),
            TrieEntryKind::Leaf { real_nibble } => match high.len().cmp(&d) {
                Ordering::Less => false,
                Ordering::Equal => real_nibble == 0,
                Ordering::Greater => {
                    let high_nib = high[d] >> 4;
                    real_nibble <= high_nib
                }
            },
        },
    }
}

fn build_subtree(keys: &[&[u8]], depth: usize, nodes: &mut Vec<BuildNode>) -> usize {
    let node_id = nodes.len();
    nodes.push(BuildNode {
        is_prefix_key: false,
        prefix_hash_nibble: 0,
        edges: Vec::new(),
    });

    let mut idx = 0usize;
    if keys[0].len() == depth {
        nodes[node_id].is_prefix_key = true;
        nodes[node_id].prefix_hash_nibble = hash_nibble(keys[0]);
        idx = 1;
    }

    let mut edges = Vec::new();
    while idx < keys.len() {
        let b = keys[idx][depth];
        let start = idx;
        idx += 1;
        while idx < keys.len() && keys[idx][depth] == b {
            idx += 1;
        }
        let group = &keys[start..idx];
        if group.len() == 1 {
            let key = group[0];
            let real_nib = next_real_nibble(key, depth + 1);
            let hash_nib = hash_nibble(key);
            edges.push((
                b,
                BuildEdge::Leaf {
                    mixed_suffix: (real_nib << 4) | hash_nib,
                },
            ));
        } else {
            let child_id = build_subtree(group, depth + 1, nodes);
            edges.push((b, BuildEdge::Child(child_id)));
        }
    }
    nodes[node_id].edges = edges;
    node_id
}

#[inline]
fn next_real_nibble(key: &[u8], idx: usize) -> u8 {
    key.get(idx).map_or(0, |b| b >> 4)
}

#[inline]
fn hash_nibble(key: &[u8]) -> u8 {
    sha256_digest(key)[0] & 0x0F
}

fn read_u8(buf: &[u8], cur: &mut usize) -> Result<u8, SurfRefusal> {
    if *cur + 1 > buf.len() {
        return Err(SurfRefusal::TruncatedInput);
    }
    let val = buf[*cur];
    *cur += 1;
    Ok(val)
}

fn read_u16(buf: &[u8], cur: &mut usize) -> Result<u16, SurfRefusal> {
    if *cur + 2 > buf.len() {
        return Err(SurfRefusal::TruncatedInput);
    }
    let val = u16::from_be_bytes([buf[*cur], buf[*cur + 1]]);
    *cur += 2;
    Ok(val)
}

fn read_u32(buf: &[u8], cur: &mut usize) -> Result<u32, SurfRefusal> {
    if *cur + 4 > buf.len() {
        return Err(SurfRefusal::TruncatedInput);
    }
    let val = u32::from_be_bytes([buf[*cur], buf[*cur + 1], buf[*cur + 2], buf[*cur + 3]]);
    *cur += 4;
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_sorted_oids(count: usize, oid_len: usize, salt: u8) -> Vec<Vec<u8>> {
        let mut keys = Vec::with_capacity(count);
        let mut buf = [0u8; 9];
        buf[0] = salt;
        for i in 0..count {
            buf[1..9].copy_from_slice(&(i as u64).to_be_bytes());
            let d = sha256_digest(&buf);
            keys.push(d[..oid_len].to_vec());
        }
        keys.sort();
        keys.dedup();
        keys
    }

    #[test]
    fn zero_false_negatives_and_low_fp_rate_across_100k_sha1_and_sha256_oids() {
        for (oid_len, salt) in [(20usize, 0x11u8), (32usize, 0x22u8)] {
            let keys = generate_sorted_oids(100_000, oid_len, salt);
            let filter = SurfRangeFilter::build(&keys, MAX_SURF_BYTES).expect("build 100k SuRF");
            assert_eq!(filter.key_count(), keys.len());

            // 1. Round-trip wire encode/decode with SHA-256 footer integrity.
            let encoded = filter
                .encode_bounded(MAX_SURF_BYTES)
                .expect("encode 100k SuRF");
            let decoded =
                SurfRangeFilter::decode_bounded(&encoded, MAX_SURF_BYTES).expect("decode 100k");
            assert_eq!(decoded, filter);

            // Bit-flip corruption MUST fail closed with ChecksumMismatch!
            let mut corrupted = encoded.clone();
            let mid = corrupted.len() / 2;
            corrupted[mid] ^= 0x01;
            assert_eq!(
                SurfRangeFilter::decode_bounded(&corrupted, MAX_SURF_BYTES),
                Err(SurfRefusal::ChecksumMismatch)
            );

            // 2. STRICT 0% FALSE NEGATIVES on ALL 100,000 inserted keys!
            for (idx, key) in keys.iter().enumerate() {
                assert!(
                    decoded.contains_point(key),
                    "FALSE NEGATIVE on inserted key #{idx} (oid_len={oid_len})"
                );
                assert!(
                    decoded.range_may_contain(key, key),
                    "FALSE NEGATIVE on singleton range [k, k] #{idx} (oid_len={oid_len})"
                );
                if idx % 2000 == 0 {
                    assert_eq!(
                        point_lookup_with_exact_fallback(Some(&decoded), &keys, key),
                        Some(idx)
                    );
                }
            }

            // 3. Negative point probes: < 1% FP rate on 10,000 absent OIDs!
            let absent = generate_sorted_oids(10_000, oid_len, salt ^ 0xFF);
            let mut point_fps = 0usize;
            for probe in &absent {
                if decoded.contains_point(probe) {
                    point_fps += 1;
                }
                assert_eq!(
                    point_lookup_with_exact_fallback(Some(&decoded), &keys, probe),
                    None
                );
            }
            assert!(
                point_fps < 100,
                "SuRF-Mixed point FP rate too high for oid_len={oid_len}: {point_fps}/10000"
            );

            // 4. Exhaustive 0% FN range-query check on 2,000 intervals spanning
            //    present, empty-gap, and boundary ranges!
            for step in 0..2000usize {
                let i = (step * 47) % (keys.len() - 2);
                // Present range spanning keys[i]..=keys[i+1]
                assert!(decoded.range_may_contain(&keys[i], &keys[i + 1]));
                assert!(range_exists_with_exact_fallback(
                    Some(&decoded),
                    &keys,
                    &keys[i],
                    &keys[i + 1]
                ));
                // Slightly widened range around keys[i]
                let mut low = keys[i].clone();
                if low[oid_len - 1] > 0 {
                    low[oid_len - 1] -= 1;
                }
                let mut high = keys[i].clone();
                if high[oid_len - 1] < 0xFF {
                    high[oid_len - 1] += 1;
                }
                assert!(
                    decoded.range_may_contain(&low, &high),
                    "FALSE NEGATIVE on bracketing range at {i}"
                );
            }
        }
    }

    #[test]
    fn variable_length_prefix_keys_and_budget_caps_preserve_zero_false_negatives() {
        let keys: Vec<&[u8]> = vec![
            b"",
            b"a",
            b"aa",
            b"aaa",
            b"ab",
            b"b",
            b"ba\x00",
            b"ba\x0f",
            b"ba\x10",
            b"bb",
            b"z\xff\xff",
        ];
        let filter = SurfRangeFilter::build(&keys, MAX_SURF_BYTES).expect("build prefix keys");
        for k in &keys {
            assert!(filter.contains_point(k), "FN on {k:?}");
            assert!(filter.range_may_contain(k, k), "range FN on {k:?}");
        }
        // Exhaustively check all probe pairs against exact oracle for 0% false negatives.
        let probes: [&[u8]; 12] = [
            b"", b"a", b"a0", b"aa", b"ab", b"ac", b"b", b"ba", b"ba\x08", b"ba\x10", b"ba\x20",
            b"zz",
        ];
        for &lo in &probes {
            for &hi in &probes {
                let exact = range_exists_with_exact_fallback(None, &keys, lo, hi);
                let surf = filter.range_may_contain(lo, hi);
                if exact {
                    assert!(surf, "RANGE FALSE NEGATIVE for [{lo:?}, {hi:?}]");
                }
                assert_eq!(
                    range_exists_with_exact_fallback(Some(&filter), &keys, lo, hi),
                    exact
                );
            }
        }

        // Pre-allocation budget refusal when max_bytes is tiny.
        assert!(matches!(
            SurfRangeFilter::build(&keys, 16),
            Err(SurfRefusal::BudgetExceeded { .. })
        ));
        // Unsorted keys fail closed.
        assert_eq!(
            SurfRangeFilter::build(&[b"bb", b"aa"], MAX_SURF_BYTES),
            Err(SurfRefusal::KeysNotStrictlySorted { index: 1 })
        );
    }
}
