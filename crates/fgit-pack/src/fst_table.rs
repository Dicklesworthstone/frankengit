//! Pure-Rust `#![forbid(unsafe_code)]` minimal-suffix Finite-State Transducer (FST)
//! ref/path prefix table (`frankengit-yjtl`, `A1`, `alien_cs_graveyard §7.17`).
//!
//! Compresses sorted ref names (`refs/heads/...`, `refs/tags/...`) and repository
//! tree paths (`crates/fgit-pack/src/writer.rs`) into a compact acyclic transducer
//! mapping byte keys to dense `u32` object/cluster ordinals:
//!
//! - Incremental Daciuk/Mihov minimal-suffix sharing merges identical suffixes
//!   (such as `.rs`, `/mod.rs`, `refs/heads/`) into shared compiled states.
//! - Exact `O(|key|)` lookup with zero heap allocation on the query path.
//! - Deterministic lexicographic `prefix_scan(prefix, limit)` for prefix clustering.
//! - Versioned binary framing with magic `FGFST1\0\0` and trailing ADR-0003
//!   `fgit_crypto::sha256_digest` integrity checksum.

use core::fmt;
use std::collections::BTreeMap;

use fgit_crypto::sha256_digest;

const FST_MAGIC: &[u8; 8] = b"FGFST1\0\0";
const FST_VERSION: u16 = 1;
const SHA256_BYTES: usize = 32;

/// Maximum key byte length admitted into an [`FstRefPathTable`].
pub const MAX_FST_KEY_BYTES: usize = 4_096;

/// Default maximum encoded byte size of an [`FstRefPathTable`] (`32 MiB`).
pub const MAX_FST_BYTES: usize = 32 * 1024 * 1024;

/// Typed refusal returned by FST construction or bounded decoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FstRefusal {
    /// Keys were not inserted in strictly ascending lexicographic byte order.
    UnsortedOrDuplicateKey,
    /// Single key exceeded [`MAX_FST_KEY_BYTES`].
    KeyTooLong {
        /// Maximum permitted key length.
        limit: usize,
        /// Observed key length.
        observed: usize,
    },
    /// Encoded or decoded size exceeded pre-allocation ceiling.
    BudgetExceeded {
        /// Hard byte or state ceiling.
        limit: usize,
        /// Observed size.
        observed: usize,
    },
    /// Wire header magic/version mismatch.
    InvalidHeader,
    /// Stream ended before declared structures completed.
    TruncatedInput,
    /// Trailing SHA-256 checksum failed verification.
    ChecksumMismatch,
    /// Decoded transition referenced an out-of-bounds or cyclic state ID.
    InvalidStateTarget,
}

impl fmt::Display for FstRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsortedOrDuplicateKey => {
                f.write_str("fst keys must be strictly ascending without duplicates")
            }
            Self::KeyTooLong { limit, observed } => {
                write!(f, "fst key too long: {observed} > {limit}")
            }
            Self::BudgetExceeded { limit, observed } => {
                write!(f, "fst budget exceeded: {observed} > {limit}")
            }
            Self::InvalidHeader => f.write_str("fst invalid magic or version"),
            Self::TruncatedInput => f.write_str("fst truncated binary input"),
            Self::ChecksumMismatch => f.write_str("fst sha256 checksum mismatch"),
            Self::InvalidStateTarget => f.write_str("fst invalid or non-acyclic state target"),
        }
    }
}

impl std::error::Error for FstRefusal {}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct CompiledEdge {
    byte: u8,
    output: u32,
    target: u32,
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct CompiledState {
    is_final: bool,
    final_output: u32,
    edges: Vec<CompiledEdge>,
}

#[derive(Default)]
struct UnfinishedState {
    is_final: bool,
    final_output: u32,
    edges: Vec<(u8, u32, u32)>,
}

/// Incremental builder constructing a minimal-suffix [`FstRefPathTable`] from
/// lexicographically sorted `(key, value)` pairs.
pub struct FstTableBuilder {
    max_bytes: usize,
    entry_count: u32,
    prev_key: Option<Vec<u8>>,
    frontier: Vec<UnfinishedState>,
    states: Vec<CompiledState>,
    registry: BTreeMap<CompiledState, u32>,
}

impl FstTableBuilder {
    /// Creates a new builder bounded by `max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            entry_count: 0,
            prev_key: None,
            frontier: vec![UnfinishedState::default()],
            states: Vec::new(),
            registry: BTreeMap::new(),
        }
    }

    /// Inserts one `(key, value)` pair; `key` MUST be strictly greater than the
    /// previously inserted key in unsigned byte order.
    ///
    /// # Errors
    ///
    /// Refuses unsorted/duplicate keys or keys exceeding [`MAX_FST_KEY_BYTES`].
    pub fn insert(&mut self, key: &[u8], value: u32) -> Result<(), FstRefusal> {
        if key.len() > MAX_FST_KEY_BYTES {
            return Err(FstRefusal::KeyTooLong {
                limit: MAX_FST_KEY_BYTES,
                observed: key.len(),
            });
        }
        let common_prefix = match &self.prev_key {
            None => 0,
            Some(prev) => {
                if key <= prev.as_slice() {
                    return Err(FstRefusal::UnsortedOrDuplicateKey);
                }
                prev.iter()
                    .zip(key.iter())
                    .take_while(|(a, b)| a == b)
                    .count()
            }
        };

        // Compile states past the shared prefix (bottom-up suffix deduplication).
        self.compile_from(common_prefix);

        // Push value onto the shared prefix while maintaining exact additive
        // Mealy transducer outputs (`sum(edge outputs along path) + final_output == value`).
        let mut remaining = value;
        for depth in 0..common_prefix {
            let state = &mut self.frontier[depth];
            let last_edge = state.edges.last_mut().expect("common prefix edge exists");
            let common_out = last_edge.1.min(remaining);
            let push_down = last_edge.1 - common_out;
            last_edge.1 = common_out;
            remaining -= common_out;
            if push_down > 0 {
                let child = &mut self.frontier[depth + 1];
                for edge in &mut child.edges {
                    edge.1 = edge.1.saturating_add(push_down);
                }
                if child.is_final {
                    child.final_output = child.final_output.saturating_add(push_down);
                }
            }
        }

        // Extend frontier along the new suffix of `key` after push-down completes.
        for (offset, &byte) in key[common_prefix..].iter().enumerate() {
            let edge_out = if offset == 0 { remaining } else { 0 };
            self.frontier
                .last_mut()
                .expect("frontier non-empty")
                .edges
                .push((byte, edge_out, 0));
            self.frontier.push(UnfinishedState::default());
        }

        let leaf = self.frontier.last_mut().expect("leaf exists");
        leaf.is_final = true;
        if common_prefix == key.len() {
            leaf.final_output = remaining;
        } else {
            leaf.final_output = 0;
        }

        self.prev_key = Some(key.to_vec());
        self.entry_count = self.entry_count.saturating_add(1);
        Ok(())
    }

    /// Finalizes and returns the minimal compiled [`FstRefPathTable`].
    ///
    /// # Errors
    ///
    /// Refuses if the compiled table exceeds `max_bytes`.
    pub fn finish(mut self) -> Result<FstRefPathTable, FstRefusal> {
        self.compile_from(0);
        let root_state = self.frontier.pop().expect("root frontier state exists");
        let root_id = self.intern_state(root_state);
        let table = FstRefPathTable {
            root: root_id,
            entry_count: self.entry_count,
            states: self.states,
        };
        let encoded_len = table.encoded_bytes_len();
        if encoded_len > self.max_bytes {
            return Err(FstRefusal::BudgetExceeded {
                limit: self.max_bytes,
                observed: encoded_len,
            });
        }
        Ok(table)
    }

    fn compile_from(&mut self, prefix_len: usize) {
        while self.frontier.len() > prefix_len + 1 {
            let finished = self.frontier.pop().expect("state above prefix exists");
            let child_id = self.intern_state(finished);
            let parent = self.frontier.last_mut().expect("parent exists");
            let last_edge = parent.edges.last_mut().expect("parent edge exists");
            last_edge.2 = child_id;
        }
    }

    fn intern_state(&mut self, state: UnfinishedState) -> u32 {
        let compiled = CompiledState {
            is_final: state.is_final,
            final_output: state.final_output,
            edges: state
                .edges
                .into_iter()
                .map(|(byte, output, target)| CompiledEdge {
                    byte,
                    output,
                    target,
                })
                .collect(),
        };
        if let Some(&existing_id) = self.registry.get(&compiled) {
            return existing_id;
        }
        let id = self.states.len() as u32;
        self.registry.insert(compiled.clone(), id);
        self.states.push(compiled);
        id
    }
}

/// Immutable minimal-suffix FST mapping sorted ref/path byte keys to `u32` values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FstRefPathTable {
    root: u32,
    entry_count: u32,
    states: Vec<CompiledState>,
}

impl FstRefPathTable {
    /// Builds an empty FST table.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            root: 0,
            entry_count: 0,
            states: vec![CompiledState {
                is_final: false,
                final_output: 0,
                edges: Vec::new(),
            }],
        }
    }

    /// Number of key/value entries stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.entry_count as usize
    }

    /// Whether the FST holds zero entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Number of deduplicated states in the compiled transducer DAG.
    #[must_use]
    pub fn state_count(&self) -> usize {
        self.states.len()
    }

    /// Exact `O(|key|)` lookup with zero heap allocations.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<u32> {
        let mut cur = self.root as usize;
        let mut acc: u32 = 0;
        for &byte in key {
            let state = self.states.get(cur)?;
            let idx = state.edges.binary_search_by_key(&byte, |e| e.byte).ok()?;
            let edge = &state.edges[idx];
            acc = acc.checked_add(edge.output)?;
            cur = edge.target as usize;
        }
        let leaf = self.states.get(cur)?;
        if leaf.is_final {
            acc.checked_add(leaf.final_output)
        } else {
            None
        }
    }

    /// Deterministic lexicographic prefix scan returning up to `limit` `(key, value)` pairs.
    #[must_use]
    pub fn prefix_scan(&self, prefix: &[u8], limit: usize) -> Vec<(Vec<u8>, u32)> {
        if limit == 0 || self.states.is_empty() {
            return Vec::new();
        }
        let mut cur = self.root as usize;
        let mut acc: u32 = 0;
        for &byte in prefix {
            let Some(state) = self.states.get(cur) else {
                return Vec::new();
            };
            let Ok(idx) = state.edges.binary_search_by_key(&byte, |e| e.byte) else {
                return Vec::new();
            };
            let edge = &state.edges[idx];
            acc = acc.saturating_add(edge.output);
            cur = edge.target as usize;
        }

        let mut results = Vec::new();
        let mut buf = prefix.to_vec();
        self.dfs_collect(cur, acc, &mut buf, limit, &mut results);
        results
    }

    fn dfs_collect(
        &self,
        state_id: usize,
        acc: u32,
        buf: &mut Vec<u8>,
        limit: usize,
        results: &mut Vec<(Vec<u8>, u32)>,
    ) {
        if results.len() >= limit {
            return;
        }
        let Some(state) = self.states.get(state_id) else {
            return;
        };
        if state.is_final {
            results.push((buf.clone(), acc.saturating_add(state.final_output)));
            if results.len() >= limit {
                return;
            }
        }
        for edge in &state.edges {
            buf.push(edge.byte);
            self.dfs_collect(
                edge.target as usize,
                acc.saturating_add(edge.output),
                buf,
                limit,
                results,
            );
            buf.pop();
            if results.len() >= limit {
                return;
            }
        }
    }

    /// Exact serialized byte length including header and trailing SHA-256 checksum.
    #[must_use]
    pub fn encoded_bytes_len(&self) -> usize {
        let mut total = FST_MAGIC.len() + 2 + 4 + 4 + 4;
        for state in &self.states {
            total += 1 + 4 + 2 + state.edges.len() * (1 + 4 + 4);
        }
        total + SHA256_BYTES
    }

    /// Encodes into a versioned, SHA-256-checksummed byte buffer.
    ///
    /// # Errors
    ///
    /// Refuses if encoded size exceeds `max_bytes`.
    pub fn encode_bounded(&self, max_bytes: usize) -> Result<Vec<u8>, FstRefusal> {
        let needed = self.encoded_bytes_len();
        if needed > max_bytes {
            return Err(FstRefusal::BudgetExceeded {
                limit: max_bytes,
                observed: needed,
            });
        }
        let mut out = Vec::with_capacity(needed);
        out.extend_from_slice(FST_MAGIC);
        out.extend_from_slice(&FST_VERSION.to_le_bytes());
        out.extend_from_slice(&self.root.to_le_bytes());
        out.extend_from_slice(&self.entry_count.to_le_bytes());
        out.extend_from_slice(&(self.states.len() as u32).to_le_bytes());
        for state in &self.states {
            out.push(u8::from(state.is_final));
            out.extend_from_slice(&state.final_output.to_le_bytes());
            out.extend_from_slice(&(state.edges.len() as u16).to_le_bytes());
            for edge in &state.edges {
                out.push(edge.byte);
                out.extend_from_slice(&edge.output.to_le_bytes());
                out.extend_from_slice(&edge.target.to_le_bytes());
            }
        }
        let digest = sha256_digest(&out);
        out.extend_from_slice(&digest);
        Ok(out)
    }

    /// Verifies header, budget, trailing SHA-256 checksum, and acyclicity before decoding.
    ///
    /// # Errors
    ///
    /// Fails closed on any truncation, corruption, checksum mismatch, or invalid target.
    pub fn decode_bounded(bytes: &[u8], max_bytes: usize) -> Result<Self, FstRefusal> {
        if bytes.len() > max_bytes {
            return Err(FstRefusal::BudgetExceeded {
                limit: max_bytes,
                observed: bytes.len(),
            });
        }
        let min_len = FST_MAGIC.len() + 2 + 4 + 4 + 4 + SHA256_BYTES;
        if bytes.len() < min_len {
            return Err(FstRefusal::TruncatedInput);
        }
        let payload_len = bytes.len() - SHA256_BYTES;
        let expected = sha256_digest(&bytes[..payload_len]);
        if expected.as_slice() != &bytes[payload_len..] {
            return Err(FstRefusal::ChecksumMismatch);
        }
        let body = &bytes[..payload_len];
        if &body[..8] != FST_MAGIC {
            return Err(FstRefusal::InvalidHeader);
        }
        let mut cur = 8;
        let version = read_u16(body, &mut cur)?;
        if version != FST_VERSION {
            return Err(FstRefusal::InvalidHeader);
        }
        let root = read_u32(body, &mut cur)?;
        let entry_count = read_u32(body, &mut cur)?;
        let state_count = read_u32(body, &mut cur)? as usize;
        if state_count == 0 || (root as usize) >= state_count {
            return Err(FstRefusal::InvalidStateTarget);
        }
        let mut states = Vec::with_capacity(state_count);
        for state_idx in 0..state_count {
            let is_final = read_u8(body, &mut cur)? != 0;
            let final_output = read_u32(body, &mut cur)?;
            let edge_count = read_u16(body, &mut cur)? as usize;
            let mut edges = Vec::with_capacity(edge_count);
            let mut prev_byte: Option<u8> = None;
            for _ in 0..edge_count {
                let byte = read_u8(body, &mut cur)?;
                if let Some(pb) = prev_byte {
                    if byte <= pb {
                        return Err(FstRefusal::UnsortedOrDuplicateKey);
                    }
                }
                prev_byte = Some(byte);
                let output = read_u32(body, &mut cur)?;
                let target = read_u32(body, &mut cur)?;
                // Bottom-up compilation guarantees strictly topological target < state_idx!
                if (target as usize) >= state_idx {
                    return Err(FstRefusal::InvalidStateTarget);
                }
                edges.push(CompiledEdge {
                    byte,
                    output,
                    target,
                });
            }
            states.push(CompiledState {
                is_final,
                final_output,
                edges,
            });
        }
        if cur != body.len() {
            return Err(FstRefusal::TruncatedInput);
        }
        Ok(Self {
            root,
            entry_count,
            states,
        })
    }
}

fn read_u8(bytes: &[u8], cur: &mut usize) -> Result<u8, FstRefusal> {
    if *cur + 1 > bytes.len() {
        return Err(FstRefusal::TruncatedInput);
    }
    let v = bytes[*cur];
    *cur += 1;
    Ok(v)
}

fn read_u16(bytes: &[u8], cur: &mut usize) -> Result<u16, FstRefusal> {
    if *cur + 2 > bytes.len() {
        return Err(FstRefusal::TruncatedInput);
    }
    let v = u16::from_le_bytes([bytes[*cur], bytes[*cur + 1]]);
    *cur += 2;
    Ok(v)
}

fn read_u32(bytes: &[u8], cur: &mut usize) -> Result<u32, FstRefusal> {
    if *cur + 4 > bytes.len() {
        return Err(FstRefusal::TruncatedInput);
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&bytes[*cur..*cur + 4]);
    *cur += 4;
    Ok(u32::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_shares_suffixes_scans_prefixes_and_roundtrips() {
        let mut entries: Vec<(String, u32)> = vec![
            ("crates/fgit-graph/src/lib.rs".into(), 101),
            ("crates/fgit-node/src/lib.rs".into(), 202),
            ("crates/fgit-pack/src/bitmap.rs".into(), 303),
            ("crates/fgit-pack/src/lib.rs".into(), 404),
            ("crates/fgit-pack/src/roaring.rs".into(), 505),
            ("refs/heads/feature/a".into(), 10),
            ("refs/heads/feature/b".into(), 11),
            ("refs/heads/main".into(), 1),
            ("refs/tags/v0.1.0".into(), 900),
            ("refs/tags/v0.2.0".into(), 901),
        ];
        entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));

        let mut builder = FstTableBuilder::new(MAX_FST_BYTES);
        for (k, v) in &entries {
            builder.insert(k.as_bytes(), *v).expect("insert sorted");
        }
        let table = builder.finish().expect("finish fst");
        assert_eq!(table.len(), entries.len());
        // Suffix deduplication ensures far fewer states than naive total character sum!
        let naive_chars: usize = entries.iter().map(|(k, _)| k.len()).sum();
        assert!(table.state_count() < naive_chars);

        for (k, v) in &entries {
            assert_eq!(table.get(k.as_bytes()), Some(*v), "lookup {k}");
        }
        assert_eq!(table.get(b"refs/heads/missing"), None);
        assert_eq!(table.get(b"refs/heads/"), None);

        let pack_scan = table.prefix_scan(b"crates/fgit-pack/", 10);
        assert_eq!(pack_scan.len(), 3);
        assert_eq!(
            pack_scan[0],
            (b"crates/fgit-pack/src/bitmap.rs".to_vec(), 303)
        );
        assert_eq!(
            pack_scan[2],
            (b"crates/fgit-pack/src/roaring.rs".to_vec(), 505)
        );

        let wire = table.encode_bounded(MAX_FST_BYTES).expect("encode");
        let decoded = FstRefPathTable::decode_bounded(&wire, MAX_FST_BYTES).expect("decode");
        assert_eq!(decoded, table);

        // 1-byte tamper MUST fail checksum
        let mut tampered = wire.clone();
        tampered[12] ^= 0x01;
        assert_eq!(
            FstRefPathTable::decode_bounded(&tampered, MAX_FST_BYTES),
            Err(FstRefusal::ChecksumMismatch)
        );
    }

    #[test]
    fn handles_nested_prefix_keys_with_non_monotone_values() {
        let pairs: [(&[u8], u32); 8] = [
            (b"", 77),
            (b"a", 100),
            (b"ab", 3),
            (b"abc", 500),
            (b"abd", 1),
            (b"abde", 999),
            (b"ae", 0),
            (b"b", 42),
        ];
        let mut builder = FstTableBuilder::new(MAX_FST_BYTES);
        for (k, v) in pairs {
            builder.insert(k, v).expect("insert");
        }
        let table = builder.finish().expect("finish");
        for (k, v) in pairs {
            assert_eq!(
                table.get(k),
                Some(v),
                "key {:?}",
                String::from_utf8_lossy(k)
            );
        }
        let scanned = table.prefix_scan(b"ab", 10);
        assert_eq!(
            scanned,
            vec![
                (b"ab".to_vec(), 3),
                (b"abc".to_vec(), 500),
                (b"abd".to_vec(), 1),
                (b"abde".to_vec(), 999),
            ]
        );
    }

    #[test]
    fn refuses_unsorted_or_duplicate_keys() {
        let mut b = FstTableBuilder::new(MAX_FST_BYTES);
        b.insert(b"refs/heads/main", 1).expect("first");
        assert_eq!(
            b.insert(b"refs/heads/main", 2),
            Err(FstRefusal::UnsortedOrDuplicateKey)
        );
        assert_eq!(
            b.insert(b"refs/heads/alpha", 3),
            Err(FstRefusal::UnsortedOrDuplicateKey)
        );
    }
}
