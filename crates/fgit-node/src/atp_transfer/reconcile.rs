//! Compact IBLT / basis-tip set reconciliation and thin-delta segment encoding
//! for ATP-Git (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! Pure Rust, zero unsafe, zero floats, deterministic canonical ordering.
//! Every reconstructed object is still verified against its native SHA-1/SHA-256
//! `GitOid` and SHA-256 `ObjectEnvelope` commitment before quarantine staging.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use fgit_crypto::{DigestHasher, GitObjectKind, Sha256Hasher, git_object_id, sha256_digest};
use fgit_deflate::{DeflateLimits, DeflateProfile, InflateLimits, deflate_zlib, inflate_zlib};
use fgit_git_object::ObjectType;
use fgit_pack::{
    Deadline, DeltaSearch, IndexedDeltaBase, PackLimits, apply_delta, encode_delta_program,
};
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

use super::wire::AtpWireError;

/// Number of independent domain-separated hash positions per IBLT entry.
const IBLT_HASH_COUNT: usize = 3;
/// Hard ceiling on IBLT cells to bound memory and wire bytes prior to allocation.
pub const MAX_IBLT_CELLS: usize = 4_096;
/// Hard ceiling on basis tip OIDs carried in a compact inventory.
pub const MAX_BASIS_TIPS: usize = 256;
/// Hard ceiling on objects decoded from one compact delta segment.
pub const MAX_COMPACT_SEGMENT_OBJECTS: usize = 65_536;
/// Hard ceiling on uncompressed compact segment payload bytes.
pub const MAX_COMPACT_SEGMENT_BYTES: usize = 128 * 1024 * 1024;
/// Sliding base window size per object type for delta search.
const DELTA_WINDOW_SIZE: usize = 16;
/// Maximum number of receiver known-common bases indexed per object type.
const MAX_COMMON_BASES_PER_TYPE: usize = 64;
/// Maximum delta chain depth inside one compact segment.
const MAX_DELTA_CHAIN_DEPTH: u8 = 50;

const RECORD_KIND_BASE: u8 = 0;
const RECORD_KIND_THIN_DELTA: u8 = 1;
const RECORD_KIND_INSEG_DELTA: u8 = 2;

const KIND_COMMIT: u8 = 1;
const KIND_TREE: u8 = 2;
const KIND_BLOB: u8 = 3;
const KIND_TAG: u8 = 4;

/// One cell of a deterministic Invertible Bloom Lookup Table (IBLT).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IbltCell {
    pub count: i32,
    pub oid_xor: [u8; 32],
    pub hash_check_xor: u64,
}

impl Default for IbltCell {
    fn default() -> Self {
        Self {
            count: 0,
            oid_xor: [0_u8; 32],
            hash_check_xor: 0,
        }
    }
}

/// Deterministic, bounded Invertible Bloom Lookup Table over typed `GitOid`s.
///
/// Subtraction (`sender.subtract(receiver)`) followed by peeling recovers the
/// exact symmetric difference (`only_local`, `only_remote`) in one round trip
/// whenever the difference size fits within the cell budget. If peeling does
/// not empty all cells, callers receive `peeled_complete == false` and fall
/// back cleanly without ever accepting an incomplete set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IbltSummary {
    format: GitHashAlgorithm,
    cells: Vec<IbltCell>,
}

/// Result of subtracting and peeling two compatible `IbltSummary` tables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IbltPeelResult {
    /// OIDs present only in the left (sender) table (`count == +1`).
    pub only_left: BTreeSet<GitOid>,
    /// OIDs present only in the right (receiver) table (`count == -1`).
    pub only_right: BTreeSet<GitOid>,
    /// True iff every cell reached zero after peeling (exact symmetric difference).
    pub complete: bool,
}

impl IbltSummary {
    /// Creates an empty IBLT with `cell_count` cells (`IBLT_HASH_COUNT..=MAX_IBLT_CELLS`).
    pub fn empty(format: GitHashAlgorithm, cell_count: usize) -> Result<Self, AtpWireError> {
        if !(IBLT_HASH_COUNT..=MAX_IBLT_CELLS).contains(&cell_count) {
            return Err(AtpWireError::LimitExceeded("iblt cell count"));
        }
        let mut cells = Vec::new();
        cells
            .try_reserve_exact(cell_count)
            .map_err(|_| AtpWireError::LimitExceeded("iblt allocation"))?;
        cells.resize(cell_count, IbltCell::default());
        Ok(Self { format, cells })
    }

    #[must_use]
    pub const fn format(&self) -> GitHashAlgorithm {
        self.format
    }

    #[must_use]
    pub const fn cell_count(&self) -> usize {
        self.cells.len()
    }

    #[must_use]
    pub fn cells(&self) -> &[IbltCell] {
        &self.cells
    }

    /// Inserts one `GitOid` into all `IBLT_HASH_COUNT` distinct cell slots.
    pub fn insert(&mut self, oid: GitOid) -> Result<(), AtpWireError> {
        self.apply_signed(oid, 1)
    }

    fn apply_signed(&mut self, oid: GitOid, delta: i32) -> Result<(), AtpWireError> {
        if oid.algorithm() != self.format {
            return Err(AtpWireError::InvalidFormat(format_tag(oid.algorithm())));
        }
        let key = oid_to_key32(oid);
        let check = oid_hash_check(self.format, &key);
        let positions = iblt_positions(self.format, &key, self.cells.len());
        for pos in positions {
            let cell = &mut self.cells[pos];
            cell.count = cell
                .count
                .checked_add(delta)
                .ok_or(AtpWireError::LimitExceeded("iblt count overflow"))?;
            xor_bytes(&mut cell.oid_xor, &key);
            cell.hash_check_xor ^= check;
        }
        Ok(())
    }

    /// Subtracts `other` from `self` cell-by-cell and peels all pure cells.
    pub fn subtract_and_peel(&self, other: &Self) -> Result<IbltPeelResult, AtpWireError> {
        if self.format != other.format {
            return Err(AtpWireError::InvalidFormat(format_tag(other.format)));
        }
        if self.cells.len() != other.cells.len() {
            return Err(AtpWireError::LimitExceeded("iblt cell count mismatch"));
        }
        let mut diff = Vec::with_capacity(self.cells.len());
        for (l, r) in self.cells.iter().zip(other.cells.iter()) {
            let mut oid_xor = l.oid_xor;
            xor_bytes(&mut oid_xor, &r.oid_xor);
            diff.push(IbltCell {
                count: l
                    .count
                    .checked_sub(r.count)
                    .ok_or(AtpWireError::LimitExceeded("iblt diff overflow"))?,
                oid_xor,
                hash_check_xor: l.hash_check_xor ^ r.hash_check_xor,
            });
        }

        let mut only_left = BTreeSet::new();
        let mut only_right = BTreeSet::new();
        let cell_len = diff.len();
        let mut queue = Vec::new();
        for (idx, cell) in diff.iter().enumerate() {
            if is_pure(self.format, cell) {
                queue.push(idx);
            }
        }
        let mut steps = 0usize;
        let max_steps = cell_len.saturating_mul(4).max(16);
        while let Some(idx) = queue.pop() {
            steps = steps.saturating_add(1);
            if steps > max_steps {
                break;
            }
            let cell = diff[idx];
            if !is_pure(self.format, &cell) {
                continue;
            }
            let sign = cell.count;
            let key = cell.oid_xor;
            let check = cell.hash_check_xor;
            let Some(oid) = key32_to_oid(self.format, &key) else {
                continue;
            };
            if sign == 1 {
                only_left.insert(oid);
            } else {
                only_right.insert(oid);
            }
            let positions = iblt_positions(self.format, &key, cell_len);
            for pos in positions {
                let target = &mut diff[pos];
                let Some(next_count) = target.count.checked_sub(sign) else {
                    return Ok(IbltPeelResult {
                        only_left: BTreeSet::new(),
                        only_right: BTreeSet::new(),
                        complete: false,
                    });
                };
                target.count = next_count;
                xor_bytes(&mut target.oid_xor, &key);
                target.hash_check_xor ^= check;
                if is_pure(self.format, target) {
                    queue.push(pos);
                }
            }
        }

        let complete = diff
            .iter()
            .all(|c| c.count == 0 && c.oid_xor == [0_u8; 32] && c.hash_check_xor == 0);
        Ok(IbltPeelResult {
            only_left,
            only_right,
            complete,
        })
    }

    /// Serializes the IBLT compactly (zero cells skipped via sparse index or packed
    /// and DEFLATE-compressed so sparse/empty tables take only a few bytes).
    pub fn encode_compact(&self) -> Result<Vec<u8>, AtpWireError> {
        let oid_len = self.format.digest_len();
        let mut raw = Vec::new();
        raw.extend_from_slice(&(self.cells.len() as u16).to_be_bytes());
        let non_empty: Vec<(u16, &IbltCell)> = self
            .cells
            .iter()
            .enumerate()
            .filter(|(_, c)| c.count != 0 || c.oid_xor != [0_u8; 32] || c.hash_check_xor != 0)
            .map(|(i, c)| (i as u16, c))
            .collect();
        raw.extend_from_slice(&(non_empty.len() as u16).to_be_bytes());
        for (idx, cell) in non_empty {
            raw.extend_from_slice(&idx.to_be_bytes());
            raw.extend_from_slice(&cell.count.to_be_bytes());
            raw.extend_from_slice(&cell.oid_xor[..oid_len]);
            raw.extend_from_slice(&cell.hash_check_xor.to_be_bytes());
        }
        Ok(raw)
    }

    /// Decodes a compactly encoded IBLT under strict pre-allocation bounds.
    pub fn decode_compact(format: GitHashAlgorithm, raw: &[u8]) -> Result<Self, AtpWireError> {
        if raw.len() < 4 {
            return Err(AtpWireError::Truncated);
        }
        let cell_count = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
        let entry_count = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if !(IBLT_HASH_COUNT..=MAX_IBLT_CELLS).contains(&cell_count) || entry_count > cell_count {
            return Err(AtpWireError::LimitExceeded("iblt wire bounds"));
        }
        let oid_len = format.digest_len();
        let row_bytes = 2 + 4 + oid_len + 8;
        let expected_len = 4usize
            .checked_add(
                entry_count
                    .checked_mul(row_bytes)
                    .ok_or(AtpWireError::LimitExceeded("iblt length overflow"))?,
            )
            .ok_or(AtpWireError::LimitExceeded("iblt length overflow"))?;
        if raw.len() != expected_len {
            return Err(AtpWireError::Truncated);
        }
        let mut table = Self::empty(format, cell_count)?;
        let mut pos = 4usize;
        let mut prev_idx: Option<usize> = None;
        for _ in 0..entry_count {
            let idx = usize::from(u16::from_be_bytes([raw[pos], raw[pos + 1]]));
            pos += 2;
            if idx >= cell_count || prev_idx.is_some_and(|p| idx <= p) {
                return Err(AtpWireError::InvalidObjectOrder);
            }
            prev_idx = Some(idx);
            let count = i32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
            pos += 4;
            if count < 0 {
                return Err(AtpWireError::CorruptPayloadEncoding);
            }
            let mut oid_xor = [0_u8; 32];
            oid_xor[..oid_len].copy_from_slice(&raw[pos..pos + oid_len]);
            pos += oid_len;
            let hash_check_xor = u64::from_be_bytes([
                raw[pos],
                raw[pos + 1],
                raw[pos + 2],
                raw[pos + 3],
                raw[pos + 4],
                raw[pos + 5],
                raw[pos + 6],
                raw[pos + 7],
            ]);
            pos += 8;
            table.cells[idx] = IbltCell {
                count,
                oid_xor,
                hash_check_xor,
            };
        }
        Ok(table)
    }
}

/// Compact segment + basis-tip + IBLT receiver inventory carried in `FGATPI02`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactSegmentInventory {
    /// Receiver's sorted visible ref tip OIDs (enables exact ancestor subtraction in O(tips) bytes).
    pub basis_tips: Vec<GitOid>,
    /// SHA-256 commitment over all receiver visible OIDs (for instant AlreadyInSync detection).
    pub closure_digest: [u8; 32],
    /// Count of receiver visible objects committed by `closure_digest`.
    pub visible_object_count: u32,
    /// Optional bounded IBLT over receiver's visible OIDs (or divergent objects) for 1-RTT peeling.
    pub iblt: Option<IbltSummary>,
}

/// Computes the deterministic SHA-256 digest over a sorted set of `GitOid`s.
#[must_use]
pub fn compute_closure_digest(format: GitHashAlgorithm, sorted_oids: &[GitOid]) -> [u8; 32] {
    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, b"fgit.atp.closure.digest.v2\0");
    DigestHasher::update(&mut hasher, &[format_tag(format)]);
    DigestHasher::update(&mut hasher, &(sorted_oids.len() as u64).to_be_bytes());
    for oid in sorted_oids {
        DigestHasher::update(&mut hasher, oid.as_bytes());
    }
    DigestHasher::finish(hasher)
}

/// Metrics emitted by compact delta-segment encoding.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CompactSegmentStats {
    pub base_records: usize,
    pub delta_records: usize,
    pub thin_base_deltas: usize,
    pub uncompressed_segment_bytes: usize,
    pub compressed_segment_bytes: usize,
}

struct LiveDeadline<'a, F: FnMut() -> bool> {
    live: &'a mut F,
}

impl<F: FnMut() -> bool> Deadline for LiveDeadline<'_, F> {
    fn checkpoint(&mut self) -> bool {
        (self.live)()
    }
}

/// Encodes `missing_objects` into one compact, DEFLATE-compressed delta segment.
///
/// Objects are ordered deterministically by `(object_type, size_desc, oid)` so
/// related blobs/trees sit adjacent in the 10-object sliding window. When
/// `allow_delta_and_compression` is true, each target also searches receiver's
/// known-common `common_bases` of the same `ObjectType` (enabling thin deltas
/// against objects the receiver already owns!). When `allow_delta_and_compression`
/// is false (section 33 fallback), every object is emitted as raw uncompressed `Base`.
pub fn encode_compact_delta_segment(
    format: GitHashAlgorithm,
    missing_objects: &[(GitOid, ObjectType, Vec<u8>)],
    common_bases: &[(GitOid, ObjectType, Vec<u8>)],
    allow_delta_and_compression: bool,
    pack_limits: &PackLimits,
    live: &mut impl FnMut() -> bool,
) -> Result<(Vec<u8>, bool, CompactSegmentStats), AtpWireError> {
    if missing_objects.len() > MAX_COMPACT_SEGMENT_OBJECTS {
        return Err(AtpWireError::LimitExceeded("compact segment object count"));
    }

    // Group and sort deterministically by (type, size desc, oid) for optimal delta locality.
    let mut ordered: Vec<&(GitOid, ObjectType, Vec<u8>)> = missing_objects.iter().collect();
    ordered.sort_by(|a, b| {
        type_rank(a.1)
            .cmp(&type_rank(b.1))
            .then_with(|| b.2.len().cmp(&a.2.len()))
            .then_with(|| a.0.cmp(&b.0))
    });

    type CommonBaseEntry<'a> = (GitOid, &'a [u8], Option<IndexedDeltaBase>);
    let mut common_by_type: BTreeMap<u8, Vec<CommonBaseEntry<'_>>> = BTreeMap::new();
    let mut deadline = LiveDeadline { live };
    if allow_delta_and_compression {
        // Preserve caller-supplied priority order (e.g., basis-tip commit/tree/blob
        // objects first) up to MAX_COMMON_BASES_PER_TYPE per object type.
        let mut seen_common = BTreeSet::new();
        for (oid, kind, body) in common_bases {
            if !seen_common.insert(*oid) || body.len() < 16 {
                continue;
            }
            let bucket = common_by_type.entry(type_rank(*kind)).or_default();
            if bucket.len() >= MAX_COMMON_BASES_PER_TYPE {
                continue;
            }
            let indexed = IndexedDeltaBase::build(body, pack_limits, &mut deadline)
                .ok()
                .flatten();
            bucket.push((*oid, body.as_slice(), indexed));
        }
    }

    // Sliding window of emitted bases/targets within this segment:
    // (segment_index, oid, body, depth, indexed).
    type WindowBaseEntry<'a> = (usize, GitOid, &'a [u8], u8, Option<IndexedDeltaBase>);
    let mut window_by_type: BTreeMap<u8, Vec<WindowBaseEntry<'_>>> = BTreeMap::new();
    let mut stats = CompactSegmentStats::default();
    let mut raw = Vec::new();
    raw.extend_from_slice(&(ordered.len() as u32).to_be_bytes());
    let oid_len = format.digest_len();

    enum ChosenDelta {
        Thin {
            base_oid: GitOid,
            prog: Vec<u8>,
        },
        InSeg {
            base_idx: usize,
            prog: Vec<u8>,
            depth: u8,
        },
    }

    for (current_idx, entry) in ordered.iter().enumerate() {
        let (oid, kind, body) = (entry.0, entry.1, &entry.2);
        if oid.algorithm() != format {
            return Err(AtpWireError::InvalidFormat(format_tag(oid.algorithm())));
        }
        if !(deadline.live)() {
            return Err(AtpWireError::LimitExceeded(
                "cancelled during segment encode",
            ));
        }
        let mut best_cost = body.len();
        let mut best_delta: Option<ChosenDelta> = None;
        if allow_delta_and_compression && body.len() >= 16 {
            let tr = type_rank(kind);

            // 1. Try in-segment sliding window bases (nearest-first; ~2-byte overhead!).
            if let Some(window) = window_by_type.get(&tr) {
                for &(base_idx, base_oid, base_body, base_depth, ref base_index) in
                    window.iter().rev()
                {
                    if base_depth >= MAX_DELTA_CHAIN_DEPTH || base_oid == oid {
                        continue;
                    }
                    let overhead = 2usize;
                    if best_cost <= overhead + 2 {
                        break;
                    }
                    let prog_bound = best_cost - overhead;
                    if let Ok(Some(prog)) = encode_delta_program(
                        base_body,
                        body,
                        DeltaSearch::IndexedBlocks,
                        base_index.as_ref(),
                        prog_bound,
                        &mut deadline,
                    ) && prog.len().saturating_add(overhead) < best_cost
                    {
                        best_cost = prog.len().saturating_add(overhead);
                        best_delta = Some(ChosenDelta::InSeg {
                            base_idx,
                            prog,
                            depth: base_depth.saturating_add(1),
                        });
                    }
                }
            }

            // 2. Try known-common receiver bases (depth 1, thin delta; oid_len + 1 overhead).
            if let Some(commons) = common_by_type.get(&tr) {
                let overhead = oid_len.saturating_add(1);
                if best_cost > overhead + 2 {
                    for &(base_oid, base_body, ref base_index) in commons {
                        if base_oid == oid || base_body.is_empty() {
                            continue;
                        }
                        if best_cost <= overhead + 2 {
                            break;
                        }
                        let prog_bound = best_cost - overhead;
                        if let Ok(Some(prog)) = encode_delta_program(
                            base_body,
                            body,
                            DeltaSearch::IndexedBlocks,
                            base_index.as_ref(),
                            prog_bound,
                            &mut deadline,
                        ) && prog.len().saturating_add(overhead) < best_cost
                        {
                            best_cost = prog.len().saturating_add(overhead);
                            best_delta = Some(ChosenDelta::Thin { base_oid, prog });
                        }
                    }
                }
            }
        }

        let type_bits = encode_object_type(kind) & 0x0F;
        let depth = match best_delta {
            Some(ChosenDelta::Thin { base_oid, prog }) => {
                stats.delta_records = stats.delta_records.saturating_add(1);
                stats.thin_base_deltas = stats.thin_base_deltas.saturating_add(1);
                raw.push((RECORD_KIND_THIN_DELTA << 4) | type_bits);
                raw.extend_from_slice(base_oid.as_bytes());
                write_uvarint(&mut raw, prog.len() as u64);
                raw.extend_from_slice(&prog);
                1
            }
            Some(ChosenDelta::InSeg {
                base_idx,
                prog,
                depth,
            }) => {
                stats.delta_records = stats.delta_records.saturating_add(1);
                let back_dist = current_idx.saturating_sub(1).saturating_sub(base_idx);
                raw.push((RECORD_KIND_INSEG_DELTA << 4) | type_bits);
                write_uvarint(&mut raw, back_dist as u64);
                write_uvarint(&mut raw, prog.len() as u64);
                raw.extend_from_slice(&prog);
                depth
            }
            None => {
                stats.base_records = stats.base_records.saturating_add(1);
                raw.push((RECORD_KIND_BASE << 4) | type_bits);
                write_uvarint(&mut raw, body.len() as u64);
                raw.extend_from_slice(body);
                0
            }
        };

        if allow_delta_and_compression {
            let win = window_by_type.entry(type_rank(kind)).or_default();
            if win.len() >= DELTA_WINDOW_SIZE {
                win.remove(0);
            }
            let indexed = if depth < MAX_DELTA_CHAIN_DEPTH && body.len() >= 16 {
                IndexedDeltaBase::build(body, pack_limits, &mut deadline)
                    .ok()
                    .flatten()
            } else {
                None
            };
            win.push((current_idx, oid, body.as_slice(), depth, indexed));
        }
    }

    if raw.len() > MAX_COMPACT_SEGMENT_BYTES {
        return Err(AtpWireError::LimitExceeded("compact segment raw size"));
    }
    stats.uncompressed_segment_bytes = raw.len();

    if allow_delta_and_compression && raw.len() >= 32 {
        let mut limits = DeflateLimits::GIT_OBJECT;
        limits.max_input_bytes = limits.max_input_bytes.max(raw.len());
        limits.max_output_bytes = limits.max_output_bytes.max(raw.len().saturating_add(4096));
        if let Ok(compressed) = deflate_zlib(&raw, limits, DeflateProfile::DEFAULT)
            && compressed.len() < raw.len()
        {
            stats.compressed_segment_bytes = compressed.len();
            return Ok((compressed, true, stats));
        }
    }
    stats.compressed_segment_bytes = raw.len();
    Ok((raw, false, stats))
}

/// Decodes and fully reconstructs every object from a compact `FGATPP02` delta
/// segment, resolving in-segment and known-local thin bases, enforcing bounded
/// delta work and mandatory native SHA-1/SHA-256 `GitOid` verification on every
/// reconstructed object!
pub fn decode_compact_delta_segment(
    format: GitHashAlgorithm,
    compressed: bool,
    declared_uncompressed_len: usize,
    wire_bytes: &[u8],
    pack_limits: &PackLimits,
    mut read_local_base: impl FnMut(GitOid) -> Option<(ObjectType, Vec<u8>)>,
    live: &mut impl FnMut() -> bool,
) -> Result<Vec<(GitOid, ObjectType, Vec<u8>)>, AtpWireError> {
    if declared_uncompressed_len > MAX_COMPACT_SEGMENT_BYTES {
        return Err(AtpWireError::LimitExceeded(
            "compact segment uncompressed len",
        ));
    }
    let raw = if compressed {
        let mut limits = InflateLimits::GIT_OBJECT;
        limits.max_input_bytes = limits.max_input_bytes.max(wire_bytes.len());
        limits.max_output_bytes = declared_uncompressed_len;
        let inflated = inflate_zlib(wire_bytes, limits).map_err(|_| AtpWireError::InflateFailed)?;
        if inflated.len() != declared_uncompressed_len {
            return Err(AtpWireError::CorruptPayloadEncoding);
        }
        inflated
    } else {
        if wire_bytes.len() != declared_uncompressed_len {
            return Err(AtpWireError::CorruptPayloadEncoding);
        }
        wire_bytes.to_vec()
    };

    let mut pos = 0usize;
    if raw.len() < 4 {
        return Err(AtpWireError::Truncated);
    }
    let count = usize::try_from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
        .map_err(|_| AtpWireError::LimitExceeded("count"))?;
    pos += 4;
    if count > MAX_COMPACT_SEGMENT_OBJECTS {
        return Err(AtpWireError::LimitExceeded("compact segment object count"));
    }
    // Every record carries at least a 1-byte tag plus a 1-byte length/back-distance varint.
    if count.saturating_mul(2) > raw.len().saturating_sub(pos) {
        return Err(AtpWireError::Truncated);
    }

    let oid_len = format.digest_len();
    let mut reconstructed: Vec<(GitOid, ObjectType, Vec<u8>)> = Vec::new();
    reconstructed
        .try_reserve_exact(count)
        .map_err(|_| AtpWireError::LimitExceeded("segment objects allocation"))?;
    let mut depths: Vec<u8> = Vec::new();
    depths
        .try_reserve_exact(count)
        .map_err(|_| AtpWireError::LimitExceeded("segment depth allocation"))?;
    let mut seen_oids: BTreeSet<GitOid> = BTreeSet::new();
    let mut local_cache: BTreeMap<GitOid, (ObjectType, Vec<u8>)> = BTreeMap::new();
    let mut local_cache_bytes = 0usize;
    let mut total_reconstructed_bytes = 0usize;
    let mut deadline = LiveDeadline { live };

    for current_idx in 0..count {
        if !(deadline.live)() {
            return Err(AtpWireError::LimitExceeded(
                "cancelled during segment decode",
            ));
        }
        if pos >= raw.len() {
            return Err(AtpWireError::Truncated);
        }
        let tag_byte = raw[pos];
        pos += 1;
        let rec_kind = tag_byte >> 4;
        let obj_type = decode_object_type(tag_byte & 0x0F)?;

        let (body, depth) = match rec_kind {
            RECORD_KIND_BASE => {
                let len = usize::try_from(read_uvarint(&raw, &mut pos)?)
                    .map_err(|_| AtpWireError::LimitExceeded("object len"))?;
                if len > pack_limits.max_object_bytes || pos.saturating_add(len) > raw.len() {
                    return Err(AtpWireError::Truncated);
                }
                let data = raw[pos..pos + len].to_vec();
                pos += len;
                (data, 0u8)
            }
            RECORD_KIND_THIN_DELTA => {
                if pos.saturating_add(oid_len) > raw.len() {
                    return Err(AtpWireError::Truncated);
                }
                let base_oid = read_oid_slice(format, &raw[pos..pos + oid_len])?;
                pos += oid_len;
                let delta_len = usize::try_from(read_uvarint(&raw, &mut pos)?)
                    .map_err(|_| AtpWireError::LimitExceeded("delta prog len"))?;
                if pos.saturating_add(delta_len) > raw.len() {
                    return Err(AtpWireError::Truncated);
                }
                let delta_prog = &raw[pos..pos + delta_len];
                pos += delta_len;

                let base_body: Cow<'_, [u8]> =
                    if let Some((b_type, b_bytes)) = local_cache.get(&base_oid) {
                        if *b_type != obj_type {
                            return Err(AtpWireError::CorruptPayloadEncoding);
                        }
                        Cow::Borrowed(b_bytes.as_slice())
                    } else if let Some((b_type, b_bytes)) = read_local_base(base_oid) {
                        if b_type != obj_type {
                            return Err(AtpWireError::CorruptPayloadEncoding);
                        }
                        let next_cache_bytes = local_cache_bytes.saturating_add(b_bytes.len());
                        if next_cache_bytes <= MAX_COMPACT_SEGMENT_BYTES {
                            local_cache_bytes = next_cache_bytes;
                            local_cache.insert(base_oid, (b_type, b_bytes));
                            Cow::Borrowed(local_cache[&base_oid].1.as_slice())
                        } else {
                            Cow::Owned(b_bytes)
                        }
                    } else {
                        return Err(AtpWireError::MissingThinBase(base_oid));
                    };

                let rebuilt =
                    apply_delta(base_body.as_ref(), delta_prog, pack_limits, &mut deadline)
                        .map_err(|_| AtpWireError::CorruptPayloadEncoding)?;
                (rebuilt, 1u8)
            }
            RECORD_KIND_INSEG_DELTA => {
                let back_dist = usize::try_from(read_uvarint(&raw, &mut pos)?)
                    .map_err(|_| AtpWireError::LimitExceeded("delta back distance"))?;
                if current_idx == 0 || back_dist >= current_idx {
                    return Err(AtpWireError::InvalidObjectOrder);
                }
                let base_idx = current_idx - 1 - back_dist;
                let base_depth = depths[base_idx];
                if base_depth >= MAX_DELTA_CHAIN_DEPTH {
                    return Err(AtpWireError::LimitExceeded("delta chain depth"));
                }
                let delta_len = usize::try_from(read_uvarint(&raw, &mut pos)?)
                    .map_err(|_| AtpWireError::LimitExceeded("delta prog len"))?;
                if pos.saturating_add(delta_len) > raw.len() {
                    return Err(AtpWireError::Truncated);
                }
                let delta_prog = &raw[pos..pos + delta_len];
                pos += delta_len;

                let (_, b_type, ref b_bytes) = reconstructed[base_idx];
                if b_type != obj_type {
                    return Err(AtpWireError::CorruptPayloadEncoding);
                }
                let rebuilt = apply_delta(b_bytes, delta_prog, pack_limits, &mut deadline)
                    .map_err(|_| AtpWireError::CorruptPayloadEncoding)?;
                (rebuilt, base_depth.saturating_add(1))
            }
            other => return Err(AtpWireError::InvalidTag("compact_record", other)),
        };

        total_reconstructed_bytes = total_reconstructed_bytes
            .checked_add(body.len())
            .ok_or(AtpWireError::LimitExceeded("reconstructed bytes overflow"))?;
        if total_reconstructed_bytes > MAX_COMPACT_SEGMENT_BYTES {
            return Err(AtpWireError::LimitExceeded(
                "compact segment reconstructed bytes",
            ));
        }

        // Mandatory native SHA-1/SHA-256 GitOid computation on every reconstructed object.
        let computed = git_object_id(format, git_object_kind(obj_type), &body);
        if !seen_oids.insert(computed) {
            return Err(AtpWireError::InvalidObjectOrder);
        }
        depths.push(depth);
        reconstructed.push((computed, obj_type, body));
    }
    if pos != raw.len() {
        return Err(AtpWireError::TrailingBytes);
    }
    Ok(reconstructed)
}

fn is_pure(format: GitHashAlgorithm, cell: &IbltCell) -> bool {
    if cell.count != 1 && cell.count != -1 {
        return false;
    }
    // Check unused tail bytes are zero for SHA-1.
    let oid_len = format.digest_len();
    if cell.oid_xor[oid_len..].iter().any(|&b| b != 0) {
        return false;
    }
    oid_hash_check(format, &cell.oid_xor) == cell.hash_check_xor
}

fn oid_to_key32(oid: GitOid) -> [u8; 32] {
    let mut key = [0_u8; 32];
    let bytes = oid.as_bytes();
    key[..bytes.len()].copy_from_slice(bytes);
    key
}

fn key32_to_oid(format: GitHashAlgorithm, key: &[u8; 32]) -> Option<GitOid> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = key[..20].try_into().ok()?;
            Some(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => Some(GitOid::Sha256(GitOidSha256::from_bytes(*key))),
    }
}

fn read_oid_slice(format: GitHashAlgorithm, slice: &[u8]) -> Result<GitOid, AtpWireError> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = slice.try_into().map_err(|_| AtpWireError::Truncated)?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = slice.try_into().map_err(|_| AtpWireError::Truncated)?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

fn oid_hash_check(format: GitHashAlgorithm, key: &[u8; 32]) -> u64 {
    let mut preimage = [0_u8; 56];
    preimage[..23].copy_from_slice(b"fgit.atp.iblt.check.v1\0");
    preimage[23] = format_tag(format);
    preimage[24..56].copy_from_slice(key);
    let digest = sha256_digest(&preimage);
    u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn iblt_positions(
    format: GitHashAlgorithm,
    key: &[u8; 32],
    cell_count: usize,
) -> [usize; IBLT_HASH_COUNT] {
    let mut preimage = [0_u8; 56];
    preimage[..23].copy_from_slice(b"fgit.atp.iblt.slots.v1\0");
    preimage[23] = format_tag(format);
    preimage[24..56].copy_from_slice(key);
    let digest = sha256_digest(&preimage);
    let mut out = [0usize; IBLT_HASH_COUNT];
    let mut nonce = 0u64;
    for i in 0..IBLT_HASH_COUNT {
        let off = i * 8;
        let base_word = u64::from_be_bytes([
            digest[off],
            digest[off + 1],
            digest[off + 2],
            digest[off + 3],
            digest[off + 4],
            digest[off + 5],
            digest[off + 6],
            digest[off + 7],
        ]);
        let mut slot = usize::try_from(base_word % (cell_count as u64)).unwrap_or(0);
        while out[..i].contains(&slot) {
            nonce = nonce.saturating_add(1);
            slot = (slot + 1) % cell_count;
            if nonce > cell_count as u64 {
                break;
            }
        }
        out[i] = slot;
    }
    out
}

fn xor_bytes(dst: &mut [u8; 32], src: &[u8; 32]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn write_uvarint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn read_uvarint(buf: &[u8], pos: &mut usize) -> Result<u64, AtpWireError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let byte = *buf.get(*pos).ok_or(AtpWireError::Truncated)?;
        *pos += 1;
        let low = byte & 0x7F;
        if shift == 63 && low > 1 {
            return Err(AtpWireError::LimitExceeded("varint overflow"));
        }
        if shift > 0 && (byte & 0x80) == 0 && low == 0 {
            return Err(AtpWireError::CorruptPayloadEncoding);
        }
        value |= u64::from(low) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(AtpWireError::LimitExceeded("varint too long"))
}

const fn format_tag(format: GitHashAlgorithm) -> u8 {
    match format {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    }
}

const fn type_rank(kind: ObjectType) -> u8 {
    match kind {
        ObjectType::Commit => 1,
        ObjectType::Tree => 2,
        ObjectType::Blob => 3,
        ObjectType::Tag => 4,
    }
}

const fn encode_object_type(kind: ObjectType) -> u8 {
    match kind {
        ObjectType::Commit => KIND_COMMIT,
        ObjectType::Tree => KIND_TREE,
        ObjectType::Blob => KIND_BLOB,
        ObjectType::Tag => KIND_TAG,
    }
}

const fn decode_object_type(tag: u8) -> Result<ObjectType, AtpWireError> {
    match tag {
        KIND_COMMIT => Ok(ObjectType::Commit),
        KIND_TREE => Ok(ObjectType::Tree),
        KIND_BLOB => Ok(ObjectType::Blob),
        KIND_TAG => Ok(ObjectType::Tag),
        other => Err(AtpWireError::InvalidTag("object_type", other)),
    }
}

const fn git_object_kind(kind: ObjectType) -> GitObjectKind {
    match kind {
        ObjectType::Commit => GitObjectKind::Commit,
        ObjectType::Tree => GitObjectKind::Tree,
        ObjectType::Blob => GitObjectKind::Blob,
        ObjectType::Tag => GitObjectKind::Tag,
    }
}
