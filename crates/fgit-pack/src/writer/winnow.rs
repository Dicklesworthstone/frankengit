//! Shift-invariant Robust Winnowing (Schleimer-Wilkerson-Aiken 2003) delta
//! index and bidirectional matcher for [`super::DeltaSearch::WinnowedBlocks`].
//!
//! Uniform stride sampling (`offset = 0, stride, 2*stride, ...`) degrades on
//! large shifted blobs (for example 4-48 MiB JSONL logs with a 1-byte or
//! 1 KiB prepend) because a small insertion shifts every sample boundary off
//! the base grid. Robust Winnowing selects anchors purely from local byte
//! windows via a 16-byte cyclic polynomial hash (Buzhash) and deterministic
//! rightmost-minimum tie-breaking inside a sliding window of width `w`:
//!
//! - Every matching substring of length `>= w + 15` bytes selects the exact
//!   same anchor hash and relative offset in both `base` and `target`,
//!   independent of any upstream insertion or deletion.
//! - Constant / all-zero runs stay `O(N / w)` rather than `O(N)` because a
//!   selected anchor is retained while it remains inside the current window
//!   unless a strictly smaller hash arrives.
//! - Anchors are stored in a fixed-capacity open-addressed compact `u32`
//!   fingerprint table capped strictly below [`MAX_WINNOWED_INDEX_BYTES`]
//!   (`16 MiB`), with no `HashMap` pointer overhead or iteration order
//!   nondeterminism.
//! - On every anchor hit, matching extends both backward (up to the current
//!   literal frontier) and forward, collapsing shifted copies into single
//!   contiguous Git delta copy runs.

use super::{
    DELTA_INDEX_BLOCK_BYTES, DELTA_INDEX_CHECKPOINT_STRIDE, DELTA_MAX_MATCH_CHAIN,
    DELTA_PROBE_SAMPLES, DELTA_SCAN_CHECKPOINT_STRIDE, Deadline, PackError, PackLimits,
    PackWriteError, checkpoint, common_prefix, common_suffix, emit_copy_run, emit_insert_run,
    encode_delta_varint, insert_run_cost,
};

/// Default winnowing window width `w` in bytes for bases larger than
/// [`WINNOWING_SMALL_BASE_THRESHOLD`].
pub const WINNOWING_WINDOW_BYTES: usize = 64;

/// Bases at or below this byte length use a tighter winnowing window
/// (`WINNOWING_SMALL_WINDOW_BYTES`) so shorter shared edits still hit anchors
/// while using `< 160 KiB` of index memory.
pub(super) const WINNOWING_SMALL_BASE_THRESHOLD: usize = 64 * 1024;
const WINNOWING_SMALL_WINDOW_BYTES: usize = 16;

/// Hard upper bound on heap memory per winnowed index and per cached delta
/// window (`16 MiB`).
pub const MAX_WINNOWED_INDEX_BYTES: usize = 16 * 1024 * 1024;

/// Maximum winnowed anchor entries indexed for one base (`512 Ki` entries).
///
/// At `<= 50%` load factor the open-addressed table holds at most
/// [`MAX_WINNOWED_TABLE_SLOTS`] (`1 Mi`) slots of `(fingerprint: u32, offset: u32)`,
/// costing at most `8 MiB` (`<= MAX_WINNOWED_INDEX_BYTES`).
const MAX_WINNOWED_INDEX_ENTRIES: usize = 1 << 19;
const MAX_WINNOWED_TABLE_SLOTS: usize = 1 << 20;

/// Maximum copies of one identical fingerprint admitted into the open-addressed
/// table so repeated boilerplate lines cannot crowd out unique anchors.
const MAX_DUPLICATES_PER_FINGERPRINT: usize = 16;

const EMPTY_OFFSET: u32 = u32::MAX;

/// Deterministic 256-entry mixing table for 16-byte cyclic Buzhash.
const fn build_buzhash_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut state = 0x9e37_79b9_u32;
    let mut index = 0_usize;
    while index < 256 {
        state = state.wrapping_add(0x9e37_79b9);
        let mut mixed = state;
        mixed = (mixed ^ (mixed >> 16)).wrapping_mul(0x85eb_ca6b);
        mixed = (mixed ^ (mixed >> 13)).wrapping_mul(0xc2b2_ae35);
        mixed ^= mixed >> 16;
        table[index] = mixed;
        index += 1;
    }
    table
}

const BUZHASH_TABLE: [u32; 256] = build_buzhash_table();

/// Cyclic polynomial hash of exactly one [`DELTA_INDEX_BLOCK_BYTES`] (16-byte) window.
#[inline]
pub(super) fn buzhash_block(window: &[u8]) -> u32 {
    let mut hash = 0_u32;
    for (index, &byte) in window.iter().take(DELTA_INDEX_BLOCK_BYTES).enumerate() {
        let shift = u32::try_from(DELTA_INDEX_BLOCK_BYTES - 1 - index).unwrap_or(0);
        hash ^= BUZHASH_TABLE[usize::from(byte)].rotate_left(shift);
    }
    hash
}

/// O(1) rolling update advancing [`buzhash_block`] by one byte.
#[inline]
fn buzhash_roll(previous: u32, outgoing: u8, incoming: u8) -> u32 {
    let out_rot = u32::try_from(DELTA_INDEX_BLOCK_BYTES).unwrap_or(16);
    previous.rotate_left(1)
        ^ BUZHASH_TABLE[usize::from(outgoing)].rotate_left(out_rot)
        ^ BUZHASH_TABLE[usize::from(incoming)]
}

/// Computes the deterministic winnowing window width `w` for a base of
/// `base_len` bytes under `entry_cap`.
///
/// Expected winnowing density is `~2 / (w + 1)` anchors per byte; targeting at
/// most `75%` of `entry_cap` yields `w >= ceil(8 * base_len / (3 * entry_cap))`.
/// Pure integer math, zero floats.
pub(super) fn winnowing_window_for_base(base_len: usize, entry_cap: usize) -> usize {
    let denom = entry_cap.saturating_mul(3).max(1);
    let needed = base_len.saturating_mul(8).div_ceil(denom);
    let floor = if base_len <= WINNOWING_SMALL_BASE_THRESHOLD {
        WINNOWING_SMALL_WINDOW_BYTES
    } else {
        WINNOWING_WINDOW_BYTES
    };
    needed.max(floor)
}

/// Peak requested heap bytes for building one index, then scanning one
/// target. Use the maximum possible anchor count, not the expected density
/// of fingerprints. The caller accounts for retained delta programs.
pub(crate) fn index_and_scan_bound(
    base_len: usize,
    target_len: usize,
    limits: &PackLimits,
) -> usize {
    if base_len < DELTA_INDEX_BLOCK_BYTES || u32::try_from(base_len).is_err() {
        return target_len;
    }
    let cap = limits
        .max_index_entries
        .clamp(1, MAX_WINNOWED_INDEX_ENTRIES);
    let window = winnowing_window_for_base(base_len, cap);
    let ring = window.saturating_mul(size_of::<usize>() + size_of::<u32>());
    let anchors = (base_len - DELTA_INDEX_BLOCK_BYTES + 1).min(cap);
    let slots = table_slots(anchors);
    // The builder clamps anchor growth. A scan reserves at most target_len + 16
    // and never appends a literal run that reaches the losing length.
    let anchor_bytes = anchors * size_of::<(u32, u32)>();
    let scan_bytes = target_len.saturating_add(16).saturating_mul(2);
    ring.saturating_add(slots * 2 * size_of::<u32>())
        .saturating_add(anchor_bytes.max(scan_bytes))
}

fn table_slots(anchors: usize) -> usize {
    (anchors * 2)
        .next_power_of_two()
        .clamp(16, MAX_WINNOWED_TABLE_SLOTS)
}

/// Bounded ring-buffer monotonic deque implementing Robust Winnowing
/// (Schleimer-Wilkerson-Aiken 2003, §3.1).
struct WinnowStream {
    window: usize,
    ring_pos: Vec<usize>,
    ring_hash: Vec<u32>,
    head: usize,
    len: usize,
    seen: usize,
    last_selected: Option<(usize, u32)>,
}

impl WinnowStream {
    fn new(window: usize) -> Result<Self, PackWriteError> {
        let cap = window.max(1);
        let mut ring_pos = Vec::new();
        ring_pos
            .try_reserve_exact(cap)
            .map_err(|_| PackError::AllocationFailed { requested: cap })?;
        ring_pos.resize(cap, 0);
        let mut ring_hash = Vec::new();
        ring_hash
            .try_reserve_exact(cap)
            .map_err(|_| PackError::AllocationFailed { requested: cap })?;
        ring_hash.resize(cap, 0);
        Ok(Self {
            window: cap,
            ring_pos,
            ring_hash,
            head: 0,
            len: 0,
            seen: 0,
            last_selected: None,
        })
    }

    fn reset(&mut self) {
        self.head = 0;
        self.len = 0;
        self.seen = 0;
        self.last_selected = None;
    }

    #[inline]
    fn slot(&self, offset: usize) -> usize {
        (self.head + offset) % self.window
    }

    #[inline]
    fn push(&mut self, position: usize, hash: u32) -> Option<(usize, u32)> {
        // A strictly increasing window fills the deque. Expire its head
        // before the new tail can overwrite the oldest position.
        while self.len > 0 && self.ring_pos[self.head].saturating_add(self.window) <= position {
            self.head = (self.head + 1) % self.window;
            self.len -= 1;
        }
        while self.len > 0 {
            let back = self.slot(self.len - 1);
            if self.ring_hash[back] >= hash {
                self.len -= 1;
            } else {
                break;
            }
        }
        let tail = self.slot(self.len);
        self.ring_pos[tail] = position;
        self.ring_hash[tail] = hash;
        self.len += 1;

        self.seen = self.seen.saturating_add(1);
        if self.seen < self.window {
            return None;
        }

        let front = (self.ring_pos[self.head], self.ring_hash[self.head]);
        match self.last_selected {
            None => {
                self.last_selected = Some(front);
                Some(front)
            }
            Some((sel_pos, sel_hash)) => {
                if sel_pos.saturating_add(self.window) <= position {
                    self.last_selected = Some(front);
                    Some(front)
                } else if hash < sel_hash {
                    let chosen = (position, hash);
                    self.last_selected = Some(chosen);
                    Some(chosen)
                } else {
                    None
                }
            }
        }
    }

    /// Emits the rightmost minimum of a short segment (`seen < window`) so
    /// trailing segments shorter than one full window still produce one anchor.
    fn finish(&mut self) -> Option<(usize, u32)> {
        if self.last_selected.is_none() && self.len > 0 {
            let front = (self.ring_pos[self.head], self.ring_hash[self.head]);
            self.last_selected = Some(front);
            Some(front)
        } else {
            None
        }
    }
}

/// Bounded open-addressed compact `u32` fingerprint table over one candidate
/// delta base.
#[derive(Clone, Debug)]
pub(crate) struct WinnowIndex {
    slot_fingerprints: Vec<u32>,
    slot_offsets: Vec<u32>,
    mask: u32,
    entry_count: usize,
    window: usize,
}

impl WinnowIndex {
    /// Builds a bounded shift-invariant winnowed anchor index over `base`,
    /// returning `None` when `base` is shorter than one block or exceeds
    /// `u32::MAX` bytes.
    pub(super) fn build(
        base: &[u8],
        limits: &PackLimits,
        deadline: &mut impl Deadline,
    ) -> Result<Option<Self>, PackWriteError> {
        if base.len() < DELTA_INDEX_BLOCK_BYTES || u32::try_from(base.len()).is_err() {
            return Ok(None);
        }
        let last_pos =
            base.len()
                .checked_sub(DELTA_INDEX_BLOCK_BYTES)
                .ok_or(PackError::IntegerOverflow {
                    context: "winnowed delta base index span",
                })?;
        let entry_cap = limits
            .max_index_entries
            .clamp(1, MAX_WINNOWED_INDEX_ENTRIES);
        let window = winnowing_window_for_base(base.len(), entry_cap);
        let mut stream = WinnowStream::new(window)?;

        let max_anchors = entry_cap.min(last_pos + 1);
        let estimated = base
            .len()
            .saturating_mul(2)
            .div_ceil(window.saturating_add(1))
            .min(max_anchors);
        let mut anchors: Vec<(u32, u32)> = Vec::new();
        anchors
            .try_reserve_exact(estimated)
            .map_err(|_| PackError::AllocationFailed {
                requested: estimated,
            })?;

        let mut hash = buzhash_block(&base[..DELTA_INDEX_BLOCK_BYTES]);
        for pos in 0..=last_pos {
            if pos % DELTA_INDEX_CHECKPOINT_STRIDE == 0 {
                checkpoint(deadline)?;
            }
            if pos > 0 {
                hash = buzhash_roll(hash, base[pos - 1], base[pos + DELTA_INDEX_BLOCK_BYTES - 1]);
            }
            if let Some((anchor_pos, anchor_hash)) = stream.push(pos, hash) {
                if anchors.len() >= max_anchors {
                    break;
                }
                if anchors.len() == anchors.capacity() {
                    let grow = anchors.len().min(max_anchors - anchors.len());
                    anchors
                        .try_reserve_exact(grow)
                        .map_err(|_| PackError::AllocationFailed { requested: grow })?;
                }
                let offset = u32::try_from(anchor_pos).map_err(|_| PackError::IntegerOverflow {
                    context: "winnowed delta base anchor offset",
                })?;
                anchors.push((offset, anchor_hash));
            }
        }
        if anchors.len() < entry_cap
            && let Some((anchor_pos, anchor_hash)) = stream.finish()
        {
            let offset = u32::try_from(anchor_pos).map_err(|_| PackError::IntegerOverflow {
                context: "winnowed delta base tail anchor offset",
            })?;
            anchors.push((offset, anchor_hash));
        }

        if anchors.is_empty() {
            return Ok(None);
        }

        let table_len = table_slots(anchors.len());
        let mask = u32::try_from(table_len - 1).map_err(|_| PackError::IntegerOverflow {
            context: "winnowed delta table mask",
        })?;

        let mut slot_fingerprints = Vec::new();
        slot_fingerprints
            .try_reserve_exact(table_len)
            .map_err(|_| PackError::AllocationFailed {
                requested: table_len,
            })?;
        slot_fingerprints.resize(table_len, 0_u32);

        let mut slot_offsets = Vec::new();
        slot_offsets
            .try_reserve_exact(table_len)
            .map_err(|_| PackError::AllocationFailed {
                requested: table_len,
            })?;
        slot_offsets.resize(table_len, EMPTY_OFFSET);

        let mut inserted = 0_usize;
        for (index, (offset, fingerprint)) in anchors.into_iter().enumerate() {
            if index % DELTA_INDEX_CHECKPOINT_STRIDE == 0 {
                checkpoint(deadline)?;
            }
            let mut slot = (fingerprint & mask) as usize;
            let mut same_fp = 0_usize;
            for _ in 0..DELTA_MAX_MATCH_CHAIN {
                let existing = slot_offsets[slot];
                if existing == EMPTY_OFFSET {
                    slot_fingerprints[slot] = fingerprint;
                    slot_offsets[slot] = offset;
                    inserted += 1;
                    break;
                }
                if slot_fingerprints[slot] == fingerprint {
                    same_fp += 1;
                    if same_fp >= MAX_DUPLICATES_PER_FINGERPRINT {
                        break;
                    }
                }
                slot = (slot + 1) & (mask as usize);
            }
        }

        Ok(Some(Self {
            slot_fingerprints,
            slot_offsets,
            mask,
            entry_count: inserted,
            window,
        }))
    }

    /// Exact heap bytes retained by the compact open-addressed fingerprint table.
    #[must_use]
    pub(super) const fn heap_bytes(&self) -> usize {
        self.slot_fingerprints.len() * std::mem::size_of::<u32>()
            + self.slot_offsets.len() * std::mem::size_of::<u32>()
    }

    /// Number of anchor entries stored in this index.
    #[must_use]
    pub(super) const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Winnowing window width `w` in bytes used to index this base.
    #[must_use]
    pub(super) const fn window_bytes(&self) -> usize {
        self.window
    }

    /// Longest bidirectional match extending both backward (up to
    /// `literal_start`) and forward from `target_pos`.
    ///
    /// Returns `(match_base_start, match_target_start, match_len)`. Ties on
    /// length resolve deterministically to the smallest `match_base_start`.
    fn best_match_bidirectional(
        &self,
        base: &[u8],
        target: &[u8],
        literal_start: usize,
        target_pos: usize,
        fingerprint: u32,
        max_backtrack: usize,
    ) -> Option<(usize, usize, usize)> {
        let mut slot = (fingerprint & self.mask) as usize;
        let target_window = &target[target_pos..target_pos + DELTA_INDEX_BLOCK_BYTES];
        let mut best: Option<(usize, usize, usize)> = None;
        for _ in 0..DELTA_MAX_MATCH_CHAIN {
            let offset_u32 = self.slot_offsets[slot];
            if offset_u32 == EMPTY_OFFSET {
                break;
            }
            if self.slot_fingerprints[slot] == fingerprint {
                let base_pos = offset_u32 as usize;
                if base[base_pos..base_pos + DELTA_INDEX_BLOCK_BYTES] == *target_window {
                    let back_avail = (target_pos - literal_start)
                        .min(base_pos)
                        .min(max_backtrack);
                    let back = if back_avail > 0 {
                        common_suffix(
                            &base[base_pos - back_avail..base_pos],
                            &target[target_pos - back_avail..target_pos],
                            0,
                        )
                    } else {
                        0
                    };
                    let fwd = common_prefix(
                        &base[base_pos + DELTA_INDEX_BLOCK_BYTES..],
                        &target[target_pos + DELTA_INDEX_BLOCK_BYTES..],
                    );
                    let match_base_start = base_pos - back;
                    let match_target_start = target_pos - back;
                    let match_len = back + DELTA_INDEX_BLOCK_BYTES + fwd;
                    if best.is_none_or(|(best_base, _, best_len)| {
                        match_len > best_len
                            || (match_len == best_len && match_base_start < best_base)
                    }) {
                        best = Some((match_base_start, match_target_start, match_len));
                    }
                }
            }
            slot = (slot + 1) & (self.mask as usize);
        }
        best
    }

    /// Whether `window` (exactly one block) equals an indexed base anchor.
    pub(super) fn has_block(&self, base: &[u8], window: &[u8], fingerprint: u32) -> bool {
        let mut slot = (fingerprint & self.mask) as usize;
        for _ in 0..DELTA_MAX_MATCH_CHAIN {
            let offset_u32 = self.slot_offsets[slot];
            if offset_u32 == EMPTY_OFFSET {
                break;
            }
            if self.slot_fingerprints[slot] == fingerprint {
                let offset = offset_u32 as usize;
                if base[offset..offset + DELTA_INDEX_BLOCK_BYTES] == *window {
                    return true;
                }
            }
            slot = (slot + 1) & (self.mask as usize);
        }
        false
    }

    /// Shift-invariant budget-ranking probe across [`DELTA_PROBE_SAMPLES`]
    /// evenly spaced target windows of width `self.window + 15`.
    pub(super) fn probe_score(
        &self,
        base: &[u8],
        target: &[u8],
        deadline: &mut impl Deadline,
    ) -> Result<usize, PackWriteError> {
        let sample_bytes = self
            .window
            .saturating_add(DELTA_INDEX_BLOCK_BYTES)
            .saturating_sub(1);
        let Some(span) = target.len().checked_sub(sample_bytes) else {
            return Ok(0);
        };
        let stride = span / DELTA_PROBE_SAMPLES;
        let mut hits = 0_usize;
        for sample in 0..DELTA_PROBE_SAMPLES {
            checkpoint(deadline)?;
            let start = stride.saturating_mul(sample);
            let mut hash = buzhash_block(&target[start..start + DELTA_INDEX_BLOCK_BYTES]);
            let mut best_pos = start;
            let mut best_hash = hash;
            for offset in 1..self.window {
                let pos = start + offset;
                hash = buzhash_roll(
                    hash,
                    target[pos - 1],
                    target[pos + DELTA_INDEX_BLOCK_BYTES - 1],
                );
                if hash <= best_hash {
                    best_hash = hash;
                    best_pos = pos;
                }
            }
            let window = &target[best_pos..best_pos + DELTA_INDEX_BLOCK_BYTES];
            if self.has_block(base, window, best_hash) {
                hits += 1;
            }
        }
        Ok(hits)
    }
}

/// Encodes `target` as Git delta copy/insert runs against a winnowed `base`
/// index using shift-invariant target winnowing and bidirectional match
/// extension.
///
/// Returns `Ok(None)` as soon as the committed prefix of `program` plus
/// guaranteed non-backtrackable pending literals reaches `limit`.
pub(super) fn scan_winnowed_delta_program(
    index: &WinnowIndex,
    base: &[u8],
    target: &[u8],
    limit: usize,
    deadline: &mut impl Deadline,
) -> Result<Option<Vec<u8>>, PackWriteError> {
    if limit == 0 {
        return Ok(None);
    }
    let mut program = Vec::new();
    let reserve = limit.min(target.len()).saturating_add(16);
    program
        .try_reserve(reserve)
        .map_err(|_| PackError::AllocationFailed { requested: reserve })?;
    encode_delta_varint(base.len(), &mut program)?;
    encode_delta_varint(target.len(), &mut program)?;

    let window = index.window_bytes();
    let max_backtrack = window.saturating_mul(4).max(4096);
    let mut stream = WinnowStream::new(window)?;

    let mut literal_start = 0_usize;
    let mut position = 0_usize;
    let mut hash = 0_u32;
    let mut rolling = false;
    let mut since_checkpoint = 0_usize;

    while let Some(window_end) = position
        .checked_add(DELTA_INDEX_BLOCK_BYTES)
        .filter(|end| *end <= target.len())
    {
        if since_checkpoint == 0 {
            checkpoint(deadline)?;
        }
        since_checkpoint = (since_checkpoint + 1) % DELTA_SCAN_CHECKPOINT_STRIDE;

        let committed_literals =
            (position - literal_start).saturating_sub(max_backtrack.saturating_add(window));
        if program.len() + insert_run_cost(committed_literals) >= limit {
            return Ok(None);
        }

        hash = if rolling {
            buzhash_roll(hash, target[position - 1], target[window_end - 1])
        } else {
            buzhash_block(&target[position..window_end])
        };
        rolling = true;

        let is_last = window_end == target.len();
        let emitted = stream
            .push(position, hash)
            .or_else(|| if is_last { stream.finish() } else { None });

        if let Some((anchor_pos, anchor_hash)) = emitted
            && let Some((base_start, target_start, match_len)) = index.best_match_bidirectional(
                base,
                target,
                literal_start,
                anchor_pos,
                anchor_hash,
                max_backtrack,
            )
        {
            if insert_run_cost(target_start - literal_start) >= limit.saturating_sub(program.len())
            {
                return Ok(None);
            }
            emit_insert_run(&target[literal_start..target_start], &mut program)?;
            emit_copy_run(base_start, match_len, &mut program)?;
            if program.len() >= limit {
                return Ok(None);
            }
            position = target_start
                .checked_add(match_len)
                .ok_or(PackError::IntegerOverflow {
                    context: "winnowed delta match advance",
                })?;
            literal_start = position;
            rolling = false;
            stream.reset();
            continue;
        }
        position += 1;
    }

    if insert_run_cost(target.len() - literal_start) >= limit.saturating_sub(program.len()) {
        return Ok(None);
    }
    emit_insert_run(&target[literal_start..], &mut program)?;
    Ok((program.len() < limit).then_some(program))
}

/// Computes a deterministic bottom-`sketch_size` Robust Winnowing fingerprint
/// sketch over `data` using the exact same 16-byte cyclic Buzhash and sliding
/// window used by [`WinnowIndex::build`]. Pure integer math, zero `HashMap`.
pub(super) fn winnowed_sketch_hashes(
    data: &[u8],
    sketch_size: usize,
    deadline: &mut impl Deadline,
) -> Result<Vec<u32>, PackWriteError> {
    if data.len() < DELTA_INDEX_BLOCK_BYTES || sketch_size == 0 {
        return Ok(Vec::new());
    }
    let window = if data.len() < 1024 {
        4
    } else if data.len() <= WINNOWING_SMALL_BASE_THRESHOLD {
        WINNOWING_SMALL_WINDOW_BYTES
    } else {
        WINNOWING_WINDOW_BYTES
    };
    let mut stream = WinnowStream::new(window)?;
    let last_pos = data.len() - DELTA_INDEX_BLOCK_BYTES;
    let mut hash = buzhash_block(&data[..DELTA_INDEX_BLOCK_BYTES]);
    let mut bottom: Vec<u32> = Vec::with_capacity(sketch_size.min(64));

    let mut insert_bottom = |fp: u32| {
        if bottom.len() == sketch_size && fp >= bottom[sketch_size - 1] {
            return;
        }
        match bottom.binary_search(&fp) {
            Ok(_) => {}
            Err(pos) => {
                if bottom.len() < sketch_size {
                    bottom.insert(pos, fp);
                } else if pos < sketch_size {
                    bottom.pop();
                    bottom.insert(pos, fp);
                }
            }
        }
    };

    if let Some((_, fp)) = stream.push(0, hash) {
        insert_bottom(fp);
    }
    for pos in 1..=last_pos {
        if pos % DELTA_INDEX_CHECKPOINT_STRIDE == 0 {
            checkpoint(deadline)?;
        }
        hash = buzhash_roll(hash, data[pos - 1], data[pos + DELTA_INDEX_BLOCK_BYTES - 1]);
        if let Some((_, fp)) = stream.push(pos, hash) {
            insert_bottom(fp);
        }
    }
    Ok(bottom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn increasing_hashes_expire_before_the_ring_wraps() {
        let mut stream = WinnowStream::new(4).unwrap();
        for i in 0..32_u32 {
            let expected = i.checked_sub(3).map(|v| (v as usize, v));
            assert_eq!(stream.push(i as usize, i), expected);
            assert!(stream.len <= stream.window);
        }
    }

    #[test]
    fn buzhash_rolling_update_matches_fresh_block_hash_at_every_offset() {
        let mut data = Vec::with_capacity(4096);
        let mut state = 0x1234_5678_u32;
        for _ in 0..4096 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            data.push((state >> 24) as u8);
        }
        let mut rolling = buzhash_block(&data[..DELTA_INDEX_BLOCK_BYTES]);
        for pos in 1..=data.len() - DELTA_INDEX_BLOCK_BYTES {
            rolling = buzhash_roll(
                rolling,
                data[pos - 1],
                data[pos + DELTA_INDEX_BLOCK_BYTES - 1],
            );
            let fresh = buzhash_block(&data[pos..pos + DELTA_INDEX_BLOCK_BYTES]);
            assert_eq!(rolling, fresh, "rolling mismatch at offset {pos}");
        }
    }

    #[test]
    fn robust_winnowing_bounds_all_zero_input_and_preserves_shift_invariance() {
        let zeros = vec![0_u8; 256 * 1024];
        let mut always = || true;
        let zero_idx = WinnowIndex::build(&zeros, &PackLimits::default(), &mut always)
            .expect("build")
            .expect("index");
        assert!(zero_idx.heap_bytes() <= MAX_WINNOWED_INDEX_BYTES);
        // All-zero bytes collapse to <= MAX_DUPLICATES_PER_FINGERPRINT unique slots
        // while keeping build work strictly O(N / w) anchors.
        assert!(zero_idx.entry_count() <= MAX_DUPLICATES_PER_FINGERPRINT);

        let mut base = Vec::with_capacity(128 * 1024);
        for line in 0..2048_u32 {
            base.extend_from_slice(
                format!(
                    "{{\"id\":\"issue-{line:05}\",\"status\":\"open\",\"title\":\"line {line}\"}}\n"
                )
                .as_bytes(),
            );
        }
        let base_idx = WinnowIndex::build(&base, &PackLimits::default(), &mut always)
            .expect("build")
            .expect("index");
        assert!(base_idx.heap_bytes() <= MAX_WINNOWED_INDEX_BYTES);

        for prepend in [1_usize, 7, 1024] {
            let mut target = vec![b'X'; prepend];
            target.extend_from_slice(&base);
            let delta =
                scan_winnowed_delta_program(&base_idx, &base, &target, target.len(), &mut always)
                    .expect("scan")
                    .expect("delta shorter than target");
            assert!(
                delta.len() * 50 < base.len(),
                "prepend {prepend}: expected delta < 2% of base ({}), got {}",
                base.len(),
                delta.len()
            );
            let reconstructed =
                crate::apply_delta(&base, &delta, &PackLimits::default(), &mut always)
                    .expect("apply");
            assert_eq!(reconstructed, target);
        }
    }
}
