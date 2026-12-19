//! Process-local memoization of pure pack computations. Neither a cache key
//! nor a hit grants object access: callers still select and verify source
//! objects before consulting this accelerator.

use super::{
    BTreeMap, BTreeSet, CanonicalBlobReader, DELTA_INDEX_BLOCK_BYTES, DELTA_MAX_MATCH_CHAIN,
    DELTA_PROBE_SAMPLES, Deadline, DeflateLimits, DeflateReceipt, DeterministicPackEncoder,
    DigestHasher, ENCODER_INPUT_CHUNK_BYTES, ObjectId, PackEntryEncoder, PackLimits,
    PackWriteError, PackWriteProfile, Sha256Hasher, VecDeque, checkpoint,
};
use std::sync::{Arc, Mutex};

// Charge fixed metadata as well as payloads, including empty delta outcomes.
// This is deliberately conservative for the map node, FIFO key, Arc and receipt.
const ENTRY_OVERHEAD: usize = 512;
const CACHE_VERSION: &[u8] = b"fgit/pack-computation-cache/v1\0";
const MAX_GHOST_KEYS: usize = 1024;
const MAX_FREQ: u8 = 3;
const DEFAULT_SMALL_RATIO_PERMILLE: u16 = 100;
const MIN_SMALL_RATIO_PERMILLE: u16 = 50;
const MAX_SMALL_RATIO_PERMILLE: u16 = 250;
const ADAPT_HYSTERESIS_WINDOW: u64 = 64;

/// Selectable replacement policy for [`PackComputationCache`] (`frankengit-b74j`).
///
/// Behavioral transparency invariant: replacement policy changes only hit rate
/// and memory retention, never pack bytes, ordering, or tie-breaks.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PackEvictionPolicy {
    /// S3-FIFO with bounded integer hysteresis split (`[5%, 25%]` Small / Main).
    #[default]
    S3FifoAdaptive,
    /// S3-FIFO with fixed `10%` Small / `90%` Main split.
    S3FifoStatic,
    /// Exact deterministic LRU baseline comparator / instant rollback.
    LruBaseline,
}

/// Observable derived-cache counters, never authority or publication evidence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PackCacheStats {
    /// Retained entries, including entries pinned by an active reader.
    pub resident_bytes: usize,
    /// In-flight captures reserved before their buffers are allocated.
    /// This plus `resident_bytes` never exceeds the configured capacity.
    pub reserved_bytes: usize,
    pub entries: usize,
    pub compression_hits: u64,
    pub delta_hits: u64,
    pub misses: u64,
    pub invalidations: u64,
    pub evictions: u64,
    /// Compact key-only ghost hits re-admitted directly into `Main`.
    pub ghost_hits: u64,
    /// Hot entries promoted from `Small` into `Main`.
    pub promotions: u64,
    /// One-hit entries evicted from `Small`.
    pub small_evictions: u64,
    /// Entries evicted from `Main` (or LRU).
    pub main_evictions: u64,
    /// Active small-queue target share in permille (`[50, 250]`).
    pub small_ratio_permille: u16,
    /// Logical DEFLATE work, including the original charges on cache hits.
    pub compression_work_units: u64,
}

/// A bounded, disposable cache shared by the node's serving children.
///
/// Capacity includes retained payloads, captures in flight, and a conservative
/// metadata charge. S3-FIFO (or `LruBaseline`) eviction skips entries pinned by
/// active readers. Unavailable capacity and disabled/poisoned caches change
/// computation only, never pack decisions. Entries cannot add objects to a
/// selection and do not survive process restart. Caller-owned delta programs
/// are ordinary planning output, separate from the cache's retained or captured
/// copy.
#[derive(Debug)]
pub struct PackComputationCache {
    max_bytes: usize,
    policy: PackEvictionPolicy,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    policy: PackEvictionPolicy,
    entries: BTreeMap<[u8; 32], Retained>,
    // Separate Small and Main sequence trees release nodes as entries leave
    // without retaining high-water VecDeque capacity outside live accounting.
    small_order: BTreeMap<u64, [u8; 32]>,
    main_order: BTreeMap<u64, [u8; 32]>,
    small_bytes: usize,
    main_bytes: usize,
    // Compact 32-byte key-only ghost ring (never holds payloads).
    ghost_order: VecDeque<[u8; 32]>,
    ghost_set: BTreeSet<[u8; 32]>,
    small_ratio_permille: u16,
    window_small_evictions: u64,
    window_promotions: u64,
    window_ghost_hits: u64,
    window_misses: u64,
    next: u64,
    stats: PackCacheStats,
}

impl State {
    fn new(policy: PackEvictionPolicy) -> Self {
        Self {
            policy,
            entries: BTreeMap::new(),
            small_order: BTreeMap::new(),
            main_order: BTreeMap::new(),
            small_bytes: 0,
            main_bytes: 0,
            ghost_order: VecDeque::new(),
            ghost_set: BTreeSet::new(),
            small_ratio_permille: DEFAULT_SMALL_RATIO_PERMILLE,
            window_small_evictions: 0,
            window_promotions: 0,
            window_ghost_hits: 0,
            window_misses: 0,
            next: 0,
            stats: PackCacheStats {
                small_ratio_permille: DEFAULT_SMALL_RATIO_PERMILLE,
                ..PackCacheStats::default()
            },
        }
    }

    fn alloc_seq(&mut self) -> Option<u64> {
        let seq = self.next;
        self.next = seq.checked_add(1)?;
        Some(seq)
    }

    fn record_ghost(&mut self, key: [u8; 32]) {
        if self.ghost_set.insert(key) {
            self.ghost_order.push_back(key);
            while self.ghost_set.len() > MAX_GHOST_KEYS {
                if let Some(old) = self.ghost_order.pop_front() {
                    self.ghost_set.remove(&old);
                } else {
                    break;
                }
            }
        }
    }

    const fn small_cap_bytes(&self, capacity: usize) -> usize {
        let scaled = (capacity as u128 * self.small_ratio_permille as u128) / 1000_u128;
        if scaled == 0 && capacity > 0 {
            1
        } else {
            scaled as usize
        }
    }

    fn maybe_adapt_split(&mut self) {
        if self.policy != PackEvictionPolicy::S3FifoAdaptive {
            return;
        }
        let total = self
            .window_small_evictions
            .saturating_add(self.window_promotions);
        if total < ADAPT_HYSTERESIS_WINDOW {
            return;
        }
        let promo_ppm = self
            .window_promotions
            .saturating_mul(1_000_000)
            .checked_div(total)
            .unwrap_or(0);
        let ghost_denom = self.window_misses.max(self.window_ghost_hits).max(1);
        let ghost_ppm = self
            .window_ghost_hits
            .saturating_mul(1_000_000)
            .checked_div(ghost_denom)
            .unwrap_or(0);
        if ghost_ppm >= 150_000 && self.small_ratio_permille < MAX_SMALL_RATIO_PERMILLE {
            self.small_ratio_permille = self
                .small_ratio_permille
                .saturating_add(10)
                .min(MAX_SMALL_RATIO_PERMILLE);
        } else if ghost_ppm <= 30_000
            && promo_ppm <= 100_000
            && self.small_ratio_permille > MIN_SMALL_RATIO_PERMILLE
        {
            self.small_ratio_permille = self
                .small_ratio_permille
                .saturating_sub(10)
                .max(MIN_SMALL_RATIO_PERMILLE);
        }
        self.stats.small_ratio_permille = self.small_ratio_permille;
        self.window_small_evictions = 0;
        self.window_promotions = 0;
        self.window_ghost_hits = 0;
        self.window_misses = 0;
    }

    fn evict_one_small(&mut self) -> bool {
        let candidate = self.small_order.iter().find_map(|(sequence, key)| {
            self.entries
                .get(key)
                .filter(|retained| Arc::strong_count(&retained.entry) == 1)
                .map(|retained| (*sequence, *key, retained.freq))
        });
        let Some((sequence, key, freq)) = candidate else {
            return false;
        };
        self.small_order.remove(&sequence);
        if freq > 0 {
            // Promote hot Small entry to Main (resetting freq to 0).
            if let Some(new_seq) = self.alloc_seq()
                && let Some(retained) = self.entries.get_mut(&key)
            {
                retained.freq = 0;
                retained.in_main = true;
                retained.sequence = new_seq;
                self.small_bytes = self.small_bytes.saturating_sub(retained.charge);
                self.main_bytes = self.main_bytes.saturating_add(retained.charge);
                self.main_order.insert(new_seq, key);
                self.stats.promotions = self.stats.promotions.saturating_add(1);
                self.window_promotions = self.window_promotions.saturating_add(1);
                return true;
            }
        }
        if let Some(removed) = self.entries.remove(&key) {
            self.small_bytes = self.small_bytes.saturating_sub(removed.charge);
            self.stats.resident_bytes -= removed.charge;
            self.stats.evictions = self.stats.evictions.saturating_add(1);
            self.stats.small_evictions = self.stats.small_evictions.saturating_add(1);
            self.window_small_evictions = self.window_small_evictions.saturating_add(1);
            self.record_ghost(key);
        }
        self.stats.entries = self.entries.len();
        true
    }

    fn evict_one_main(&mut self) -> bool {
        let mut spins = self.main_order.len().saturating_mul(4).saturating_add(1);
        while spins > 0 {
            spins -= 1;
            let candidate = self.main_order.iter().find_map(|(sequence, key)| {
                self.entries
                    .get(key)
                    .filter(|retained| Arc::strong_count(&retained.entry) == 1)
                    .map(|retained| (*sequence, *key, retained.freq))
            });
            let Some((sequence, key, freq)) = candidate else {
                return false;
            };
            self.main_order.remove(&sequence);
            if self.policy != PackEvictionPolicy::LruBaseline
                && freq > 0
                && spins > 0
                && let Some(new_seq) = self.alloc_seq()
                && let Some(retained) = self.entries.get_mut(&key)
            {
                retained.freq -= 1;
                retained.sequence = new_seq;
                self.main_order.insert(new_seq, key);
                continue;
            }
            if let Some(removed) = self.entries.remove(&key) {
                self.main_bytes = self.main_bytes.saturating_sub(removed.charge);
                self.stats.resident_bytes -= removed.charge;
                self.stats.evictions = self.stats.evictions.saturating_add(1);
                self.stats.main_evictions = self.stats.main_evictions.saturating_add(1);
            }
            self.stats.entries = self.entries.len();
            return true;
        }
        false
    }

    fn reserve(&mut self, capacity: usize, additional: usize) -> bool {
        let Some(available) = capacity
            .checked_sub(self.stats.reserved_bytes)
            .and_then(|bytes| bytes.checked_sub(additional))
        else {
            return false;
        };
        let mut guard_steps = self.entries.len().saturating_mul(6).saturating_add(16);
        while self.stats.resident_bytes > available && guard_steps > 0 {
            guard_steps -= 1;
            let made_progress = if self.policy == PackEvictionPolicy::LruBaseline {
                self.evict_one_main() || self.evict_one_small()
            } else {
                let small_cap = self.small_cap_bytes(capacity);
                let prefer_small = self.main_order.is_empty() || self.small_bytes > small_cap;
                if prefer_small {
                    let evicted_small = self.evict_one_small();
                    evicted_small || self.evict_one_main()
                } else {
                    let evicted_main = self.evict_one_main();
                    evicted_main || self.evict_one_small()
                }
            };
            if !made_progress {
                return false;
            }
        }
        if self.stats.resident_bytes > available {
            return false;
        }
        self.maybe_adapt_split();
        self.stats.reserved_bytes += additional;
        true
    }
}

#[derive(Debug)]
struct Retained {
    entry: Arc<Entry>,
    charge: usize,
    sequence: u64,
    freq: u8,
    in_main: bool,
}

#[derive(Debug)]
struct Entry {
    payload: Box<[u8]>,
    chunks: Box<[usize]>,
    value: Value,
    checksum: [u8; 32],
}

#[derive(Clone, Copy, Debug)]
enum Value {
    Compressed { receipt: DeflateReceipt, work: u64 },
    Delta { present: bool },
    Probe { score: usize },
}

impl Entry {
    fn shape_is_valid(
        &self,
        deadline: &mut (impl Deadline + ?Sized),
    ) -> Result<bool, PackWriteError> {
        match self.value {
            Value::Compressed { receipt, .. } => {
                if receipt.output_bytes != self.payload.len() {
                    return Ok(false);
                }
                let mut total = 0usize;
                for batch in self
                    .chunks
                    .chunks(ENCODER_INPUT_CHUNK_BYTES / size_of::<usize>())
                {
                    checkpoint(deadline)?;
                    for length in batch {
                        let Some(next) = total.checked_add(*length) else {
                            return Ok(false);
                        };
                        total = next;
                    }
                }
                Ok(total == self.payload.len())
            }
            Value::Delta { present } => {
                Ok(self.chunks.is_empty() && (present || self.payload.is_empty()))
            }
            Value::Probe { score } => Ok(self.chunks.is_empty()
                && self.payload.is_empty()
                && score <= DELTA_PROBE_SAMPLES),
        }
    }

    fn checksum(
        &self,
        key: &[u8; 32],
        deadline: &mut (impl Deadline + ?Sized),
    ) -> Result<[u8; 32], PackWriteError> {
        checkpoint(deadline)?;
        let mut hash = Sha256Hasher::new();
        hash.update(CACHE_VERSION);
        hash.update(key);
        // Derived, process-local metadata only. The explicit version above
        // invalidates the computation contract; Debug includes every field.
        hash.update(format!("{:?}", self.value).as_bytes());
        hash.update(&(self.payload.len() as u64).to_be_bytes());
        for batch in self
            .chunks
            .chunks(ENCODER_INPUT_CHUNK_BYTES / size_of::<usize>())
        {
            checkpoint(deadline)?;
            for length in batch {
                hash.update(&(*length as u64).to_be_bytes());
            }
        }
        for bytes in self.payload.chunks(ENCODER_INPUT_CHUNK_BYTES) {
            checkpoint(deadline)?;
            hash.update(bytes);
        }
        checkpoint(deadline)?;
        Ok(hash.finish())
    }
}

/// Owns both the capture buffers and their shared-budget charge. Every exit,
/// including failed emission or cancellation, drops the buffers before making
/// their budget available to another worker.
struct Reservation<'cache> {
    cache: &'cache PackComputationCache,
    charge: usize,
    payload: Vec<u8>,
    chunks: Vec<usize>,
}

impl Reservation<'_> {
    fn grow(&mut self, additional: usize) -> bool {
        let Some(charge) = self.charge.checked_add(additional) else {
            return false;
        };
        let Ok(mut state) = self.cache.state.lock() else {
            return false;
        };
        if !state.reserve(self.cache.max_bytes, additional) {
            return false;
        }
        self.charge = charge;
        true
    }

    fn capture(&mut self, bytes: &[u8]) -> bool {
        let Some(additional) = bytes.len().checked_add(size_of::<usize>()) else {
            return false;
        };
        if !self.grow(additional)
            || self.payload.try_reserve_exact(bytes.len()).is_err()
            || self.chunks.try_reserve_exact(1).is_err()
        {
            return false;
        }
        self.payload.extend_from_slice(bytes);
        self.chunks.push(bytes.len());
        true
    }

    /// The complete payload charge is reserved before this copy is attempted.
    fn copy_delta(
        &mut self,
        bytes: &[u8],
        deadline: &mut (impl Deadline + ?Sized),
    ) -> Result<bool, PackWriteError> {
        if self.payload.try_reserve_exact(bytes.len()).is_err() {
            return Ok(false);
        }
        for chunk in bytes.chunks(ENCODER_INPUT_CHUNK_BYTES) {
            checkpoint(deadline)?;
            self.payload.extend_from_slice(chunk);
        }
        Ok(true)
    }

    fn insert(
        mut self,
        key: [u8; 32],
        value: Value,
        deadline: &mut (impl Deadline + ?Sized),
    ) -> Result<(), PackWriteError> {
        let mut entry = Entry {
            payload: std::mem::take(&mut self.payload).into_boxed_slice(),
            chunks: std::mem::take(&mut self.chunks).into_boxed_slice(),
            value,
            checksum: [0; 32],
        };
        // The reservation stays charged while hashing outside the mutex. On
        // failure this local entry drops before the reservation releases it.
        entry.checksum = entry.checksum(&key, deadline)?;
        let Ok(mut state) = self.cache.state.lock() else {
            return Ok(());
        };
        // A racing worker may have completed the same pure computation.
        if state.entries.contains_key(&key) {
            return Ok(());
        }
        let Some(sequence) = state.alloc_seq() else {
            return Ok(());
        };
        let ghost_hit = state.ghost_set.remove(&key);
        if ghost_hit {
            state.stats.ghost_hits = state.stats.ghost_hits.saturating_add(1);
            state.window_ghost_hits = state.window_ghost_hits.saturating_add(1);
        }
        let admit_main = state.policy == PackEvictionPolicy::LruBaseline || ghost_hit;
        state.entries.insert(
            key,
            Retained {
                entry: Arc::new(entry),
                charge: self.charge,
                sequence,
                freq: 0,
                in_main: admit_main,
            },
        );
        if admit_main {
            state.main_order.insert(sequence, key);
            state.main_bytes = state.main_bytes.saturating_add(self.charge);
        } else {
            state.small_order.insert(sequence, key);
            state.small_bytes = state.small_bytes.saturating_add(self.charge);
        }
        // Transfer the existing reservation atomically; insertion allocates
        // no second payload and cannot overcommit another worker's capture.
        state.stats.reserved_bytes -= self.charge;
        state.stats.resident_bytes += self.charge;
        state.stats.entries = state.entries.len();
        self.charge = 0;
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.payload = Vec::new();
        self.chunks = Vec::new();
        if self.charge != 0 {
            // A poisoned cache is disabled, but still discharge a reservation
            // acquired before the poison without leaking its accounting.
            let mut state = self
                .cache
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            state.stats.reserved_bytes -= self.charge;
        }
    }
}

impl PackComputationCache {
    /// `0` disables retention. Oversized entries are computed without caching.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self::with_policy(max_bytes, PackEvictionPolicy::S3FifoAdaptive)
    }

    /// Creates a bounded cache using an explicit replacement policy
    /// (`S3FifoAdaptive`, `S3FifoStatic`, or `LruBaseline`).
    #[must_use]
    pub fn with_policy(max_bytes: usize, policy: PackEvictionPolicy) -> Self {
        Self {
            max_bytes,
            policy,
            state: Mutex::new(State::new(policy)),
        }
    }

    #[must_use]
    pub const fn policy(&self) -> PackEvictionPolicy {
        self.policy
    }

    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[must_use]
    pub fn stats(&self) -> PackCacheStats {
        self.state
            .lock()
            .map_or_else(|_| PackCacheStats::default(), |state| state.stats)
    }

    fn reserve(&self, charge: usize) -> Option<Reservation<'_>> {
        if charge < ENTRY_OVERHEAD {
            return None;
        }
        let mut state = self.state.lock().ok()?;
        if !state.reserve(self.max_bytes, charge) {
            return None;
        }
        Some(Reservation {
            cache: self,
            charge,
            payload: Vec::new(),
            chunks: Vec::new(),
        })
    }

    fn lookup(
        &self,
        key: &[u8; 32],
        deadline: &mut (impl Deadline + ?Sized),
    ) -> Result<Option<Arc<Entry>>, PackWriteError> {
        checkpoint(deadline)?;
        if self.max_bytes < ENTRY_OVERHEAD {
            return Ok(None);
        }
        let entry = {
            let Ok(mut state) = self.state.lock() else {
                return Ok(None);
            };
            let policy = state.policy;
            let (cloned, lru_old_seq) = match state.entries.get_mut(key) {
                Some(retained) => {
                    retained.freq = retained.freq.saturating_add(1).min(MAX_FREQ);
                    let cloned = Arc::clone(&retained.entry);
                    let old_seq =
                        (policy == PackEvictionPolicy::LruBaseline && retained.in_main)
                            .then_some(retained.sequence);
                    (cloned, old_seq)
                }
                None => {
                    state.stats.misses = state.stats.misses.saturating_add(1);
                    state.window_misses = state.window_misses.saturating_add(1);
                    return Ok(None);
                }
            };
            if let Some(old_seq) = lru_old_seq
                && let Some(new_seq) = state.alloc_seq()
            {
                state.main_order.remove(&old_seq);
                state.main_order.insert(new_seq, *key);
                if let Some(retained) = state.entries.get_mut(key) {
                    retained.sequence = new_seq;
                }
            }
            cloned
        };
        // Check outside the lock, in bounded cancellable steps. Cancellation
        // is not corruption: it leaves the entry and invalidation count alone.
        if !entry.shape_is_valid(deadline)? || entry.checksum != entry.checksum(key, deadline)? {
            if let Ok(mut state) = self.state.lock() {
                let same = state
                    .entries
                    .get(key)
                    .is_some_and(|stored| Arc::ptr_eq(&stored.entry, &entry));
                drop(entry);
                // Other validators may still pin a corrupt entry. Keep its
                // charge until their Arcs also leave; every lookup rechecks it.
                if same
                    && state
                        .entries
                        .get(key)
                        .is_some_and(|stored| Arc::strong_count(&stored.entry) == 1)
                {
                    if let Some(removed) = state.entries.remove(key) {
                        if removed.in_main {
                            state.main_order.remove(&removed.sequence);
                            state.main_bytes = state.main_bytes.saturating_sub(removed.charge);
                        } else {
                            state.small_order.remove(&removed.sequence);
                            state.small_bytes = state.small_bytes.saturating_sub(removed.charge);
                        }
                        state.stats.resident_bytes -= removed.charge;
                    }
                    state.stats.entries = state.entries.len();
                }
                state.stats.invalidations = state.stats.invalidations.saturating_add(1);
                state.stats.misses = state.stats.misses.saturating_add(1);
            }
            return Ok(None);
        }
        if let Ok(mut state) = self.state.lock() {
            match entry.value {
                Value::Compressed { .. } => {
                    state.stats.compression_hits = state.stats.compression_hits.saturating_add(1);
                }
                Value::Delta { .. } | Value::Probe { .. } => {
                    state.stats.delta_hits = state.stats.delta_hits.saturating_add(1);
                }
            }
        }
        Ok(Some(entry))
    }

    fn charge_compression(&self, work: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.stats.compression_work_units =
                state.stats.compression_work_units.saturating_add(work);
        }
    }

    pub(super) fn delta<D: Deadline + ?Sized>(
        &self,
        fingerprint: &[u8; 32],
        base: ObjectId,
        target: ObjectId,
        bound: usize,
        deadline: &mut D,
        compute: impl FnOnce(&mut D) -> Result<Option<Vec<u8>>, PackWriteError>,
    ) -> Result<Option<Vec<u8>>, PackWriteError> {
        if self.max_bytes < ENTRY_OVERHEAD {
            return compute(deadline);
        }
        let mut hash = Sha256Hasher::new();
        hash.update(CACHE_VERSION);
        hash.update(b"delta\0");
        hash.update(fingerprint);
        hash.update(&[base.as_bytes().len() as u8]);
        hash.update(base.as_bytes());
        hash.update(target.as_bytes());
        // Keep the EXACT scan bound. A negative result from a tighter scan
        // must never suppress a useful program at a larger bound.
        hash.update(&(bound as u64).to_be_bytes());
        let key = hash.finish();
        if let Some(entry) = self.lookup(&key, deadline)?
            && let Value::Delta { present } = entry.value
        {
            if !present {
                return Ok(None);
            }
            // This copy becomes the caller's ordinary planned delta, not a
            // second cache entry. Allocation trouble falls back to computation.
            let mut program = Vec::new();
            if program.try_reserve_exact(entry.payload.len()).is_err() {
                drop(entry);
                return compute(deadline);
            }
            for bytes in entry.payload.chunks(ENCODER_INPUT_CHUNK_BYTES) {
                checkpoint(deadline)?;
                program.extend_from_slice(bytes);
            }
            return Ok(Some(program));
        }
        let program = compute(deadline)?;
        let payload = program.as_deref().unwrap_or_default();
        if let Some(charge) = payload.len().checked_add(ENTRY_OVERHEAD)
            && let Some(mut reservation) = self.reserve(charge)
            && reservation.copy_delta(payload, deadline)?
        {
            reservation.insert(
                key,
                Value::Delta {
                    present: program.is_some(),
                },
                deadline,
            )?;
        }
        Ok(program)
    }

    pub(super) fn probe_score<D: Deadline + ?Sized>(
        &self,
        fingerprint: &[u8; 32],
        base: ObjectId,
        target: ObjectId,
        deadline: &mut D,
        compute: impl FnOnce(&mut D) -> Result<usize, PackWriteError>,
    ) -> Result<usize, PackWriteError> {
        if self.max_bytes < ENTRY_OVERHEAD {
            return compute(deadline);
        }
        let mut hash = Sha256Hasher::new();
        hash.update(CACHE_VERSION);
        hash.update(b"probe\0");
        hash.update(fingerprint);
        hash.update(&[base.as_bytes().len() as u8]);
        hash.update(base.as_bytes());
        hash.update(target.as_bytes());
        let key = hash.finish();
        if let Some(entry) = self.lookup(&key, deadline)?
            && let Value::Probe { score } = entry.value
        {
            return Ok(score);
        }
        let score = compute(deadline)?;
        if score <= DELTA_PROBE_SAMPLES
            && let Some(reservation) = self.reserve(ENTRY_OVERHEAD)
        {
            reservation.insert(key, Value::Probe { score }, deadline)?;
        }
        Ok(score)
    }
}

pub(super) fn delta_fingerprint(profile: PackWriteProfile, limits: &PackLimits) -> [u8; 32] {
    // The complete profile and limits include the indexed-search stride and
    // candidate budget inputs, not merely the human-readable profile name.
    let mut hash = Sha256Hasher::new();
    hash.update(CACHE_VERSION);
    hash.update(format!("{profile:?}/{limits:?}").as_bytes());
    hash.update(&(DELTA_INDEX_BLOCK_BYTES as u64).to_be_bytes());
    hash.update(&(DELTA_MAX_MATCH_CHAIN as u64).to_be_bytes());
    hash.update(&(DELTA_PROBE_SAMPLES as u64).to_be_bytes());
    hash.finish()
}

/// The ordinary deterministic encoder with bounded per-entry memoization.
///
/// Whole canonical objects (`encode_object_entry`) are keyed by their verified
/// native identity, byte length, full frozen profile, and every encoder limit
/// without re-hashing the uncompressed body. Delta programs and unkeyed slices
/// (`encode_entry`) bind the exact payload SHA-256 digest in a disjoint key
/// namespace. A changed work ceiling is therefore a miss and runs the original
/// encoder, preserving its refusal code and observed count. Successful hits
/// verify the cached entry's length and checksum, retain the original work
/// charge, and check cancellation between output chunks.
#[derive(Debug)]
pub struct MemoizedPackEncoder {
    encoder: DeterministicPackEncoder,
    profile: PackWriteProfile,
    cache: Arc<PackComputationCache>,
    work_units: u64,
}

impl MemoizedPackEncoder {
    #[must_use]
    pub const fn for_profile(profile: PackWriteProfile, cache: Arc<PackComputationCache>) -> Self {
        Self::new(DeflateLimits::GIT_OBJECT, profile, cache)
    }

    /// The same bounded retention policy with explicit pack byte/work limits
    /// for blobs too large for the historical buffered encoder envelope.
    pub fn for_pack_limits(
        profile: PackWriteProfile,
        limits: &PackLimits,
        cache: Arc<PackComputationCache>,
    ) -> Result<Self, PackWriteError> {
        Ok(Self {
            encoder: DeterministicPackEncoder::for_pack_limits(profile, limits)?,
            profile,
            cache,
            work_units: 0,
        })
    }

    #[must_use]
    pub const fn new(
        limits: DeflateLimits,
        profile: PackWriteProfile,
        cache: Arc<PackComputationCache>,
    ) -> Self {
        Self {
            encoder: DeterministicPackEncoder::new(limits, profile.compression),
            profile,
            cache,
            work_units: 0,
        }
    }

    /// Logical work for finalized members, including cached computations.
    #[must_use]
    pub const fn work_units(&self) -> u64 {
        self.work_units
    }

    fn encode(
        &mut self,
        identity: Option<ObjectId>,
        input: &[u8],
        deadline: &mut dyn Deadline,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), PackWriteError>,
    ) -> Result<DeflateReceipt, PackWriteError> {
        checkpoint(deadline)?;
        let capacity = self.cache.max_bytes.saturating_sub(ENTRY_OVERHEAD);
        let key = if capacity == 0 {
            None
        } else {
            let mut hash = Sha256Hasher::new();
            hash.update(CACHE_VERSION);
            hash.update(b"deflate\0");
            hash.update(format!("{:?}/{:?}", self.profile, self.encoder.limits).as_bytes());
            hash.update(&(ENCODER_INPUT_CHUNK_BYTES as u64).to_be_bytes());
            match identity {
                Some(id) => {
                    // Whole canonical objects are already verified against
                    // their native Git object ID by PackPlanner; key by
                    // (profile, limits, id, exact byte length) without
                    // re-hashing the uncompressed body on every warm hit.
                    hash.update(&[id.as_bytes().len() as u8]);
                    hash.update(id.as_bytes());
                    hash.update(&(input.len() as u64).to_be_bytes());
                }
                None => {
                    hash.update(&[0]);
                    // Delta payloads have no object ID and depend on the chosen
                    // base; bind the exact payload bytes in a disjoint key space.
                    let mut payload_hash = Sha256Hasher::new();
                    for chunk in input.chunks(ENCODER_INPUT_CHUNK_BYTES) {
                        checkpoint(deadline)?;
                        payload_hash.update(chunk);
                    }
                    hash.update(&payload_hash.finish());
                }
            }
            Some(hash.finish())
        };
        if let Some(key) = key
            && let Some(entry) = self.cache.lookup(&key, deadline)?
            && let Value::Compressed { receipt, work } = entry.value
            && receipt.input_bytes == input.len()
        {
            let mut position = 0;
            for length in &entry.chunks {
                checkpoint(deadline)?;
                let end = position + length;
                emit(&entry.payload[position..end])?;
                position = end;
            }
            checkpoint(deadline)?;
            self.work_units = self.work_units.saturating_add(work);
            self.cache.charge_compression(work);
            return Ok(receipt);
        }
        let mut reservation = key.and_then(|_| self.cache.reserve(ENTRY_OVERHEAD));
        let (receipt, work) = self
            .encoder
            .encode_with_work(input, deadline, &mut |bytes| {
                emit(bytes)?;
                if let Some(capture) = reservation.as_mut()
                    && !capture.capture(bytes)
                {
                    // Release buffers and their reservation together; the
                    // original encoder continues with identical output.
                    reservation = None;
                }
                Ok(())
            })?;
        self.work_units = self.work_units.saturating_add(work);
        self.cache.charge_compression(work);
        if let Some(reservation) = reservation
            && let Some(key) = key
        {
            reservation.insert(key, Value::Compressed { receipt, work }, deadline)?;
        }
        Ok(receipt)
    }
}

impl PackEntryEncoder for MemoizedPackEncoder {
    fn encode_blob_stream(
        &mut self,
        input: &mut dyn CanonicalBlobReader,
        declared_length: usize,
        deadline: &mut dyn Deadline,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), PackWriteError>,
    ) -> Result<DeflateReceipt, PackWriteError> {
        // A large blob never becomes a retained capture or an unverified
        // identity-only cache hit. Its source is read and checked every time.
        let (receipt, work) =
            self.encoder
                .encode_stream_with_work(input, declared_length, deadline, emit)?;
        self.work_units = self.work_units.saturating_add(work);
        self.cache.charge_compression(work);
        Ok(receipt)
    }

    fn encode_entry(
        &mut self,
        input: &[u8],
        deadline: &mut dyn Deadline,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), PackWriteError>,
    ) -> Result<DeflateReceipt, PackWriteError> {
        self.encode(None, input, deadline, emit)
    }

    fn encode_object_entry(
        &mut self,
        id: ObjectId,
        input: &[u8],
        deadline: &mut dyn Deadline,
        emit: &mut dyn FnMut(&[u8]) -> Result<(), PackWriteError>,
    ) -> Result<DeflateReceipt, PackWriteError> {
        self.encode(Some(id), input, deadline, emit)
    }
}

#[cfg(test)]
mod tests;
