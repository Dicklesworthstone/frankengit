//! Pure-Rust `#![forbid(unsafe_code)]` Roaring Bitmap compressed `u32` set algebra
//! (`frankengit-yjtl`, `A1`, `alien_cs_graveyard §7.14`).
//!
//! Partitions the 32-bit unsigned integer space into 65,536-element chunks keyed
//! by high 16 bits (`hi = x >> 16`) and stores each chunk's low 16-bit values
//! (`lo = x as u16`) in the most compact of three canonical containers:
//!
//! - [`Container::Array`]: sorted `Vec<u16>` when cardinality `<= ROARING_ARRAY_MAX_LEN` (4,096)
//! - [`Container::Bitset`]: fixed 8 KiB `Box<[u64; 1024]>` when dense (`> 4,096`)
//! - [`Container::Run`]: sorted non-overlapping inclusive `(start: u16, len_minus_one: u16)`
//!   run-length intervals when RLE beats array/bitset storage (typical for topological
//!   commit/object reachability prefixes!).
//!
//! Supports exact `OR`, `AND`, `ANDNOT` (`want \ have`), `cardinality`, ordered
//! iteration, and bounded binary serialization with pre-allocation ceilings.

use core::cmp::Ordering;
use core::fmt;
use std::collections::BTreeMap;

/// Maximum element count stored in an array container before promoting to an 8 KiB bitset.
pub const ROARING_ARRAY_MAX_LEN: usize = 4_096;

/// Number of `u64` words in a dense 65,536-bit bitset container (`8 KiB`).
pub const BITSET_WORDS: usize = 1_024;

/// Default hard memory ceiling for a single Roaring bitmap or index (`64 MiB`).
pub const MAX_ROARING_BYTES: usize = 64 * 1024 * 1024;

const CONTAINER_TAG_ARRAY: u8 = 1;
const CONTAINER_TAG_BITSET: u8 = 2;
const CONTAINER_TAG_RUN: u8 = 3;

/// Typed refusal returned by bounded Roaring decoding or budget enforcement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RoaringRefusal {
    /// Serialized input truncated before declared field or container ended.
    TruncatedInput {
        /// Human-readable field being decoded.
        field: &'static str,
    },
    /// Unknown container type tag encountered in serialized stream.
    UnknownContainerTag {
        /// Invalid wire tag byte.
        tag: u8,
    },
    /// Chunk keys or container values were unsorted, duplicated, or overlapping.
    NonCanonicalOrder {
        /// Field violating strict canonical order.
        field: &'static str,
    },
    /// Pre-allocation or wire-size budget exceeded before allocating.
    BudgetExceeded {
        /// Bounded resource name.
        field: &'static str,
        /// Hard limit.
        limit: usize,
        /// Requested size.
        observed: usize,
    },
}

impl fmt::Display for RoaringRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedInput { field } => write!(f, "roaring truncated input at {field}"),
            Self::UnknownContainerTag { tag } => write!(f, "roaring unknown container tag {tag}"),
            Self::NonCanonicalOrder { field } => {
                write!(f, "roaring non-canonical order in {field}")
            }
            Self::BudgetExceeded {
                field,
                limit,
                observed,
            } => write!(
                f,
                "roaring budget exceeded for {field}: {observed} > {limit}"
            ),
        }
    }
}

impl std::error::Error for RoaringRefusal {}

/// One closed inclusive 16-bit interval `[start, start + len_minus_one]`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Run16 {
    /// First value in the run.
    pub start: u16,
    /// `length - 1` (so a 1-element run has `len_minus_one = 0`, and full `[0..=65535]`
    /// has `start = 0, len_minus_one = 65535` with zero overflow!).
    pub len_minus_one: u16,
}

impl Run16 {
    /// Inclusive end of the run (`start + len_minus_one`).
    #[must_use]
    pub const fn end(self) -> u16 {
        self.start + self.len_minus_one
    }

    /// Number of elements covered by this run (`1..=65536`).
    #[must_use]
    pub const fn len(self) -> u32 {
        (self.len_minus_one as u32) + 1
    }

    /// Whether `value` falls inside `[start, end]`.
    #[must_use]
    pub const fn contains(self, value: u16) -> bool {
        value >= self.start && value <= self.end()
    }
}

/// One 16-bit chunk container inside a [`RoaringBitmap`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Container {
    /// Strictly sorted distinct `u16` values (`1..=ROARING_ARRAY_MAX_LEN`).
    Array(Vec<u16>),
    /// 65,536-bit dense bitmap (`cardinality > ROARING_ARRAY_MAX_LEN`).
    Bitset {
        /// Exact population count maintained across mutations.
        cardinality: u32,
        /// 1,024 little-endian 64-bit words.
        words: Box<[u64; BITSET_WORDS]>,
    },
    /// Strictly sorted, non-overlapping, non-adjacent inclusive runs (`>= 1` run).
    Run(Vec<Run16>),
}

impl Container {
    /// Exact number of elements in this container (`1..=65536`).
    #[must_use]
    pub fn cardinality(&self) -> u32 {
        match self {
            Self::Array(vals) => vals.len() as u32,
            Self::Bitset { cardinality, .. } => *cardinality,
            Self::Run(runs) => runs.iter().map(|r| r.len()).sum(),
        }
    }

    /// Estimated heap/wire footprint in bytes.
    #[must_use]
    pub fn encoded_bytes(&self) -> usize {
        match self {
            Self::Array(vals) => 1 + 2 + vals.len() * 2,
            Self::Bitset { .. } => 1 + BITSET_WORDS * 8,
            Self::Run(runs) => 1 + 2 + runs.len() * 4,
        }
    }

    /// Membership test in `O(log n)` (Array/Run) or `O(1)` (Bitset).
    #[must_use]
    pub fn contains(&self, lo: u16) -> bool {
        match self {
            Self::Array(vals) => vals.binary_search(&lo).is_ok(),
            Self::Bitset { words, .. } => {
                let word = words[(lo >> 6) as usize];
                ((word >> (lo & 63)) & 1) != 0
            }
            Self::Run(runs) => {
                let idx = runs.partition_point(|r| r.end() < lo);
                idx < runs.len() && runs[idx].contains(lo)
            }
        }
    }

    /// Inserts one `u16` value, returning `true` iff newly inserted.
    pub fn insert(&mut self, lo: u16) -> bool {
        match self {
            Self::Array(vals) => match vals.binary_search(&lo) {
                Ok(_) => false,
                Err(pos) => {
                    if vals.len() < ROARING_ARRAY_MAX_LEN {
                        vals.insert(pos, lo);
                        true
                    } else {
                        let mut words = Box::new([0u64; BITSET_WORDS]);
                        for &v in vals.iter() {
                            words[(v >> 6) as usize] |= 1u64 << (v & 63);
                        }
                        words[(lo >> 6) as usize] |= 1u64 << (lo & 63);
                        let cardinality = (vals.len() + 1) as u32;
                        *self = Self::Bitset { cardinality, words };
                        true
                    }
                }
            },
            Self::Bitset { cardinality, words } => {
                let idx = (lo >> 6) as usize;
                let mask = 1u64 << (lo & 63);
                if (words[idx] & mask) != 0 {
                    false
                } else {
                    words[idx] |= mask;
                    *cardinality += 1;
                    true
                }
            }
            Self::Run(runs) => {
                let idx = runs.partition_point(|r| r.end() < lo);
                if idx < runs.len() && runs[idx].contains(lo) {
                    return false;
                }
                let merge_prev = idx > 0 && u32::from(runs[idx - 1].end()) + 1 == u32::from(lo);
                let merge_next =
                    idx < runs.len() && u32::from(lo) + 1 == u32::from(runs[idx].start);
                match (merge_prev, merge_next) {
                    (true, true) => {
                        let next_end = runs[idx].end();
                        runs[idx - 1].len_minus_one = next_end - runs[idx - 1].start;
                        runs.remove(idx);
                    }
                    (true, false) => {
                        runs[idx - 1].len_minus_one += 1;
                    }
                    (false, true) => {
                        runs[idx].start = lo;
                        runs[idx].len_minus_one += 1;
                    }
                    (false, false) => {
                        runs.insert(
                            idx,
                            Run16 {
                                start: lo,
                                len_minus_one: 0,
                            },
                        );
                    }
                }
                true
            }
        }
    }

    /// Converts any container into a bitset word array for fast branchless set algebra.
    fn to_bitset_words(&self) -> Box<[u64; BITSET_WORDS]> {
        match self {
            Self::Bitset { words, .. } => words.clone(),
            Self::Array(vals) => {
                let mut words = Box::new([0u64; BITSET_WORDS]);
                for &v in vals {
                    words[(v >> 6) as usize] |= 1u64 << (v & 63);
                }
                words
            }
            Self::Run(runs) => {
                let mut words = Box::new([0u64; BITSET_WORDS]);
                for run in runs {
                    set_bit_range(&mut words, run.start, run.end());
                }
                words
            }
        }
    }

    /// Rebuilds the canonical compact container (`None` if empty) from a bitset.
    fn from_bitset_words(words: Box<[u64; BITSET_WORDS]>) -> Option<Self> {
        let cardinality: u32 = words.iter().map(|w| w.count_ones()).sum();
        if cardinality == 0 {
            return None;
        }
        if (cardinality as usize) <= ROARING_ARRAY_MAX_LEN {
            let mut vals = Vec::with_capacity(cardinality as usize);
            for (word_idx, &word_val) in words.iter().enumerate() {
                let mut w = word_val;
                let base = (word_idx as u16) << 6;
                while w != 0 {
                    let tz = w.trailing_zeros() as u16;
                    vals.push(base + tz);
                    w &= w - 1;
                }
            }
            Some(Self::Array(vals))
        } else {
            Some(Self::Bitset { cardinality, words })
        }
    }

    /// Optimizes this container in-place to [`Container::Run`] when RLE strictly beats
    /// Array/Bitset storage, or converts a bloated Run container back to Array/Bitset.
    pub fn optimize_runs(&mut self) {
        let runs = self.extract_runs();
        let card = runs.iter().map(|r| r.len()).sum::<u32>() as usize;
        let run_bytes = 2 + runs.len() * 4;
        let non_run_bytes = if card <= ROARING_ARRAY_MAX_LEN {
            2 + card * 2
        } else {
            BITSET_WORDS * 8
        };
        if run_bytes < non_run_bytes {
            *self = Self::Run(runs);
        } else if matches!(self, Self::Run(_)) {
            let words = self.to_bitset_words();
            if let Some(c) = Self::from_bitset_words(words) {
                *self = c;
            }
        }
    }

    fn extract_runs(&self) -> Vec<Run16> {
        match self {
            Self::Run(runs) => runs.clone(),
            Self::Array(vals) => {
                let mut runs: Vec<Run16> = Vec::new();
                for &v in vals {
                    if let Some(last) = runs.last_mut() {
                        if u32::from(last.end()) + 1 == u32::from(v) {
                            last.len_minus_one += 1;
                            continue;
                        }
                    }
                    runs.push(Run16 {
                        start: v,
                        len_minus_one: 0,
                    });
                }
                runs
            }
            Self::Bitset { words, .. } => {
                let mut runs: Vec<Run16> = Vec::new();
                let mut in_run = false;
                let mut run_start: u16 = 0;
                for (w_idx, &w) in words.iter().enumerate() {
                    if w == 0 {
                        if in_run {
                            let end = ((w_idx as u32) * 64 - 1) as u16;
                            runs.push(Run16 {
                                start: run_start,
                                len_minus_one: end - run_start,
                            });
                            in_run = false;
                        }
                        continue;
                    }
                    if w == u64::MAX {
                        if !in_run {
                            run_start = (w_idx as u16) << 6;
                            in_run = true;
                        }
                        continue;
                    }
                    let base = (w_idx as u16) << 6;
                    for bit in 0u16..64 {
                        let set = ((w >> bit) & 1) != 0;
                        if set && !in_run {
                            run_start = base + bit;
                            in_run = true;
                        } else if !set && in_run {
                            let end = base + bit - 1;
                            runs.push(Run16 {
                                start: run_start,
                                len_minus_one: end - run_start,
                            });
                            in_run = false;
                        }
                    }
                }
                if in_run {
                    runs.push(Run16 {
                        start: run_start,
                        len_minus_one: u16::MAX - run_start,
                    });
                }
                runs
            }
        }
    }

    /// Exact union (`self ∪ other`).
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Array(a), Self::Array(b)) if a.len() + b.len() <= ROARING_ARRAY_MAX_LEN => {
                let mut out = Vec::with_capacity(a.len() + b.len());
                let (mut i, mut j) = (0, 0);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        Ordering::Less => {
                            out.push(a[i]);
                            i += 1;
                        }
                        Ordering::Greater => {
                            out.push(b[j]);
                            j += 1;
                        }
                        Ordering::Equal => {
                            out.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                out.extend_from_slice(&a[i..]);
                out.extend_from_slice(&b[j..]);
                Self::Array(out)
            }
            _ => {
                let mut lhs = self.to_bitset_words();
                let rhs = other.to_bitset_words();
                for (l, r) in lhs.iter_mut().zip(rhs.iter()) {
                    *l |= *r;
                }
                Self::from_bitset_words(lhs)
                    .expect("union of two non-empty containers is non-empty")
            }
        }
    }

    /// Exact intersection (`self ∩ other`), returning `None` when disjoint.
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Array(a), Self::Array(b)) => {
                let mut out = Vec::new();
                let (mut i, mut j) = (0, 0);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        Ordering::Less => i += 1,
                        Ordering::Greater => j += 1,
                        Ordering::Equal => {
                            out.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                }
                if out.is_empty() {
                    None
                } else {
                    Some(Self::Array(out))
                }
            }
            (Self::Array(a), other_c) | (other_c, Self::Array(a)) => {
                let out: Vec<u16> = a.iter().copied().filter(|&v| other_c.contains(v)).collect();
                if out.is_empty() {
                    None
                } else {
                    Some(Self::Array(out))
                }
            }
            _ => {
                let mut lhs = self.to_bitset_words();
                let rhs = other.to_bitset_words();
                for (l, r) in lhs.iter_mut().zip(rhs.iter()) {
                    *l &= *r;
                }
                Self::from_bitset_words(lhs)
            }
        }
    }

    /// Exact difference (`self \ other`, i.e., `ANDNOT`), returning `None` when empty.
    #[must_use]
    pub fn difference(&self, other: &Self) -> Option<Self> {
        match (self, other) {
            (Self::Array(a), Self::Array(b)) => {
                let mut out = Vec::with_capacity(a.len());
                let (mut i, mut j) = (0, 0);
                while i < a.len() && j < b.len() {
                    match a[i].cmp(&b[j]) {
                        Ordering::Less => {
                            out.push(a[i]);
                            i += 1;
                        }
                        Ordering::Greater => {
                            j += 1;
                        }
                        Ordering::Equal => {
                            i += 1;
                            j += 1;
                        }
                    }
                }
                out.extend_from_slice(&a[i..]);
                if out.is_empty() {
                    None
                } else {
                    Some(Self::Array(out))
                }
            }
            (Self::Array(a), other_c) => {
                let out: Vec<u16> = a
                    .iter()
                    .copied()
                    .filter(|&v| !other_c.contains(v))
                    .collect();
                if out.is_empty() {
                    None
                } else {
                    Some(Self::Array(out))
                }
            }
            _ => {
                let mut lhs = self.to_bitset_words();
                let rhs = other.to_bitset_words();
                for (l, r) in lhs.iter_mut().zip(rhs.iter()) {
                    *l &= !*r;
                }
                Self::from_bitset_words(lhs)
            }
        }
    }

    fn push_values_with_hi(&self, hi: u16, out: &mut Vec<u32>) {
        let prefix = u32::from(hi) << 16;
        match self {
            Self::Array(vals) => {
                for &lo in vals {
                    out.push(prefix | u32::from(lo));
                }
            }
            Self::Bitset { words, .. } => {
                for (w_idx, &word_val) in words.iter().enumerate() {
                    let mut w = word_val;
                    let base = prefix | ((w_idx as u32) << 6);
                    while w != 0 {
                        let tz = w.trailing_zeros();
                        out.push(base | tz);
                        w &= w - 1;
                    }
                }
            }
            Self::Run(runs) => {
                for run in runs {
                    for lo in u32::from(run.start)..=u32::from(run.end()) {
                        out.push(prefix | lo);
                    }
                }
            }
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Array(vals) => {
                out.push(CONTAINER_TAG_ARRAY);
                out.extend_from_slice(&(vals.len() as u16).to_le_bytes());
                for &v in vals {
                    out.extend_from_slice(&v.to_le_bytes());
                }
            }
            Self::Bitset { words, .. } => {
                out.push(CONTAINER_TAG_BITSET);
                for &w in words.iter() {
                    out.extend_from_slice(&w.to_le_bytes());
                }
            }
            Self::Run(runs) => {
                out.push(CONTAINER_TAG_RUN);
                out.extend_from_slice(&(runs.len() as u16).to_le_bytes());
                for run in runs {
                    out.extend_from_slice(&run.start.to_le_bytes());
                    out.extend_from_slice(&run.len_minus_one.to_le_bytes());
                }
            }
        }
    }

    fn decode_from(bytes: &[u8], cursor: &mut usize) -> Result<Self, RoaringRefusal> {
        let tag = read_u8(bytes, cursor, "container_tag")?;
        match tag {
            CONTAINER_TAG_ARRAY => {
                let len = read_u16(bytes, cursor, "array_len")? as usize;
                if len == 0 || len > ROARING_ARRAY_MAX_LEN {
                    return Err(RoaringRefusal::NonCanonicalOrder { field: "array_len" });
                }
                let mut vals = Vec::with_capacity(len);
                let mut prev: Option<u16> = None;
                for _ in 0..len {
                    let v = read_u16(bytes, cursor, "array_val")?;
                    if let Some(p) = prev {
                        if v <= p {
                            return Err(RoaringRefusal::NonCanonicalOrder {
                                field: "array_vals",
                            });
                        }
                    }
                    prev = Some(v);
                    vals.push(v);
                }
                Ok(Self::Array(vals))
            }
            CONTAINER_TAG_BITSET => {
                let mut words = Box::new([0u64; BITSET_WORDS]);
                let mut cardinality = 0u32;
                for slot in words.iter_mut() {
                    let w = read_u64(bytes, cursor, "bitset_word")?;
                    *slot = w;
                    cardinality += w.count_ones();
                }
                if cardinality == 0 {
                    return Err(RoaringRefusal::NonCanonicalOrder {
                        field: "bitset_empty",
                    });
                }
                Ok(Self::Bitset { cardinality, words })
            }
            CONTAINER_TAG_RUN => {
                let count = read_u16(bytes, cursor, "run_count")? as usize;
                if count == 0 {
                    return Err(RoaringRefusal::NonCanonicalOrder { field: "run_count" });
                }
                let mut runs = Vec::with_capacity(count);
                let mut prev_end: Option<u32> = None;
                for _ in 0..count {
                    let start = read_u16(bytes, cursor, "run_start")?;
                    let len_minus_one = read_u16(bytes, cursor, "run_len")?;
                    if u32::from(start) + u32::from(len_minus_one) > u32::from(u16::MAX) {
                        return Err(RoaringRefusal::NonCanonicalOrder {
                            field: "run_overflow",
                        });
                    }
                    if let Some(pe) = prev_end {
                        if u32::from(start) <= pe + 1 {
                            return Err(RoaringRefusal::NonCanonicalOrder {
                                field: "run_overlap_or_adjacent",
                            });
                        }
                    }
                    prev_end = Some(u32::from(start) + u32::from(len_minus_one));
                    runs.push(Run16 {
                        start,
                        len_minus_one,
                    });
                }
                Ok(Self::Run(runs))
            }
            other => Err(RoaringRefusal::UnknownContainerTag { tag: other }),
        }
    }
}

/// Compressed Roaring Bitmap over dense `u32` identifiers (`0..=u32::MAX`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RoaringBitmap {
    chunks: BTreeMap<u16, Container>,
}

impl RoaringBitmap {
    /// Creates an empty Roaring bitmap.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            chunks: BTreeMap::new(),
        }
    }

    /// Inserts `value`, returning `true` iff it was not already present.
    pub fn insert(&mut self, value: u32) -> bool {
        let hi = (value >> 16) as u16;
        let lo = value as u16;
        match self.chunks.get_mut(&hi) {
            Some(container) => container.insert(lo),
            None => {
                self.chunks.insert(hi, Container::Array(vec![lo]));
                true
            }
        }
    }

    /// Inserts all values from an iterator.
    pub fn extend_u32<I: IntoIterator<Item = u32>>(&mut self, iter: I) {
        for v in iter {
            let _ = self.insert(v);
        }
    }

    /// Returns `true` iff `value` is present.
    #[must_use]
    pub fn contains(&self, value: u32) -> bool {
        let hi = (value >> 16) as u16;
        let lo = value as u16;
        self.chunks.get(&hi).is_some_and(|c| c.contains(lo))
    }

    /// Returns `true` iff the bitmap contains zero elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Exact number of stored `u32` elements.
    #[must_use]
    pub fn cardinality(&self) -> u64 {
        self.chunks
            .values()
            .map(|c| u64::from(c.cardinality()))
            .sum()
    }

    /// Number of non-empty 16-bit chunk containers.
    #[must_use]
    pub fn container_count(&self) -> usize {
        self.chunks.len()
    }

    /// Encoded byte footprint of this bitmap (`4-byte count + per-chunk key + container`).
    #[must_use]
    pub fn encoded_bytes_len(&self) -> usize {
        4 + self
            .chunks
            .values()
            .map(|c| 2 + c.encoded_bytes())
            .sum::<usize>()
    }

    /// Optimizes every chunk container to use Run/Array/Bitset whichever is smallest.
    pub fn optimize_runs(&mut self) {
        for container in self.chunks.values_mut() {
            container.optimize_runs();
        }
    }

    /// Exact set union (`self ∪ other`).
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut result = self.clone();
        result.union_assign(other);
        result
    }

    /// In-place set union (`self |= other`).
    pub fn union_assign(&mut self, other: &Self) {
        for (&hi, other_c) in &other.chunks {
            match self.chunks.get_mut(&hi) {
                Some(self_c) => {
                    *self_c = self_c.union(other_c);
                }
                None => {
                    self.chunks.insert(hi, other_c.clone());
                }
            }
        }
    }

    /// Exact set intersection (`self ∩ other`).
    #[must_use]
    pub fn intersect(&self, other: &Self) -> Self {
        let mut chunks = BTreeMap::new();
        for (&hi, self_c) in &self.chunks {
            if let Some(other_c) = other.chunks.get(&hi) {
                if let Some(c) = self_c.intersect(other_c) {
                    chunks.insert(hi, c);
                }
            }
        }
        Self { chunks }
    }

    /// Exact set difference (`self \ other`, i.e., `ANDNOT` — core of `want \ have`).
    #[must_use]
    pub fn difference(&self, other: &Self) -> Self {
        let mut chunks = BTreeMap::new();
        for (&hi, self_c) in &self.chunks {
            match other.chunks.get(&hi) {
                None => {
                    chunks.insert(hi, self_c.clone());
                }
                Some(other_c) => {
                    if let Some(c) = self_c.difference(other_c) {
                        chunks.insert(hi, c);
                    }
                }
            }
        }
        Self { chunks }
    }

    /// In-place set difference (`self &= !other`).
    pub fn difference_assign(&mut self, other: &Self) {
        let mut to_remove = Vec::new();
        for (&hi, self_c) in &mut self.chunks {
            if let Some(other_c) = other.chunks.get(&hi) {
                match self_c.difference(other_c) {
                    Some(next) => *self_c = next,
                    None => to_remove.push(hi),
                }
            }
        }
        for hi in to_remove {
            self.chunks.remove(&hi);
        }
    }

    /// Materializes all set `u32` values in strictly ascending canonical order.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.cardinality() as usize);
        for (&hi, container) in &self.chunks {
            container.push_values_with_hi(hi, &mut out);
        }
        out
    }

    /// Encodes this bitmap into `out`, enforcing `max_bytes` BEFORE allocation.
    ///
    /// # Errors
    ///
    /// Returns [`RoaringRefusal::BudgetExceeded`] if encoded length exceeds `max_bytes`.
    pub fn encode_bounded(
        &self,
        out: &mut Vec<u8>,
        max_bytes: usize,
    ) -> Result<(), RoaringRefusal> {
        let needed = self.encoded_bytes_len();
        if needed > max_bytes {
            return Err(RoaringRefusal::BudgetExceeded {
                field: "roaring_encode_bytes",
                limit: max_bytes,
                observed: needed,
            });
        }
        out.reserve(needed);
        out.extend_from_slice(&(self.chunks.len() as u32).to_le_bytes());
        for (&hi, container) in &self.chunks {
            out.extend_from_slice(&hi.to_le_bytes());
            container.encode_into(out);
        }
        Ok(())
    }

    /// Decodes a Roaring bitmap from `bytes` starting at `*cursor`, enforcing `max_bytes`.
    ///
    /// # Errors
    ///
    /// Refuses truncated streams, invalid tags, unsorted chunks/values, or oversized payloads.
    pub fn decode_bounded(
        bytes: &[u8],
        cursor: &mut usize,
        max_bytes: usize,
    ) -> Result<Self, RoaringRefusal> {
        let start_cursor = *cursor;
        if bytes.len().saturating_sub(start_cursor) > max_bytes && max_bytes < 4 {
            return Err(RoaringRefusal::BudgetExceeded {
                field: "roaring_decode_bytes",
                limit: max_bytes,
                observed: bytes.len().saturating_sub(start_cursor),
            });
        }
        let chunk_count = read_u32(bytes, cursor, "chunk_count")? as usize;
        if chunk_count > 65_536 {
            return Err(RoaringRefusal::BudgetExceeded {
                field: "chunk_count",
                limit: 65_536,
                observed: chunk_count,
            });
        }
        let mut chunks = BTreeMap::new();
        let mut prev_hi: Option<u16> = None;
        for _ in 0..chunk_count {
            let hi = read_u16(bytes, cursor, "chunk_hi")?;
            if let Some(p) = prev_hi {
                if hi <= p {
                    return Err(RoaringRefusal::NonCanonicalOrder { field: "chunk_hi" });
                }
            }
            prev_hi = Some(hi);
            let container = Container::decode_from(bytes, cursor)?;
            if cursor.saturating_sub(start_cursor) > max_bytes {
                return Err(RoaringRefusal::BudgetExceeded {
                    field: "roaring_decode_bytes",
                    limit: max_bytes,
                    observed: cursor.saturating_sub(start_cursor),
                });
            }
            chunks.insert(hi, container);
        }
        Ok(Self { chunks })
    }
}

fn set_bit_range(words: &mut [u64; BITSET_WORDS], start: u16, end: u16) {
    let w_start = (start >> 6) as usize;
    let w_end = (end >> 6) as usize;
    let b_start = u32::from(start & 63);
    let b_end = u32::from(end & 63);
    if w_start == w_end {
        let width = b_end - b_start + 1;
        let mask = if width == 64 {
            u64::MAX
        } else {
            ((1u64 << width) - 1) << b_start
        };
        words[w_start] |= mask;
    } else {
        words[w_start] |= u64::MAX << b_start;
        for slot in &mut words[(w_start + 1)..w_end] {
            *slot = u64::MAX;
        }
        let tail_mask = if b_end == 63 {
            u64::MAX
        } else {
            (1u64 << (b_end + 1)) - 1
        };
        words[w_end] |= tail_mask;
    }
}

fn read_u8(bytes: &[u8], cursor: &mut usize, field: &'static str) -> Result<u8, RoaringRefusal> {
    if *cursor + 1 > bytes.len() {
        return Err(RoaringRefusal::TruncatedInput { field });
    }
    let val = bytes[*cursor];
    *cursor += 1;
    Ok(val)
}

fn read_u16(bytes: &[u8], cursor: &mut usize, field: &'static str) -> Result<u16, RoaringRefusal> {
    if *cursor + 2 > bytes.len() {
        return Err(RoaringRefusal::TruncatedInput { field });
    }
    let arr: [u8; 2] = [bytes[*cursor], bytes[*cursor + 1]];
    *cursor += 2;
    Ok(u16::from_le_bytes(arr))
}

fn read_u32(bytes: &[u8], cursor: &mut usize, field: &'static str) -> Result<u32, RoaringRefusal> {
    if *cursor + 4 > bytes.len() {
        return Err(RoaringRefusal::TruncatedInput { field });
    }
    let mut arr = [0u8; 4];
    arr.copy_from_slice(&bytes[*cursor..*cursor + 4]);
    *cursor += 4;
    Ok(u32::from_le_bytes(arr))
}

fn read_u64(bytes: &[u8], cursor: &mut usize, field: &'static str) -> Result<u64, RoaringRefusal> {
    if *cursor + 8 > bytes.len() {
        return Err(RoaringRefusal::TruncatedInput { field });
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&bytes[*cursor..*cursor + 8]);
    *cursor += 8;
    Ok(u64::from_le_bytes(arr))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn array_bitset_run_transitions_and_set_algebra_match_btreeset() {
        let mut a = RoaringBitmap::new();
        let mut b = RoaringBitmap::new();
        let mut sa = BTreeSet::new();
        let mut sb = BTreeSet::new();

        // Chunk 0: dense bitset (> 4096 elements)
        for v in (0u32..10_000).step_by(2) {
            a.insert(v);
            sa.insert(v);
        }
        // Chunk 1: contiguous run (ideal for Run16 compression)
        for v in 70_000u32..75_000 {
            a.insert(v);
            sa.insert(v);
        }
        // Chunk 3 (3 * 65536 = 196608): sparse array
        for v in [200_001u32, 200_010, 200_500, 200_999] {
            a.insert(v);
            sa.insert(v);
        }

        // Overlapping `b` across all 3 chunks
        for v in (2_000u32..12_000).step_by(3) {
            b.insert(v);
            sb.insert(v);
        }
        for v in 72_000u32..74_000 {
            b.insert(v);
            sb.insert(v);
        }
        for v in [200_010u32, 200_500, 201_000] {
            b.insert(v);
            sb.insert(v);
        }

        assert!(matches!(a.chunks.get(&0), Some(Container::Bitset { .. })));
        assert!(matches!(a.chunks.get(&3), Some(Container::Array(_))));
        a.optimize_runs();
        b.optimize_runs();
        assert!(matches!(a.chunks.get(&1), Some(Container::Run(_))));

        // Exact OR / AND / ANDNOT parity against BTreeSet oracle
        let u_vec: Vec<u32> = sa.union(&sb).copied().collect();
        let i_vec: Vec<u32> = sa.intersection(&sb).copied().collect();
        let d_vec: Vec<u32> = sa.difference(&sb).copied().collect();

        assert_eq!(a.union(&b).to_vec(), u_vec);
        assert_eq!(a.intersect(&b).to_vec(), i_vec);
        assert_eq!(a.difference(&b).to_vec(), d_vec);
        assert_eq!(a.difference(&b).cardinality() as usize, d_vec.len());

        // Round-trip serialization across all 3 container variants
        let mut wire = Vec::new();
        a.encode_bounded(&mut wire, MAX_ROARING_BYTES)
            .expect("encode");
        let mut cur = 0;
        let decoded =
            RoaringBitmap::decode_bounded(&wire, &mut cur, MAX_ROARING_BYTES).expect("decode");
        assert_eq!(cur, wire.len());
        assert_eq!(decoded.to_vec(), a.to_vec());
        assert_eq!(decoded, a);
    }

    #[test]
    fn budget_and_corruption_refusals_fail_closed() {
        let mut bm = RoaringBitmap::new();
        for v in 0u32..5_000 {
            bm.insert(v * 2);
        }
        let mut wire = Vec::new();
        assert!(matches!(
            bm.encode_bounded(&mut wire, 64),
            Err(RoaringRefusal::BudgetExceeded { .. })
        ));
        bm.encode_bounded(&mut wire, MAX_ROARING_BYTES)
            .expect("encode");

        // Truncated wire fails closed
        let mut cur = 0;
        assert!(matches!(
            RoaringBitmap::decode_bounded(&wire[..wire.len() - 5], &mut cur, MAX_ROARING_BYTES),
            Err(RoaringRefusal::TruncatedInput { .. })
        ));

        // Corrupt container tag fails closed
        let mut bad = wire.clone();
        bad[6] = 0xFE;
        cur = 0;
        assert!(matches!(
            RoaringBitmap::decode_bounded(&bad, &mut cur, MAX_ROARING_BYTES),
            Err(RoaringRefusal::UnknownContainerTag { tag: 0xFE })
        ));
    }
}
