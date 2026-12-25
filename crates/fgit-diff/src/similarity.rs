#![forbid(unsafe_code)]
//! Deterministic, exact prefix-filtering similarity rename detection
//! (`frankengit-merge-similarity-renames-pph1z`).
//!
//! Implements Git-style 64-byte line-chunk similarity scoring accelerated by
//! exact weighted prefix filtering (Chaudhuri et al. 2006; Bayardo et al. 2007):
//!
//! 1. **Exact matches first**: deleted and added entries with identical content
//!    identities score `100%`.
//! 2. **Basename matches next**: remaining unpaired deletions and additions
//!    sharing a basename are scored within the same hard candidate-work bound.
//! 3. **Exact prefix-filtered content similarity join**:
//!    - Each non-empty file is split into deterministic Git-like chunks (at
//!      `b'\n'` or 64 bytes), hashed to a 64-bit chunk key, and aggregated into
//!      a multiset of `(chunk_hash, total_bytes)`.
//!    - Chunks are ordered globally by `(document_frequency_asc, chunk_hash_asc)`
//!      over **both** sides combined (100% deterministic, independent of input
//!      order, and invariant under swapping deleted/added sides).
//!    - For a file of weight `W` and similarity threshold `t%` (`1..=100`), any
//!      match requires at least `R = ceil(t * W / 100)` matching bytes, so at
//!      most `U = W - R` bytes may go unmatched. Indexing the shortest prefix
//!      whose cumulative weight strictly exceeds `U` (`>= U + 1`) is
//!      mathematically lossless: any pair reaching `score >= t` shares at least
//!      one chunk in both prefixes (zero missed pairs, even for files made
//!      entirely of common chunks).
//! 4. **Total, symmetric tie-break**:
//!    `(score DESC, same_basename DESC, min(before_path, after_path) ASC,
//!    max(before_path, after_path) ASC, before_path ASC, after_path ASC)`.
//!    Zero map iteration order, zero floating-point arithmetic, zero RNG.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum bytes per similarity chunk (matches Git's `diffcore-delta.c` 64-byte cap).
pub const SIMILARITY_CHUNK_MAX_BYTES: usize = 64;

/// Default Git similarity threshold (`50%`).
pub const DEFAULT_SIMILARITY_THRESHOLD_PERCENT: u8 = 50;

/// Explicit hard work and output bounds for similarity rename detection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SimilarityRenameLimits {
    /// Minimum similarity score in `1..=100` (default `50`).
    pub minimum_similarity_percent: u8,
    /// Maximum rename pairs emitted (explicitly reported if reached).
    pub max_renames: usize,
    /// Maximum content-similarity candidate pairs scored across Phases 2 and 3.
    pub max_candidate_pairs: usize,
    /// Maximum posting-list probe steps across the prefix inverted index.
    pub max_index_probes: usize,
    /// Maximum bytes read/fingerprinted for any single blob.
    pub max_blob_bytes: usize,
}

impl Default for SimilarityRenameLimits {
    fn default() -> Self {
        Self {
            minimum_similarity_percent: DEFAULT_SIMILARITY_THRESHOLD_PERCENT,
            max_renames: 1_024,
            max_candidate_pairs: 250_000,
            max_index_probes: 2_000_000,
            max_blob_bytes: 16 * 1024 * 1024,
        }
    }
}

/// One deleted or added regular file participating in similarity detection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimilarityFile<ObjectId> {
    pub path: Vec<u8>,
    pub object: ObjectId,
}

/// One matched rename pair with its exact integer similarity score (`0..=100`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimilarityMatch<ObjectId> {
    pub before: SimilarityFile<ObjectId>,
    pub after: SimilarityFile<ObjectId>,
    pub similarity_percent: u8,
}

/// Explicit reason a hard work or output ceiling stopped similarity search.
/// Reaching a bound is always reported and never silently truncated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SimilarityBoundReached {
    MaxRenames { limit: usize },
    MaxCandidatePairs { limit: usize },
    MaxIndexProbes { limit: usize },
}

/// Typed refusal from similarity rename detection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SimilarityError<BlobErr> {
    InvalidThreshold {
        requested: u8,
    },
    Cancelled,
    BlobTooLarge {
        path: Vec<u8>,
        bytes: usize,
        limit: usize,
    },
    Blob(BlobErr),
}

/// Complete deterministic report from one similarity rename search.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SimilarityReport<ObjectId> {
    pub matches: Vec<SimilarityMatch<ObjectId>>,
    pub exact_matches: usize,
    pub basename_matches: usize,
    pub content_matches: usize,
    pub candidates_scored: usize,
    pub index_probes: usize,
    pub bound_reached: Option<SimilarityBoundReached>,
}

/// Compact multiset fingerprint of one file's Git-style 64-byte line chunks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkFingerprint {
    /// Total file size in bytes (`sum` of weights in `chunks`).
    pub total_bytes: u64,
    /// Distinct `(chunk_hash, total_weight_bytes)` sorted by `chunk_hash` ASC.
    pub chunks: Vec<(u64, u64)>,
}

impl ChunkFingerprint {
    /// Builds a deterministic multiset of 64-byte line-bounded chunks.
    ///
    /// Matches Git's `diffcore-delta.c` chunking split: text blobs accumulate
    /// bytes until `b'\n'` (inclusive) or 64 bytes; binary blobs (containing a
    /// NUL byte in the first 8,000 bytes) use fixed 64-byte blocks so an
    /// incidental `0x0A` edit never shifts subsequent blocks out of alignment.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Self {
        if bytes.is_empty() {
            return Self {
                total_bytes: 0,
                chunks: Vec::new(),
            };
        }
        let is_binary = bytes[..bytes.len().min(8_000)].contains(&0);
        let mut counts: BTreeMap<u64, u64> = BTreeMap::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let max_end = (pos + SIMILARITY_CHUNK_MAX_BYTES).min(bytes.len());
            let end = if is_binary {
                max_end
            } else {
                let mut cursor = pos;
                while cursor < max_end {
                    let b = bytes[cursor];
                    cursor += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                cursor
            };
            let chunk = &bytes[pos..end];
            let hash = hash_similarity_chunk(chunk);
            let weight = chunk.len() as u64;
            *counts.entry(hash).or_insert(0) += weight;
            pos = end;
        }
        let chunks = counts.into_iter().collect();
        Self {
            total_bytes: bytes.len() as u64,
            chunks,
        }
    }

    /// Exact integer similarity percentage in `0..=100` using Git's
    /// `floor(100 * common_bytes / max(size_a, size_b))` definition.
    ///
    /// Pure integer arithmetic (`u128` numerator prevents overflow); symmetric:
    /// `a.similarity_percent(b) == b.similarity_percent(a)`.
    #[must_use]
    pub fn similarity_percent(&self, other: &Self) -> u8 {
        let max_bytes = self.total_bytes.max(other.total_bytes);
        if max_bytes == 0 {
            return 100;
        }
        let common = self.common_bytes(other);
        let pct = (u128::from(common) * 100) / u128::from(max_bytes);
        u8::try_from(pct.min(100)).unwrap_or(100)
    }

    /// Exact multiset intersection weight in bytes (linear two-pointer merge).
    #[must_use]
    pub fn common_bytes(&self, other: &Self) -> u64 {
        let mut i = 0usize;
        let mut j = 0usize;
        let mut common = 0u64;
        while i < self.chunks.len() && j < other.chunks.len() {
            let (ha, wa) = self.chunks[i];
            let (hb, wb) = other.chunks[j];
            match ha.cmp(&hb) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    common = common.saturating_add(wa.min(wb));
                    i += 1;
                    j += 1;
                }
            }
        }
        common
    }
}

/// Deterministic 64-bit FNV-1a + SplitMix64 avalanche hash for one <=64-byte chunk.
///
/// Zero randomness, zero floating point, cross-platform identical.
#[must_use]
fn hash_similarity_chunk(chunk: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in chunk {
        h ^= u64::from(byte);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Mix chunk length and apply SplitMix64 finalizer to eliminate short-chunk collisions.
    h ^= (chunk.len() as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Returns `true` if two file sizes could possibly reach `threshold_percent`.
/// Lossless mathematical filter: `common <= min(a, b)`.
#[must_use]
pub const fn sizes_can_reach_threshold(size_a: u64, size_b: u64, threshold_percent: u8) -> bool {
    let max_size = if size_a >= size_b { size_a } else { size_b };
    let min_size = if size_a <= size_b { size_a } else { size_b };
    if max_size == 0 {
        return true;
    }
    (min_size as u128) * 100 >= (max_size as u128) * (threshold_percent as u128)
}

/// Minimum matching bytes required for a file of `total_bytes` to reach `threshold_percent`.
#[must_use]
const fn required_common_bytes(total_bytes: u64, threshold_percent: u8) -> u64 {
    if total_bytes == 0 || threshold_percent == 0 {
        return 0;
    }
    let num = (total_bytes as u128) * (threshold_percent as u128);
    let ceil_div = (num + 99) / 100;
    if ceil_div > total_bytes as u128 {
        total_bytes
    } else {
        ceil_div as u64
    }
}

/// Extracts the basename slice after the last `b'/'`.
#[must_use]
pub fn path_basename(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

/// Total, deterministic, side-swap-symmetric tie-break key for candidate matches.
///
/// Order:
/// 1. `score` DESC (highest similarity first)
/// 2. `same_basename` DESC (matching basename wins score ties)
/// 3. `min(before_path, after_path)` ASC (path bytes, symmetric under side swap)
/// 4. `max(before_path, after_path)` ASC (path bytes, symmetric under side swap)
/// 5. `before_path` ASC, `after_path` ASC (strict totality)
fn candidate_sort_key<'a>(
    score: u8,
    before_path: &'a [u8],
    after_path: &'a [u8],
) -> (
    Reverse<u8>,
    Reverse<bool>,
    &'a [u8],
    &'a [u8],
    &'a [u8],
    &'a [u8],
) {
    let same_base = path_basename(before_path) == path_basename(after_path);
    let (lo, hi) = if before_path <= after_path {
        (before_path, after_path)
    } else {
        (after_path, before_path)
    };
    (
        Reverse(score),
        Reverse(same_base),
        lo,
        hi,
        before_path,
        after_path,
    )
}

/// Detects renames between `deleted` and `added` files using Git's 3-phase
/// ordering (exact -> basename -> exact prefix-filtered content similarity).
///
/// - `load_blob` is called lazily only for files that survive Phase 1 (exact
///   object matches require zero blob reads).
/// - `is_live` is polled frequently so cancellation stops promptly without
///   completing the search.
/// - Result is strictly independent of input slice order (`deleted` and `added`
///   are sorted canonically by path bytes first).
pub fn detect_similarity_renames<ObjectId, BlobErr, LoadBlob, IsLive>(
    deleted_in: &[SimilarityFile<ObjectId>],
    added_in: &[SimilarityFile<ObjectId>],
    limits: SimilarityRenameLimits,
    mut load_blob: LoadBlob,
    mut is_live: IsLive,
) -> Result<SimilarityReport<ObjectId>, SimilarityError<BlobErr>>
where
    ObjectId: Clone + Ord,
    LoadBlob: FnMut(&ObjectId) -> Result<Vec<u8>, BlobErr>,
    IsLive: FnMut() -> bool,
{
    if limits.minimum_similarity_percent == 0 || limits.minimum_similarity_percent > 100 {
        return Err(SimilarityError::InvalidThreshold {
            requested: limits.minimum_similarity_percent,
        });
    }
    if !is_live() {
        return Err(SimilarityError::Cancelled);
    }

    // Canonicalize input order so results never depend on caller order.
    let mut deleted: Vec<&SimilarityFile<ObjectId>> = deleted_in.iter().collect();
    let mut added: Vec<&SimilarityFile<ObjectId>> = added_in.iter().collect();
    deleted.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.object.cmp(&b.object)));
    added.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.object.cmp(&b.object)));

    let mut del_used = vec![false; deleted.len()];
    let mut add_used = vec![false; added.len()];
    let mut matches: Vec<SimilarityMatch<ObjectId>> = Vec::new();
    let mut exact_matches = 0usize;
    let mut basename_matches = 0usize;
    let mut content_matches = 0usize;
    let mut candidates_scored = 0usize;
    let mut index_probes = 0usize;
    let mut bound_reached: Option<SimilarityBoundReached> = None;

    // ------------------------------------------------------------------
    // Phase 1: Exact object-identity matches (100% similarity, zero blob I/O).
    // ------------------------------------------------------------------
    let mut del_by_oid: BTreeMap<&ObjectId, Vec<usize>> = BTreeMap::new();
    for (di, f) in deleted.iter().enumerate() {
        if !is_live() {
            return Err(SimilarityError::Cancelled);
        }
        del_by_oid.entry(&f.object).or_default().push(di);
    }
    let mut add_by_oid: BTreeMap<&ObjectId, Vec<usize>> = BTreeMap::new();
    for (ai, f) in added.iter().enumerate() {
        if !is_live() {
            return Err(SimilarityError::Cancelled);
        }
        if del_by_oid.contains_key(&f.object) {
            add_by_oid.entry(&f.object).or_default().push(ai);
        }
    }

    let mut exact_candidates: Vec<(usize, usize)> = Vec::new();
    for (oid, del_indices) in &del_by_oid {
        let Some(add_indices) = add_by_oid.get(oid) else {
            continue;
        };
        if !is_live() {
            return Err(SimilarityError::Cancelled);
        }
        // Pair matching basenames first within identical OIDs, then path order.
        let mut del_by_base: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
        for &di in del_indices {
            del_by_base
                .entry(path_basename(&deleted[di].path))
                .or_default()
                .push(di);
        }
        let mut add_by_base: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
        for &ai in add_indices {
            add_by_base
                .entry(path_basename(&added[ai].path))
                .or_default()
                .push(ai);
        }
        let mut rem_d = Vec::new();
        let mut rem_a = Vec::new();
        for (base, ds) in &del_by_base {
            if let Some(as_) = add_by_base.get(base) {
                let n = ds.len().min(as_.len());
                for k in 0..n {
                    exact_candidates.push((ds[k], as_[k]));
                }
                rem_d.extend_from_slice(&ds[n..]);
                rem_a.extend_from_slice(&as_[n..]);
            } else {
                rem_d.extend_from_slice(ds);
            }
        }
        for (base, as_) in &add_by_base {
            if !del_by_base.contains_key(base) {
                rem_a.extend_from_slice(as_);
            }
        }
        rem_d.sort_by(|&x, &y| deleted[x].path.cmp(&deleted[y].path));
        rem_a.sort_by(|&x, &y| added[x].path.cmp(&added[y].path));
        for k in 0..rem_d.len().min(rem_a.len()) {
            exact_candidates.push((rem_d[k], rem_a[k]));
        }
    }

    exact_candidates.sort_by(|&(d1, a1), &(d2, a2)| {
        candidate_sort_key(100, &deleted[d1].path, &added[a1].path).cmp(&candidate_sort_key(
            100,
            &deleted[d2].path,
            &added[a2].path,
        ))
    });
    for (di, ai) in exact_candidates {
        if del_used[di] || add_used[ai] {
            continue;
        }
        if matches.len() >= limits.max_renames {
            bound_reached = Some(SimilarityBoundReached::MaxRenames {
                limit: limits.max_renames,
            });
            break;
        }
        del_used[di] = true;
        add_used[ai] = true;
        exact_matches += 1;
        matches.push(SimilarityMatch {
            before: deleted[di].clone(),
            after: added[ai].clone(),
            similarity_percent: 100,
        });
    }

    // If threshold is 100% or rename limit already reached, skip content scoring.
    if limits.minimum_similarity_percent == 100 || bound_reached.is_some() {
        matches.sort_by(|a, b| {
            a.before
                .path
                .cmp(&b.before.path)
                .then_with(|| a.after.path.cmp(&b.after.path))
        });
        return Ok(SimilarityReport {
            matches,
            exact_matches,
            basename_matches,
            content_matches,
            candidates_scored,
            index_probes,
            bound_reached,
        });
    }

    let rem_del: Vec<usize> = (0..deleted.len()).filter(|&i| !del_used[i]).collect();
    let rem_add: Vec<usize> = (0..added.len()).filter(|&i| !add_used[i]).collect();
    if rem_del.is_empty() || rem_add.is_empty() {
        matches.sort_by(|a, b| {
            a.before
                .path
                .cmp(&b.before.path)
                .then_with(|| a.after.path.cmp(&b.after.path))
        });
        return Ok(SimilarityReport {
            matches,
            exact_matches,
            basename_matches,
            content_matches,
            candidates_scored,
            index_probes,
            bound_reached,
        });
    }

    // Lazily fingerprint remaining files (memoized by ObjectId).
    let mut fp_by_oid: BTreeMap<ObjectId, ChunkFingerprint> = BTreeMap::new();
    let mut load_fp =
        |file: &SimilarityFile<ObjectId>| -> Result<ChunkFingerprint, SimilarityError<BlobErr>> {
            if !is_live() {
                return Err(SimilarityError::Cancelled);
            }
            if let Some(existing) = fp_by_oid.get(&file.object) {
                return Ok(existing.clone());
            }
            let bytes = load_blob(&file.object).map_err(SimilarityError::Blob)?;
            if bytes.len() > limits.max_blob_bytes {
                return Err(SimilarityError::BlobTooLarge {
                    path: file.path.clone(),
                    bytes: bytes.len(),
                    limit: limits.max_blob_bytes,
                });
            }
            let fp = ChunkFingerprint::from_bytes(&bytes);
            fp_by_oid.insert(file.object.clone(), fp.clone());
            Ok(fp)
        };

    let mut del_fps: BTreeMap<usize, ChunkFingerprint> = BTreeMap::new();
    for &di in &rem_del {
        let fp = load_fp(deleted[di])?;
        del_fps.insert(di, fp);
    }
    let mut add_fps: BTreeMap<usize, ChunkFingerprint> = BTreeMap::new();
    for &ai in &rem_add {
        let fp = load_fp(added[ai])?;
        add_fps.insert(ai, fp);
    }

    // ------------------------------------------------------------------
    // Phase 2: Unique basename matches (as Git's `find_basename_matches` does),
    // bounded by `max_candidate_pairs`. Non-unique basenames proceed to Phase 3
    // where `same_basename` breaks score ties under the exact prefix filter.
    // ------------------------------------------------------------------
    let mut rem_del_by_base: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    for &di in &rem_del {
        rem_del_by_base
            .entry(path_basename(&deleted[di].path))
            .or_default()
            .push(di);
    }
    let mut rem_add_by_base: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    for &ai in &rem_add {
        rem_add_by_base
            .entry(path_basename(&added[ai].path))
            .or_default()
            .push(ai);
    }

    let mut basename_candidates: Vec<(usize, usize, u8)> = Vec::new();
    for (base, ds) in &rem_del_by_base {
        if ds.len() != 1 {
            continue;
        }
        let Some(as_) = rem_add_by_base.get(base) else {
            continue;
        };
        if as_.len() != 1 {
            continue;
        }
        let di = ds[0];
        let ai = as_[0];
        if !is_live() {
            return Err(SimilarityError::Cancelled);
        }
        let fp_d = &del_fps[&di];
        let fp_a = &add_fps[&ai];
        if fp_d.total_bytes == 0
            || fp_a.total_bytes == 0
            || !sizes_can_reach_threshold(
                fp_d.total_bytes,
                fp_a.total_bytes,
                limits.minimum_similarity_percent,
            )
        {
            continue;
        }
        if candidates_scored >= limits.max_candidate_pairs {
            bound_reached = Some(SimilarityBoundReached::MaxCandidatePairs {
                limit: limits.max_candidate_pairs,
            });
            break;
        }
        candidates_scored += 1;
        let score = fp_d.similarity_percent(fp_a);
        if score >= limits.minimum_similarity_percent {
            basename_candidates.push((di, ai, score));
        }
    }

    basename_candidates.sort_by(|&(d1, a1, s1), &(d2, a2, s2)| {
        candidate_sort_key(s1, &deleted[d1].path, &added[a1].path).cmp(&candidate_sort_key(
            s2,
            &deleted[d2].path,
            &added[a2].path,
        ))
    });
    for (di, ai, score) in basename_candidates {
        if del_used[di] || add_used[ai] {
            continue;
        }
        if matches.len() >= limits.max_renames {
            bound_reached = Some(SimilarityBoundReached::MaxRenames {
                limit: limits.max_renames,
            });
            break;
        }
        del_used[di] = true;
        add_used[ai] = true;
        basename_matches += 1;
        matches.push(SimilarityMatch {
            before: deleted[di].clone(),
            after: added[ai].clone(),
            similarity_percent: score,
        });
    }

    // ------------------------------------------------------------------
    // Phase 3: Exact weighted prefix-filtering similarity join.
    // ------------------------------------------------------------------
    if bound_reached.is_none() {
        let p3_del: Vec<usize> = rem_del
            .into_iter()
            .filter(|&di| !del_used[di] && del_fps[&di].total_bytes > 0)
            .collect();
        let p3_add: Vec<usize> = rem_add
            .into_iter()
            .filter(|&ai| !add_used[ai] && add_fps[&ai].total_bytes > 0)
            .collect();

        if !p3_del.is_empty() && !p3_add.is_empty() {
            let p3_del_fps: Vec<ChunkFingerprint> =
                p3_del.iter().map(|di| del_fps[di].clone()).collect();
            let p3_add_fps: Vec<ChunkFingerprint> =
                p3_add.iter().map(|ai| add_fps[ai].clone()).collect();
            let rem_pairs = limits.max_candidate_pairs.saturating_sub(candidates_scored);
            let rem_probes = limits.max_index_probes.saturating_sub(index_probes);
            let (raw_pairs, p3_scored, p3_probes, p3_bound) = prefix_filter_qualifying_pairs(
                &p3_del_fps,
                &p3_add_fps,
                limits.minimum_similarity_percent,
                rem_pairs,
                rem_probes,
                &mut is_live,
            )
            .map_err(|()| SimilarityError::Cancelled)?;
            candidates_scored = candidates_scored.saturating_add(p3_scored);
            index_probes = index_probes.saturating_add(p3_probes);
            if let Some(bound) = p3_bound {
                bound_reached = Some(match bound {
                    SimilarityBoundReached::MaxCandidatePairs { .. } => {
                        SimilarityBoundReached::MaxCandidatePairs {
                            limit: limits.max_candidate_pairs,
                        }
                    }
                    SimilarityBoundReached::MaxIndexProbes { .. } => {
                        SimilarityBoundReached::MaxIndexProbes {
                            limit: limits.max_index_probes,
                        }
                    }
                    SimilarityBoundReached::MaxRenames { .. } => {
                        SimilarityBoundReached::MaxRenames {
                            limit: limits.max_renames,
                        }
                    }
                });
            }

            let mut scored_pairs: Vec<(usize, usize, u8)> = raw_pairs
                .into_iter()
                .map(|(ld, la, sc)| (p3_del[ld], p3_add[la], sc))
                .collect();
            scored_pairs.sort_by(|&(d1, a1, s1), &(d2, a2, s2)| {
                candidate_sort_key(s1, &deleted[d1].path, &added[a1].path).cmp(&candidate_sort_key(
                    s2,
                    &deleted[d2].path,
                    &added[a2].path,
                ))
            });
            for (di, ai, score) in scored_pairs {
                if del_used[di] || add_used[ai] {
                    continue;
                }
                if matches.len() >= limits.max_renames {
                    bound_reached = Some(SimilarityBoundReached::MaxRenames {
                        limit: limits.max_renames,
                    });
                    break;
                }
                del_used[di] = true;
                add_used[ai] = true;
                content_matches += 1;
                matches.push(SimilarityMatch {
                    before: deleted[di].clone(),
                    after: added[ai].clone(),
                    similarity_percent: score,
                });
            }
        }
    }

    matches.sort_by(|a, b| {
        a.before
            .path
            .cmp(&b.before.path)
            .then_with(|| a.after.path.cmp(&b.after.path))
    });

    Ok(SimilarityReport {
        matches,
        exact_matches,
        basename_matches,
        content_matches,
        candidates_scored,
        index_probes,
        bound_reached,
    })
}

/// Exact prefix-filtering candidate search over precomputed fingerprints.
///
/// Returns `(qualifying_pairs, candidates_scored, index_probes, bound_reached)`
/// where every pair `(del_index, add_index, score)` satisfies
/// `score >= minimum_similarity_percent`. When `bound_reached.is_none()`, the
/// returned set is mathematically identical to exhaustive all-pairs comparison.
pub fn prefix_filter_qualifying_pairs<IsLive>(
    del_fps: &[ChunkFingerprint],
    add_fps: &[ChunkFingerprint],
    minimum_similarity_percent: u8,
    max_candidate_pairs: usize,
    max_index_probes: usize,
    mut is_live: IsLive,
) -> Result<
    (
        Vec<(usize, usize, u8)>,
        usize,
        usize,
        Option<SimilarityBoundReached>,
    ),
    (),
>
where
    IsLive: FnMut() -> bool,
{
    let mut global_df: BTreeMap<u64, u64> = BTreeMap::new();
    for fp in del_fps.iter().chain(add_fps.iter()) {
        if !is_live() {
            return Err(());
        }
        if fp.total_bytes == 0 {
            continue;
        }
        for &(h, _) in &fp.chunks {
            *global_df.entry(h).or_insert(0) += 1;
        }
    }

    let prefix_hashes = |fp: &ChunkFingerprint| -> Vec<u64> {
        let req = required_common_bytes(fp.total_bytes, minimum_similarity_percent);
        let max_unmatched = fp.total_bytes.saturating_sub(req);
        let mut ordered: Vec<(u64, u64, u64)> = fp
            .chunks
            .iter()
            .map(|&(h, w)| (global_df.get(&h).copied().unwrap_or(0), h, w))
            .collect();
        ordered.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut prefix = Vec::new();
        let mut accum = 0u64;
        for (_, h, w) in ordered {
            prefix.push(h);
            accum = accum.saturating_add(w);
            if accum > max_unmatched {
                break;
            }
        }
        prefix
    };

    let mut posting_lists: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (di, fp) in del_fps.iter().enumerate() {
        if !is_live() {
            return Err(());
        }
        if fp.total_bytes == 0 {
            continue;
        }
        for h in prefix_hashes(fp) {
            posting_lists.entry(h).or_default().push(di);
        }
    }

    let mut pairs = Vec::new();
    let mut candidates_scored = 0usize;
    let mut index_probes = 0usize;
    let mut bound_reached = None;
    let mut seen_for_add: BTreeSet<usize> = BTreeSet::new();

    'outer: for (ai, fp_a) in add_fps.iter().enumerate() {
        if !is_live() {
            return Err(());
        }
        if fp_a.total_bytes == 0 {
            continue;
        }
        seen_for_add.clear();
        for h in prefix_hashes(fp_a) {
            let Some(postings) = posting_lists.get(&h) else {
                continue;
            };
            for &di in postings {
                if !is_live() {
                    return Err(());
                }
                if index_probes >= max_index_probes {
                    bound_reached = Some(SimilarityBoundReached::MaxIndexProbes {
                        limit: max_index_probes,
                    });
                    break 'outer;
                }
                index_probes += 1;
                if !seen_for_add.insert(di) {
                    continue;
                }
                let fp_d = &del_fps[di];
                if !sizes_can_reach_threshold(
                    fp_d.total_bytes,
                    fp_a.total_bytes,
                    minimum_similarity_percent,
                ) {
                    continue;
                }
                if candidates_scored >= max_candidate_pairs {
                    bound_reached = Some(SimilarityBoundReached::MaxCandidatePairs {
                        limit: max_candidate_pairs,
                    });
                    break 'outer;
                }
                candidates_scored += 1;
                let score = fp_d.similarity_percent(fp_a);
                if score >= minimum_similarity_percent {
                    pairs.push((di, ai, score));
                }
            }
        }
    }

    Ok((pairs, candidates_scored, index_probes, bound_reached))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn brute_force_pairs(
        deleted: &[(Vec<u8>, Vec<u8>)],
        added: &[(Vec<u8>, Vec<u8>)],
        threshold: u8,
    ) -> BTreeSet<(Vec<u8>, Vec<u8>, u8)> {
        let mut out = BTreeSet::new();
        for (dp, db) in deleted {
            let fpd = ChunkFingerprint::from_bytes(db);
            if fpd.total_bytes == 0 {
                continue;
            }
            for (ap, ab) in added {
                let fpa = ChunkFingerprint::from_bytes(ab);
                if fpa.total_bytes == 0 {
                    continue;
                }
                let s = fpd.similarity_percent(&fpa);
                if s >= threshold {
                    out.insert((dp.clone(), ap.clone(), s));
                }
            }
        }
        out
    }

    #[test]
    fn prefix_filter_never_misses_a_single_pair_including_common_chunk_files() {
        // Deterministic LCG generator — zero external RNG dependency.
        let mut state: u64 = 0x5eed_cafe_1234_5678;
        let mut next_u64 = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        };

        // Vocabulary of 8 common lines so many files consist ONLY of common chunks.
        let common_lines: Vec<String> = (0..8)
            .map(|i| format!("common_boilerplate_line_number_{i:02}_for_prefix_join\n"))
            .collect();

        let mut blobs: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        let mut deleted = Vec::new();
        let mut added = Vec::new();
        let mut del_raw = Vec::new();
        let mut add_raw = Vec::new();
        let mut oid = 1u32;

        for i in 0..40usize {
            let mut body = Vec::new();
            let lines = 4 + (next_u64() as usize % 12);
            for _ in 0..lines {
                if next_u64() % 3 == 0 {
                    let unique = format!("unique_line_{i}_{}\n", next_u64() % 1000);
                    body.extend_from_slice(unique.as_bytes());
                } else {
                    let c = &common_lines[(next_u64() as usize) % common_lines.len()];
                    body.extend_from_slice(c.as_bytes());
                }
            }
            let dpath = format!("old/d_{i:02}.txt").into_bytes();
            blobs.insert(oid, body.clone());
            deleted.push(SimilarityFile {
                path: dpath.clone(),
                object: oid,
            });
            del_raw.push((dpath, body.clone()));
            oid += 1;

            // Create mutated variant for half of them, all-common-chunk file for others.
            let mut body2 = Vec::new();
            if i % 2 == 0 {
                // Keep ~65% of original lines, mutate ~35%.
                for (li, line) in body.split_inclusive(|&b| b == b'\n').enumerate() {
                    if li % 3 == 0 {
                        body2.extend_from_slice(format!("edited_{i}_{li}\n").as_bytes());
                    } else {
                        body2.extend_from_slice(line);
                    }
                }
            } else {
                // Made ONLY of common chunks (worst-case for prefix filtering — AC 2!).
                let count = 4 + (next_u64() as usize % 8);
                for _ in 0..count {
                    let c = &common_lines[(next_u64() as usize) % common_lines.len()];
                    body2.extend_from_slice(c.as_bytes());
                }
            }
            let apath = format!("new/a_{i:02}.txt").into_bytes();
            blobs.insert(oid, body2.clone());
            added.push(SimilarityFile {
                path: apath.clone(),
                object: oid,
            });
            add_raw.push((apath, body2));
            oid += 1;
        }

        for threshold in [30u8, 50, 75, 90] {
            let expected_all = brute_force_pairs(&del_raw, &add_raw, threshold);
            // Direct AC 2 candidate-set exact equality: prefix_filter_qualifying_pairs MUST
            // return the EXACT same set of (del, add, score) pairs as comparing all pairs!
            let del_fps_vec: Vec<ChunkFingerprint> = del_raw
                .iter()
                .map(|(_, b)| ChunkFingerprint::from_bytes(b))
                .collect();
            let add_fps_vec: Vec<ChunkFingerprint> = add_raw
                .iter()
                .map(|(_, b)| ChunkFingerprint::from_bytes(b))
                .collect();
            let (raw_candidates, _, _, bound) = prefix_filter_qualifying_pairs(
                &del_fps_vec,
                &add_fps_vec,
                threshold,
                usize::MAX,
                usize::MAX,
                || true,
            )
            .unwrap();
            assert!(bound.is_none());
            let got_candidate_set: BTreeSet<(Vec<u8>, Vec<u8>, u8)> = raw_candidates
                .into_iter()
                .map(|(di, ai, sc)| (del_raw[di].0.clone(), add_raw[ai].0.clone(), sc))
                .collect();
            assert_eq!(
                got_candidate_set, expected_all,
                "prefix filter candidate set must equal all-pairs brute force at {threshold}%"
            );

            // Also verify end-to-end greedy pairing matches brute force identically.
            let mut bf_sorted: Vec<(Vec<u8>, Vec<u8>, u8)> = expected_all.into_iter().collect();
            bf_sorted.sort_by(|a, b| {
                candidate_sort_key(a.2, &a.0, &a.1).cmp(&candidate_sort_key(b.2, &b.0, &b.1))
            });
            let mut used_d = BTreeSet::new();
            let mut used_a = BTreeSet::new();
            let mut bf_matches = Vec::new();
            for (dp, ap, sc) in bf_sorted {
                if !used_d.contains(&dp) && !used_a.contains(&ap) {
                    used_d.insert(dp.clone());
                    used_a.insert(ap.clone());
                    bf_matches.push((dp, ap, sc));
                }
            }
            bf_matches.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

            let report = detect_similarity_renames(
                &deleted,
                &added,
                SimilarityRenameLimits {
                    minimum_similarity_percent: threshold,
                    ..SimilarityRenameLimits::default()
                },
                |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
                || true,
            )
            .unwrap();
            assert!(report.bound_reached.is_none());
            let got: Vec<(Vec<u8>, Vec<u8>, u8)> = report
                .matches
                .iter()
                .map(|m| {
                    (
                        m.before.path.clone(),
                        m.after.path.clone(),
                        m.similarity_percent,
                    )
                })
                .collect();
            assert_eq!(
                got, bf_matches,
                "prefix filter must match all-pairs brute force exactly at threshold {threshold}%"
            );
        }
    }

    #[test]
    fn symmetry_input_order_invariance_pure_rename_and_unrelated_files() {
        let mut blobs = BTreeMap::new();
        blobs.insert(1u32, b"line1\nline2\nline3\nline4\n".to_vec());
        blobs.insert(2u32, b"line1\nline2\nline3\nline4_edited\n".to_vec());
        blobs.insert(3u32, b"completely_different_alpha\nbeta\ngamma\n".to_vec());
        blobs.insert(4u32, b"unrelated_omega\ndelta\nepsilon\n".to_vec());
        blobs.insert(5u32, b"exact_move_payload\n".to_vec());
        blobs.insert(6u32, Vec::new()); // empty file

        let del = vec![
            SimilarityFile {
                path: b"z/exact.rs".to_vec(),
                object: 5,
            },
            SimilarityFile {
                path: b"a/orig.rs".to_vec(),
                object: 1,
            },
            SimilarityFile {
                path: b"u/unrel1.rs".to_vec(),
                object: 3,
            },
            SimilarityFile {
                path: b"e/empty1.bin".to_vec(),
                object: 6,
            },
        ];
        let add = vec![
            SimilarityFile {
                path: b"b/moved.rs".to_vec(),
                object: 2,
            },
            SimilarityFile {
                path: b"m/exact_new.rs".to_vec(),
                object: 5,
            },
            SimilarityFile {
                path: b"v/unrel2.rs".to_vec(),
                object: 4,
            },
            SimilarityFile {
                path: b"f/empty2.bin".to_vec(),
                object: 6,
            },
        ];

        let fwd = detect_similarity_renames(
            &del,
            &add,
            SimilarityRenameLimits::default(),
            |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
            || true,
        )
        .unwrap();

        // Reversed input order produces identical output.
        let mut del_rev = del.clone();
        let mut add_rev = add.clone();
        del_rev.reverse();
        add_rev.reverse();
        let perm = detect_similarity_renames(
            &del_rev,
            &add_rev,
            SimilarityRenameLimits::default(),
            |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
            || true,
        )
        .unwrap();
        assert_eq!(fwd.matches, perm.matches);

        // Swapping sides produces exact mirror pairs with identical similarity scores.
        let swapped = detect_similarity_renames(
            &add,
            &del,
            SimilarityRenameLimits::default(),
            |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
            || true,
        )
        .unwrap();
        let mut fwd_norm: Vec<_> = fwd
            .matches
            .iter()
            .map(|m| {
                (
                    m.before.path.clone(),
                    m.after.path.clone(),
                    m.similarity_percent,
                )
            })
            .collect();
        let mut swap_norm: Vec<_> = swapped
            .matches
            .iter()
            .map(|m| {
                (
                    m.after.path.clone(),
                    m.before.path.clone(),
                    m.similarity_percent,
                )
            })
            .collect();
        fwd_norm.sort();
        swap_norm.sort();
        assert_eq!(fwd_norm, swap_norm, "swapping sides must be symmetric");

        // Verify pure rename scores 100%, edited rename >= 50%, unrelated files NEVER paired!
        assert!(fwd.matches.iter().any(|m| {
            m.before.path == b"z/exact.rs"
                && m.after.path == b"m/exact_new.rs"
                && m.similarity_percent == 100
        }));
        assert!(fwd.matches.iter().any(|m| {
            m.before.path == b"a/orig.rs"
                && m.after.path == b"b/moved.rs"
                && m.similarity_percent >= 50
                && m.similarity_percent < 100
        }));
        assert!(
            fwd.matches
                .iter()
                .all(|m| m.before.path != b"u/unrel1.rs" && m.after.path != b"v/unrel2.rs")
        );
    }

    #[test]
    fn binary_files_and_hostile_same_basename_respect_hard_bounds_and_cancellation() {
        // Binary file rename + edit (contains NUL bytes, no newlines -> 64-byte chunks).
        let bin_a: Vec<u8> = (0u16..512).map(|i| (i % 251) as u8).collect();
        let mut bin_b = bin_a.clone();
        bin_b[0..32].fill(0xFF);
        let fp_a = ChunkFingerprint::from_bytes(&bin_a);
        let fp_b = ChunkFingerprint::from_bytes(&bin_b);
        let bin_score = fp_a.similarity_percent(&fp_b);
        assert!(
            bin_score >= 80 && bin_score < 100,
            "binary 64-byte chunks should score high: {bin_score}"
        );

        // Hostile case (AC 5): 200 deleted and 200 added files sharing identical basename
        // and near-equal content (40,000 pairs) capped cleanly at max_candidate_pairs = 500!
        let mut blobs = BTreeMap::new();
        let mut del = Vec::new();
        let mut add = Vec::new();
        let base_text = "shared_hostile_line_0\nshared_hostile_line_1\nshared_hostile_line_2\n";
        for i in 0..200u32 {
            let mut b1 = base_text.as_bytes().to_vec();
            b1.extend_from_slice(format!("d{i}\n").as_bytes());
            blobs.insert(i * 2 + 1, b1);
            del.push(SimilarityFile {
                path: format!("d{i:03}/index.js").into_bytes(),
                object: i * 2 + 1,
            });
            let mut b2 = base_text.as_bytes().to_vec();
            b2.extend_from_slice(format!("a{i}\n").as_bytes());
            blobs.insert(i * 2 + 2, b2);
            add.push(SimilarityFile {
                path: format!("a{i:03}/index.js").into_bytes(),
                object: i * 2 + 2,
            });
        }
        let bounded = detect_similarity_renames(
            &del,
            &add,
            SimilarityRenameLimits {
                max_candidate_pairs: 500,
                ..SimilarityRenameLimits::default()
            },
            |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
            || true,
        )
        .unwrap();
        assert_eq!(bounded.candidates_scored, 500);
        assert_eq!(
            bounded.bound_reached,
            Some(SimilarityBoundReached::MaxCandidatePairs { limit: 500 })
        );

        // Cooperative cancellation stops immediately (AC 8).
        let mut ticks = 0usize;
        let cancelled = detect_similarity_renames(
            &del,
            &add,
            SimilarityRenameLimits::default(),
            |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
            || {
                ticks += 1;
                ticks < 10
            },
        );
        assert!(matches!(cancelled, Err(SimilarityError::Cancelled)));
    }

    #[test]
    fn five_thousand_by_five_thousand_tree_finishes_inside_bound_and_reports_cap() {
        // AC 4: 5,000 deletions x 5,000 additions (25,000,000 all-pairs space) finishes
        // cleanly inside the prefix-filter work bound and explicitly reports max_renames!
        let mut blobs = BTreeMap::new();
        let mut del = Vec::with_capacity(5_000);
        let mut add = Vec::with_capacity(5_000);
        for i in 0..5_000u32 {
            let orig = format!(
                "module_{i:05}_header_line\nmodule_{i:05}_body_a\nmodule_{i:05}_body_b\nmodule_{i:05}_tail\n"
            )
            .into_bytes();
            let edited = format!(
                "module_{i:05}_header_line\nmodule_{i:05}_body_a\nmodule_{i:05}_body_b\nmodule_{i:05}_tail_v2\n"
            )
            .into_bytes();
            let d_oid = i * 2 + 1;
            let a_oid = i * 2 + 2;
            blobs.insert(d_oid, orig);
            blobs.insert(a_oid, edited);
            del.push(SimilarityFile {
                path: format!("old/dir_{}/f_{i:05}.rs", i / 100).into_bytes(),
                object: d_oid,
            });
            add.push(SimilarityFile {
                path: format!("new/dir_{}/g_{i:05}.rs", i / 100).into_bytes(),
                object: a_oid,
            });
        }
        let report = detect_similarity_renames(
            &del,
            &add,
            SimilarityRenameLimits::default(),
            |id| Ok::<Vec<u8>, ()>(blobs[id].clone()),
            || true,
        )
        .unwrap();
        assert_eq!(report.matches.len(), 1_024);
        assert_eq!(
            report.bound_reached,
            Some(SimilarityBoundReached::MaxRenames { limit: 1_024 })
        );
        // Prefix filtering scored ~5,000 true pairs instead of 25,000,000!
        assert!(
            report.candidates_scored <= 10_000,
            "prefix filter must stay dramatically below 25M pairs, scored={}",
            report.candidates_scored
        );
    }

    fn collect_rs_sources(dir: &std::path::Path, limit: usize, out: &mut Vec<(Vec<u8>, Vec<u8>)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<std::path::PathBuf> =
            entries.filter_map(Result::ok).map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if out.len() >= limit {
                return;
            }
            if path.is_dir() {
                collect_rs_sources(&path, limit, out);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && let Ok(bytes) = std::fs::read(&path)
                && !bytes.is_empty()
                && bytes.len() <= 256 * 1024
            {
                let rel = path.to_string_lossy().as_bytes().to_vec();
                out.push((rel, bytes));
            }
        }
    }

    #[test]
    fn prefix_filter_matches_all_pairs_on_real_repository_sources() {
        // AC 2: verify exact set equality against brute-force all-pairs on real
        // Rust source files from two distinct source trees (frankengit crates,
        // and asupersync when present on the host) plus all-common-chunk files.
        let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut corpora: Vec<(&str, Vec<(Vec<u8>, Vec<u8>)>)> = Vec::new();

        let mut corpus_a = Vec::new();
        collect_rs_sources(&manifest_dir.join("src"), 24, &mut corpus_a);
        collect_rs_sources(&manifest_dir.join("../fgit-types/src"), 24, &mut corpus_a);
        assert!(
            corpus_a.len() >= 8,
            "expected real source files in corpus A"
        );
        corpora.push(("frankengit-diff+types", corpus_a));

        let mut corpus_b = Vec::new();
        let asupersync_src = std::path::Path::new("/data/projects/asupersync/src");
        if asupersync_src.is_dir() {
            collect_rs_sources(asupersync_src, 24, &mut corpus_b);
        }
        if corpus_b.len() < 8 {
            collect_rs_sources(&manifest_dir.join("../fgit-forge/src"), 24, &mut corpus_b);
        }
        assert!(
            corpus_b.len() >= 8,
            "expected real source files in corpus B"
        );
        corpora.push(("second-corpus", corpus_b));

        for (label, files) in corpora {
            let mut del_raw = Vec::new();
            let mut add_raw = Vec::new();
            let common = b"use std::collections::BTreeMap;\nfn shared_stub() {}\n".repeat(12);
            for (idx, (path, body)) in files.into_iter().enumerate() {
                del_raw.push((
                    format!("old/{idx:03}_{}", path.len()).into_bytes(),
                    body.clone(),
                ));
                if idx % 2 == 0 {
                    // Mutate ~20% of lines to create a realistic rename+edit pair.
                    let mut edited = Vec::with_capacity(body.len() + 64);
                    for (li, line) in body.split_inclusive(|&b| b == b'\n').enumerate() {
                        if li % 5 == 0 {
                            edited.extend_from_slice(format!("// edited {idx}:{li}\n").as_bytes());
                        } else {
                            edited.extend_from_slice(line);
                        }
                    }
                    add_raw.push((format!("new/{idx:03}_moved.rs").into_bytes(), edited));
                } else {
                    add_raw.push((
                        format!("new/{idx:03}_common.rs").into_bytes(),
                        common.clone(),
                    ));
                }
            }
            // Add pure common-chunk files on both sides (worst case for prefix filter).
            del_raw.push((b"old/all_common_0.rs".to_vec(), common.clone()));
            del_raw.push((b"old/all_common_1.rs".to_vec(), common.clone()));
            add_raw.push((b"new/all_common_a.rs".to_vec(), common.clone()));

            let del_fps: Vec<ChunkFingerprint> = del_raw
                .iter()
                .map(|(_, b)| ChunkFingerprint::from_bytes(b))
                .collect();
            let add_fps: Vec<ChunkFingerprint> = add_raw
                .iter()
                .map(|(_, b)| ChunkFingerprint::from_bytes(b))
                .collect();

            for threshold in [50u8, 75u8] {
                let expected = brute_force_pairs(&del_raw, &add_raw, threshold);
                let (pairs, _scored, _probes, bound) = prefix_filter_qualifying_pairs(
                    &del_fps,
                    &add_fps,
                    threshold,
                    usize::MAX,
                    usize::MAX,
                    || true,
                )
                .unwrap();
                assert!(bound.is_none());
                let got: BTreeSet<(Vec<u8>, Vec<u8>, u8)> = pairs
                    .into_iter()
                    .map(|(di, ai, sc)| (del_raw[di].0.clone(), add_raw[ai].0.clone(), sc))
                    .collect();
                assert_eq!(
                    got, expected,
                    "prefix filter must equal all-pairs brute force on {label} at {threshold}%"
                );
            }
        }
    }
}
