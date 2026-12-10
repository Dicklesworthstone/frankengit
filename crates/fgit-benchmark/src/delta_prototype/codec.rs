//! First-party pure-Rust compression, native Git object identity hashing, and
//! deterministic Gear-hash content-defined chunking for `frankengit-epic-zy8q.50`.

use fgit_crypto::{DigestHasher, Sha1Hasher, Sha256Hasher};
use fgit_deflate::{
    DeflateLimits, DeflateProfile, Deflater, InflateLimits, InflateRefusal, Inflater,
    StreamProgress,
};
use fgit_git_object::ObjectType;
use fgit_types::native::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

const CHUNK_FEED_BYTES: usize = 16 * 1024;
const MAX_OBJECT_BYTES: usize = 128 * 1024 * 1024;

/// Streaming RFC 1950 zlib compression using first-party `fgit-deflate`
/// (`DeflateProfile::ADAPTIVE`), feeding in 16 KiB slices so objects up to
/// 128 MiB stay within `max_pending_input_bytes`.
pub fn compress_zlib(input: &[u8]) -> Result<Vec<u8>, String> {
    let limits = DeflateLimits {
        max_input_bytes: MAX_OBJECT_BYTES,
        max_pending_input_bytes: 64 * 1024,
        max_output_bytes: MAX_OBJECT_BYTES.saturating_add(1024 * 1024),
        max_work_units: 4_000_000_000,
        ..DeflateLimits::GIT_OBJECT
    };
    let mut deflater = Deflater::new(limits, DeflateProfile::ADAPTIVE)
        .map_err(|e| format!("deflater init: {e}"))?;
    for chunk in input.chunks(CHUNK_FEED_BYTES) {
        let _ = deflater
            .push(chunk)
            .map_err(|e| format!("deflate push: {e}"))?;
    }
    deflater
        .finish()
        .map_err(|e| format!("deflate finish: {e}"))?;
    Ok(deflater.take_output())
}

/// Streaming RFC 1950 zlib decompression using first-party `fgit-deflate`
/// (`Inflater::new_framed` so embedded pack entries stop cleanly at the zlib
/// member boundary), returning `(inflated_bytes, consumed_input_bytes)`.
pub fn decompress_zlib(input: &[u8]) -> Result<(Vec<u8>, usize), String> {
    let limits = InflateLimits {
        max_input_bytes: MAX_OBJECT_BYTES.saturating_add(1024 * 1024),
        max_pending_input_bytes: MAX_OBJECT_BYTES.saturating_add(1024 * 1024),
        max_output_bytes: MAX_OBJECT_BYTES,
        max_expansion_ratio: Some(8_192),
        max_work_units: 4_000_000_000,
        ..InflateLimits::GIT_OBJECT
    };
    let mut inflater = Inflater::new_framed(limits).map_err(|e| format!("inflater init: {e}"))?;
    let mut offset = 0usize;
    let mut output = Vec::new();
    while offset < input.len() {
        let end = offset.saturating_add(CHUNK_FEED_BYTES).min(input.len());
        let progress = inflater
            .push(&input[offset..end])
            .map_err(|e| format!("inflate push: {e}"))?;
        offset = end;
        output.extend_from_slice(inflater.take_output().as_slice());
        if progress == StreamProgress::Finished {
            inflater
                .finish()
                .map_err(|e| format!("inflate finish: {e}"))?;
            output.extend_from_slice(inflater.take_output().as_slice());
            return Ok((output, inflater.consumed_input_bytes()));
        }
    }
    inflater
        .finish()
        .map_err(|e: InflateRefusal| format!("inflate finish: {e}"))?;
    output.extend_from_slice(inflater.take_output().as_slice());
    Ok((output, inflater.consumed_input_bytes()))
}

/// Computes the exact native Git object ID (`<type> <len>\0<body>`) for either
/// SHA-1 or SHA-256 without allocating a combined buffer.
#[must_use]
pub fn compute_native_oid(
    algorithm: GitHashAlgorithm,
    object_type: ObjectType,
    payload: &[u8],
) -> GitOid {
    let header = format!("{} {}\0", object_type_label(object_type), payload.len());
    match algorithm {
        GitHashAlgorithm::Sha1 => {
            let mut hasher = Sha1Hasher::new();
            hasher.update(header.as_bytes());
            hasher.update(payload);
            GitOid::Sha1(GitOidSha1::from_bytes(hasher.finish()))
        }
        GitHashAlgorithm::Sha256 => {
            let mut hasher = Sha256Hasher::new();
            hasher.update(header.as_bytes());
            hasher.update(payload);
            GitOid::Sha256(GitOidSha256::from_bytes(hasher.finish()))
        }
    }
}

/// Streaming native Git object ID hasher for chunked reconstruction verification
/// (avoids allocating a multi-MiB buffer when verifying large chunked blobs).
pub struct StreamingGitOidHasher {
    inner: StreamingInner,
}

enum StreamingInner {
    Sha1(Sha1Hasher),
    Sha256(Sha256Hasher),
}

impl StreamingGitOidHasher {
    #[must_use]
    pub fn new(algorithm: GitHashAlgorithm, object_type: ObjectType, total_len: usize) -> Self {
        let header = format!("{} {}\0", object_type_label(object_type), total_len);
        match algorithm {
            GitHashAlgorithm::Sha1 => {
                let mut h = Sha1Hasher::new();
                h.update(header.as_bytes());
                Self {
                    inner: StreamingInner::Sha1(h),
                }
            }
            GitHashAlgorithm::Sha256 => {
                let mut h = Sha256Hasher::new();
                h.update(header.as_bytes());
                Self {
                    inner: StreamingInner::Sha256(h),
                }
            }
        }
    }

    pub fn update(&mut self, bytes: &[u8]) {
        match &mut self.inner {
            StreamingInner::Sha1(h) => h.update(bytes),
            StreamingInner::Sha256(h) => h.update(bytes),
        }
    }

    #[must_use]
    pub fn finish(self) -> GitOid {
        match self.inner {
            StreamingInner::Sha1(h) => GitOid::Sha1(GitOidSha1::from_bytes(h.finish())),
            StreamingInner::Sha256(h) => GitOid::Sha256(GitOidSha256::from_bytes(h.finish())),
        }
    }
}

#[must_use]
pub const fn object_type_label(kind: ObjectType) -> &'static str {
    match kind {
        ObjectType::Commit => "commit",
        ObjectType::Tree => "tree",
        ObjectType::Blob => "blob",
        ObjectType::Tag => "tag",
    }
}

/// Deterministic FastCDC / Gear-hash content-defined chunking profile.
///
/// Uses normalized chunking:
/// - `min_bytes = target_bytes / 4`
/// - `max_bytes = target_bytes * 4`
/// - stricter mask (`mask_s`, +1 bit) below `target_bytes`, looser mask (`mask_l`, -1 bit)
///   at or above `target_bytes` so chunk sizes concentrate cleanly around `target_bytes`
///   with identical boundaries across runs and platforms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CdcProfile {
    pub name: &'static str,
    pub target_bytes: usize,
    pub min_bytes: usize,
    pub max_bytes: usize,
    pub mask_s: u64,
    pub mask_l: u64,
}

impl CdcProfile {
    pub const TARGET_4K: Self = Self::for_power_of_two("4kib", 12);
    pub const TARGET_16K: Self = Self::for_power_of_two("16kib", 14);
    pub const TARGET_64K: Self = Self::for_power_of_two("64kib", 16);

    const fn for_power_of_two(name: &'static str, log2_target: u32) -> Self {
        let target = 1usize << log2_target;
        // Spread bits across the top of the 64-bit Gear accumulator (deterministic, zero floats).
        let mask_s = gear_mask(log2_target + 1);
        let mask_l = gear_mask(log2_target - 1);
        Self {
            name,
            target_bytes: target,
            min_bytes: target / 4,
            max_bytes: target * 4,
            mask_s,
            mask_l,
        }
    }
}

const fn gear_mask(bits: u32) -> u64 {
    // High-bit mask on the shifted Gear fingerprint; matches 1 in 2^bits positions.
    if bits >= 64 {
        u64::MAX
    } else if bits == 0 {
        0
    } else {
        u64::MAX << (64 - bits)
    }
}

/// Deterministic 256-entry Gear hash table generated at compile time via SplitMix64.
const GEAR_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut state: u64 = 0x243f_6a88_85a3_08d3;
    let mut i = 0usize;
    while i < 256 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        table[i] = z ^ (z >> 31);
        i += 1;
    }
    table
};

/// Deterministically splits `data` into content-defined chunk ranges `(start, end)`.
///
/// Empty inputs produce a single `(0, 0)` slice? No: empty inputs produce an empty
/// chunk list so zero-byte blobs store an empty manifest and reconstruct to `&[]`.
#[must_use]
pub fn chunk_boundaries(data: &[u8], profile: CdcProfile) -> Vec<(usize, usize)> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut ranges = Vec::with_capacity(data.len() / profile.target_bytes + 1);
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining = data.len() - offset;
        if remaining <= profile.min_bytes {
            ranges.push((offset, data.len()));
            break;
        }
        let hard_end = offset + remaining.min(profile.max_bytes);
        let normal_end = offset + remaining.min(profile.target_bytes);
        let mut pos = offset + profile.min_bytes;
        let mut fp: u64 = 0;
        let mut cut = hard_end;
        // Phase 1: [min_bytes, target_bytes) with stricter mask_s
        while pos < normal_end {
            fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(data[pos])]);
            if (fp & profile.mask_s) == 0 {
                cut = pos + 1;
                break;
            }
            pos += 1;
        }
        // Phase 2: [target_bytes, max_bytes) with looser mask_l
        if cut == hard_end {
            while pos < hard_end {
                fp = (fp << 1).wrapping_add(GEAR_TABLE[usize::from(data[pos])]);
                if (fp & profile.mask_l) == 0 {
                    cut = pos + 1;
                    break;
                }
                pos += 1;
            }
        }
        ranges.push((offset, cut));
        offset = cut;
    }
    ranges
}
