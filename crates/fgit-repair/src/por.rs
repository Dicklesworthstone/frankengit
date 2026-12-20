#![forbid(unsafe_code)]
//! Zero-download challenge-response Proofs of Retrievability (`PoR §11.10`,
//! `frankengit-1vgmt`) over `fgit_crypto::merkle` 2-level `4 KiB` / `64 B`
//! shard trees committed in [`fgit_raptorq::LrcChunkedManifest`].
//!
//! # Wire-Budget Guarantee (`< 32 KiB` even on `10 MiB` shards)
//!
//! Each shard is committed by a 2-level `fgit_crypto::merkle` SHA-256 tree:
//! - Outer leaves: `4 KiB` sub-blocks (`0..ceil(shard_len / 4096)`), folded
//!   with exact `fgit_crypto::merkle` odd-promotion semantics under
//!   [`fgit_raptorq::por_outer_schema`];
//! - Inner leaves: `64` micro-slices (`<= 64 B` each) per `4 KiB` sub-block,
//!   folded under [`fgit_raptorq::por_inner_schema`].
//!
//! For `c = 64` unpredictable nonce-derived sub-block challenges:
//! - Any 1-bit silent corruption anywhere inside a challenged `4 KiB`
//!   sub-block alters its inner Merkle root and fails verification;
//! - A lazy/dishonest prover cannot discard the shard and cache only `4 KiB`
//!   inner roots because each challenge demands the raw `<= 64 B` slice + 6
//!   inner [`fgit_crypto::MerkleProof`] siblings at an unpredictable offset;
//! - Deduplicating shared outer-tree internal nodes bounds the complete
//!   serialized `FGPR0001` proof to `<= 29.7 KiB < 32 KiB` on a `10 MiB` shard
//!   (`<= 19 KiB` on a `512 KiB` LRC `(8, 2, 2)` chunk shard), achieving
//!   `>= 99.89%` detection of `>= 10%` corruption (`1 - (1 - 0.10)^64`) per
//!   single round and failing closed on stale/replayed nonces.

use core::fmt;
use std::collections::BTreeSet;
use std::error::Error;

use asupersync::security::SecurityContext;
use fgit_crypto::{
    DigestBytes, DigestHasher, MerkleProof, Sha256Hasher, merkle_proof, merkle_root_from_proof,
    sha256_digest,
};
use fgit_raptorq::{
    LRC_DURABLE_CLASS, LRC_POR_MICROSLICE_BYTES, LRC_POR_SLICES_PER_SUBBLOCK,
    LRC_POR_SUBBLOCK_BYTES, LrcChunkedManifest, LrcGeometry, LrcShardRole, RaptorRefusal,
    compute_shard_por_subblock_roots, compute_subblock_micro_leaves, hash_por_micro_leaf,
    hash_por_outer_leaf, hash_por_outer_node, por_inner_schema, reconstruct_chunk_lrc,
    reconstruct_single_shard_local,
};

/// Canonical wire magic for serialized [`PoRProof`] envelopes.
pub const POR_PROOF_MAGIC: &[u8; 8] = b"FGPR0001";
/// Default number of unpredictable `4 KiB` sub-block spot checks per audit.
pub const DEFAULT_POR_CHALLENGES: u16 = 64;
/// Maximum number of spot checks permitted in one bounded proof envelope.
pub const MAX_POR_CHALLENGES: u16 = 64;
/// Hard wire-size ceiling (`32 KiB`) enforced before allocating on decode and
/// on every verified proof (`frankengit-1vgmt`).
pub const MAX_POR_PROOF_WIRE_BYTES: usize = 32 * 1024;
/// Maximum nonces retained in one [`PoRNonceGuard`] instance before rotation.
pub const MAX_TRACKED_POR_NONCES: usize = 65_536;

const POR_CHALLENGE_STREAM_DOMAIN: &[u8] = b"frankengit/por-challenge-stream/v1\0";
const POR_RECEIPT_DIGEST_DOMAIN: &[u8] = b"frankengit/por-audit-receipt/v1\0";
const INNER_MERKLE_DEPTH: usize = 6; // log2(64) = 6

/// Typed fail-closed refusal for zero-download PoR challenge/response audits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PoRRefusal {
    /// Zero nonce or previously consumed/replayed nonce was presented.
    StaleOrReplayedNonce,
    /// Nonce guard capacity was reached; rotate guard before issuing new audits.
    NonceGuardCapacityExceeded { limit: usize },
    /// Requested challenge count was zero or exceeded [`MAX_POR_CHALLENGES`].
    InvalidChallengeCount { offered: u16, maximum: u16 },
    /// Serialized proof exceeded the hard [`MAX_POR_PROOF_WIRE_BYTES`] ceiling.
    ProofWireBudgetExceeded { observed: usize, maximum: usize },
    /// Proof wire frame had bad magic, truncation, or trailing bytes.
    MalformedProofWire(&'static str),
    /// Responder's shard byte length disagreed with the authenticated manifest.
    ShardLengthMismatch { expected: u32, observed: usize },
    /// Proof header or challenged slot list did not match the issued challenge.
    ChallengeMismatch,
    /// Opened raw micro-slice length disagreed with the committed shard geometry.
    SliceLengthMismatch { expected: usize, observed: usize },
    /// Inner `fgit_crypto::MerkleProof` failed to reproduce a valid sub-block root.
    InnerMerkleProofInvalid { subblock_index: u32 },
    /// Deduplicated outer Merkle multi-proof failed to match the committed shard root.
    OuterMerkleRootMismatch {
        expected: [u8; 32],
        computed: [u8; 32],
    },
    /// Malformed outer multi-proof sibling stream (too few or extra siblings).
    OuterMultiProofShapeInvalid,
    /// Underlying LRC manifest/chunk index or repair step failed.
    RepairFailed(Box<RaptorRefusal>),
    /// Cooperative cancellation interrupted proof generation or verification.
    Cancelled,
}

impl fmt::Display for PoRRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleOrReplayedNonce => f.write_str(
                "PoR challenge nonce is all-zero or was already consumed (replay refused)",
            ),
            Self::NonceGuardCapacityExceeded { limit } => {
                write!(f, "PoR nonce replay guard reached capacity ({limit})")
            }
            Self::InvalidChallengeCount { offered, maximum } => {
                write!(f, "PoR challenge count {offered} is outside 1..={maximum}")
            }
            Self::ProofWireBudgetExceeded { observed, maximum } => write!(
                f,
                "PoR proof wire size {observed} bytes exceeds maximum {maximum} bytes"
            ),
            Self::MalformedProofWire(detail) => write!(f, "malformed PoR proof wire: {detail}"),
            Self::ShardLengthMismatch { expected, observed } => write!(
                f,
                "shard length {observed} disagrees with committed manifest length {expected}"
            ),
            Self::ChallengeMismatch => {
                f.write_str("PoR proof does not match the issued challenge parameters or indices")
            }
            Self::SliceLengthMismatch { expected, observed } => write!(
                f,
                "opened PoR micro-slice has {observed} bytes, expected {expected}"
            ),
            Self::InnerMerkleProofInvalid { subblock_index } => write!(
                f,
                "inner fgit_crypto::MerkleProof failed for 4 KiB sub-block {subblock_index}"
            ),
            Self::OuterMerkleRootMismatch { .. } => {
                f.write_str("PoR outer Merkle root mismatch (shard corruption or forgery detected)")
            }
            Self::OuterMultiProofShapeInvalid => {
                f.write_str("PoR outer Merkle multi-proof sibling count disagrees with tree shape")
            }
            Self::RepairFailed(err) => write!(f, "LRC auto-heal refused: {err}"),
            Self::Cancelled => f.write_str("PoR audit cancelled cooperatively"),
        }
    }
}

impl Error for PoRRefusal {}

/// Bounded replay-prevention ledger tracking consumed PoR challenge nonces.
#[derive(Clone, Debug, Default)]
pub struct PoRNonceGuard {
    consumed: BTreeSet<[u8; 32]>,
}

impl PoRNonceGuard {
    /// Creates an empty nonce guard.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            consumed: BTreeSet::new(),
        }
    }

    /// Number of nonces currently recorded as consumed.
    #[must_use]
    pub fn len(&self) -> usize {
        self.consumed.len()
    }

    /// Whether zero nonces have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.consumed.is_empty()
    }

    /// Rejects an all-zero or previously consumed nonce without inserting it.
    pub fn check_fresh(&self, nonce: &[u8; 32]) -> Result<(), PoRRefusal> {
        if nonce.iter().all(|&b| b == 0) || self.consumed.contains(nonce) {
            return Err(PoRRefusal::StaleOrReplayedNonce);
        }
        if self.consumed.len() >= MAX_TRACKED_POR_NONCES {
            return Err(PoRRefusal::NonceGuardCapacityExceeded {
                limit: MAX_TRACKED_POR_NONCES,
            });
        }
        Ok(())
    }

    /// Atomically checks freshness and consumes `nonce` so any subsequent
    /// replay of the same challenge/proof fails closed.
    pub fn consume(&mut self, nonce: [u8; 32]) -> Result<(), PoRRefusal> {
        self.check_fresh(&nonce)?;
        self.consumed.insert(nonce);
        Ok(())
    }
}

/// One deterministic spot-check coordinate `(subblock_index, microslice_index)`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PoRChallengeSlot {
    /// Zero-based `4 KiB` outer sub-block index (`0..subblock_count`).
    pub subblock_index: u32,
    /// Zero-based `64 B` micro-slice index inside that sub-block (`0..64`).
    pub microslice_index: u8,
}

/// Fresh, unpredictable PoR challenge bound to one authenticated shard commitment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoRChallenge {
    /// Authenticated 2-level SHA-256 PoR Merkle root from the manifest.
    pub shard_por_root: [u8; 32],
    /// Exact authenticated byte length of the target shard.
    pub shard_byte_len: u32,
    /// Fresh 32-byte verifier nonce.
    pub nonce: [u8; 32],
    /// Requested challenge count (`1..=MAX_POR_CHALLENGES`).
    pub requested_challenges: u16,
    /// Strictly ascending list of distinct challenged coordinates.
    pub slots: Vec<PoRChallengeSlot>,
}

impl PoRChallenge {
    /// Issues a deterministic, unpredictable PoR challenge from an authenticated
    /// shard commitment and fresh 32-byte verifier `nonce`.
    pub fn issue(
        shard_por_root: [u8; 32],
        shard_byte_len: u32,
        nonce: [u8; 32],
        challenge_count: u16,
    ) -> Result<Self, PoRRefusal> {
        if nonce.iter().all(|&b| b == 0) {
            return Err(PoRRefusal::StaleOrReplayedNonce);
        }
        if challenge_count == 0 || challenge_count > MAX_POR_CHALLENGES {
            return Err(PoRRefusal::InvalidChallengeCount {
                offered: challenge_count,
                maximum: MAX_POR_CHALLENGES,
            });
        }

        let subblock_count = subblock_count_for_len(shard_byte_len);
        let sample_count = usize::from(challenge_count).min(subblock_count);
        let mut chosen_subblocks = BTreeSet::new();
        let mut counter = 0_u32;

        if sample_count == subblock_count {
            for idx in 0..subblock_count {
                chosen_subblocks.insert(idx as u32);
            }
        } else {
            while chosen_subblocks.len() < sample_count {
                let block =
                    challenge_stream_block(&nonce, &shard_por_root, shard_byte_len, counter);
                counter = counter.wrapping_add(1);
                for word in block.chunks_exact(4) {
                    if chosen_subblocks.len() == sample_count {
                        break;
                    }
                    let raw = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
                    let candidate = raw % (subblock_count as u32);
                    chosen_subblocks.insert(candidate);
                }
            }
        }

        let mut slots = Vec::with_capacity(chosen_subblocks.len());
        for sub_idx in chosen_subblocks {
            let sub_len = expected_subblock_len(shard_byte_len, sub_idx);
            let active_slices = sub_len.div_ceil(LRC_POR_MICROSLICE_BYTES).max(1) as u8;
            let pick_hash = challenge_stream_block(
                &nonce,
                &shard_por_root,
                shard_byte_len,
                0x8000_0000_u32 ^ sub_idx,
            );
            let microslice_index = pick_hash[0] % active_slices;
            slots.push(PoRChallengeSlot {
                subblock_index: sub_idx,
                microslice_index,
            });
        }

        Ok(Self {
            shard_por_root,
            shard_byte_len,
            nonce,
            requested_challenges: challenge_count,
            slots,
        })
    }

    /// Number of outer `4 KiB` sub-block leaves in the committed shard tree.
    #[must_use]
    pub const fn outer_leaf_count(&self) -> usize {
        subblock_count_for_len(self.shard_byte_len)
    }
}

/// Opened `<= 64 B` micro-slice and its 6-hash `fgit_crypto::MerkleProof`
/// binding it to its enclosing `4 KiB` sub-block inner root.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoRSubblockOpening {
    /// Challenged `4 KiB` sub-block index.
    pub subblock_index: u32,
    /// Challenged `64 B` micro-slice index (`0..64`).
    pub microslice_index: u8,
    /// Exact stored raw bytes for this micro-slice (`<= 64 B`).
    pub raw_slice: Vec<u8>,
    /// Six sibling hashes (bottom level first) of the inner 64-leaf
    /// `fgit_crypto::MerkleProof`.
    pub inner_siblings: [[u8; 32]; INNER_MERKLE_DEPTH],
}

/// Complete compact PoR response (`< 32 KiB` on wire even for `10 MiB` shards).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoRProof {
    /// Shard PoR Merkle root echoed from the challenge.
    pub shard_por_root: [u8; 32],
    /// Shard byte length echoed from the challenge.
    pub shard_byte_len: u32,
    /// Verifier nonce echoed from the challenge.
    pub nonce: [u8; 32],
    /// Ordered per-sub-block raw micro-slice openings + inner `MerkleProof`s.
    pub openings: Vec<PoRSubblockOpening>,
    /// Deduplicated outer `fgit_crypto::merkle` multi-proof sibling digests.
    pub outer_siblings: Vec<[u8; 32]>,
}

impl PoRProof {
    /// Encodes this proof into its canonical compact `FGPR0001` wire envelope,
    /// refusing if the serialized form exceeds [`MAX_POR_PROOF_WIRE_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, PoRRefusal> {
        let estimated = 8
            + 32
            + 4
            + 32
            + 2
            + 2
            + self
                .openings
                .len()
                .saturating_mul(4 + 1 + 1 + 64 + INNER_MERKLE_DEPTH * 32)
            + self.outer_siblings.len().saturating_mul(32);
        let mut out = Vec::with_capacity(estimated.min(MAX_POR_PROOF_WIRE_BYTES));
        out.extend_from_slice(POR_PROOF_MAGIC);
        out.extend_from_slice(&self.shard_por_root);
        out.extend_from_slice(&self.shard_byte_len.to_be_bytes());
        out.extend_from_slice(&self.nonce);
        let opening_count = u16::try_from(self.openings.len())
            .map_err(|_| PoRRefusal::MalformedProofWire("too many openings"))?;
        out.extend_from_slice(&opening_count.to_be_bytes());
        for opening in &self.openings {
            if opening.raw_slice.len() > LRC_POR_MICROSLICE_BYTES {
                return Err(PoRRefusal::SliceLengthMismatch {
                    expected: LRC_POR_MICROSLICE_BYTES,
                    observed: opening.raw_slice.len(),
                });
            }
            out.extend_from_slice(&opening.subblock_index.to_be_bytes());
            out.push(opening.microslice_index);
            out.push(opening.raw_slice.len() as u8);
            out.extend_from_slice(&opening.raw_slice);
            for sibling in &opening.inner_siblings {
                out.extend_from_slice(sibling);
            }
        }
        let outer_count = u16::try_from(self.outer_siblings.len())
            .map_err(|_| PoRRefusal::MalformedProofWire("too many outer siblings"))?;
        out.extend_from_slice(&outer_count.to_be_bytes());
        for sibling in &self.outer_siblings {
            out.extend_from_slice(sibling);
        }
        if out.len() > MAX_POR_PROOF_WIRE_BYTES {
            return Err(PoRRefusal::ProofWireBudgetExceeded {
                observed: out.len(),
                maximum: MAX_POR_PROOF_WIRE_BYTES,
            });
        }
        Ok(out)
    }

    /// Decodes a canonical `FGPR0001` wire envelope, enforcing the hard
    /// [`MAX_POR_PROOF_WIRE_BYTES`] ceiling BEFORE allocating.
    pub fn decode_bounded(wire: &[u8]) -> Result<Self, PoRRefusal> {
        if wire.len() > MAX_POR_PROOF_WIRE_BYTES {
            return Err(PoRRefusal::ProofWireBudgetExceeded {
                observed: wire.len(),
                maximum: MAX_POR_PROOF_WIRE_BYTES,
            });
        }
        if wire.len() < 8 + 32 + 4 + 32 + 2 + 2 {
            return Err(PoRRefusal::MalformedProofWire("truncated header"));
        }
        if &wire[0..8] != POR_PROOF_MAGIC {
            return Err(PoRRefusal::MalformedProofWire("bad magic"));
        }
        let mut cursor = 8_usize;
        let shard_por_root = read_array32(wire, &mut cursor)?;
        let shard_byte_len = read_u32(wire, &mut cursor)?;
        let nonce = read_array32(wire, &mut cursor)?;
        let opening_count = usize::from(read_u16(wire, &mut cursor)?);
        if opening_count == 0 || opening_count > usize::from(MAX_POR_CHALLENGES) {
            return Err(PoRRefusal::MalformedProofWire("opening count out of range"));
        }
        let mut openings = Vec::with_capacity(opening_count);
        for _ in 0..opening_count {
            let subblock_index = read_u32(wire, &mut cursor)?;
            let microslice_index = read_u8(wire, &mut cursor)?;
            if usize::from(microslice_index) >= LRC_POR_SLICES_PER_SUBBLOCK {
                return Err(PoRRefusal::MalformedProofWire(
                    "microslice index out of range",
                ));
            }
            let slice_len = usize::from(read_u8(wire, &mut cursor)?);
            if slice_len > LRC_POR_MICROSLICE_BYTES {
                return Err(PoRRefusal::MalformedProofWire("microslice length > 64"));
            }
            let raw_slice = read_slice(wire, &mut cursor, slice_len)?.to_vec();
            let mut inner_siblings = [[0_u8; 32]; INNER_MERKLE_DEPTH];
            for slot in &mut inner_siblings {
                *slot = read_array32(wire, &mut cursor)?;
            }
            openings.push(PoRSubblockOpening {
                subblock_index,
                microslice_index,
                raw_slice,
                inner_siblings,
            });
        }
        let outer_count = usize::from(read_u16(wire, &mut cursor)?);
        let remaining = wire.len().saturating_sub(cursor);
        if outer_count.saturating_mul(32) != remaining {
            return Err(PoRRefusal::MalformedProofWire(
                "outer sibling byte length mismatch or trailing bytes",
            ));
        }
        let mut outer_siblings = Vec::with_capacity(outer_count);
        for _ in 0..outer_count {
            outer_siblings.push(read_array32(wire, &mut cursor)?);
        }
        Ok(Self {
            shard_por_root,
            shard_byte_len,
            nonce,
            openings,
            outer_siblings,
        })
    }
}

/// Responds to a [`PoRChallenge`] from the live bytes held by one storage domain.
///
/// The responder reads ONLY the local shard bytes on its own domain and emits a
/// compact `< 32 KiB` proof (`PoRProof`) instead of transferring the full shard.
pub fn respond_por_challenge(
    challenge: &PoRChallenge,
    shard_bytes: &[u8],
    live: &mut dyn FnMut() -> bool,
) -> Result<PoRProof, PoRRefusal> {
    if !live() {
        return Err(PoRRefusal::Cancelled);
    }
    if shard_bytes.len() != challenge.shard_byte_len as usize {
        return Err(PoRRefusal::ShardLengthMismatch {
            expected: challenge.shard_byte_len,
            observed: shard_bytes.len(),
        });
    }

    // Build all outer sub-block inner roots directly from the currently stored bytes.
    let subblock_inner_roots = compute_shard_por_subblock_roots(shard_bytes);
    let mut openings = Vec::with_capacity(challenge.slots.len());
    let mut active_indices = Vec::with_capacity(challenge.slots.len());

    for slot in &challenge.slots {
        if !live() {
            return Err(PoRRefusal::Cancelled);
        }
        let sub_idx = slot.subblock_index as usize;
        let sub_start = sub_idx.saturating_mul(LRC_POR_SUBBLOCK_BYTES);
        let sub_bytes = if sub_start < shard_bytes.len() {
            let sub_end = (sub_start + LRC_POR_SUBBLOCK_BYTES).min(shard_bytes.len());
            &shard_bytes[sub_start..sub_end]
        } else {
            &[]
        };

        let micro_start =
            usize::from(slot.microslice_index).saturating_mul(LRC_POR_MICROSLICE_BYTES);
        let raw_slice = if micro_start < sub_bytes.len() {
            let micro_end = (micro_start + LRC_POR_MICROSLICE_BYTES).min(sub_bytes.len());
            sub_bytes[micro_start..micro_end].to_vec()
        } else {
            Vec::new()
        };

        let micro_leaves: Vec<DigestBytes> =
            compute_subblock_micro_leaves(slot.subblock_index, sub_bytes)
                .iter()
                .map(array_to_digest_bytes)
                .collect();
        let inner_proof = merkle_proof(
            por_inner_schema(),
            &micro_leaves,
            usize::from(slot.microslice_index),
        )
        .map_err(|_| PoRRefusal::InnerMerkleProofInvalid {
            subblock_index: slot.subblock_index,
        })?;
        if inner_proof.siblings().len() != INNER_MERKLE_DEPTH {
            return Err(PoRRefusal::InnerMerkleProofInvalid {
                subblock_index: slot.subblock_index,
            });
        }
        let mut inner_siblings = [[0_u8; 32]; INNER_MERKLE_DEPTH];
        for (dst, src) in inner_siblings.iter_mut().zip(inner_proof.siblings().iter()) {
            dst.copy_from_slice(src.as_bytes());
        }

        openings.push(PoRSubblockOpening {
            subblock_index: slot.subblock_index,
            microslice_index: slot.microslice_index,
            raw_slice,
            inner_siblings,
        });
        active_indices.push(sub_idx);
    }

    let outer_siblings = build_outer_multiproof(&subblock_inner_roots, &active_indices)?;
    Ok(PoRProof {
        shard_por_root: challenge.shard_por_root,
        shard_byte_len: challenge.shard_byte_len,
        nonce: challenge.nonce,
        openings,
        outer_siblings,
    })
}

/// Verifies a compact [`PoRProof`] against `challenge`, consuming `challenge.nonce`
/// in `nonce_guard` so replays fail closed, and returning the exact verified wire
/// byte size (`<= MAX_POR_PROOF_WIRE_BYTES`).
pub fn verify_por_proof(
    challenge: &PoRChallenge,
    proof: &PoRProof,
    nonce_guard: &mut PoRNonceGuard,
    live: &mut dyn FnMut() -> bool,
) -> Result<usize, PoRRefusal> {
    if !live() {
        return Err(PoRRefusal::Cancelled);
    }
    // Fail closed immediately on all-zero or previously consumed nonce!
    nonce_guard.check_fresh(&challenge.nonce)?;
    if proof.nonce != challenge.nonce
        || proof.shard_por_root != challenge.shard_por_root
        || proof.shard_byte_len != challenge.shard_byte_len
        || proof.openings.len() != challenge.slots.len()
    {
        return Err(PoRRefusal::ChallengeMismatch);
    }
    // Consume nonce now so even a failed/probed challenge cannot be replayed.
    nonce_guard.consume(challenge.nonce)?;

    let wire = proof.encode()?;
    if wire.len() > MAX_POR_PROOF_WIRE_BYTES {
        return Err(PoRRefusal::ProofWireBudgetExceeded {
            observed: wire.len(),
            maximum: MAX_POR_PROOF_WIRE_BYTES,
        });
    }

    let mut verified_outer_leaves: Vec<(usize, [u8; 32])> =
        Vec::with_capacity(proof.openings.len());
    for (slot, opening) in challenge.slots.iter().zip(proof.openings.iter()) {
        if !live() {
            return Err(PoRRefusal::Cancelled);
        }
        if opening.subblock_index != slot.subblock_index
            || opening.microslice_index != slot.microslice_index
        {
            return Err(PoRRefusal::ChallengeMismatch);
        }
        let expected_len = expected_microslice_len(
            challenge.shard_byte_len,
            slot.subblock_index,
            slot.microslice_index,
        );
        if opening.raw_slice.len() != expected_len {
            return Err(PoRRefusal::SliceLengthMismatch {
                expected: expected_len,
                observed: opening.raw_slice.len(),
            });
        }
        let micro_leaf = array_to_digest_bytes(&hash_por_micro_leaf(
            opening.subblock_index,
            opening.microslice_index,
            &opening.raw_slice,
        ));
        let sibling_digests: Vec<DigestBytes> = opening
            .inner_siblings
            .iter()
            .map(array_to_digest_bytes)
            .collect();
        let inner_proof = MerkleProof::new(
            usize::from(opening.microslice_index),
            LRC_POR_SLICES_PER_SUBBLOCK,
            sibling_digests,
        );
        let inner_root_digest =
            merkle_root_from_proof(por_inner_schema(), &micro_leaf, &inner_proof).ok_or(
                PoRRefusal::InnerMerkleProofInvalid {
                    subblock_index: opening.subblock_index,
                },
            )?;
        let mut inner_root = [0_u8; 32];
        inner_root.copy_from_slice(inner_root_digest.as_bytes());
        let outer_leaf = hash_por_outer_leaf(opening.subblock_index, &inner_root);
        verified_outer_leaves.push((opening.subblock_index as usize, outer_leaf));
    }

    let computed_root = reconstruct_outer_root_from_multiproof(
        challenge.outer_leaf_count(),
        &verified_outer_leaves,
        &proof.outer_siblings,
    )
    .ok_or(PoRRefusal::OuterMultiProofShapeInvalid)?;

    if !ct_eq_32(&computed_root, &challenge.shard_por_root) {
        return Err(PoRRefusal::OuterMerkleRootMismatch {
            expected: challenge.shard_por_root,
            computed: computed_root,
        });
    }
    Ok(wire.len())
}

/// Outcome of auditing one failure-domain shard inside an LRC stripe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoRShardOutcome {
    /// Zero-based failure-domain shard index (`0..k+l+g`).
    pub domain_index: u16,
    /// Whether the PoR verification passed prior to any healing.
    pub verified: bool,
    /// Proof wire byte size transmitted for this shard (`0` if shard absent).
    pub proof_wire_bytes: usize,
    /// Full byte length of the shard covered by this proof.
    pub shard_byte_len: u32,
    /// Typed failure summary when `verified == false`.
    pub failure_reason: Option<String>,
    /// Whether targeted auto-heal reconstructed and re-verified this shard.
    pub healed: bool,
}

/// Canonical durability audit receipt emitted by PoR audits (`frankengit-1vgmt`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoRAuditReceipt {
    /// Schema version (`1`).
    pub schema_version: u16,
    /// Registry durable class (`"DUR-002-LRC-V3"`).
    pub durable_class: &'static str,
    /// LRC stripe geometry `(k, l, g)`.
    pub geometry: LrcGeometry,
    /// Base challenge nonce used to derive per-shard unpredictable nonces.
    pub base_nonce: [u8; 32],
    /// Requested challenges per shard (`1..=64`).
    pub challenge_count: u16,
    /// Total shards audited.
    pub shards_audited: usize,
    /// Shards that passed initial zero-download PoR verification.
    pub shards_verified: usize,
    /// Shards that failed initial PoR verification (missing or corrupt).
    pub shards_failed: usize,
    /// Failed domain indices (sorted ascending).
    pub failed_domains: Vec<u16>,
    /// Healed domain indices when auto-heal was enabled (sorted ascending).
    pub healed_domains: Vec<u16>,
    /// Maximum proof wire bytes observed for any single shard (`<= 32_768`).
    pub max_proof_wire_bytes: usize,
    /// Total proof wire bytes exchanged across all audited shards.
    pub total_proof_wire_bytes: u64,
    /// Total on-disk shard bytes cryptographically covered by the audit.
    pub total_shard_bytes_covered: u64,
    /// Number of shards repaired via O(k/l) local XOR (50% bandwidth cut).
    pub local_xor_repairs: usize,
    /// Number of chunk reconstructions that fell back to global RFC 6330 RaptorQ.
    pub global_raptorq_decodes: usize,
    /// Total peer bytes read during auto-heal (0 if no healing performed).
    pub repair_bytes_read: u64,
    /// Per-shard audit outcomes.
    pub shard_outcomes: Vec<PoRShardOutcome>,
    /// Canonical SHA-256 commitment digest over this receipt.
    pub receipt_digest: [u8; 32],
}

impl PoRAuditReceipt {
    /// Computes the canonical SHA-256 digest over all deterministic receipt fields.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(POR_RECEIPT_DIGEST_DOMAIN);
        h.update(&self.schema_version.to_be_bytes());
        h.update(self.durable_class.as_bytes());
        h.update(&self.geometry.k.to_be_bytes());
        h.update(&self.geometry.l.to_be_bytes());
        h.update(&self.geometry.g.to_be_bytes());
        h.update(&self.base_nonce);
        h.update(&self.challenge_count.to_be_bytes());
        h.update(&(self.shards_audited as u64).to_be_bytes());
        h.update(&(self.shards_verified as u64).to_be_bytes());
        h.update(&(self.shards_failed as u64).to_be_bytes());
        h.update(&(self.max_proof_wire_bytes as u64).to_be_bytes());
        h.update(&self.total_proof_wire_bytes.to_be_bytes());
        h.update(&self.total_shard_bytes_covered.to_be_bytes());
        h.update(&(self.local_xor_repairs as u64).to_be_bytes());
        h.update(&(self.global_raptorq_decodes as u64).to_be_bytes());
        h.update(&self.repair_bytes_read.to_be_bytes());
        for &d in &self.failed_domains {
            h.update(&d.to_be_bytes());
        }
        h.update(&[0xFF]);
        for &d in &self.healed_domains {
            h.update(&d.to_be_bytes());
        }
        h.finish()
    }
}

/// Derives a unique domain-separated per-shard PoR nonce from a base verifier
/// nonce, chunk index, and failure-domain index.
#[must_use]
pub fn derive_shard_por_nonce(
    base_nonce: &[u8; 32],
    native_oid_bytes: &[u8],
    chunk_index: u32,
    domain_index: u16,
) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(b"frankengit/por-shard-nonce/v1\0");
    h.update(base_nonce);
    h.update(native_oid_bytes);
    h.update(&chunk_index.to_be_bytes());
    h.update(&domain_index.to_be_bytes());
    h.finish()
}

/// Audits all `k + l + g` shards of one LRC chunk using zero-download PoR
/// (`< 32 KiB` per shard), and when `auto_heal == true` heals failed shards
/// using O(k/l) local XOR first (50% bandwidth cut) before falling back to
/// global RFC 6330 RaptorQ quarantine decoding.
pub fn audit_lrc_chunk_por_and_auto_heal(
    manifest: &LrcChunkedManifest,
    chunk_index: u32,
    shard_slots: &mut [Option<Vec<u8>>],
    base_nonce: [u8; 32],
    challenge_count: u16,
    auto_heal: bool,
    security: &SecurityContext,
    nonce_guard: &mut PoRNonceGuard,
    live: &mut dyn FnMut() -> bool,
) -> Result<PoRAuditReceipt, PoRRefusal> {
    if !live() {
        return Err(PoRRefusal::Cancelled);
    }
    if base_nonce.iter().all(|&b| b == 0) {
        return Err(PoRRefusal::StaleOrReplayedNonce);
    }
    let chunk = manifest
        .chunks
        .get(chunk_index as usize)
        .ok_or_else(|| PoRRefusal::RepairFailed(Box::new(RaptorRefusal::SourceSegmentInvalid)))?;
    let total_shards = usize::from(manifest.geometry.total_shards());
    if shard_slots.len() != total_shards {
        return Err(PoRRefusal::RepairFailed(Box::new(
            RaptorRefusal::SourceSegmentInvalid,
        )));
    }

    let mut outcomes = Vec::with_capacity(total_shards);
    let mut failed_domains = Vec::new();
    let mut max_proof_wire_bytes = 0_usize;
    let mut total_proof_wire_bytes = 0_u64;
    let mut total_shard_bytes_covered = 0_u64;
    let mut shards_verified = 0_usize;

    for domain_idx in 0..total_shards {
        if !live() {
            return Err(PoRRefusal::Cancelled);
        }
        let d_u16 = domain_idx as u16;
        let expected_len = chunk.shard_byte_lens[domain_idx];
        total_shard_bytes_covered =
            total_shard_bytes_covered.saturating_add(u64::from(expected_len));
        let shard_nonce = derive_shard_por_nonce(
            &base_nonce,
            manifest.native_oid.as_bytes(),
            chunk_index,
            d_u16,
        );
        let challenge = PoRChallenge::issue(
            chunk.shard_por_roots[domain_idx],
            expected_len,
            shard_nonce,
            challenge_count,
        )?;

        match &shard_slots[domain_idx] {
            None => {
                // Consume nonce even on missing shard so challenge cannot be replayed later.
                nonce_guard.consume(shard_nonce)?;
                failed_domains.push(d_u16);
                outcomes.push(PoRShardOutcome {
                    domain_index: d_u16,
                    verified: false,
                    proof_wire_bytes: 0,
                    shard_byte_len: expected_len,
                    failure_reason: Some("shard missing from domain".to_owned()),
                    healed: false,
                });
            }
            Some(bytes) => match respond_por_challenge(&challenge, bytes, live) {
                Ok(proof) => {
                    let proof_len = proof.encode().map(|w| w.len()).unwrap_or(0);
                    max_proof_wire_bytes = max_proof_wire_bytes.max(proof_len);
                    total_proof_wire_bytes =
                        total_proof_wire_bytes.saturating_add(proof_len as u64);
                    match verify_por_proof(&challenge, &proof, nonce_guard, live) {
                        Ok(verified_len) => {
                            max_proof_wire_bytes = max_proof_wire_bytes.max(verified_len);
                            shards_verified += 1;
                            outcomes.push(PoRShardOutcome {
                                domain_index: d_u16,
                                verified: true,
                                proof_wire_bytes: verified_len,
                                shard_byte_len: expected_len,
                                failure_reason: None,
                                healed: false,
                            });
                        }
                        Err(PoRRefusal::StaleOrReplayedNonce) => {
                            return Err(PoRRefusal::StaleOrReplayedNonce);
                        }
                        Err(PoRRefusal::Cancelled) => return Err(PoRRefusal::Cancelled),
                        Err(err) => {
                            failed_domains.push(d_u16);
                            outcomes.push(PoRShardOutcome {
                                domain_index: d_u16,
                                verified: false,
                                proof_wire_bytes: proof_len,
                                shard_byte_len: expected_len,
                                failure_reason: Some(err.to_string()),
                                healed: false,
                            });
                        }
                    }
                }
                Err(PoRRefusal::Cancelled) => return Err(PoRRefusal::Cancelled),
                Err(err) => {
                    nonce_guard.consume(shard_nonce)?;
                    failed_domains.push(d_u16);
                    outcomes.push(PoRShardOutcome {
                        domain_index: d_u16,
                        verified: false,
                        proof_wire_bytes: 0,
                        shard_byte_len: expected_len,
                        failure_reason: Some(err.to_string()),
                        healed: false,
                    });
                }
            },
        }
    }

    let mut healed_domains = Vec::new();
    let mut local_xor_repairs = 0_usize;
    let mut global_raptorq_decodes = 0_usize;
    let mut repair_bytes_read = 0_u64;

    if auto_heal && !failed_domains.is_empty() {
        // Phase A: Try O(k/l) local XOR repair for any failed systematic/local-parity
        // shard whose local peer group is completely healthy (50% bandwidth cut!).
        let mut remaining_failed = Vec::new();
        for &failed_d in &failed_domains {
            if !live() {
                return Err(PoRRefusal::Cancelled);
            }
            let can_local = matches!(
                manifest.geometry.shard_role(failed_d),
                Some(LrcShardRole::SystematicData { .. } | LrcShardRole::LocalXorParity { .. })
            );
            if can_local
                && let Some(peers) = manifest.geometry.local_group_peers(failed_d)
                && peers
                    .iter()
                    .all(|&p| !failed_domains.contains(&p) && shard_slots[usize::from(p)].is_some())
            {
                let peer_slices: Vec<(u16, &[u8])> = peers
                    .iter()
                    .filter_map(|&p| shard_slots[usize::from(p)].as_deref().map(|b| (p, b)))
                    .collect();
                match reconstruct_single_shard_local(
                    manifest,
                    chunk_index,
                    failed_d,
                    &peer_slices,
                    live,
                ) {
                    Ok(local_out) => {
                        local_xor_repairs += 1;
                        repair_bytes_read =
                            repair_bytes_read.saturating_add(local_out.peer_bytes_read);
                        shard_slots[usize::from(failed_d)] = Some(local_out.repaired_wire_bytes);
                        healed_domains.push(failed_d);
                        outcomes[usize::from(failed_d)].healed = true;
                        continue;
                    }
                    Err(_) => {
                        // Fall through to global quarantine decode below.
                    }
                }
            }
            remaining_failed.push(failed_d);
        }

        // Phase B: If any failed shards could not be healed locally (e.g., 2 same-group
        // failures or a global RaptorQ shard failure), reconstruct the full chunk in
        // quarantine via global RFC 6330 RaptorQ, re-encode exact LRC shards, verify
        // every shard's digest & PoR Merkle root, and replace ONLY the failed slots.
        if !remaining_failed.is_empty() {
            let surviving: Vec<(u16, &[u8])> = (0..total_shards)
                .filter(|&d| !remaining_failed.contains(&(d as u16)))
                .filter_map(|d| {
                    let wire = shard_slots[d].as_deref()?;
                    if sha256_digest(wire) == chunk.shard_digests[d] {
                        Some((d as u16, wire))
                    } else {
                        None
                    }
                })
                .collect();
            let (recovered_chunk, stats) =
                reconstruct_chunk_lrc(manifest, chunk_index, &surviving, security, live)
                    .map_err(|e| PoRRefusal::RepairFailed(Box::new(e)))?;
            local_xor_repairs += stats.local_xor_repairs;
            global_raptorq_decodes += stats.global_raptorq_decodes;
            repair_bytes_read = repair_bytes_read.saturating_add(stats.bytes_read);

            let (rebuilt_desc, rebuilt_bundles) = fgit_raptorq::encode_chunk_lrc(
                manifest.native_oid,
                chunk_index,
                chunk.byte_offset,
                &recovered_chunk,
                manifest.geometry,
                manifest.key_metadata,
                security,
                live,
            )
            .map_err(|e| PoRRefusal::RepairFailed(Box::new(e)))?;
            if rebuilt_desc != *chunk {
                return Err(PoRRefusal::RepairFailed(Box::new(
                    RaptorRefusal::CandidateCommitmentMismatch,
                )));
            }
            for &failed_d in &remaining_failed {
                let d_usize = usize::from(failed_d);
                let wire = rebuilt_bundles[d_usize].encode();
                if sha256_digest(&wire) != chunk.shard_digests[d_usize] {
                    return Err(PoRRefusal::RepairFailed(Box::new(
                        RaptorRefusal::CandidateCommitmentMismatch,
                    )));
                }
                shard_slots[d_usize] = Some(wire);
                healed_domains.push(failed_d);
                outcomes[d_usize].healed = true;
            }
        }
        healed_domains.sort_unstable();
    }

    let mut receipt = PoRAuditReceipt {
        schema_version: 1,
        durable_class: LRC_DURABLE_CLASS,
        geometry: manifest.geometry,
        base_nonce,
        challenge_count,
        shards_audited: total_shards,
        shards_verified,
        shards_failed: failed_domains.len(),
        failed_domains,
        healed_domains,
        max_proof_wire_bytes,
        total_proof_wire_bytes,
        total_shard_bytes_covered,
        local_xor_repairs,
        global_raptorq_decodes,
        repair_bytes_read,
        shard_outcomes: outcomes,
        receipt_digest: [0_u8; 32],
    };
    receipt.receipt_digest = receipt.compute_digest();
    Ok(receipt)
}

/// Builds the deduplicated outer Merkle multi-proof matching `fgit_crypto::merkle_root`
/// (exact odd-promotion semantics) for a strictly ascending set of `active_indices`.
fn build_outer_multiproof(
    subblock_inner_roots: &[[u8; 32]],
    active_indices: &[usize],
) -> Result<Vec<[u8; 32]>, PoRRefusal> {
    if subblock_inner_roots.is_empty() || active_indices.is_empty() {
        return Err(PoRRefusal::OuterMultiProofShapeInvalid);
    }
    let mut level: Vec<[u8; 32]> = subblock_inner_roots
        .iter()
        .enumerate()
        .map(|(idx, inner)| hash_por_outer_leaf(idx as u32, inner))
        .collect();
    let mut active = active_indices.to_vec();
    let mut siblings = Vec::new();

    while level.len() > 1 {
        let width = level.len();
        let mut next_active = Vec::with_capacity(active.len());
        let mut p = 0_usize;
        while p < active.len() {
            let pos = active[p];
            if pos >= width {
                return Err(PoRRefusal::OuterMultiProofShapeInvalid);
            }
            if pos == width - 1 && width % 2 == 1 {
                // Promoted unchanged by `fgit_crypto::merkle_root`.
                next_active.push(pos / 2);
                p += 1;
            } else if pos.is_multiple_of(2) && p + 1 < active.len() && active[p + 1] == pos + 1 {
                // Both children are already active: zero sibling needed.
                next_active.push(pos / 2);
                p += 2;
            } else {
                siblings.push(level[pos ^ 1]);
                next_active.push(pos / 2);
                p += 1;
            }
        }

        let mut next_level = Vec::with_capacity(width.div_ceil(2));
        let (pairs, rem) = level.as_chunks::<2>();
        for [left, right] in pairs {
            next_level.push(hash_por_outer_node(left, right));
        }
        if let Some(odd) = rem.first() {
            next_level.push(*odd);
        }
        level = next_level;
        active = next_active;
    }

    Ok(siblings)
}

/// Reconstructs the outer `fgit_crypto::merkle_root` from verified leaf hashes
/// and a deduplicated multi-proof sibling vector, failing closed on any shape
/// mismatch or unconsumed trailing siblings.
fn reconstruct_outer_root_from_multiproof(
    leaf_count: usize,
    sorted_leaves: &[(usize, [u8; 32])],
    siblings: &[[u8; 32]],
) -> Option<[u8; 32]> {
    if leaf_count == 0 || sorted_leaves.is_empty() {
        return None;
    }
    let mut prev: Option<usize> = None;
    for &(idx, _) in sorted_leaves {
        if idx >= leaf_count || prev.is_some_and(|p| idx <= p) {
            return None;
        }
        prev = Some(idx);
    }

    let mut current = sorted_leaves.to_vec();
    let mut width = leaf_count;
    let mut sib_iter = siblings.iter();

    while width > 1 {
        let mut next = Vec::with_capacity(current.len());
        let mut p = 0_usize;
        while p < current.len() {
            let (pos, hash) = current[p];
            if pos == width - 1 && width % 2 == 1 {
                next.push((pos / 2, hash));
                p += 1;
            } else if pos.is_multiple_of(2) && p + 1 < current.len() && current[p + 1].0 == pos + 1
            {
                let parent = hash_por_outer_node(&hash, &current[p + 1].1);
                next.push((pos / 2, parent));
                p += 2;
            } else {
                let sibling = sib_iter.next()?;
                let parent = if pos.is_multiple_of(2) {
                    hash_por_outer_node(&hash, sibling)
                } else {
                    hash_por_outer_node(sibling, &hash)
                };
                next.push((pos / 2, parent));
                p += 1;
            }
        }
        current = next;
        width = width.div_ceil(2);
    }

    if sib_iter.next().is_some() || current.len() != 1 || current[0].0 != 0 {
        return None;
    }
    Some(current[0].1)
}

const fn subblock_count_for_len(shard_byte_len: u32) -> usize {
    if shard_byte_len == 0 {
        1
    } else {
        (shard_byte_len as usize).div_ceil(LRC_POR_SUBBLOCK_BYTES)
    }
}

fn expected_subblock_len(shard_byte_len: u32, subblock_index: u32) -> usize {
    let total = shard_byte_len as usize;
    let start = (subblock_index as usize).saturating_mul(LRC_POR_SUBBLOCK_BYTES);
    total.saturating_sub(start).min(LRC_POR_SUBBLOCK_BYTES)
}

fn expected_microslice_len(
    shard_byte_len: u32,
    subblock_index: u32,
    microslice_index: u8,
) -> usize {
    let sub_len = expected_subblock_len(shard_byte_len, subblock_index);
    let start = usize::from(microslice_index).saturating_mul(LRC_POR_MICROSLICE_BYTES);
    sub_len.saturating_sub(start).min(LRC_POR_MICROSLICE_BYTES)
}

fn challenge_stream_block(
    nonce: &[u8; 32],
    shard_por_root: &[u8; 32],
    shard_byte_len: u32,
    counter: u32,
) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(POR_CHALLENGE_STREAM_DOMAIN);
    h.update(nonce);
    h.update(shard_por_root);
    h.update(&shard_byte_len.to_be_bytes());
    h.update(&counter.to_be_bytes());
    h.finish()
}

fn array_to_digest_bytes(bytes: &[u8; 32]) -> DigestBytes {
    DigestBytes::try_new(bytes).expect("32-byte SHA-256 digest is always valid DigestBytes")
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let diff = a
        .iter()
        .zip(b.iter())
        .fold(0_u8, |acc, (x, y)| acc | (x ^ y));
    diff == 0
}

fn read_u8(wire: &[u8], cursor: &mut usize) -> Result<u8, PoRRefusal> {
    let b = *wire
        .get(*cursor)
        .ok_or(PoRRefusal::MalformedProofWire("unexpected EOF (u8)"))?;
    *cursor += 1;
    Ok(b)
}

fn read_u16(wire: &[u8], cursor: &mut usize) -> Result<u16, PoRRefusal> {
    let s = read_slice(wire, cursor, 2)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32(wire: &[u8], cursor: &mut usize) -> Result<u32, PoRRefusal> {
    let s = read_slice(wire, cursor, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_array32(wire: &[u8], cursor: &mut usize) -> Result<[u8; 32], PoRRefusal> {
    let s = read_slice(wire, cursor, 32)?;
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(s);
    Ok(arr)
}

fn read_slice<'a>(wire: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], PoRRefusal> {
    let end = cursor
        .checked_add(len)
        .ok_or(PoRRefusal::MalformedProofWire("length overflow"))?;
    if end > wire.len() {
        return Err(PoRRefusal::MalformedProofWire("unexpected EOF"));
    }
    let slice = &wire[*cursor..end];
    *cursor = end;
    Ok(slice)
}
