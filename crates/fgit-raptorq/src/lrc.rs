#![forbid(unsafe_code)]
//! Hierarchical Local Reconstruction Codes (`DUR-002-LRC-V3`, `frankengit-1vgmt`,
//! `alien_cs_graveyard §1.4` [Huang et al., USENIX ATC 2012]) with per-shard
//! 2-level 4 KiB SHA-256 Proof-of-Retrievability Merkle roots (`§11.10`).
//!
//! # Geometry & Storage Economics
//!
//! An [`LrcGeometry`] `(k, l, g)` partitions `k` systematic data shards into
//! `l` disjoint local parity groups of `k / l` data shards each, attaching:
//! - `0..k`: `k` systematic data shards (exact slices of RFC 6330 source symbols);
//! - `k..k+l`: `l` local XOR parity shards (1 per group, `P_grp = XOR_{d in grp} D_d`);
//! - `k+l..k+l+g`: `g` global RFC 6330 `RaptorQ` parity shards with keyed
//!   `asupersync` `AuthenticationTag` MACs.
//!
//! With the default `(k = 8, l = 2, g = 2)` profile across 12 distinct failure
//! domains:
//! - Recovering ANY single erased/corrupt shard reads **exactly `k / l = 4`**
//!   peer shards from its local group — cutting single-shard repair I/O and
//!   network bandwidth by **50%** (`O(k/2)` vs `O(k)`);
//! - Recovering ANY 2 simultaneous domain losses (including 2 in the SAME local
//!   group!) and 3-shard cross-group losses falls back seamlessly to global
//!   RFC 6330 `RaptorQ` quarantine decoding;
//! - Total custody storage on a `10 MiB` object including manifests, headers,
//!   and PoR Merkle roots stays **`<= 1.54x`** (`< 1.55x` budget);
//! - Every shard wire payload is committed by a 2-level `4 KiB` / `64 B`
//!   domain-separated SHA-256 Merkle root (`fgit_crypto` only, zero `blake3`)
//!   enabling `< 32 KiB` challenge-response Proofs of Retrievability (`fgit-repair::por`).

use std::collections::BTreeSet;
use std::time::Duration;

use asupersync::EncodingPipeline;
use asupersync::config::EncodingConfig;
use asupersync::decoding::{DecodingConfig, DecodingPipeline, RejectReason, SymbolAcceptResult};
use asupersync::security::{AuthenticatedSymbol, AuthenticationTag, SecurityContext};
use asupersync::types::resource::{PoolConfig, SymbolPool};
use asupersync::types::{ObjectId, ObjectParams, Symbol, SymbolId, SymbolKind};
use fgit_crypto::{
    DigestBytes, DigestHasher, IdentityDomain, SchemaFamily, SchemaId, Sha256Hasher,
    internal_digest_over_parts, merkle_leaf, merkle_root, sha256_digest,
};
use fgit_object_fabric::ObjectKind;
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

use crate::striped::{
    CHUNK_BLOCK_BYTES, MAX_CHUNK_COUNT, MAX_DECODE_SCRATCH_BYTES, StreamingObjectVerifier,
    compute_chunks_merkle_root,
};
use crate::{ProtectedKeyMetadata, RaptorRefusal};

/// Registry durable-class identifier for Hierarchical LRC `(k, l, g)` custody.
pub const LRC_DURABLE_CLASS: &str = "DUR-002-LRC-V3";
/// Stable coding-profile identifier for Hierarchical LRC `(k, l, g)` custody.
pub const LRC_PROFILE_ID: &str = "lrc_klg_v3";
/// Sub-block leaf span (`4 KiB`) for zero-download Proofs of Retrievability.
pub const LRC_POR_SUBBLOCK_BYTES: usize = 4_096;
/// Micro-slice span (`64 B`) inside each `4 KiB` sub-block (`64` micro-slices per sub-block).
pub const LRC_POR_MICROSLICE_BYTES: usize = 64;
/// Number of `64 B` micro-slices inside one `4 KiB` sub-block.
pub const LRC_POR_SLICES_PER_SUBBLOCK: usize = LRC_POR_SUBBLOCK_BYTES / LRC_POR_MICROSLICE_BYTES;
/// Maximum serialized [`LrcChunkedManifest`] size (`4 MiB`).
pub const MAX_LRC_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Maximum serialized [`LrcShardBundle`] size (`8 MiB`).
pub const MAX_LRC_SHARD_BYTES: usize = 8 * 1024 * 1024;

const LRC_MANIFEST_MAGIC: &[u8; 8] = b"FGLC0001";
const LRC_SHARD_MAGIC: &[u8; 8] = b"FGLS0001";
const LRC_MANIFEST_DIGEST_DOMAIN: &[u8] = b"frankengit/lrc-manifest/v1\0";
const LRC_ENGINE_OID_DOMAIN: &[u8] = b"frankengit/lrc-chunk-engine/v1\0";
const LRC_SHARD_CHECKSUM_DOMAIN: &[u8] = b"frankengit/lrc-shard-checksum/v1\0";

/// Authoritative `fgit_crypto::merkle` schema for inner `64 B` micro-slices
/// inside each `4 KiB` PoR sub-block.
#[must_use]
pub const fn por_inner_schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("por-subblock-inner"), 1, 0)
}

/// Authoritative `fgit_crypto::merkle` schema for outer `4 KiB` sub-block roots
/// across an entire LRC shard payload.
#[must_use]
pub const fn por_outer_schema() -> SchemaId {
    SchemaId::new(SchemaFamily::from_static("por-shard-outer"), 1, 0)
}

/// Hierarchical Local Reconstruction Code geometry `(k, l, g)`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LrcGeometry {
    /// Number of systematic data shards (`4..=16`, divisible by `l`).
    pub k: u16,
    /// Number of local XOR parity groups (`2..=4`).
    pub l: u16,
    /// Number of global RFC 6330 `RaptorQ` parity shards (`1..=4`).
    pub g: u16,
}

impl LrcGeometry {
    /// Validates `(k, l, g)` bounds before any allocation or encoding.
    pub const fn new(k: u16, l: u16, g: u16) -> Result<Self, RaptorRefusal> {
        if k < 4 || k > 16 || l < 2 || l > 4 || g < 1 || g > 4 || !k.is_multiple_of(l) {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let group_size = k / l;
        if group_size < 2 {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        Ok(Self { k, l, g })
    }

    /// Default `<= 1.54x` profile: 8 systematic (2 groups of 4) + 2 local XOR + 2 global RaptorQ.
    #[must_use]
    pub const fn preset_8_2_2() -> Self {
        Self { k: 8, l: 2, g: 2 }
    }

    /// Ultra-fast 10-domain profile: 6 systematic (2 groups of 3) + 2 local XOR + 2 global RaptorQ.
    #[must_use]
    pub const fn preset_6_2_2() -> Self {
        Self { k: 6, l: 2, g: 2 }
    }

    /// Parses canonical CLI profile slug (`lrc-8-2-2` or `lrc-6-2-2`).
    #[must_use]
    pub fn from_profile_slug(slug: &str) -> Option<Self> {
        match slug {
            "lrc-8-2-2" => Some(Self::preset_8_2_2()),
            "lrc-6-2-2" => Some(Self::preset_6_2_2()),
            _ => None,
        }
    }

    /// Canonical CLI profile slug.
    #[must_use]
    pub const fn profile_slug(self) -> &'static str {
        match (self.k, self.l, self.g) {
            (8, 2, 2) => "lrc-8-2-2",
            (6, 2, 2) => "lrc-6-2-2",
            _ => LRC_PROFILE_ID,
        }
    }

    /// Number of systematic shards per local XOR parity group (`k / l`).
    #[must_use]
    pub const fn group_size(self) -> u16 {
        self.k / self.l
    }

    /// Total failure domains required (`k + l + g`).
    #[must_use]
    pub const fn total_shards(self) -> u16 {
        self.k + self.l + self.g
    }

    /// Classifies a shard index `0..total_shards()`.
    #[must_use]
    pub const fn shard_role(self, shard_index: u16) -> Option<LrcShardRole> {
        if shard_index < self.k {
            let gs = self.group_size();
            Some(LrcShardRole::SystematicData {
                group_index: shard_index / gs,
                group_slot: shard_index % gs,
            })
        } else if shard_index < self.k + self.l {
            Some(LrcShardRole::LocalXorParity {
                group_index: shard_index - self.k,
            })
        } else if shard_index < self.total_shards() {
            Some(LrcShardRole::GlobalRaptorQParity {
                global_slot: shard_index - self.k - self.l,
            })
        } else {
            None
        }
    }

    /// Returns the exact list of `k / l` peer shard indices needed to locally
    /// reconstruct `missing_shard` via XOR (without touching any shard outside
    /// its local group or any global RaptorQ shard).
    #[must_use]
    pub fn local_group_peers(self, missing_shard: u16) -> Option<Vec<u16>> {
        let group_index = match self.shard_role(missing_shard)? {
            LrcShardRole::SystematicData { group_index, .. }
            | LrcShardRole::LocalXorParity { group_index } => group_index,
            LrcShardRole::GlobalRaptorQParity { .. } => return None,
        };
        let gs = self.group_size();
        let start = group_index * gs;
        let parity_idx = self.k + group_index;
        let mut peers = Vec::with_capacity(usize::from(gs));
        for d in start..(start + gs) {
            if d != missing_shard {
                peers.push(d);
            }
        }
        if parity_idx != missing_shard {
            peers.push(parity_idx);
        }
        Some(peers)
    }

    /// Number of global RFC 6330 repair symbols placed on each global shard.
    #[must_use]
    pub const fn repair_symbols_per_global_shard(self, k_symbols: u16) -> u16 {
        let per_sys = k_symbols.div_ceil(self.k);
        // With `g >= 2`, adding +1 symbol per global shard supplies `K + 2` total
        // symbols whenever 2 systematic shards are lost (`>= 99.9999%` RFC 6330
        // invertibility) while keeping `(8, 2, 2)` at `~1.518x` on 10 MiB blobs.
        let slack = if self.g >= 2 && per_sys >= 8 { 1 } else { 2 };
        per_sys.saturating_add(slack)
    }
}

/// Role of one failure-domain shard inside an LRC stripe.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LrcShardRole {
    /// Systematic data shard belonging to `group_index` at slot `group_slot`.
    SystematicData { group_index: u16, group_slot: u16 },
    /// Local XOR parity shard protecting all `k / l` systematic shards in `group_index`.
    LocalXorParity { group_index: u16 },
    /// Global RFC 6330 `RaptorQ` parity shard protecting all `k` systematic shards.
    GlobalRaptorQParity { global_slot: u16 },
}

/// Verifies that every shard domain placement carries a strictly distinct
/// failure-domain identifier (e.g. filesystem `st_dev` or explicit remote
/// domain ID), failing closed on any co-location (`AGENTS.md §5.5`).
pub fn verify_distinct_failure_domains(
    geometry: LrcGeometry,
    domain_ids: &[u64],
) -> Result<(), RaptorRefusal> {
    if domain_ids.len() != usize::from(geometry.total_shards()) {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    let mut seen = BTreeSet::new();
    for &id in domain_ids {
        if !seen.insert(id) {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
    }
    Ok(())
}

/// Computes the 2-level SHA-256 Proof-of-Retrievability Merkle root over `data`:
/// - Outer leaves: `4 KiB` sub-blocks (`0..num_subblocks`);
/// - Each `4 KiB` sub-block is a 6-level binary SHA-256 Merkle tree over its
///   `64` micro-slices (`64 B` each, binding exact length of final slice).
///
/// This exact root is committed in [`LrcChunkDescriptor::shard_por_roots`] and
/// verified in `< 32 KiB` challenge-response proofs by `fgit-repair::por`.
#[must_use]
pub fn compute_shard_por_merkle_root(data: &[u8]) -> [u8; 32] {
    let outer_leaves = compute_shard_por_subblock_roots(data);
    compute_por_outer_merkle_root(&outer_leaves)
}

/// Computes the per-`4 KiB`-sub-block inner Merkle roots for a shard payload.
#[must_use]
pub fn compute_shard_por_subblock_roots(data: &[u8]) -> Vec<[u8; 32]> {
    if data.is_empty() {
        return vec![compute_subblock_inner_root(0, &[])];
    }
    data.chunks(LRC_POR_SUBBLOCK_BYTES)
        .enumerate()
        .map(|(sub_idx, block)| compute_subblock_inner_root(sub_idx as u32, block))
        .collect()
}

fn digest_bytes_to_array(digest: DigestBytes) -> [u8; 32] {
    let mut out = [0_u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn array_to_digest_bytes(bytes: &[u8; 32]) -> DigestBytes {
    DigestBytes::try_new(bytes).expect("32-byte SHA-256 digest is within DigestBytes bounds")
}

/// Computes the inner 6-level SHA-256 `fgit_crypto::merkle` root over the
/// 64 × `64 B` micro-slices of one `<= 4 KiB` sub-block.
#[must_use]
pub fn compute_subblock_inner_root(subblock_index: u32, subblock_bytes: &[u8]) -> [u8; 32] {
    let leaves: Vec<DigestBytes> = compute_subblock_micro_leaves(subblock_index, subblock_bytes)
        .iter()
        .map(array_to_digest_bytes)
        .collect();
    digest_bytes_to_array(merkle_root(por_inner_schema(), &leaves))
}

/// Computes the 64 micro-slice leaf digests for one `<= 4 KiB` sub-block using
/// `fgit_crypto::merkle_leaf` (`internal_digest_over_parts`).
#[must_use]
pub fn compute_subblock_micro_leaves(subblock_index: u32, subblock_bytes: &[u8]) -> Vec<[u8; 32]> {
    let mut leaves = Vec::with_capacity(LRC_POR_SLICES_PER_SUBBLOCK);
    for slice_idx in 0..LRC_POR_SLICES_PER_SUBBLOCK {
        let start = slice_idx * LRC_POR_MICROSLICE_BYTES;
        let slice = if start < subblock_bytes.len() {
            let end = (start + LRC_POR_MICROSLICE_BYTES).min(subblock_bytes.len());
            &subblock_bytes[start..end]
        } else {
            &[]
        };
        leaves.push(hash_por_micro_leaf(subblock_index, slice_idx as u8, slice));
    }
    leaves
}

/// Hashes one `<= 64 B` micro-slice leaf via `fgit_crypto::merkle_leaf` with
/// explicit subblock index, slice index, and exact byte length.
#[must_use]
pub fn hash_por_micro_leaf(subblock_index: u32, slice_index: u8, slice_bytes: &[u8]) -> [u8; 32] {
    let sub_be = subblock_index.to_be_bytes();
    let idx_b = [slice_index];
    let len_be = (slice_bytes.len() as u16).to_be_bytes();
    digest_bytes_to_array(merkle_leaf(
        por_inner_schema(),
        &[&sub_be, &idx_b, &len_be, slice_bytes],
    ))
}

/// Hashes one inner binary Merkle node via `fgit_crypto::internal_digest_over_parts`.
#[must_use]
pub fn hash_por_inner_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    digest_bytes_to_array(internal_digest_over_parts(
        IdentityDomain::MerkleNode,
        por_inner_schema(),
        &[left.as_slice(), right.as_slice()],
    ))
}

/// Hashes one outer `4 KiB` sub-block leaf entry via `fgit_crypto::merkle_leaf`.
#[must_use]
pub fn hash_por_outer_leaf(subblock_index: u32, inner_root: &[u8; 32]) -> [u8; 32] {
    let sub_be = subblock_index.to_be_bytes();
    digest_bytes_to_array(merkle_leaf(
        por_outer_schema(),
        &[&sub_be, inner_root.as_slice()],
    ))
}

/// Hashes one outer binary Merkle node via `fgit_crypto::internal_digest_over_parts`.
#[must_use]
pub fn hash_por_outer_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    digest_bytes_to_array(internal_digest_over_parts(
        IdentityDomain::MerkleNode,
        por_outer_schema(),
        &[left.as_slice(), right.as_slice()],
    ))
}

/// Computes the outer canonical `fgit_crypto::merkle_root` over `4 KiB`
/// sub-block inner roots (exact odd-promotion semantics of `fgit_crypto::merkle`).
#[must_use]
pub fn compute_por_outer_merkle_root(subblock_inner_roots: &[[u8; 32]]) -> [u8; 32] {
    if subblock_inner_roots.is_empty() {
        return hash_por_outer_leaf(0, &compute_subblock_inner_root(0, &[]));
    }
    let outer_leaves: Vec<DigestBytes> = subblock_inner_roots
        .iter()
        .enumerate()
        .map(|(idx, inner)| array_to_digest_bytes(&hash_por_outer_leaf(idx as u32, inner)))
        .collect();
    digest_bytes_to_array(merkle_root(por_outer_schema(), &outer_leaves))
}

/// Canonical metadata for one `<= 4 MiB` chunk inside an [`LrcChunkedManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcChunkDescriptor {
    /// Zero-based chunk ordinal (`0..chunks.len()`).
    pub chunk_index: u32,
    /// Exact byte offset inside the canonical Git object payload.
    pub byte_offset: u64,
    /// Exact byte length of this chunk (`<= CHUNK_BLOCK_BYTES`).
    pub byte_len: u32,
    /// Exact SHA-256 digest of plaintext chunk bytes.
    pub chunk_sha256: [u8; 32],
    /// Symbol width in bytes used for RFC 6330 source/global repair symbols.
    pub symbol_bytes: u16,
    /// Total RFC 6330 source symbols `K` in this chunk.
    pub source_symbol_count: u16,
    /// Uniform byte length of each systematic & local XOR shard payload.
    pub systematic_shard_payload_bytes: u32,
    /// SHA-256 digest of each encoded [`LrcShardBundle`] (`len == k + l + g`).
    pub shard_digests: Vec<[u8; 32]>,
    /// 2-level `4 KiB` PoR Merkle root of each encoded [`LrcShardBundle`] (`len == k + l + g`).
    pub shard_por_roots: Vec<[u8; 32]>,
    /// Exact wire byte length of each encoded [`LrcShardBundle`] (`len == k + l + g`).
    pub shard_byte_lens: Vec<u32>,
}

/// Canonical, Merkle-bound manifest for an LRC `(k, l, g)` protected Git object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcChunkedManifest {
    pub object_format: GitHashAlgorithm,
    pub native_oid: GitOid,
    pub object_kind: ObjectKind,
    pub total_payload_bytes: u64,
    pub payload_commitment: [u8; 32],
    pub chunk_size_bytes: u32,
    pub geometry: LrcGeometry,
    pub key_metadata: ProtectedKeyMetadata,
    pub chunks: Vec<LrcChunkDescriptor>,
    pub merkle_root: [u8; 32],
    pub manifest_digest: [u8; 32],
}

impl LrcChunkedManifest {
    /// Builds and self-verifies a canonical [`LrcChunkedManifest`].
    pub fn build(inputs: LrcManifestInputs) -> Result<Self, RaptorRefusal> {
        if inputs.native_oid.algorithm() != inputs.object_format
            || inputs.key_metadata.key_epoch == 0
            || inputs.chunk_size_bytes == 0
            || inputs.chunk_size_bytes as usize > CHUNK_BLOCK_BYTES
            || inputs.chunks.is_empty()
            || inputs.chunks.len() > MAX_CHUNK_COUNT
        {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let expected_shards = usize::from(inputs.geometry.total_shards());
        let mut cursor = 0_u64;
        let mut leaf_digests = Vec::with_capacity(inputs.chunks.len());
        for (idx, chunk) in inputs.chunks.iter().enumerate() {
            if chunk.chunk_index as usize != idx
                || chunk.byte_offset != cursor
                || chunk.byte_len > inputs.chunk_size_bytes
                || chunk.symbol_bytes == 0
                || chunk.shard_digests.len() != expected_shards
                || chunk.shard_por_roots.len() != expected_shards
                || chunk.shard_byte_lens.len() != expected_shards
            {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
            if inputs.total_payload_bytes > 0 && chunk.byte_len == 0 {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
            cursor = cursor
                .checked_add(u64::from(chunk.byte_len))
                .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
            leaf_digests.push(chunk.chunk_sha256);
        }
        if cursor != inputs.total_payload_bytes {
            return Err(RaptorRefusal::CandidateLengthMismatch);
        }
        let merkle_root = compute_chunks_merkle_root(&leaf_digests);
        let mut manifest = Self {
            object_format: inputs.object_format,
            native_oid: inputs.native_oid,
            object_kind: inputs.object_kind,
            total_payload_bytes: inputs.total_payload_bytes,
            payload_commitment: inputs.payload_commitment,
            chunk_size_bytes: inputs.chunk_size_bytes,
            geometry: inputs.geometry,
            key_metadata: inputs.key_metadata,
            chunks: inputs.chunks,
            merkle_root,
            manifest_digest: [0; 32],
        };
        let body = manifest.encode_body();
        manifest.manifest_digest = compute_lrc_manifest_digest(&body);
        Ok(manifest)
    }

    /// Serializes this manifest into canonical `FGLC0001` wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        out.extend_from_slice(&self.manifest_digest);
        out
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.chunks.len() * 900);
        out.extend_from_slice(LRC_MANIFEST_MAGIC);
        out.push(3); // DUR-002-LRC-V3
        out.push(format_wire_code(self.object_format));
        out.push(object_kind_wire_code(self.object_kind));
        let oid_bytes = self.native_oid.as_bytes();
        out.push(oid_bytes.len() as u8);
        out.extend_from_slice(oid_bytes);
        out.extend_from_slice(&self.total_payload_bytes.to_be_bytes());
        out.extend_from_slice(&self.payload_commitment);
        out.extend_from_slice(&self.chunk_size_bytes.to_be_bytes());
        out.extend_from_slice(&self.geometry.k.to_be_bytes());
        out.extend_from_slice(&self.geometry.l.to_be_bytes());
        out.extend_from_slice(&self.geometry.g.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_commitment);
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.chunk_index.to_be_bytes());
            out.extend_from_slice(&chunk.byte_offset.to_be_bytes());
            out.extend_from_slice(&chunk.byte_len.to_be_bytes());
            out.extend_from_slice(&chunk.chunk_sha256);
            out.extend_from_slice(&chunk.symbol_bytes.to_be_bytes());
            out.extend_from_slice(&chunk.source_symbol_count.to_be_bytes());
            out.extend_from_slice(&chunk.systematic_shard_payload_bytes.to_be_bytes());
            out.extend_from_slice(&(chunk.shard_digests.len() as u16).to_be_bytes());
            for sd in &chunk.shard_digests {
                out.extend_from_slice(sd);
            }
            for pr in &chunk.shard_por_roots {
                out.extend_from_slice(pr);
            }
            for bl in &chunk.shard_byte_lens {
                out.extend_from_slice(&bl.to_be_bytes());
            }
        }
        out.extend_from_slice(&self.merkle_root);
        out
    }

    /// Parses and cryptographically verifies canonical `FGLC0001` manifest bytes.
    pub fn decode_verified(bytes: &[u8]) -> Result<Self, RaptorRefusal> {
        if bytes.len() < 64 || bytes.len() > MAX_LRC_MANIFEST_BYTES {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let body_len = bytes.len() - 32;
        let body = &bytes[..body_len];
        let mut stored_digest = [0_u8; 32];
        stored_digest.copy_from_slice(&bytes[body_len..]);
        if compute_lrc_manifest_digest(body) != stored_digest {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }

        let mut cur = Cursor::new(body);
        if cur.take(8)? != LRC_MANIFEST_MAGIC || cur.u8()? != 3 {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let object_format = format_from_wire_code(cur.u8()?)?;
        let object_kind = object_kind_from_wire_code(cur.u8()?)?;
        let oid_len = usize::from(cur.u8()?);
        if oid_len != object_format.digest_len() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let native_oid = oid_from_bytes(object_format, cur.take(oid_len)?)?;
        let total_payload_bytes = cur.u64()?;
        let payload_commitment = cur.array32()?;
        let chunk_size_bytes = cur.u32()?;
        let k = cur.u16()?;
        let l = cur.u16()?;
        let g = cur.u16()?;
        let geometry = LrcGeometry::new(k, l, g)?;
        let key_epoch = cur.u32()?;
        let key_commitment = cur.array32()?;
        let key_metadata = ProtectedKeyMetadata {
            key_epoch,
            key_commitment,
        };
        let chunk_count = cur.u32()? as usize;
        if chunk_count == 0 || chunk_count > MAX_CHUNK_COUNT {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let expected_shards = usize::from(geometry.total_shards());
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            let chunk_index = cur.u32()?;
            let byte_offset = cur.u64()?;
            let byte_len = cur.u32()?;
            let chunk_sha256 = cur.array32()?;
            let symbol_bytes = cur.u16()?;
            let source_symbol_count = cur.u16()?;
            let systematic_shard_payload_bytes = cur.u32()?;
            let shard_count = usize::from(cur.u16()?);
            if shard_count != expected_shards {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
            let mut shard_digests = Vec::with_capacity(shard_count);
            for _ in 0..shard_count {
                shard_digests.push(cur.array32()?);
            }
            let mut shard_por_roots = Vec::with_capacity(shard_count);
            for _ in 0..shard_count {
                shard_por_roots.push(cur.array32()?);
            }
            let mut shard_byte_lens = Vec::with_capacity(shard_count);
            for _ in 0..shard_count {
                shard_byte_lens.push(cur.u32()?);
            }
            chunks.push(LrcChunkDescriptor {
                chunk_index,
                byte_offset,
                byte_len,
                chunk_sha256,
                symbol_bytes,
                source_symbol_count,
                systematic_shard_payload_bytes,
                shard_digests,
                shard_por_roots,
                shard_byte_lens,
            });
        }
        let stored_merkle_root = cur.array32()?;
        if !cur.is_empty() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let rebuilt = Self::build(LrcManifestInputs {
            object_format,
            native_oid,
            object_kind,
            total_payload_bytes,
            payload_commitment,
            chunk_size_bytes,
            geometry,
            key_metadata,
            chunks,
        })?;
        if rebuilt.merkle_root != stored_merkle_root || rebuilt.manifest_digest != stored_digest {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        Ok(rebuilt)
    }
}

/// Construction arguments for [`LrcChunkedManifest::build`].
#[derive(Clone, Debug)]
pub struct LrcManifestInputs {
    pub object_format: GitHashAlgorithm,
    pub native_oid: GitOid,
    pub object_kind: ObjectKind,
    pub total_payload_bytes: u64,
    pub payload_commitment: [u8; 32],
    pub chunk_size_bytes: u32,
    pub geometry: LrcGeometry,
    pub key_metadata: ProtectedKeyMetadata,
    pub chunks: Vec<LrcChunkDescriptor>,
}

/// One authenticated global RFC 6330 repair symbol stored inside a global parity shard.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcGlobalRepairSymbol {
    /// RFC 6330 Encoding Symbol Identifier (`>= K`).
    pub esi: u32,
    /// Keyed `asupersync` authentication tag.
    pub tag: [u8; 32],
    /// Exact repair symbol payload bytes (`len == symbol_bytes`).
    pub data: Vec<u8>,
}

/// Typed payload stored inside an [`LrcShardBundle`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LrcShardPayload {
    /// Systematic data shard (`domain_index < k`): uniform-length XOR-ready payload
    /// carrying source symbols `{esi : esi % k == domain_index}` in ascending `esi`.
    SystematicData(Vec<u8>),
    /// Local XOR parity shard (`k <= domain_index < k + l`): exact byte-wise XOR
    /// of the `k / l` systematic data shards in its local group.
    LocalXorParity(Vec<u8>),
    /// Global RFC 6330 `RaptorQ` parity shard (`k + l <= domain_index < k + l + g`).
    GlobalRaptorQParity(Vec<LrcGlobalRepairSymbol>),
}

/// Complete domain shard stored at failure domain `domain_index` for one chunk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcShardBundle {
    pub native_oid: GitOid,
    pub chunk_index: u32,
    pub domain_index: u16,
    pub chunk_byte_len: u32,
    pub symbol_bytes: u16,
    pub source_symbol_count: u16,
    pub key_metadata: ProtectedKeyMetadata,
    pub payload: LrcShardPayload,
}

impl LrcShardBundle {
    /// Serializes this shard into canonical `FGLS0001` wire bytes with trailing checksum.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.payload_wire_hint());
        out.extend_from_slice(LRC_SHARD_MAGIC);
        out.push(3);
        out.push(format_wire_code(self.native_oid.algorithm()));
        let oid_bytes = self.native_oid.as_bytes();
        out.push(oid_bytes.len() as u8);
        out.extend_from_slice(oid_bytes);
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.domain_index.to_be_bytes());
        out.extend_from_slice(&self.chunk_byte_len.to_be_bytes());
        out.extend_from_slice(&self.symbol_bytes.to_be_bytes());
        out.extend_from_slice(&self.source_symbol_count.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_commitment);
        match &self.payload {
            LrcShardPayload::SystematicData(bytes) => {
                out.push(1);
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            LrcShardPayload::LocalXorParity(bytes) => {
                out.push(2);
                out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                out.extend_from_slice(bytes);
            }
            LrcShardPayload::GlobalRaptorQParity(syms) => {
                out.push(3);
                out.extend_from_slice(&(syms.len() as u32).to_be_bytes());
                for sym in syms {
                    out.extend_from_slice(&sym.esi.to_be_bytes());
                    out.extend_from_slice(&sym.tag);
                    out.extend_from_slice(&(sym.data.len() as u16).to_be_bytes());
                    out.extend_from_slice(&sym.data);
                }
            }
        }
        let checksum = compute_lrc_shard_checksum(&out);
        out.extend_from_slice(&checksum);
        out
    }

    fn payload_wire_hint(&self) -> usize {
        match &self.payload {
            LrcShardPayload::SystematicData(b) | LrcShardPayload::LocalXorParity(b) => b.len(),
            LrcShardPayload::GlobalRaptorQParity(syms) => {
                syms.iter().map(|s| 38 + s.data.len()).sum()
            }
        }
    }

    /// Parses and checksum-verifies canonical `FGLS0001` shard bytes.
    pub fn decode_verified(bytes: &[u8]) -> Result<Self, RaptorRefusal> {
        if bytes.len() < 80 || bytes.len() > MAX_LRC_SHARD_BYTES {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let body_len = bytes.len() - 32;
        let body = &bytes[..body_len];
        let mut stored = [0_u8; 32];
        stored.copy_from_slice(&bytes[body_len..]);
        if compute_lrc_shard_checksum(body) != stored {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        let mut cur = Cursor::new(body);
        if cur.take(8)? != LRC_SHARD_MAGIC || cur.u8()? != 3 {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let format = format_from_wire_code(cur.u8()?)?;
        let oid_len = usize::from(cur.u8()?);
        if oid_len != format.digest_len() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let native_oid = oid_from_bytes(format, cur.take(oid_len)?)?;
        let chunk_index = cur.u32()?;
        let domain_index = cur.u16()?;
        let chunk_byte_len = cur.u32()?;
        let symbol_bytes = cur.u16()?;
        let source_symbol_count = cur.u16()?;
        let key_epoch = cur.u32()?;
        let key_commitment = cur.array32()?;
        let key_metadata = ProtectedKeyMetadata {
            key_epoch,
            key_commitment,
        };
        let kind = cur.u8()?;
        let payload = match kind {
            1 => {
                let len = cur.u32()? as usize;
                LrcShardPayload::SystematicData(cur.take(len)?.to_vec())
            }
            2 => {
                let len = cur.u32()? as usize;
                LrcShardPayload::LocalXorParity(cur.take(len)?.to_vec())
            }
            3 => {
                let count = cur.u32()? as usize;
                if count > 4_096 {
                    return Err(RaptorRefusal::SourceSegmentInvalid);
                }
                let mut syms = Vec::with_capacity(count);
                for _ in 0..count {
                    let esi = cur.u32()?;
                    let tag = cur.array32()?;
                    let dlen = usize::from(cur.u16()?);
                    if dlen != usize::from(symbol_bytes) {
                        return Err(RaptorRefusal::SourceSegmentInvalid);
                    }
                    let data = cur.take(dlen)?.to_vec();
                    syms.push(LrcGlobalRepairSymbol { esi, tag, data });
                }
                LrcShardPayload::GlobalRaptorQParity(syms)
            }
            _ => return Err(RaptorRefusal::SourceSegmentInvalid),
        };
        if !cur.is_empty() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        Ok(Self {
            native_oid,
            chunk_index,
            domain_index,
            chunk_byte_len,
            symbol_bytes,
            source_symbol_count,
            key_metadata,
            payload,
        })
    }
}

/// Deterministic symbol size for one `<= 4 MiB` LRC chunk (`K <= 128` for 4 MiB,
/// keeping `(k=8, l=2, g=2)` under `1.54x` total overhead and fast Gaussian decode).
#[must_use]
pub const fn choose_lrc_symbol_bytes(chunk_len: usize, k: u16) -> u16 {
    if chunk_len >= 1024 * 1024 {
        32_768
    } else if chunk_len >= 128 * 1024 {
        8_192
    } else if chunk_len >= 16 * 1024 {
        1_024
    } else if chunk_len >= (k as usize) * 128 {
        128
    } else {
        64
    }
}

/// Encodes ONE `<= 4 MiB` chunk under Hierarchical LRC `(k, l, g)`, emitting
/// `k + l + g` verified [`LrcShardBundle`]s with per-shard SHA-256 digests and
/// 2-level `4 KiB` PoR Merkle roots.
pub fn encode_chunk_lrc(
    native_oid: GitOid,
    chunk_index: u32,
    byte_offset: u64,
    chunk_bytes: &[u8],
    geometry: LrcGeometry,
    key_metadata: ProtectedKeyMetadata,
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<(LrcChunkDescriptor, Vec<LrcShardBundle>), RaptorRefusal> {
    if chunk_bytes.len() > CHUNK_BLOCK_BYTES || key_metadata.key_epoch == 0 {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    if !live() {
        return Err(RaptorRefusal::DecodeFailed);
    }
    let chunk_sha256 = sha256_digest(chunk_bytes);
    let symbol_bytes = choose_lrc_symbol_bytes(chunk_bytes.len(), geometry.k);
    let sym_w = usize::from(symbol_bytes);
    let k_domains = usize::from(geometry.k);
    let l_groups = usize::from(geometry.l);
    let g_global = usize::from(geometry.g);

    let k_symbols = if chunk_bytes.is_empty() {
        0_u16
    } else {
        u16::try_from(chunk_bytes.len().div_ceil(sym_w))
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?
    };
    let slots_per_sys_shard = usize::from(k_symbols).div_ceil(k_domains);
    let sys_shard_len = slots_per_sys_shard.saturating_mul(sym_w);

    let mut sys_payloads: Vec<Vec<u8>> =
        (0..k_domains).map(|_| vec![0_u8; sys_shard_len]).collect();
    let mut global_syms: Vec<Vec<LrcGlobalRepairSymbol>> =
        (0..g_global).map(|_| Vec::new()).collect();

    if !chunk_bytes.is_empty() {
        let repair_per_global = geometry.repair_symbols_per_global_shard(k_symbols);
        let total_repair = usize::from(repair_per_global).saturating_mul(g_global);
        let max_symbols = usize::from(k_symbols).saturating_add(total_repair).max(4);
        let scratch = max_symbols.saturating_mul(sym_w);
        if scratch > MAX_DECODE_SCRATCH_BYTES {
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: scratch,
                maximum: MAX_DECODE_SCRATCH_BYTES,
            });
        }

        let engine_oid = lrc_chunk_engine_object_id(native_oid, chunk_index);
        let enc_cfg = EncodingConfig {
            repair_overhead: 1.0,
            max_block_size: CHUNK_BLOCK_BYTES,
            symbol_size: symbol_bytes,
            encoding_parallelism: 1,
            decoding_parallelism: 1,
        };
        let pool = SymbolPool::new_with_pool_id(
            PoolConfig::new(symbol_bytes, max_symbols, max_symbols, false, 0),
            0,
        );
        let mut encoder = EncodingPipeline::new(enc_cfg, pool);

        let mut repair_seen = 0_usize;
        for encoded in encoder.encode_with_repair(engine_oid, chunk_bytes, total_repair) {
            if !live() {
                return Err(RaptorRefusal::DecodeFailed);
            }
            let symbol = encoded
                .map_err(|_| RaptorRefusal::DecodeFailed)?
                .into_symbol();
            let esi = symbol.id().esi();
            if symbol.kind().is_source() {
                let d = (esi as usize) % k_domains;
                let slot = (esi as usize) / k_domains;
                let dst_start = slot.saturating_mul(sym_w);
                let data = symbol.into_data();
                if data.len() != sym_w || dst_start + sym_w > sys_payloads[d].len() {
                    return Err(RaptorRefusal::SourceSegmentInvalid);
                }
                sys_payloads[d][dst_start..dst_start + sym_w].copy_from_slice(&data);
            } else {
                let tag = security.sign_symbol_tag(&symbol);
                let mut raw_tag = [0_u8; 32];
                raw_tag.copy_from_slice(tag.as_bytes());
                let g_slot = repair_seen % g_global;
                repair_seen += 1;
                global_syms[g_slot].push(LrcGlobalRepairSymbol {
                    esi,
                    tag: raw_tag,
                    data: symbol.into_data(),
                });
            }
        }
    }

    // Build `l` local XOR parity shards: P_grp = XOR_{d in group(grp)} D_d.
    let group_size = usize::from(geometry.group_size());
    let mut local_payloads: Vec<Vec<u8>> = Vec::with_capacity(l_groups);
    for grp in 0..l_groups {
        let mut parity = vec![0_u8; sys_shard_len];
        let start = grp * group_size;
        for sys in &sys_payloads[start..(start + group_size)] {
            xor_into(&mut parity, sys);
        }
        local_payloads.push(parity);
    }

    let mut bundles = Vec::with_capacity(usize::from(geometry.total_shards()));
    for (idx, bytes) in sys_payloads.into_iter().enumerate() {
        bundles.push(LrcShardBundle {
            native_oid,
            chunk_index,
            domain_index: idx as u16,
            chunk_byte_len: chunk_bytes.len() as u32,
            symbol_bytes,
            source_symbol_count: k_symbols,
            key_metadata,
            payload: LrcShardPayload::SystematicData(bytes),
        });
    }
    for (grp, bytes) in local_payloads.into_iter().enumerate() {
        bundles.push(LrcShardBundle {
            native_oid,
            chunk_index,
            domain_index: (k_domains + grp) as u16,
            chunk_byte_len: chunk_bytes.len() as u32,
            symbol_bytes,
            source_symbol_count: k_symbols,
            key_metadata,
            payload: LrcShardPayload::LocalXorParity(bytes),
        });
    }
    for (g_slot, syms) in global_syms.into_iter().enumerate() {
        bundles.push(LrcShardBundle {
            native_oid,
            chunk_index,
            domain_index: (k_domains + l_groups + g_slot) as u16,
            chunk_byte_len: chunk_bytes.len() as u32,
            symbol_bytes,
            source_symbol_count: k_symbols,
            key_metadata,
            payload: LrcShardPayload::GlobalRaptorQParity(syms),
        });
    }

    let mut shard_digests = Vec::with_capacity(bundles.len());
    let mut shard_por_roots = Vec::with_capacity(bundles.len());
    let mut shard_byte_lens = Vec::with_capacity(bundles.len());
    for bundle in &bundles {
        let wire = bundle.encode();
        shard_digests.push(sha256_digest(&wire));
        shard_por_roots.push(compute_shard_por_merkle_root(&wire));
        shard_byte_lens
            .push(u32::try_from(wire.len()).map_err(|_| RaptorRefusal::SourceSegmentInvalid)?);
    }

    let descriptor = LrcChunkDescriptor {
        chunk_index,
        byte_offset,
        byte_len: chunk_bytes.len() as u32,
        chunk_sha256,
        symbol_bytes,
        source_symbol_count: k_symbols,
        systematic_shard_payload_bytes: u32::try_from(sys_shard_len)
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?,
        shard_digests,
        shard_por_roots,
        shard_byte_lens,
    };
    Ok((descriptor, bundles))
}

/// Encodes an arbitrary-size Git object (including `>= 10 MiB` large blobs)
/// into a canonical [`LrcChunkedManifest`] and per-chunk `(k + l + g)` shards.
pub fn encode_object_lrc(
    format: GitHashAlgorithm,
    object_kind: ObjectKind,
    payload: &[u8],
    geometry: LrcGeometry,
    key_metadata: ProtectedKeyMetadata,
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<(LrcChunkedManifest, Vec<Vec<LrcShardBundle>>), RaptorRefusal> {
    let mut verifier = StreamingObjectVerifier::new(format, object_kind, payload.len() as u64);
    verifier.update(payload);
    let (native_oid, payload_commitment) = verifier.finish()?;

    let chunk_slices: Vec<&[u8]> = if payload.is_empty() {
        vec![&[][..]]
    } else {
        payload.chunks(CHUNK_BLOCK_BYTES).collect()
    };
    if chunk_slices.len() > MAX_CHUNK_COUNT {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    let mut descriptors = Vec::with_capacity(chunk_slices.len());
    let mut all_shards = Vec::with_capacity(chunk_slices.len());
    let mut offset = 0_u64;
    for (idx, slice) in chunk_slices.iter().enumerate() {
        let (desc, shards) = encode_chunk_lrc(
            native_oid,
            idx as u32,
            offset,
            slice,
            geometry,
            key_metadata,
            security,
            live,
        )?;
        offset = offset.saturating_add(slice.len() as u64);
        descriptors.push(desc);
        all_shards.push(shards);
    }
    let manifest = LrcChunkedManifest::build(LrcManifestInputs {
        object_format: format,
        native_oid,
        object_kind,
        total_payload_bytes: payload.len() as u64,
        payload_commitment,
        chunk_size_bytes: CHUNK_BLOCK_BYTES as u32,
        geometry,
        key_metadata,
        chunks: descriptors,
    })?;
    Ok((manifest, all_shards))
}

/// Outcome of 50%-bandwidth local XOR single-shard reconstruction in quarantine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LrcLocalShardRepairOutcome {
    /// Reconstructed and commitment-verified shard bundle.
    pub repaired_shard: LrcShardBundle,
    /// Verified wire bytes of `repaired_shard`.
    pub repaired_wire_bytes: Vec<u8>,
    /// Exact count of surviving local-group peer shards read (`== geometry.group_size()`).
    pub peer_shards_read: u16,
    /// Exact sum of wire bytes read from those `k / l` peer shards.
    pub peer_bytes_read: u64,
}

/// Reconstructs ONE erased/corrupt systematic or local-parity shard strictly
/// from its `k / l` local-group peer shards (`50%` fewer shards and bytes than
/// reading all `k` global shards!), verifying BOTH the manifest's `shard_digest`
/// and `shard_por_root` in quarantine before returning (`AGENTS.md §5.5`).
pub fn reconstruct_single_shard_local(
    manifest: &LrcChunkedManifest,
    chunk_index: u32,
    missing_shard: u16,
    peer_wire_shards: &[(u16, &[u8])],
    live: &mut dyn FnMut() -> bool,
) -> Result<LrcLocalShardRepairOutcome, RaptorRefusal> {
    if !live() {
        return Err(RaptorRefusal::DecodeFailed);
    }
    let chunk = manifest
        .chunks
        .get(chunk_index as usize)
        .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
    let expected_peers = manifest
        .geometry
        .local_group_peers(missing_shard)
        .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
    if peer_wire_shards.len() != expected_peers.len() {
        return Err(RaptorRefusal::DecodeFailed);
    }

    let expected_set: BTreeSet<u16> = expected_peers.iter().copied().collect();
    let mut seen = BTreeSet::new();
    let sys_len = chunk.systematic_shard_payload_bytes as usize;
    let mut recovered = vec![0_u8; sys_len];
    let mut peer_bytes_read = 0_u64;

    for &(domain_idx, wire) in peer_wire_shards {
        if !live() {
            return Err(RaptorRefusal::DecodeFailed);
        }
        if !expected_set.contains(&domain_idx) || !seen.insert(domain_idx) {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        if sha256_digest(wire) != chunk.shard_digests[usize::from(domain_idx)] {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        let bundle = LrcShardBundle::decode_verified(wire)?;
        if bundle.native_oid != manifest.native_oid
            || bundle.chunk_index != chunk_index
            || bundle.domain_index != domain_idx
            || bundle.key_metadata != manifest.key_metadata
        {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        let payload_slice = match &bundle.payload {
            LrcShardPayload::SystematicData(b) | LrcShardPayload::LocalXorParity(b) => b.as_slice(),
            LrcShardPayload::GlobalRaptorQParity(_) => {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
        };
        if payload_slice.len() != sys_len {
            return Err(RaptorRefusal::CandidateLengthMismatch);
        }
        xor_into(&mut recovered, payload_slice);
        peer_bytes_read = peer_bytes_read.saturating_add(wire.len() as u64);
    }

    let payload = match manifest.geometry.shard_role(missing_shard) {
        Some(LrcShardRole::SystematicData { .. }) => LrcShardPayload::SystematicData(recovered),
        Some(LrcShardRole::LocalXorParity { .. }) => LrcShardPayload::LocalXorParity(recovered),
        _ => return Err(RaptorRefusal::SourceSegmentInvalid),
    };
    let repaired_shard = LrcShardBundle {
        native_oid: manifest.native_oid,
        chunk_index,
        domain_index: missing_shard,
        chunk_byte_len: chunk.byte_len,
        symbol_bytes: chunk.symbol_bytes,
        source_symbol_count: chunk.source_symbol_count,
        key_metadata: manifest.key_metadata,
        payload,
    };
    let repaired_wire_bytes = repaired_shard.encode();
    let idx = usize::from(missing_shard);
    if sha256_digest(&repaired_wire_bytes) != chunk.shard_digests[idx]
        || compute_shard_por_merkle_root(&repaired_wire_bytes) != chunk.shard_por_roots[idx]
    {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }

    Ok(LrcLocalShardRepairOutcome {
        repaired_shard,
        repaired_wire_bytes,
        peer_shards_read: manifest.geometry.group_size(),
        peer_bytes_read,
    })
}

/// Telemetry emitted by [`reconstruct_chunk_lrc`] and [`reconstruct_object_lrc`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LrcReconstructionStats {
    /// Number of systematic shards repaired via O(k/l) local XOR without global decode.
    pub local_xor_repairs: usize,
    /// Number of chunks requiring global RFC 6330 `RaptorQ` quarantine decoding.
    pub global_raptorq_decodes: usize,
    /// Total surviving shards consumed during reconstruction.
    pub shards_read: usize,
    /// Total surviving shard wire bytes read during reconstruction.
    pub bytes_read: u64,
}

/// Reconstructs ONE `<= 4 MiB` chunk into quarantine from ANY surviving subset
/// of LRC shards:
/// 1. First heals any local group with 1 missing systematic shard via O(k/l)
///    local XOR (handling single failures and cross-group double failures with
///    zero RaptorQ decode);
/// 2. If `>= 2` systematic shards remain missing (e.g., 2 lost shards in the
///    SAME local group), falls back seamlessly to global RFC 6330 `RaptorQ`
///    quarantine decoding under `MAX_DECODE_SCRATCH_BYTES`;
/// 3. Verifies exact `chunk_sha256` before returning bytes.
pub fn reconstruct_chunk_lrc(
    manifest: &LrcChunkedManifest,
    chunk_index: u32,
    surviving_wire_shards: &[(u16, &[u8])],
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, LrcReconstructionStats), RaptorRefusal> {
    if !live() {
        return Err(RaptorRefusal::DecodeFailed);
    }
    let chunk = manifest
        .chunks
        .get(chunk_index as usize)
        .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
    if chunk.byte_len == 0 {
        if sha256_digest(&[]) != chunk.chunk_sha256 {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        return Ok((Vec::new(), LrcReconstructionStats::default()));
    }

    let geom = manifest.geometry;
    let k_domains = usize::from(geom.k);
    let l_groups = usize::from(geom.l);
    let g_global = usize::from(geom.g);
    let total_shards = usize::from(geom.total_shards());
    let sys_len = chunk.systematic_shard_payload_bytes as usize;

    let mut sys_shards: Vec<Option<Vec<u8>>> = vec![None; k_domains];
    let mut local_parities: Vec<Option<Vec<u8>>> = vec![None; l_groups];
    let mut global_shards: Vec<Option<Vec<LrcGlobalRepairSymbol>>> = vec![None; g_global];
    let mut stats = LrcReconstructionStats::default();

    for &(domain_idx, wire) in surviving_wire_shards {
        if !live() {
            return Err(RaptorRefusal::DecodeFailed);
        }
        let d_usize = usize::from(domain_idx);
        if d_usize >= total_shards {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        // Ignore corrupt/tampered shards only if caller wants fail-closed? No:
        // verify digest & decode; corrupt shard is rejected fail-closed!
        if sha256_digest(wire) != chunk.shard_digests[d_usize] {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        let bundle = LrcShardBundle::decode_verified(wire)?;
        if bundle.native_oid != manifest.native_oid
            || bundle.chunk_index != chunk_index
            || bundle.domain_index != domain_idx
            || bundle.key_metadata != manifest.key_metadata
        {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        stats.shards_read += 1;
        stats.bytes_read = stats.bytes_read.saturating_add(wire.len() as u64);
        match (geom.shard_role(domain_idx), bundle.payload) {
            (Some(LrcShardRole::SystematicData { .. }), LrcShardPayload::SystematicData(b)) => {
                if b.len() != sys_len {
                    return Err(RaptorRefusal::CandidateLengthMismatch);
                }
                sys_shards[d_usize] = Some(b);
            }
            (
                Some(LrcShardRole::LocalXorParity { group_index }),
                LrcShardPayload::LocalXorParity(b),
            ) => {
                if b.len() != sys_len {
                    return Err(RaptorRefusal::CandidateLengthMismatch);
                }
                local_parities[usize::from(group_index)] = Some(b);
            }
            (
                Some(LrcShardRole::GlobalRaptorQParity { global_slot }),
                LrcShardPayload::GlobalRaptorQParity(syms),
            ) => {
                global_shards[usize::from(global_slot)] = Some(syms);
            }
            _ => return Err(RaptorRefusal::SourceSegmentInvalid),
        }
    }

    // Step 1: Heal every local group with exactly 1 missing systematic shard via O(k/l) XOR.
    let group_size = usize::from(geom.group_size());
    for grp in 0..l_groups {
        let start = grp * group_size;
        let missing: Vec<usize> = (start..(start + group_size))
            .filter(|&d| sys_shards[d].is_none())
            .collect();
        if missing.len() == 1
            && let Some(ref parity) = local_parities[grp]
        {
            let target = missing[0];
            let mut recovered = parity.clone();
            for d in start..(start + group_size) {
                if d != target
                    && let Some(ref peer) = sys_shards[d]
                {
                    xor_into(&mut recovered, peer);
                }
            }
            sys_shards[target] = Some(recovered);
            stats.local_xor_repairs += 1;
        }
    }

    let sym_w = usize::from(chunk.symbol_bytes);
    let k_sym = usize::from(chunk.source_symbol_count);

    // Step 2: Fast path if all `k` systematic shards are intact or locally repaired.
    if sys_shards.iter().all(Option::is_some) {
        let mut out = Vec::with_capacity(chunk.byte_len as usize);
        for esi in 0..k_sym {
            let d = esi % k_domains;
            let slot = esi / k_domains;
            let shard = sys_shards[d].as_ref().ok_or(RaptorRefusal::DecodeFailed)?;
            let start = slot * sym_w;
            let take = sym_w.min((chunk.byte_len as usize).saturating_sub(out.len()));
            out.extend_from_slice(&shard[start..(start + take)]);
        }
        if out.len() != chunk.byte_len as usize || sha256_digest(&out) != chunk.chunk_sha256 {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        return Ok((out, stats));
    }

    // Step 3: Global RFC 6330 RaptorQ quarantine fallback for >= 2 same-group failures.
    let engine_oid = lrc_chunk_engine_object_id(manifest.native_oid, chunk_index);
    let params = ObjectParams::new(
        engine_oid,
        u64::from(chunk.byte_len),
        chunk.symbol_bytes,
        1,
        k_sym as u16,
    );
    let max_symbols = k_sym
        .saturating_add(
            usize::from(geom.repair_symbols_per_global_shard(chunk.source_symbol_count))
                .saturating_mul(g_global),
        )
        .max(4);
    let scratch = max_symbols.saturating_mul(sym_w);
    if scratch > MAX_DECODE_SCRATCH_BYTES {
        return Err(RaptorRefusal::DecodeBudgetExceeded {
            offered: scratch,
            maximum: MAX_DECODE_SCRATCH_BYTES,
        });
    }

    let dec_cfg = DecodingConfig {
        symbol_size: chunk.symbol_bytes,
        max_block_size: CHUNK_BLOCK_BYTES,
        repair_overhead: 1.0,
        min_overhead: 0,
        max_buffered_symbols: max_symbols,
        block_timeout: Duration::from_secs(30),
        verify_auth: true,
    };
    let mut decoder = DecodingPipeline::with_auth(dec_cfg, security.clone());
    decoder
        .set_object_params(params)
        .map_err(|_| RaptorRefusal::DecodeFailed)?;

    // Feed surviving / locally-repaired systematic source symbols (authenticated with our key).
    for esi in 0..k_sym {
        let d = esi % k_domains;
        let Some(ref shard) = sys_shards[d] else {
            continue;
        };
        if !live() {
            return Err(RaptorRefusal::DecodeFailed);
        }
        let slot = esi / k_domains;
        let start = slot * sym_w;
        let sym_data = shard[start..(start + sym_w)].to_vec();
        let sym = Symbol::new(
            SymbolId::new(engine_oid, 0, esi as u32),
            sym_data,
            SymbolKind::Source,
        );
        let tag = security.sign_symbol_tag(&sym);
        let auth = AuthenticatedSymbol::from_parts(sym, tag);
        match decoder.feed(auth) {
            Ok(SymbolAcceptResult::BlockComplete { .. }) => {
                break;
            }
            Ok(
                SymbolAcceptResult::Accepted { .. }
                | SymbolAcceptResult::DecodingStarted { .. }
                | SymbolAcceptResult::Duplicate,
            ) => {}
            Ok(SymbolAcceptResult::Rejected(RejectReason::AuthenticationFailed)) => {
                return Err(RaptorRefusal::AuthenticationRejected);
            }
            _ => return Err(RaptorRefusal::DecodeFailed),
        }
    }

    // Feed authenticated global RFC 6330 repair symbols.
    'outer: for g_opt in &global_shards {
        let Some(syms) = g_opt else {
            continue;
        };
        for rec in syms {
            if !live() {
                return Err(RaptorRefusal::DecodeFailed);
            }
            if rec.data.len() != sym_w {
                return Err(RaptorRefusal::SymbolSizeMismatch {
                    offered: rec.data.len(),
                    expected: sym_w,
                });
            }
            let sym = Symbol::new(
                SymbolId::new(engine_oid, 0, rec.esi),
                rec.data.clone(),
                SymbolKind::Repair,
            );
            let tag = AuthenticationTag::from_bytes(rec.tag);
            let expected_tag = security.sign_symbol_tag(&sym);
            let diff = expected_tag
                .as_bytes()
                .iter()
                .zip(tag.as_bytes())
                .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
            if diff != 0 {
                return Err(RaptorRefusal::AuthenticationRejected);
            }
            let auth = AuthenticatedSymbol::from_parts(sym, tag);
            match decoder.feed(auth) {
                Ok(SymbolAcceptResult::BlockComplete { .. }) => {
                    break 'outer;
                }
                Ok(
                    SymbolAcceptResult::Accepted { .. }
                    | SymbolAcceptResult::DecodingStarted { .. }
                    | SymbolAcceptResult::Duplicate,
                ) => {}
                Ok(SymbolAcceptResult::Rejected(RejectReason::AuthenticationFailed)) => {
                    return Err(RaptorRefusal::AuthenticationRejected);
                }
                _ => return Err(RaptorRefusal::DecodeFailed),
            }
        }
    }

    if !decoder.is_complete() {
        return Err(RaptorRefusal::DecodeFailed);
    }
    let mut recovered = decoder
        .into_data()
        .map_err(|_| RaptorRefusal::DecodeFailed)?;
    recovered.truncate(chunk.byte_len as usize);
    if recovered.len() != chunk.byte_len as usize || sha256_digest(&recovered) != chunk.chunk_sha256
    {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }
    stats.global_raptorq_decodes += 1;
    Ok((recovered, stats))
}

/// Reconstructs an entire multi-chunk Git object from surviving per-chunk wire
/// shards, verifying every chunk digest, the canonical Merkle root, full native
/// Git OID (SHA-1 or SHA-256), and domain-separated SHA-256 payload commitment.
pub fn reconstruct_object_lrc(
    manifest: &LrcChunkedManifest,
    per_chunk_surviving_wire: &[Vec<(u16, Vec<u8>)>],
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<(Vec<u8>, LrcReconstructionStats), RaptorRefusal> {
    if per_chunk_surviving_wire.len() != manifest.chunks.len() {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    let mut out = Vec::with_capacity(
        usize::try_from(manifest.total_payload_bytes)
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?,
    );
    let mut verifier = StreamingObjectVerifier::new(
        manifest.object_format,
        manifest.object_kind,
        manifest.total_payload_bytes,
    );
    let mut chunk_digests = Vec::with_capacity(manifest.chunks.len());
    let mut total_stats = LrcReconstructionStats::default();

    for (idx, surviving) in per_chunk_surviving_wire.iter().enumerate() {
        let refs: Vec<(u16, &[u8])> = surviving.iter().map(|(d, b)| (*d, b.as_slice())).collect();
        let (chunk_bytes, stats) =
            reconstruct_chunk_lrc(manifest, idx as u32, &refs, security, live)?;
        verifier.update(&chunk_bytes);
        chunk_digests.push(sha256_digest(&chunk_bytes));
        out.extend_from_slice(&chunk_bytes);
        total_stats.local_xor_repairs += stats.local_xor_repairs;
        total_stats.global_raptorq_decodes += stats.global_raptorq_decodes;
        total_stats.shards_read += stats.shards_read;
        total_stats.bytes_read = total_stats.bytes_read.saturating_add(stats.bytes_read);
    }

    if compute_chunks_merkle_root(&chunk_digests) != manifest.merkle_root {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }
    let (rebuilt_oid, rebuilt_commitment) = verifier.finish()?;
    if rebuilt_oid != manifest.native_oid || rebuilt_commitment != manifest.payload_commitment {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }
    Ok((out, total_stats))
}

fn xor_into(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src.iter()) {
        *d ^= *s;
    }
}

fn compute_lrc_manifest_digest(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(LRC_MANIFEST_DIGEST_DOMAIN);
    h.update(body);
    h.finish()
}

fn compute_lrc_shard_checksum(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(LRC_SHARD_CHECKSUM_DOMAIN);
    h.update(body);
    h.finish()
}

fn lrc_chunk_engine_object_id(native_oid: GitOid, chunk_index: u32) -> ObjectId {
    let mut h = Sha256Hasher::new();
    h.update(LRC_ENGINE_OID_DOMAIN);
    h.update(native_oid.as_bytes());
    h.update(&chunk_index.to_be_bytes());
    let digest = h.finish();
    let high = u64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let low = u64::from_be_bytes([
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ]);
    ObjectId::new(high, low)
}

const fn format_wire_code(format: GitHashAlgorithm) -> u8 {
    match format {
        GitHashAlgorithm::Sha1 => 1,
        GitHashAlgorithm::Sha256 => 2,
    }
}

const fn format_from_wire_code(code: u8) -> Result<GitHashAlgorithm, RaptorRefusal> {
    match code {
        1 => Ok(GitHashAlgorithm::Sha1),
        2 => Ok(GitHashAlgorithm::Sha256),
        _ => Err(RaptorRefusal::SourceSegmentInvalid),
    }
}

const fn object_kind_wire_code(kind: ObjectKind) -> u8 {
    match kind {
        ObjectKind::Commit => 1,
        ObjectKind::Tree => 2,
        ObjectKind::Blob => 3,
        ObjectKind::Tag => 4,
        ObjectKind::Internal => 5,
    }
}

const fn object_kind_from_wire_code(code: u8) -> Result<ObjectKind, RaptorRefusal> {
    match code {
        1 => Ok(ObjectKind::Commit),
        2 => Ok(ObjectKind::Tree),
        3 => Ok(ObjectKind::Blob),
        4 => Ok(ObjectKind::Tag),
        5 => Ok(ObjectKind::Internal),
        _ => Err(RaptorRefusal::SourceSegmentInvalid),
    }
}

fn oid_from_bytes(format: GitHashAlgorithm, bytes: &[u8]) -> Result<GitOid, RaptorRefusal> {
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = bytes
                .try_into()
                .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

struct Cursor<'a> {
    slice: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(slice: &'a [u8]) -> Self {
        Self { slice }
    }

    const fn is_empty(&self) -> bool {
        self.slice.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RaptorRefusal> {
        if self.slice.len() < n {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let (head, tail) = self.slice.split_at(n);
        self.slice = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, RaptorRefusal> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, RaptorRefusal> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, RaptorRefusal> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, RaptorRefusal> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn array32(&mut self) -> Result<[u8; 32], RaptorRefusal> {
        let b = self.take(32)?;
        let mut out = [0_u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }
}
