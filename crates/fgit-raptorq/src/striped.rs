//! Systematic `(k, m)` multi-domain `RaptorQ` striping (`DUR-002-STRIPED-V2`)
//! and Merkle-bound 4 MiB chunked source-block manifests for objects exceeding
//! the single-segment 4.125 MiB ceiling (`frankengit-738g`, resolving `NEG-049`).
//!
//! # Storage Math & Durability Guarantees
//!
//! Instead of keeping a full unstriped primary copy (`1.0x`) alongside a full
//! external recovery copy (`> 1.0x`, yielding `>= 2.18x` total storage as
//! recorded in `NEG-049`), [`STRIPED_DURABLE_CLASS`] (`DUR-002-STRIPED-V2`)
//! stripes each `<= 4 MiB` chunk across `D = k + m` strictly distinct failure
//! domains:
//! - Domains `0..k` store the `k` systematic source shards (`1.00x` combined).
//! - Domains `k..k+m` store `m` RFC 6330 `RaptorQ` repair shards.
//!
//! With `(k = 6, m = 2)` across 8 distinct domains (`1 MiB` sub-blocks,
//! `16 KiB` symbols, `K = 64`, `13` repair symbols per repair shard), total
//! persisted storage across ALL 8 domains including headers, keyed MACs, and
//! [`ChunkedRaptorQManifest`] metadata is **`~1.41x`** (`< 1.45x` and
//! `< 1.50x`), while surviving ANY 2 simultaneous domain losses (including
//! primary/systematic domains) with deterministic byte-identical recovery.
//!
//! # Bounded Quarantine Decode
//!
//! Every `4 MiB` chunk is encoded as `<= 4` `1 MiB` sub-blocks and decoded one
//! sub-block and one chunk at a time under an explicit `<= 16 MiB` decoder
//! scratch budget (`MAX_DECODE_SCRATCH_BYTES`), verifying every symbol's keyed
//! MAC tag, every chunk SHA-256 digest, the canonical SHA-256 Merkle root, the
//! full native Git OID (SHA-1 or SHA-256), and the strong domain-separated
//! SHA-256 payload commitment before any repaired placement may be published.

use std::time::Duration;

use asupersync::EncodingPipeline;
use asupersync::config::EncodingConfig;
use asupersync::decoding::{DecodingConfig, DecodingPipeline, RejectReason, SymbolAcceptResult};
use asupersync::security::{AuthenticatedSymbol, AuthenticationTag, SecurityContext};
use asupersync::types::resource::{PoolConfig, SymbolPool};
use asupersync::types::{ObjectId, ObjectParams, Symbol, SymbolId, SymbolKind};
use fgit_crypto::{DigestHasher, GitObjectKind, Sha1Hasher, Sha256Hasher, sha256_digest};
use fgit_object_fabric::ObjectKind;
use fgit_types::{GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256};

use crate::{ProtectedKeyMetadata, RaptorRefusal};

/// Registry durable-class identifier for systematic `(k, m)` striped + chunked custody.
pub const STRIPED_DURABLE_CLASS: &str = "DUR-002-STRIPED-V2";
/// Stable coding-profile identifier for systematic `(k, m)` striped + chunked custody.
pub const STRIPED_PROFILE_ID: &str = "striped_km_v2";

/// Deterministic chunk size (`4 MiB`) for Merkle-bound chunked source-block manifests.
pub const CHUNK_BLOCK_BYTES: usize = 4 * 1024 * 1024;
/// Sub-block ceiling (`1 MiB`) inside each 4 MiB chunk, keeping RFC 6330 `K <= 64`
/// (`16 KiB` symbols) and peak decoder scratch memory strictly bounded.
pub const SUB_BLOCK_BYTES: usize = 1024 * 1024;
/// Explicit decoder scratch memory ceiling (`16 MiB`) enforced before allocation.
pub const MAX_DECODE_SCRATCH_BYTES: usize = 16 * 1024 * 1024;
/// Maximum chunks permitted in one [`ChunkedRaptorQManifest`] (16 GiB at 4 MiB/chunk).
pub const MAX_CHUNK_COUNT: usize = 4_096;
/// Maximum serialized [`ChunkedRaptorQManifest`] length (`4 MiB`).
pub const MAX_CHUNKED_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Maximum serialized [`DomainShardBundle`] length (`8 MiB`).
pub const MAX_DOMAIN_SHARD_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

const MANIFEST_MAGIC: &[u8; 8] = b"FGCM0001";
const SHARD_MAGIC: &[u8; 8] = b"FGRS0001";
const PAYLOAD_COMMITMENT_DOMAIN: &[u8] = b"frankengit/chunked-raptorq-payload/v1\0";
const MERKLE_LEAF_DOMAIN: &[u8] = b"frankengit/chunked-raptorq-leaf/v1\0";
const MERKLE_NODE_DOMAIN: &[u8] = b"frankengit/chunked-raptorq-node/v1\0";
const MANIFEST_DIGEST_DOMAIN: &[u8] = b"frankengit/chunked-raptorq-manifest/v1\0";
const ENGINE_OID_DOMAIN: &[u8] = b"frankengit/chunked-raptorq-subblock/v1\0";
const SHARD_CHECKSUM_DOMAIN: &[u8] = b"frankengit/chunked-raptorq-shard/v1\0";

/// Systematic `(k, m)` failure-domain stripe geometry.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StripeGeometry {
    /// Number of systematic data shards (`2..=16`).
    pub k: u16,
    /// Number of RFC 6330 repair shards (`1..=8`), tolerating ANY `m` lost domains.
    pub m: u16,
}

impl StripeGeometry {
    /// Validates `(k, m)` bounds before any allocation or encoding.
    pub const fn new(k: u16, m: u16) -> Result<Self, RaptorRefusal> {
        if k < 2 || k > 16 || m < 1 || m > 8 {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        Ok(Self { k, m })
    }

    /// Default `< 1.45x` total-overhead profile: 6 systematic + 2 repair across 8 domains.
    #[must_use]
    pub const fn preset_6_2() -> Self {
        Self { k: 6, m: 2 }
    }

    /// Compact 6-domain profile: 4 systematic + 2 repair across 6 domains.
    #[must_use]
    pub const fn preset_4_2() -> Self {
        Self { k: 4, m: 2 }
    }

    /// Total failure domains required for one stripe (`k + m`).
    #[must_use]
    pub const fn total_shards(self) -> u16 {
        self.k + self.m
    }

    /// Theoretical systematic+repair ratio in per-mille (`(k + m) * 1000 / k`).
    #[must_use]
    pub const fn theoretical_ratio_per_mille(self) -> u64 {
        ((self.k as u64 + self.m as u64) * 1000) / (self.k as u64)
    }

    /// Exact number of repair symbols placed on each of the `m` repair shards
    /// for a sub-block with `k_symbols` source symbols.
    ///
    /// Placing `ceil(k_symbols / k) + 2` repair symbols on each repair shard
    /// guarantees that losing ANY `m` shards (all systematic, all repair, or
    /// mixed) leaves either all `k_symbols` systematic symbols intact (zero
    /// decode required) or at least `k_symbols + 2` symbols for deterministic
    /// RFC 6330 reconstruction, while keeping `(k = 6, m = 2)` at `~1.41x`.
    #[must_use]
    pub const fn repair_symbols_per_repair_shard(self, k_symbols: u16) -> u16 {
        let max_sys_per_shard = k_symbols.div_ceil(self.k);
        let extra = if self.m == 1 { 2 } else { 2 };
        max_sys_per_shard.saturating_add(extra)
    }
}

/// Canonical metadata for one `<= 4 MiB` source chunk inside a [`ChunkedRaptorQManifest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkBlockDescriptor {
    /// Zero-based chunk ordinal (`0..chunks.len()`).
    pub chunk_index: u32,
    /// Exact byte offset inside the canonical Git object payload.
    pub byte_offset: u64,
    /// Exact byte length of this chunk (`1..=CHUNK_BLOCK_BYTES`, or `0` only for a single empty object).
    pub byte_len: u32,
    /// SHA-256 digest of the exact plaintext chunk bytes.
    pub chunk_sha256: [u8; 32],
    /// Number of `<= 1 MiB` RFC 6330 sub-blocks inside this chunk (`1..=4`).
    pub sub_block_count: u16,
    /// Symbol payload byte width used across all sub-blocks of this chunk.
    pub symbol_bytes: u16,
    /// Per-domain SHA-256 digests of the serialized [`DomainShardBundle`]s
    /// (`len == geometry.total_shards()`).
    pub shard_digests: Vec<[u8; 32]>,
}

/// Canonical, Merkle-bound manifest for a systematically striped `(k, m)` object
/// of arbitrary size (including `> 4.125 MiB` large blobs chunked at `4 MiB`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChunkedRaptorQManifest {
    pub object_format: GitHashAlgorithm,
    pub native_oid: GitOid,
    pub object_kind: ObjectKind,
    pub total_payload_bytes: u64,
    pub payload_commitment: [u8; 32],
    pub chunk_size_bytes: u32,
    pub geometry: StripeGeometry,
    pub key_metadata: ProtectedKeyMetadata,
    pub chunks: Vec<ChunkBlockDescriptor>,
    pub merkle_root: [u8; 32],
    pub manifest_digest: [u8; 32],
}

impl ChunkedRaptorQManifest {
    /// Builds and self-verifies a canonical [`ChunkedRaptorQManifest`].
    pub fn build(
        object_format: GitHashAlgorithm,
        native_oid: GitOid,
        object_kind: ObjectKind,
        total_payload_bytes: u64,
        payload_commitment: [u8; 32],
        chunk_size_bytes: u32,
        geometry: StripeGeometry,
        key_metadata: ProtectedKeyMetadata,
        chunks: Vec<ChunkBlockDescriptor>,
    ) -> Result<Self, RaptorRefusal> {
        if native_oid.algorithm() != object_format
            || key_metadata.key_epoch == 0
            || chunk_size_bytes == 0
            || chunk_size_bytes as usize > CHUNK_BLOCK_BYTES
            || chunks.is_empty()
            || chunks.len() > MAX_CHUNK_COUNT
        {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let expected_shards = usize::from(geometry.total_shards());
        let mut cursor = 0_u64;
        let mut leaf_digests = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.iter().enumerate() {
            if chunk.chunk_index as usize != idx
                || chunk.byte_offset != cursor
                || chunk.byte_len > chunk_size_bytes
                || chunk.sub_block_count == 0
                || chunk.sub_block_count > 4
                || chunk.symbol_bytes == 0
                || chunk.shard_digests.len() != expected_shards
            {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
            if total_payload_bytes > 0 && chunk.byte_len == 0 {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
            cursor = cursor
                .checked_add(u64::from(chunk.byte_len))
                .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
            leaf_digests.push(chunk.chunk_sha256);
        }
        if cursor != total_payload_bytes {
            return Err(RaptorRefusal::CandidateLengthMismatch);
        }
        let merkle_root = compute_chunks_merkle_root(&leaf_digests);
        let mut manifest = Self {
            object_format,
            native_oid,
            object_kind,
            total_payload_bytes,
            payload_commitment,
            chunk_size_bytes,
            geometry,
            key_metadata,
            chunks,
            merkle_root,
            manifest_digest: [0; 32],
        };
        let body = manifest.encode_body();
        manifest.manifest_digest = compute_manifest_digest(&body);
        Ok(manifest)
    }

    /// Serializes this manifest into canonical `FGCM0001` wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_body();
        out.extend_from_slice(&self.manifest_digest);
        out
    }

    fn encode_body(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.chunks.len() * 320);
        out.extend_from_slice(MANIFEST_MAGIC);
        out.push(1); // profile version 1 = DUR-002-STRIPED-V2
        out.push(format_wire_code(self.object_format));
        out.push(object_kind_wire_code(self.object_kind));
        let oid_bytes = self.native_oid.as_bytes();
        out.push(oid_bytes.len() as u8);
        out.extend_from_slice(oid_bytes);
        out.extend_from_slice(&self.total_payload_bytes.to_be_bytes());
        out.extend_from_slice(&self.payload_commitment);
        out.extend_from_slice(&self.chunk_size_bytes.to_be_bytes());
        out.extend_from_slice(&self.geometry.k.to_be_bytes());
        out.extend_from_slice(&self.geometry.m.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_commitment);
        out.extend_from_slice(&(self.chunks.len() as u32).to_be_bytes());
        for chunk in &self.chunks {
            out.extend_from_slice(&chunk.chunk_index.to_be_bytes());
            out.extend_from_slice(&chunk.byte_offset.to_be_bytes());
            out.extend_from_slice(&chunk.byte_len.to_be_bytes());
            out.extend_from_slice(&chunk.chunk_sha256);
            out.extend_from_slice(&chunk.sub_block_count.to_be_bytes());
            out.extend_from_slice(&chunk.symbol_bytes.to_be_bytes());
            out.extend_from_slice(&(chunk.shard_digests.len() as u16).to_be_bytes());
            for sd in &chunk.shard_digests {
                out.extend_from_slice(sd);
            }
        }
        out.extend_from_slice(&self.merkle_root);
        out
    }

    /// Parses and cryptographically verifies canonical `FGCM0001` manifest bytes.
    pub fn decode_verified(bytes: &[u8]) -> Result<Self, RaptorRefusal> {
        if bytes.len() < 64 || bytes.len() > MAX_CHUNKED_MANIFEST_BYTES {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let body_len = bytes.len() - 32;
        let body = &bytes[..body_len];
        let mut stored_digest = [0_u8; 32];
        stored_digest.copy_from_slice(&bytes[body_len..]);
        if compute_manifest_digest(body) != stored_digest {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }

        let mut cur = Cursor::new(body);
        if cur.take(8)? != MANIFEST_MAGIC {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        if cur.u8()? != 1 {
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
        let m = cur.u16()?;
        let geometry = StripeGeometry::new(k, m)?;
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
            let sub_block_count = cur.u16()?;
            let symbol_bytes = cur.u16()?;
            let shard_count = usize::from(cur.u16()?);
            if shard_count != expected_shards {
                return Err(RaptorRefusal::SourceSegmentInvalid);
            }
            let mut shard_digests = Vec::with_capacity(shard_count);
            for _ in 0..shard_count {
                shard_digests.push(cur.array32()?);
            }
            chunks.push(ChunkBlockDescriptor {
                chunk_index,
                byte_offset,
                byte_len,
                chunk_sha256,
                sub_block_count,
                symbol_bytes,
                shard_digests,
            });
        }
        let stored_merkle_root = cur.array32()?;
        if !cur.is_empty() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let rebuilt = Self::build(
            object_format,
            native_oid,
            object_kind,
            total_payload_bytes,
            payload_commitment,
            chunk_size_bytes,
            geometry,
            key_metadata,
            chunks,
        )?;
        if rebuilt.merkle_root != stored_merkle_root || rebuilt.manifest_digest != stored_digest {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        Ok(rebuilt)
    }
}

/// One authenticated RFC 6330 symbol inside a [`DomainShardBundle`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShardSymbolRecord {
    /// Sub-block ordinal within the 4 MiB chunk (`0..sub_block_count`).
    pub sub_block_index: u8,
    /// RFC 6330 Encoding Symbol Identifier (`0..K` systematic, `>= K` repair).
    pub esi: u32,
    /// `true` for systematic source symbol, `false` for repair symbol.
    pub is_source: bool,
    /// Keyed `asupersync` authentication tag bound to `(ObjectId, sbn, esi, data)`.
    pub tag: [u8; 32],
    /// Exact symbol bytes (`len == chunk.symbol_bytes`).
    pub data: Vec<u8>,
}

/// All authenticated symbols belonging to one failure domain (`domain_index`)
/// for one `<= 4 MiB` chunk of one striped object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainShardBundle {
    pub native_oid: GitOid,
    pub chunk_index: u32,
    pub domain_index: u16,
    pub chunk_byte_len: u32,
    pub symbol_bytes: u16,
    pub key_metadata: ProtectedKeyMetadata,
    pub symbols: Vec<ShardSymbolRecord>,
}

impl DomainShardBundle {
    /// Serializes this domain shard into canonical `FGRS0001` wire bytes with a
    /// trailing domain-separated SHA-256 checksum.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let sym_payload: usize = self.symbols.iter().map(|s| 42 + s.data.len()).sum();
        let mut out = Vec::with_capacity(128 + sym_payload);
        out.extend_from_slice(SHARD_MAGIC);
        out.push(1);
        out.push(format_wire_code(self.native_oid.algorithm()));
        let oid_bytes = self.native_oid.as_bytes();
        out.push(oid_bytes.len() as u8);
        out.extend_from_slice(oid_bytes);
        out.extend_from_slice(&self.chunk_index.to_be_bytes());
        out.extend_from_slice(&self.domain_index.to_be_bytes());
        out.extend_from_slice(&self.chunk_byte_len.to_be_bytes());
        out.extend_from_slice(&self.symbol_bytes.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.key_metadata.key_commitment);
        out.extend_from_slice(&(self.symbols.len() as u32).to_be_bytes());
        for sym in &self.symbols {
            out.push(sym.sub_block_index);
            out.extend_from_slice(&sym.esi.to_be_bytes());
            out.push(u8::from(sym.is_source));
            out.extend_from_slice(&sym.tag);
            out.extend_from_slice(&(sym.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&sym.data);
        }
        let checksum = compute_shard_checksum(&out);
        out.extend_from_slice(&checksum);
        out
    }

    /// Parses and checksum-verifies canonical `FGRS0001` domain-shard bytes,
    /// binding them strictly to `(expected_oid, expected_chunk, expected_domain)`.
    pub fn decode_verified(
        bytes: &[u8],
        expected_oid: GitOid,
        expected_chunk: u32,
        expected_domain: u16,
    ) -> Result<Self, RaptorRefusal> {
        if bytes.len() < 96 || bytes.len() > MAX_DOMAIN_SHARD_BUNDLE_BYTES {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let body_len = bytes.len() - 32;
        let body = &bytes[..body_len];
        let mut stored_checksum = [0_u8; 32];
        stored_checksum.copy_from_slice(&bytes[body_len..]);
        if compute_shard_checksum(body) != stored_checksum {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        let mut cur = Cursor::new(body);
        if cur.take(8)? != SHARD_MAGIC || cur.u8()? != 1 {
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
        let key_epoch = cur.u32()?;
        let key_commitment = cur.array32()?;
        if native_oid != expected_oid
            || chunk_index != expected_chunk
            || domain_index != expected_domain
            || key_epoch == 0
            || symbol_bytes == 0
        {
            return Err(RaptorRefusal::ManifestScopeMismatch);
        }
        let sym_count = cur.u32()? as usize;
        if sym_count > 4_096 {
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: sym_count,
                maximum: 4_096,
            });
        }
        let mut symbols = Vec::with_capacity(sym_count);
        for _ in 0..sym_count {
            let sub_block_index = cur.u8()?;
            let esi = cur.u32()?;
            let is_source = match cur.u8()? {
                0 => false,
                1 => true,
                _ => return Err(RaptorRefusal::SourceSegmentInvalid),
            };
            let tag = cur.array32()?;
            let len = usize::from(cur.u16()?);
            if len != usize::from(symbol_bytes) {
                return Err(RaptorRefusal::SymbolSizeMismatch {
                    offered: len,
                    expected: usize::from(symbol_bytes),
                });
            }
            let data = cur.take(len)?.to_vec();
            symbols.push(ShardSymbolRecord {
                sub_block_index,
                esi,
                is_source,
                tag,
                data,
            });
        }
        if !cur.is_empty() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        Ok(Self {
            native_oid,
            chunk_index,
            domain_index,
            chunk_byte_len,
            symbol_bytes,
            key_metadata: ProtectedKeyMetadata {
                key_epoch,
                key_commitment,
            },
            symbols,
        })
    }
}

/// Incremental strong SHA-256 payload commitment + native Git OID hasher so
/// multi-megabyte chunked objects verify without doubling peak RAM.
pub struct StreamingObjectVerifier {
    format: GitHashAlgorithm,
    payload_hasher: Sha256Hasher,
    git_sha1: Option<Sha1Hasher>,
    git_sha256: Option<Sha256Hasher>,
    bytes_hashed: u64,
    expected_total_bytes: u64,
}

impl StreamingObjectVerifier {
    /// Initializes streaming verification for one Git object header + payload.
    #[must_use]
    pub fn new(format: GitHashAlgorithm, kind: ObjectKind, expected_total_bytes: u64) -> Self {
        let mut payload_hasher = Sha256Hasher::new();
        payload_hasher.update(PAYLOAD_COMMITMENT_DOMAIN);
        payload_hasher.update(&[object_kind_wire_code(kind)]);
        payload_hasher.update(&expected_total_bytes.to_be_bytes());

        let header = format!("{} {expected_total_bytes}\0", git_kind_label(kind));
        let (git_sha1, git_sha256) = match format {
            GitHashAlgorithm::Sha1 => {
                let mut h = Sha1Hasher::new();
                h.update(header.as_bytes());
                (Some(h), None)
            }
            GitHashAlgorithm::Sha256 => {
                let mut h = Sha256Hasher::new();
                h.update(header.as_bytes());
                (None, Some(h))
            }
        };
        Self {
            format,
            payload_hasher,
            git_sha1,
            git_sha256,
            bytes_hashed: 0,
            expected_total_bytes,
        }
    }

    /// Feeds one verified chunk into both the native Git OID and strong SHA-256 hashers.
    pub fn update(&mut self, chunk: &[u8]) {
        self.payload_hasher.update(chunk);
        if let Some(h) = &mut self.git_sha1 {
            h.update(chunk);
        }
        if let Some(h) = &mut self.git_sha256 {
            h.update(chunk);
        }
        self.bytes_hashed = self.bytes_hashed.saturating_add(chunk.len() as u64);
    }

    /// Finalizes and returns `(native_oid, payload_commitment)` after checking exact length.
    pub fn finish(self) -> Result<(GitOid, [u8; 32]), RaptorRefusal> {
        if self.bytes_hashed != self.expected_total_bytes {
            return Err(RaptorRefusal::CandidateLengthMismatch);
        }
        let commitment = self.payload_hasher.finish();
        let oid = match self.format {
            GitHashAlgorithm::Sha1 => {
                let digest = self
                    .git_sha1
                    .ok_or(RaptorRefusal::SourceSegmentInvalid)?
                    .finish();
                GitOid::Sha1(GitOidSha1::from_bytes(digest))
            }
            GitHashAlgorithm::Sha256 => {
                let digest = self
                    .git_sha256
                    .ok_or(RaptorRefusal::SourceSegmentInvalid)?
                    .finish();
                GitOid::Sha256(GitOidSha256::from_bytes(digest))
            }
        };
        Ok((oid, commitment))
    }
}

/// Computes the deterministic domain-separated binary SHA-256 Merkle root over
/// chunk SHA-256 leaves (`fgit_crypto` only, zero external crates).
#[must_use]
pub fn compute_chunks_merkle_root(chunk_digests: &[[u8; 32]]) -> [u8; 32] {
    if chunk_digests.is_empty() {
        return sha256_digest(MERKLE_LEAF_DOMAIN);
    }
    let mut level: Vec<[u8; 32]> = chunk_digests
        .iter()
        .enumerate()
        .map(|(idx, leaf)| {
            let mut h = Sha256Hasher::new();
            h.update(MERKLE_LEAF_DOMAIN);
            h.update(&(idx as u32).to_be_bytes());
            h.update(leaf);
            h.finish()
        })
        .collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let mut h = Sha256Hasher::new();
            h.update(MERKLE_NODE_DOMAIN);
            h.update(&pair[0]);
            if pair.len() == 2 {
                h.update(&pair[1]);
            } else {
                h.update(&pair[0]);
            }
            next.push(h.finish());
        }
        level = next;
    }
    level[0]
}

/// Computes deterministic symbol byte size for one `<= 4 MiB` chunk given `k`
/// systematic domains, choosing clean widths that keep `(k=6, m=2)` under `1.45x`.
#[must_use]
pub const fn choose_chunk_symbol_bytes(chunk_len: usize, k: u16) -> u16 {
    if chunk_len >= 512 * 1024 {
        16_384
    } else if chunk_len >= 64 * 1024 {
        4_096
    } else if chunk_len >= 8 * 1024 {
        1_024
    } else if chunk_len >= (k as usize) * 128 {
        128
    } else {
        64
    }
}

/// Encodes ONE `<= 4 MiB` chunk systematically into `geometry.total_shards()`
/// authenticated [`DomainShardBundle`]s (domains `0..k` systematic, `k..k+m`
/// RFC 6330 repair) under bounded sub-block scratch memory.
pub fn encode_chunk_striped(
    native_oid: GitOid,
    chunk_index: u32,
    byte_offset: u64,
    chunk_bytes: &[u8],
    geometry: StripeGeometry,
    key_metadata: ProtectedKeyMetadata,
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<(ChunkBlockDescriptor, Vec<DomainShardBundle>), RaptorRefusal> {
    if chunk_bytes.len() > CHUNK_BLOCK_BYTES || key_metadata.key_epoch == 0 {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    if !live() {
        return Err(RaptorRefusal::DecodeFailed);
    }
    let chunk_sha256 = sha256_digest(chunk_bytes);
    let symbol_bytes = choose_chunk_symbol_bytes(chunk_bytes.len(), geometry.k);
    let total_shards = usize::from(geometry.total_shards());
    let mut bundles: Vec<DomainShardBundle> = (0..total_shards)
        .map(|d| DomainShardBundle {
            native_oid,
            chunk_index,
            domain_index: d as u16,
            chunk_byte_len: chunk_bytes.len() as u32,
            symbol_bytes,
            key_metadata,
            symbols: Vec::new(),
        })
        .collect();

    // Split the <= 4 MiB chunk into <= 4 sub-blocks of <= 1 MiB each.
    let sub_blocks: Vec<&[u8]> = if chunk_bytes.is_empty() {
        vec![&[][..]]
    } else {
        chunk_bytes.chunks(SUB_BLOCK_BYTES).collect()
    };
    let sub_block_count = sub_blocks.len() as u16;
    if sub_block_count == 0 || sub_block_count > 4 {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }

    for (sub_idx, sub_bytes) in sub_blocks.iter().enumerate() {
        if !live() {
            return Err(RaptorRefusal::DecodeFailed);
        }
        if sub_bytes.is_empty() {
            continue;
        }
        let k_sym = u16::try_from(sub_bytes.len().div_ceil(usize::from(symbol_bytes)))
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
        let repair_per_shard = geometry.repair_symbols_per_repair_shard(k_sym);
        let total_repair = usize::from(repair_per_shard).saturating_mul(usize::from(geometry.m));
        let max_symbols = usize::from(k_sym).saturating_add(total_repair).max(4);
        let scratch_estimate = max_symbols.saturating_mul(usize::from(symbol_bytes));
        if scratch_estimate > MAX_DECODE_SCRATCH_BYTES {
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: scratch_estimate,
                maximum: MAX_DECODE_SCRATCH_BYTES,
            });
        }

        let engine_oid = sub_block_engine_object_id(native_oid, chunk_index, sub_idx as u8);
        let enc_cfg = EncodingConfig {
            repair_overhead: 1.0,
            max_block_size: SUB_BLOCK_BYTES,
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
        for encoded in encoder.encode_with_repair(engine_oid, sub_bytes, total_repair) {
            if !live() {
                return Err(RaptorRefusal::DecodeFailed);
            }
            let symbol = encoded
                .map_err(|_| RaptorRefusal::DecodeFailed)?
                .into_symbol();
            let tag = security.sign_symbol_tag(&symbol);
            let esi = symbol.id().esi();
            let is_source = symbol.kind().is_source();
            let target_domain = if is_source {
                (esi as usize) % usize::from(geometry.k)
            } else {
                let d = usize::from(geometry.k) + (repair_seen % usize::from(geometry.m));
                repair_seen += 1;
                d
            };
            let mut raw_tag = [0_u8; 32];
            raw_tag.copy_from_slice(tag.as_bytes());
            bundles[target_domain].symbols.push(ShardSymbolRecord {
                sub_block_index: sub_idx as u8,
                esi,
                is_source,
                tag: raw_tag,
                data: symbol.into_data(),
            });
        }
    }

    let shard_digests: Vec<[u8; 32]> = bundles
        .iter()
        .map(|bundle| sha256_digest(&bundle.encode()))
        .collect();

    let descriptor = ChunkBlockDescriptor {
        chunk_index,
        byte_offset,
        byte_len: chunk_bytes.len() as u32,
        chunk_sha256,
        sub_block_count,
        symbol_bytes,
        shard_digests,
    };
    Ok((descriptor, bundles))
}

/// Reconstructs ONE `<= 4 MiB` chunk into quarantine from ANY surviving subset
/// of [`DomainShardBundle`]s (tolerating ANY `<= m` missing domains), verifying
/// keyed symbol authentication tags and exact `chunk_sha256` before returning.
pub fn decode_chunk_striped(
    manifest: &ChunkedRaptorQManifest,
    chunk_index: u32,
    surviving_shards: &[DomainShardBundle],
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, RaptorRefusal> {
    let chunk = manifest
        .chunks
        .get(chunk_index as usize)
        .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
    if chunk.chunk_index != chunk_index {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    if chunk.byte_len as usize > CHUNK_BLOCK_BYTES {
        return Err(RaptorRefusal::SourceSegmentInvalid);
    }
    if !live() {
        return Err(RaptorRefusal::DecodeFailed);
    }
    if chunk.byte_len == 0 {
        if sha256_digest(&[]) != chunk.chunk_sha256 {
            return Err(RaptorRefusal::CandidateCommitmentMismatch);
        }
        return Ok(Vec::new());
    }

    // Validate shard scope, key metadata, and deduplicate by domain_index.
    let total_shards = usize::from(manifest.geometry.total_shards());
    let mut by_domain: Vec<Option<&DomainShardBundle>> = vec![None; total_shards];
    let mut distinct_domains = 0_usize;
    for shard in surviving_shards {
        let d = usize::from(shard.domain_index);
        if d >= total_shards
            || shard.native_oid != manifest.native_oid
            || shard.chunk_index != chunk_index
            || shard.chunk_byte_len != chunk.byte_len
            || shard.symbol_bytes != chunk.symbol_bytes
            || shard.key_metadata != manifest.key_metadata
        {
            return Err(RaptorRefusal::ManifestScopeMismatch);
        }
        if by_domain[d].is_none() {
            by_domain[d] = Some(shard);
            distinct_domains += 1;
        }
    }
    if distinct_domains < usize::from(manifest.geometry.k) {
        return Err(RaptorRefusal::DecodeFailed);
    }

    let total_len = chunk.byte_len as usize;
    let mut output = Vec::with_capacity(total_len);
    let sub_count = usize::from(chunk.sub_block_count);

    for sub_idx in 0..sub_count {
        if !live() {
            return Err(RaptorRefusal::DecodeFailed);
        }
        let sub_start = sub_idx.saturating_mul(SUB_BLOCK_BYTES);
        let sub_len = total_len.saturating_sub(sub_start).min(SUB_BLOCK_BYTES);
        if sub_len == 0 {
            break;
        }
        let k_sym = u16::try_from(sub_len.div_ceil(usize::from(chunk.symbol_bytes)))
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
        let repair_per_shard = manifest.geometry.repair_symbols_per_repair_shard(k_sym);
        let max_buffered = usize::from(k_sym)
            .saturating_add(
                usize::from(repair_per_shard).saturating_mul(usize::from(manifest.geometry.m)),
            )
            .max(4);
        let scratch_bytes = max_buffered.saturating_mul(usize::from(chunk.symbol_bytes));
        if scratch_bytes > MAX_DECODE_SCRATCH_BYTES {
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: scratch_bytes,
                maximum: MAX_DECODE_SCRATCH_BYTES,
            });
        }

        let engine_oid =
            sub_block_engine_object_id(manifest.native_oid, chunk_index, sub_idx as u8);

        // Collect all surviving authenticated symbols for this sub-block.
        let mut sub_symbols: Vec<(Symbol, AuthenticationTag)> = Vec::with_capacity(max_buffered);
        let mut source_by_esi: Vec<Option<&[u8]>> = vec![None; usize::from(k_sym)];
        let mut source_count = 0_usize;

        for shard in by_domain.iter().flatten() {
            for rec in &shard.symbols {
                if usize::from(rec.sub_block_index) != sub_idx {
                    continue;
                }
                if rec.data.len() != usize::from(chunk.symbol_bytes) {
                    return Err(RaptorRefusal::SymbolSizeMismatch {
                        offered: rec.data.len(),
                        expected: usize::from(chunk.symbol_bytes),
                    });
                }
                let kind = if rec.is_source {
                    SymbolKind::Source
                } else {
                    SymbolKind::Repair
                };
                let symbol = Symbol::new(
                    SymbolId::new(engine_oid, 0, rec.esi),
                    rec.data.clone(),
                    kind,
                );
                let tag = AuthenticationTag::from_bytes(rec.tag);
                // Strictly authenticate EVERY symbol against the keyed SecurityContext
                // in constant time before trusting systematic fast-path OR feeding the
                // RFC 6330 decoder!
                let expected_tag = security.sign_symbol_tag(&symbol);
                let diff = expected_tag
                    .as_bytes()
                    .iter()
                    .zip(tag.as_bytes())
                    .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
                if diff != 0 {
                    return Err(RaptorRefusal::AuthenticationRejected);
                }
                if rec.is_source && (rec.esi as usize) < usize::from(k_sym) {
                    if source_by_esi[rec.esi as usize].is_none() {
                        source_by_esi[rec.esi as usize] = Some(&rec.data);
                        source_count += 1;
                    }
                }
                sub_symbols.push((symbol, tag));
            }
        }

        // Fast-path systematic reassembly when all K authenticated source symbols
        // survived (e.g. only repair domains were lost -> zero GF(256) solve!).
        if source_count == usize::from(k_sym) {
            let mut sub_out = Vec::with_capacity(sub_len);
            for slot in &source_by_esi {
                let sym_data = slot.ok_or(RaptorRefusal::DecodeFailed)?;
                let remain = sub_len.saturating_sub(sub_out.len());
                let take = remain.min(sym_data.len());
                sub_out.extend_from_slice(&sym_data[..take]);
            }
            output.extend_from_slice(&sub_out);
            continue;
        }

        // Full RFC 6330 RaptorQ quarantine decode using surviving source + repair symbols.
        let dec_cfg = DecodingConfig {
            symbol_size: chunk.symbol_bytes,
            max_block_size: SUB_BLOCK_BYTES,
            repair_overhead: 1.0,
            min_overhead: 0,
            max_buffered_symbols: max_buffered,
            block_timeout: Duration::from_secs(30),
            verify_auth: true,
        };
        let mut decoder = DecodingPipeline::with_auth(dec_cfg, security.clone());
        decoder
            .set_object_params(ObjectParams::new(
                engine_oid,
                sub_len as u64,
                chunk.symbol_bytes,
                1,
                k_sym,
            ))
            .map_err(|_| RaptorRefusal::DecodeFailed)?;

        for (symbol, tag) in sub_symbols {
            if !live() {
                return Err(RaptorRefusal::DecodeFailed);
            }
            match decoder
                .feed(AuthenticatedSymbol::from_parts(symbol, tag))
                .map_err(|_| RaptorRefusal::DecodeFailed)?
            {
                SymbolAcceptResult::Rejected(RejectReason::AuthenticationFailed) => {
                    return Err(RaptorRefusal::AuthenticationRejected);
                }
                SymbolAcceptResult::Rejected(_) => return Err(RaptorRefusal::DecodeFailed),
                SymbolAcceptResult::BlockComplete { .. } => break,
                SymbolAcceptResult::Accepted { .. }
                | SymbolAcceptResult::DecodingStarted { .. }
                | SymbolAcceptResult::Duplicate => {}
            }
        }
        let decoded = decoder
            .into_data()
            .map_err(|_| RaptorRefusal::DecodeFailed)?;
        if decoded.len() != sub_len {
            return Err(RaptorRefusal::CandidateLengthMismatch);
        }
        output.extend_from_slice(&decoded);
    }

    if output.len() != total_len {
        return Err(RaptorRefusal::CandidateLengthMismatch);
    }
    if sha256_digest(&output) != chunk.chunk_sha256 {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }
    Ok(output)
}

/// Convenience helper encoding a complete in-memory object payload across `4 MiB`
/// chunks into a verified [`ChunkedRaptorQManifest`] plus per-chunk domain shards.
pub fn encode_object_chunked_striped(
    object_format: GitHashAlgorithm,
    object_kind: ObjectKind,
    payload: &[u8],
    geometry: StripeGeometry,
    key_metadata: ProtectedKeyMetadata,
    security: &SecurityContext,
    live: &mut dyn FnMut() -> bool,
) -> Result<(ChunkedRaptorQManifest, Vec<Vec<DomainShardBundle>>), RaptorRefusal> {
    let mut verifier =
        StreamingObjectVerifier::new(object_format, object_kind, payload.len() as u64);
    verifier.update(payload);
    let (native_oid, payload_commitment) = verifier.finish()?;

    let chunk_slices: Vec<&[u8]> = if payload.is_empty() {
        vec![&[][..]]
    } else {
        payload.chunks(CHUNK_BLOCK_BYTES).collect()
    };
    let mut descriptors = Vec::with_capacity(chunk_slices.len());
    let mut all_shards = Vec::with_capacity(chunk_slices.len());
    let mut offset = 0_u64;

    for (idx, chunk_bytes) in chunk_slices.into_iter().enumerate() {
        let (desc, shards) = encode_chunk_striped(
            native_oid,
            idx as u32,
            offset,
            chunk_bytes,
            geometry,
            key_metadata,
            security,
            live,
        )?;
        offset = offset.saturating_add(chunk_bytes.len() as u64);
        descriptors.push(desc);
        all_shards.push(shards);
    }

    let manifest = ChunkedRaptorQManifest::build(
        object_format,
        native_oid,
        object_kind,
        payload.len() as u64,
        payload_commitment,
        CHUNK_BLOCK_BYTES as u32,
        geometry,
        key_metadata,
        descriptors,
    )?;
    Ok((manifest, all_shards))
}

/// Reconstructs an entire chunked object one `4 MiB` chunk at a time, streaming
/// each verified chunk into `emit_chunk` and verifying the complete native Git
/// OID and strong SHA-256 payload commitment before returning `Ok(())`.
pub fn reconstruct_object_chunked_striped<L, E>(
    manifest: &ChunkedRaptorQManifest,
    security: &SecurityContext,
    mut load_chunk_shards: L,
    mut emit_chunk: E,
    live: &mut dyn FnMut() -> bool,
) -> Result<(), RaptorRefusal>
where
    L: FnMut(u32) -> Result<Vec<DomainShardBundle>, RaptorRefusal>,
    E: FnMut(u32, &[u8]) -> Result<(), RaptorRefusal>,
{
    let mut verifier = StreamingObjectVerifier::new(
        manifest.object_format,
        manifest.object_kind,
        manifest.total_payload_bytes,
    );
    for chunk in &manifest.chunks {
        if !live() {
            return Err(RaptorRefusal::DecodeFailed);
        }
        let shards = load_chunk_shards(chunk.chunk_index)?;
        let decoded = decode_chunk_striped(manifest, chunk.chunk_index, &shards, security, live)?;
        verifier.update(&decoded);
        emit_chunk(chunk.chunk_index, &decoded)?;
    }
    let (recomputed_oid, recomputed_commitment) = verifier.finish()?;
    if recomputed_oid != manifest.native_oid || recomputed_commitment != manifest.payload_commitment
    {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }
    Ok(())
}

/// Maps `fgit_object_fabric::ObjectKind` to `fgit_crypto::GitObjectKind`.
#[must_use]
pub const fn to_git_object_kind(kind: ObjectKind) -> Option<GitObjectKind> {
    match kind {
        ObjectKind::Blob => Some(GitObjectKind::Blob),
        ObjectKind::Tree => Some(GitObjectKind::Tree),
        ObjectKind::Commit => Some(GitObjectKind::Commit),
        ObjectKind::Tag => Some(GitObjectKind::Tag),
        ObjectKind::Internal => None,
    }
}

const fn git_kind_label(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Blob => "blob",
        ObjectKind::Tree => "tree",
        ObjectKind::Commit => "commit",
        ObjectKind::Tag => "tag",
        ObjectKind::Internal => "internal",
    }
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
        ObjectKind::Blob => 1,
        ObjectKind::Tree => 2,
        ObjectKind::Commit => 3,
        ObjectKind::Tag => 4,
        ObjectKind::Internal => 5,
    }
}

const fn object_kind_from_wire_code(code: u8) -> Result<ObjectKind, RaptorRefusal> {
    match code {
        1 => Ok(ObjectKind::Blob),
        2 => Ok(ObjectKind::Tree),
        3 => Ok(ObjectKind::Commit),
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

fn sub_block_engine_object_id(
    native_oid: GitOid,
    chunk_index: u32,
    sub_block_index: u8,
) -> ObjectId {
    let mut h = Sha256Hasher::new();
    h.update(ENGINE_OID_DOMAIN);
    h.update(&[format_wire_code(native_oid.algorithm())]);
    h.update(native_oid.as_bytes());
    h.update(&chunk_index.to_be_bytes());
    h.update(&[sub_block_index]);
    let d = h.finish();
    let high = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
    let low = u64::from_be_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
    ObjectId::new(high, low)
}

fn compute_manifest_digest(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(MANIFEST_DIGEST_DOMAIN);
    h.update(body);
    h.finish()
}

fn compute_shard_checksum(body: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(SHARD_CHECKSUM_DOMAIN);
    h.update(body);
    h.finish()
}

struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], RaptorRefusal> {
        if n > self.bytes.len() {
            return Err(RaptorRefusal::SourceSegmentInvalid);
        }
        let (head, tail) = self.bytes.split_at(n);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, RaptorRefusal> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, RaptorRefusal> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, RaptorRefusal> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, RaptorRefusal> {
        let s = self.take(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn array32(&mut self) -> Result<[u8; 32], RaptorRefusal> {
        let s = self.take(32)?;
        let mut out = [0_u8; 32];
        out.copy_from_slice(s);
        Ok(out)
    }
}
