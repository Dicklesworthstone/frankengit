#![forbid(unsafe_code)]
//! `RaptorQ` protection for the registered immutable microsegment class.
//!
//! The only durable class this first slice protects is `DUR-016`, the
//! `microsegment_v1` canonical object-fabric segment.  `RaptorQ` symbols are a
//! transport and repair aid, never a new object identity: decoded bytes enter
//! quarantine and must pass the object-fabric segment reader again before a
//! placement authority can make them visible.

pub mod checkpoint;
pub mod lrc;
pub mod striped;

pub use lrc::{
    LRC_DURABLE_CLASS, LRC_POR_MICROSLICE_BYTES, LRC_POR_SLICES_PER_SUBBLOCK,
    LRC_POR_SUBBLOCK_BYTES, LRC_PROFILE_ID, LrcChunkDescriptor, LrcChunkedManifest, LrcGeometry,
    LrcGlobalRepairSymbol, LrcLocalShardRepairOutcome, LrcManifestInputs, LrcReconstructionStats,
    LrcShardBundle, LrcShardPayload, LrcShardRole, MAX_LRC_MANIFEST_BYTES, MAX_LRC_SHARD_BYTES,
    compute_por_outer_merkle_root, compute_shard_por_merkle_root, compute_shard_por_subblock_roots,
    compute_subblock_inner_root, compute_subblock_micro_leaves, encode_chunk_lrc,
    encode_object_lrc, hash_por_inner_node, hash_por_micro_leaf, hash_por_outer_leaf,
    hash_por_outer_node, por_inner_schema, por_outer_schema, reconstruct_chunk_lrc,
    reconstruct_object_lrc, reconstruct_single_shard_local, verify_distinct_failure_domains,
};
pub use striped::{
    CHUNK_BLOCK_BYTES, ChunkBlockDescriptor, ChunkedRaptorQManifest, DomainShardBundle,
    MAX_CHUNK_COUNT, MAX_DECODE_SCRATCH_BYTES, STRIPED_DURABLE_CLASS, STRIPED_PROFILE_ID,
    SUB_BLOCK_BYTES, ShardSymbolRecord, StreamingObjectVerifier, StripeGeometry,
    compute_chunks_merkle_root, decode_chunk_striped, encode_chunk_striped,
    encode_object_chunked_striped, reconstruct_object_chunked_striped,
};

use std::error::Error;
use std::fmt;
use std::time::Duration;

use asupersync::EncodingPipeline;
use asupersync::config::EncodingConfig;
use asupersync::decoding::{DecodingConfig, DecodingPipeline, RejectReason, SymbolAcceptResult};
use asupersync::security::{AuthenticatedSymbol, AuthenticationTag, SecurityContext};
use asupersync::types::resource::{PoolConfig, SymbolPool};
use asupersync::types::{ObjectId, ObjectParams, Symbol, SymbolId, SymbolKind};
use fgit_object_fabric::fabric::SegmentManifest;
use fgit_object_fabric::{Commitment, CryptoDigest, MicrosegmentReader, SegmentLimits};
use fgit_resource::kinds::{
    AuthorityRevalidation, CommitmentCheck, DecodeOutcome, RepairAbortReason, RepairNotPublished,
    RepairPermit, RepairPublished, RepairRequest,
};
use fgit_resource::{BudgetGrant, ObligationLedger, ResourceVector};
use fgit_types::{RepositoryAuthorityHeadId, SegmentManifestId};

/// Registry row naming the protected microsegment durable class.
pub const DURABLE_CLASS: &str = "DUR-016";
/// Stable coding-profile identifier named by the durable-object registry for microsegments.
pub const PROFILE_ID: &str = "microsegment_v1";
/// Registry row naming the multi-tier repository segment durable class.
pub const REPOSITORY_SEGMENT_CLASS: &str = "DUR-002";
/// Stable coding-profile identifier named by the durable-object registry for multi-tier segments.
pub const ADAPTIVE_SEGMENT_PROFILE_ID: &str = "adaptive_segment_v1";

/// Default repair overhead for multi-tier `DUR-002` segments in per-mille (12.5%).
pub const DEFAULT_REPAIR_OVERHEAD_PER_MILLE: u16 = 125;
/// Minimum permitted configurable repair overhead in per-mille (5.0%).
pub const MIN_REPAIR_OVERHEAD_PER_MILLE: u16 = 50;
/// Maximum permitted configurable repair overhead in per-mille (50.0%).
pub const MAX_REPAIR_OVERHEAD_PER_MILLE: u16 = 500;

/// Largest canonical segment byte length across all registered `RaptorQ` tiers
/// (`LargeSegmentV1`: 4 source blocks × 66 × 16 KiB = 4,325,376 B, accommodating
/// a 4 MiB Git blob plus canonical segment framing).
pub const MAX_SEGMENT_SOURCE_BYTES: usize = 4 * 66 * 16_384;

/// Maximum serialized `FGRQSG02` wire frame length across all registered tiers,
/// plus the custody layer's 32-byte trailing SHA-256 checksum.
pub const MAX_PROTECTED_WIRE_BYTES: usize = 8
    + 1
    + 2
    + 4
    + 32
    + 2
    + 256
    + 8
    + 32
    + 32
    + 4
    + 2
    + (4 * (66 + 16)) * (1 + 4 + 1 + 32 + 2 + 16_384)
    + 32;

/// Registered `RaptorQ` segment coding tiers covering both `DUR-016`
/// (`microsegment_v1`, `<= 8 KiB`) and `DUR-002` (`adaptive_segment_v1`,
/// medium `<= 68 KiB` and striped large `<= 4.125 MiB` segments).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum RaptorSegmentTier {
    /// `DUR-016` / `microsegment_v1`: 1 block, <= 8 KiB, 128 B symbols, fixed 8 repair symbols.
    MicrosegmentV1 = 1,
    /// `DUR-002` / `adaptive_segment_v1` (medium): 1 block, <= 68 KiB, 1 KiB symbols, K <= 68.
    MediumSegmentV1 = 2,
    /// `DUR-002` / `adaptive_segment_v1` (striped large): up to 4 blocks of 66 × 16 KiB
    /// (`<= 4,325,376 B`), 16 KiB symbols, K <= 66 per block.
    LargeSegmentV1 = 3,
}

impl RaptorSegmentTier {
    /// Stable wire tag written in `FGRQSG02` frames.
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        self as u8
    }

    /// Parses the stable wire tag from an `FGRQSG02` frame.
    #[must_use]
    pub const fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::MicrosegmentV1),
            2 => Some(Self::MediumSegmentV1),
            3 => Some(Self::LargeSegmentV1),
            _ => None,
        }
    }

    /// Registry durable-class identifier (`DUR-016` or `DUR-002`).
    #[must_use]
    pub const fn durable_class(self) -> &'static str {
        match self {
            Self::MicrosegmentV1 => DURABLE_CLASS,
            Self::MediumSegmentV1 | Self::LargeSegmentV1 => REPOSITORY_SEGMENT_CLASS,
        }
    }

    /// Registry coding-profile identifier (`microsegment_v1` or `adaptive_segment_v1`).
    #[must_use]
    pub const fn profile_id(self) -> &'static str {
        match self {
            Self::MicrosegmentV1 => PROFILE_ID,
            Self::MediumSegmentV1 | Self::LargeSegmentV1 => ADAPTIVE_SEGMENT_PROFILE_ID,
        }
    }

    /// Bytes per source or repair symbol for this tier.
    #[must_use]
    pub const fn symbol_bytes(self) -> u16 {
        match self {
            Self::MicrosegmentV1 => MicrosegmentRaptorProfile::SYMBOL_BYTES,
            Self::MediumSegmentV1 => 1_024,
            Self::LargeSegmentV1 => 16_384,
        }
    }

    /// Maximum bytes in one source block.
    #[must_use]
    pub const fn max_block_bytes(self) -> usize {
        match self {
            Self::MicrosegmentV1 => MicrosegmentRaptorProfile::MAX_SOURCE_BYTES,
            Self::MediumSegmentV1 => 68 * 1_024,
            Self::LargeSegmentV1 => 66 * 16_384,
        }
    }

    /// Maximum source blocks permitted by this tier.
    #[must_use]
    pub const fn max_blocks(self) -> u8 {
        match self {
            Self::MicrosegmentV1 | Self::MediumSegmentV1 => 1,
            Self::LargeSegmentV1 => 4,
        }
    }

    /// Largest canonical segment admitted by this tier.
    #[must_use]
    pub const fn max_source_bytes(self) -> usize {
        self.max_block_bytes() * (self.max_blocks() as usize)
    }

    /// Minimum repair symbols per source block (deterministic floor).
    #[must_use]
    pub const fn min_repair_symbols_per_block(self) -> u16 {
        match self {
            Self::MicrosegmentV1 => MicrosegmentRaptorProfile::REPAIR_SYMBOLS as u16,
            Self::MediumSegmentV1 | Self::LargeSegmentV1 => 4,
        }
    }

    /// Maximum repair symbols per source block.
    #[must_use]
    pub const fn max_repair_symbols_per_block(self) -> u16 {
        match self {
            Self::MicrosegmentV1 => MicrosegmentRaptorProfile::REPAIR_SYMBOLS as u16,
            Self::MediumSegmentV1 | Self::LargeSegmentV1 => 16,
        }
    }

    /// Maximum symbols buffered per single source block.
    #[must_use]
    pub const fn max_symbols_per_block(self) -> usize {
        let max_k = self.max_block_bytes() / (self.symbol_bytes() as usize);
        max_k + (self.max_repair_symbols_per_block() as usize)
    }

    /// Maximum total symbols admitted across all source blocks for one decode attempt.
    #[must_use]
    pub const fn max_decode_symbols(self) -> usize {
        self.max_symbols_per_block() * (self.max_blocks() as usize)
    }

    /// Deterministic repair symbol count per block given the first block's `K`
    /// and a bounded repair overhead ratio in per-mille (`50..=500`).
    #[must_use]
    pub const fn repair_symbols_for_block(
        self,
        first_block_k: u16,
        overhead_per_mille: u16,
    ) -> u16 {
        match self {
            Self::MicrosegmentV1 => MicrosegmentRaptorProfile::REPAIR_SYMBOLS as u16,
            Self::MediumSegmentV1 | Self::LargeSegmentV1 => {
                let clamped_overhead = if overhead_per_mille < MIN_REPAIR_OVERHEAD_PER_MILLE {
                    MIN_REPAIR_OVERHEAD_PER_MILLE
                } else if overhead_per_mille > MAX_REPAIR_OVERHEAD_PER_MILLE {
                    MAX_REPAIR_OVERHEAD_PER_MILLE
                } else {
                    overhead_per_mille
                };
                let scaled = (first_block_k as u32)
                    .saturating_mul(clamped_overhead as u32)
                    .saturating_add(999)
                    / 1_000;
                let min_r = self.min_repair_symbols_per_block() as u32;
                let max_r = self.max_repair_symbols_per_block() as u32;
                if scaled < min_r {
                    min_r as u16
                } else if scaled > max_r {
                    max_r as u16
                } else {
                    scaled as u16
                }
            }
        }
    }
}

/// Authenticated key-epoch metadata persisted alongside `FGRQSG02` bundles so
/// repair verification enforces `fgit-crypto` `KeyLifecycle` rotation and
/// revocation before any symbol reaches the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedKeyMetadata {
    /// Monotone non-zero `KeyEpoch` number.
    pub key_epoch: u32,
    /// `KeyId::commitment()` of the derived secret key for this epoch/scope.
    pub key_commitment: [u8; 32],
}

/// Fixed, deterministic `RaptorQ` parameters for [`PROFILE_ID`].
///
/// One profile covers a single source block up to 8 KiB. Larger segments use
/// [`RaptorSegmentTier::MediumSegmentV1`] or [`RaptorSegmentTier::LargeSegmentV1`]
/// under `DUR-002` (`adaptive_segment_v1`); callers must never silently split
/// canonical bytes outside a registered tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicrosegmentRaptorProfile;

impl MicrosegmentRaptorProfile {
    /// Bytes in each source or repair symbol.
    pub const SYMBOL_BYTES: u16 = 128;
    /// Largest canonical segment admitted by this single-block profile.
    pub const MAX_SOURCE_BYTES: usize = 8 * 1024;
    /// Exact number of repair symbols emitted for every protected segment.
    pub const REPAIR_SYMBOLS: usize = 8;
    /// Maximum symbols admitted to one decode attempt.
    pub const MAX_DECODE_SYMBOLS: usize = 72;

    /// Registry durable-class name.
    #[must_use]
    pub const fn durable_class(self) -> &'static str {
        DURABLE_CLASS
    }

    /// Registry coding-profile name.
    #[must_use]
    pub const fn profile_id(self) -> &'static str {
        PROFILE_ID
    }
}

/// Scope committed beside every `RaptorQ` symbol before it reaches a decoder.
///
/// The 128-bit `ObjectId` is an Asupersync engine key only.  The complete
/// 256-bit segment digest remains the identity that is verified after decode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MicrosegmentScope {
    namespace: Vec<u8>,
    source_len: u64,
    segment_digest: Commitment,
    merkle_root: Commitment,
    record_count: u32,
    tier: RaptorSegmentTier,
    repair_symbols_per_block: u16,
}

impl MicrosegmentScope {
    fn from_verified_reader_for_tier(
        reader: &MicrosegmentReader<'_, CryptoDigest>,
        source_len: usize,
        tier: RaptorSegmentTier,
        repair_symbols_per_block: u16,
    ) -> Result<Self, RaptorRefusal> {
        let record_count =
            u32::try_from(reader.len()).map_err(|_| RaptorRefusal::RecordCountTooLarge)?;
        if repair_symbols_per_block < tier.min_repair_symbols_per_block()
            || repair_symbols_per_block > tier.max_repair_symbols_per_block()
        {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        let max_bytes = u64::try_from(tier.max_source_bytes()).unwrap_or(u64::MAX);
        let source_len = u64::try_from(source_len).map_err(|_| RaptorRefusal::SourceTooLarge {
            offered: u64::MAX,
            maximum: max_bytes,
        })?;
        Ok(Self {
            namespace: reader.namespace().to_vec(),
            source_len,
            segment_digest: reader.segment_digest(),
            merkle_root: reader.merkle_root(),
            record_count,
            tier,
            repair_symbols_per_block,
        })
    }

    /// Coding tier (`DUR-016` microsegment or `DUR-002` medium/large segment).
    #[must_use]
    pub const fn tier(&self) -> RaptorSegmentTier {
        self.tier
    }

    /// Registry durable-class identifier for this segment scope.
    #[must_use]
    pub const fn durable_class(&self) -> &'static str {
        self.tier.durable_class()
    }

    /// Registry coding-profile identifier for this segment scope.
    #[must_use]
    pub const fn profile_id(&self) -> &'static str {
        self.tier.profile_id()
    }

    /// Declared repair symbols per source block.
    #[must_use]
    pub const fn repair_symbols_per_block(&self) -> u16 {
        self.repair_symbols_per_block
    }

    /// Canonical object-fabric namespace.
    #[must_use]
    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    /// Exact canonical source length.
    #[must_use]
    pub const fn source_len(&self) -> u64 {
        self.source_len
    }

    /// Full segment identity commitment.
    #[must_use]
    pub const fn segment_digest(&self) -> Commitment {
        self.segment_digest
    }

    /// Merkle root the decoded segment must reproduce.
    #[must_use]
    pub const fn merkle_root(&self) -> Commitment {
        self.merkle_root
    }

    /// Number of committed records.
    #[must_use]
    pub const fn record_count(&self) -> u32 {
        self.record_count
    }

    /// Asupersync's non-authoritative 128-bit engine key.
    #[must_use]
    pub const fn engine_object_id(&self) -> ObjectId {
        let high = u64::from_be_bytes([
            self.segment_digest[0],
            self.segment_digest[1],
            self.segment_digest[2],
            self.segment_digest[3],
            self.segment_digest[4],
            self.segment_digest[5],
            self.segment_digest[6],
            self.segment_digest[7],
        ]);
        let low = u64::from_be_bytes([
            self.segment_digest[8],
            self.segment_digest[9],
            self.segment_digest[10],
            self.segment_digest[11],
            self.segment_digest[12],
            self.segment_digest[13],
            self.segment_digest[14],
            self.segment_digest[15],
        ]);
        ObjectId::new(high, low)
    }

    fn validated_source_len(&self) -> Result<usize, RaptorRefusal> {
        let max_bytes = self.tier.max_source_bytes();
        let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
        let source_len =
            usize::try_from(self.source_len).map_err(|_| RaptorRefusal::SourceTooLarge {
                offered: self.source_len,
                maximum: max_u64,
            })?;
        if source_len == 0 || source_len > max_bytes {
            return Err(RaptorRefusal::SourceTooLarge {
                offered: self.source_len,
                maximum: max_u64,
            });
        }
        Ok(source_len)
    }

    /// Deterministic source-block count (`1..=tier.max_blocks()`).
    pub fn source_blocks(&self) -> Result<u8, RaptorRefusal> {
        let source_len = self.validated_source_len()?;
        let blocks = source_len.div_ceil(self.tier.max_block_bytes());
        if blocks == 0 || blocks > usize::from(self.tier.max_blocks()) {
            return Err(RaptorRefusal::SourceTooLarge {
                offered: self.source_len,
                maximum: u64::try_from(self.tier.max_source_bytes()).unwrap_or(u64::MAX),
            });
        }
        u8::try_from(blocks).map_err(|_| RaptorRefusal::SourceBlockMismatch)
    }

    /// Source symbol count `K` for source block `sbn`.
    fn block_source_symbols(&self, sbn: u8) -> Result<u16, RaptorRefusal> {
        let source_len = self.validated_source_len()?;
        let block_count = self.source_blocks()?;
        if sbn >= block_count {
            return Err(RaptorRefusal::SourceBlockMismatch);
        }
        let max_block = self.tier.max_block_bytes();
        let offset = usize::from(sbn).saturating_mul(max_block);
        let remaining = source_len.saturating_sub(offset);
        let block_len = remaining.min(max_block);
        let symbol_size = usize::from(self.tier.symbol_bytes());
        u16::try_from(block_len.div_ceil(symbol_size)).map_err(|_| RaptorRefusal::SourceTooLarge {
            offered: self.source_len,
            maximum: u64::try_from(self.tier.max_source_bytes()).unwrap_or(u64::MAX),
        })
    }

    /// Maximum `K` across source blocks (always block 0), matching Asupersync's `ObjectParams`.
    fn source_symbols(&self) -> Result<u16, RaptorRefusal> {
        self.block_source_symbols(0)
    }

    /// Sum of systematic source symbols across all source blocks.
    fn total_source_symbols(&self) -> Result<u32, RaptorRefusal> {
        let blocks = self.source_blocks()?;
        let mut total = 0_u32;
        for sbn in 0..blocks {
            total = total.saturating_add(u32::from(self.block_source_symbols(sbn)?));
        }
        Ok(total)
    }
}

/// One authenticated symbol that cannot be decoded outside its microsegment scope.
#[derive(Debug, Clone)]
pub struct ScopedSymbol {
    scope: MicrosegmentScope,
    symbol: Symbol,
    tag: AuthenticationTag,
}

impl ScopedSymbol {
    /// Symbol scope validated before the decoder sees its payload.
    #[must_use]
    pub const fn scope(&self) -> &MicrosegmentScope {
        &self.scope
    }

    /// `RaptorQ` symbol metadata and payload.
    #[must_use]
    pub const fn symbol(&self) -> &Symbol {
        &self.symbol
    }
}

/// The protected representation of one verified immutable microsegment.
#[derive(Debug, Clone)]
pub struct ProtectedMicrosegment {
    scope: MicrosegmentScope,
    symbols: Vec<ScopedSymbol>,
}

impl ProtectedMicrosegment {
    /// Original immutable source scope.
    #[must_use]
    pub const fn scope(&self) -> &MicrosegmentScope {
        &self.scope
    }

    /// Systematic and repair symbols in deterministic encoding order.
    #[must_use]
    pub fn symbols(&self) -> &[ScopedSymbol] {
        &self.symbols
    }

    /// Transfers the protected scope and symbols without cloning their payloads.
    /// The moved symbols retain the same authentication and scope requirements.
    #[must_use]
    pub fn into_parts(self) -> (MicrosegmentScope, Vec<ScopedSymbol>) {
        (self.scope, self.symbols)
    }

    /// Canonical, bounded binary encoding (`FGRQMS01`) for legacy `microsegment_v1`
    /// symbol-store persistence. Multi-tier or key-epoch-bound callers should use
    /// [`Self::encode_wire_v2`].
    pub fn encode_wire(&self) -> Result<Vec<u8>, RaptorRefusal> {
        if self.scope.tier != RaptorSegmentTier::MicrosegmentV1 {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        let ns_len = u16::try_from(self.scope.namespace.len())
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
        let sym_count =
            u16::try_from(self.symbols.len()).map_err(|_| RaptorRefusal::DecodeBudgetExceeded {
                offered: self.symbols.len(),
                maximum: MicrosegmentRaptorProfile::MAX_DECODE_SYMBOLS,
            })?;
        let mut out = Vec::new();
        out.extend_from_slice(b"FGRQMS01");
        out.extend_from_slice(&ns_len.to_be_bytes());
        out.extend_from_slice(&self.scope.namespace);
        out.extend_from_slice(&self.scope.source_len.to_be_bytes());
        out.extend_from_slice(&self.scope.segment_digest);
        out.extend_from_slice(&self.scope.merkle_root);
        out.extend_from_slice(&self.scope.record_count.to_be_bytes());
        out.extend_from_slice(&sym_count.to_be_bytes());
        for scoped in &self.symbols {
            let id = scoped.symbol.id();
            out.push(id.sbn());
            out.extend_from_slice(&id.esi().to_be_bytes());
            out.push(match scoped.symbol.kind() {
                SymbolKind::Source => 1,
                SymbolKind::Repair => 2,
            });
            out.extend_from_slice(scoped.tag.as_bytes());
            let data = scoped.symbol.data();
            let data_len =
                u16::try_from(data.len()).map_err(|_| RaptorRefusal::SymbolSizeMismatch {
                    offered: data.len(),
                    expected: usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES),
                })?;
            out.extend_from_slice(&data_len.to_be_bytes());
            out.extend_from_slice(data);
        }
        Ok(out)
    }

    /// Canonical, bounded multi-tier binary encoding (`FGRQSG02`) binding
    /// coding tier, repair count per block, and `fgit-crypto` key epoch/commitment.
    pub fn encode_wire_v2(&self, key: ProtectedKeyMetadata) -> Result<Vec<u8>, RaptorRefusal> {
        if key.key_epoch == 0 {
            return Err(RaptorRefusal::AuthenticationRejected);
        }
        let tier = self.scope.tier;
        let ns_len = u16::try_from(self.scope.namespace.len())
            .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
        if self.symbols.len() > tier.max_decode_symbols() {
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: self.symbols.len(),
                maximum: tier.max_decode_symbols(),
            });
        }
        let sym_count =
            u16::try_from(self.symbols.len()).map_err(|_| RaptorRefusal::DecodeBudgetExceeded {
                offered: self.symbols.len(),
                maximum: tier.max_decode_symbols(),
            })?;
        let expected_size = usize::from(tier.symbol_bytes());
        let mut out = Vec::with_capacity(
            128 + self.scope.namespace.len() + self.symbols.len() * (40 + expected_size),
        );
        out.extend_from_slice(b"FGRQSG02");
        out.push(tier.wire_code());
        out.extend_from_slice(&self.scope.repair_symbols_per_block.to_be_bytes());
        out.extend_from_slice(&key.key_epoch.to_be_bytes());
        out.extend_from_slice(&key.key_commitment);
        out.extend_from_slice(&ns_len.to_be_bytes());
        out.extend_from_slice(&self.scope.namespace);
        out.extend_from_slice(&self.scope.source_len.to_be_bytes());
        out.extend_from_slice(&self.scope.segment_digest);
        out.extend_from_slice(&self.scope.merkle_root);
        out.extend_from_slice(&self.scope.record_count.to_be_bytes());
        out.extend_from_slice(&sym_count.to_be_bytes());
        for scoped in &self.symbols {
            let id = scoped.symbol.id();
            out.push(id.sbn());
            out.extend_from_slice(&id.esi().to_be_bytes());
            out.push(match scoped.symbol.kind() {
                SymbolKind::Source => 1,
                SymbolKind::Repair => 2,
            });
            out.extend_from_slice(scoped.tag.as_bytes());
            let data = scoped.symbol.data();
            if data.len() != expected_size {
                return Err(RaptorRefusal::SymbolSizeMismatch {
                    offered: data.len(),
                    expected: expected_size,
                });
            }
            let data_len =
                u16::try_from(data.len()).map_err(|_| RaptorRefusal::SymbolSizeMismatch {
                    offered: data.len(),
                    expected: expected_size,
                })?;
            out.extend_from_slice(&data_len.to_be_bytes());
            out.extend_from_slice(data);
        }
        Ok(out)
    }

    /// Decodes a persisted `FGRQMS01` symbol set after checking profile and symbol bounds.
    pub fn decode_wire(bytes: &[u8]) -> Result<Self, RaptorRefusal> {
        if bytes.len() < 8 || &bytes[..8] != b"FGRQMS01" {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        Self::decode_wire_v2(bytes).map(|(protected, _)| protected)
    }

    /// Decodes either a multi-tier key-epoch-bound `FGRQSG02` frame or a legacy
    /// `FGRQMS01` frame after enforcing strict tier, block, and symbol bounds.
    pub fn decode_wire_v2(
        bytes: &[u8],
    ) -> Result<(Self, Option<ProtectedKeyMetadata>), RaptorRefusal> {
        if bytes.len() < 8 {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        let mut pos = 8_usize;
        let read_slice = |cursor: &mut usize, len: usize| -> Result<&[u8], RaptorRefusal> {
            let end = cursor
                .checked_add(len)
                .ok_or(RaptorRefusal::CandidateStructureMismatch)?;
            if end > bytes.len() {
                return Err(RaptorRefusal::CandidateStructureMismatch);
            }
            let slice = &bytes[*cursor..end];
            *cursor = end;
            Ok(slice)
        };

        let (tier, repair_symbols_per_block, key_meta) = match &bytes[..8] {
            b"FGRQMS01" => (
                RaptorSegmentTier::MicrosegmentV1,
                MicrosegmentRaptorProfile::REPAIR_SYMBOLS as u16,
                None,
            ),
            b"FGRQSG02" => {
                let tier_code = read_slice(&mut pos, 1)?[0];
                let tier = RaptorSegmentTier::from_wire_code(tier_code)
                    .ok_or(RaptorRefusal::CandidateStructureMismatch)?;
                let repair_per_block = u16::from_be_bytes(
                    read_slice(&mut pos, 2)?
                        .try_into()
                        .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
                );
                if repair_per_block < tier.min_repair_symbols_per_block()
                    || repair_per_block > tier.max_repair_symbols_per_block()
                {
                    return Err(RaptorRefusal::CandidateStructureMismatch);
                }
                let key_epoch = u32::from_be_bytes(
                    read_slice(&mut pos, 4)?
                        .try_into()
                        .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
                );
                if key_epoch == 0 {
                    return Err(RaptorRefusal::AuthenticationRejected);
                }
                let key_commitment: [u8; 32] = read_slice(&mut pos, 32)?
                    .try_into()
                    .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
                (
                    tier,
                    repair_per_block,
                    Some(ProtectedKeyMetadata {
                        key_epoch,
                        key_commitment,
                    }),
                )
            }
            _ => return Err(RaptorRefusal::CandidateStructureMismatch),
        };

        let ns_len = usize::from(u16::from_be_bytes(
            read_slice(&mut pos, 2)?
                .try_into()
                .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
        ));
        if ns_len == 0 || ns_len > 256 {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        let namespace = read_slice(&mut pos, ns_len)?.to_vec();
        let source_len = u64::from_be_bytes(
            read_slice(&mut pos, 8)?
                .try_into()
                .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
        );
        let segment_digest: Commitment = read_slice(&mut pos, 32)?
            .try_into()
            .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
        let merkle_root: Commitment = read_slice(&mut pos, 32)?
            .try_into()
            .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
        let record_count = u32::from_be_bytes(
            read_slice(&mut pos, 4)?
                .try_into()
                .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
        );
        if record_count == 0 {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        let scope = MicrosegmentScope {
            namespace,
            source_len,
            segment_digest,
            merkle_root,
            record_count,
            tier,
            repair_symbols_per_block,
        };
        let _ = scope.source_symbols()?;
        let sym_count = usize::from(u16::from_be_bytes(
            read_slice(&mut pos, 2)?
                .try_into()
                .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
        ));
        let max_decode = tier.max_decode_symbols();
        if sym_count > max_decode {
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: sym_count,
                maximum: max_decode,
            });
        }
        let expected_size = usize::from(tier.symbol_bytes());
        let mut symbols = Vec::with_capacity(sym_count);
        for _ in 0..sym_count {
            let sbn = read_slice(&mut pos, 1)?[0];
            let esi = u32::from_be_bytes(
                read_slice(&mut pos, 4)?
                    .try_into()
                    .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
            );
            let kind = match read_slice(&mut pos, 1)?[0] {
                1 => SymbolKind::Source,
                2 => SymbolKind::Repair,
                _ => return Err(RaptorRefusal::EncodingSymbolKindMismatch),
            };
            let tag_bytes: [u8; 32] = read_slice(&mut pos, 32)?
                .try_into()
                .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
            let data_len = usize::from(u16::from_be_bytes(
                read_slice(&mut pos, 2)?
                    .try_into()
                    .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?,
            ));
            if data_len != expected_size {
                return Err(RaptorRefusal::SymbolSizeMismatch {
                    offered: data_len,
                    expected: expected_size,
                });
            }
            let data = read_slice(&mut pos, data_len)?;
            let symbol = Symbol::from_slice(
                SymbolId::new(scope.engine_object_id(), sbn, esi),
                data,
                kind,
            );
            let scoped = ScopedSymbol {
                scope: scope.clone(),
                symbol,
                tag: AuthenticationTag::from_bytes(tag_bytes),
            };
            validate_symbol(&scope, &scoped)?;
            symbols.push(scoped);
        }
        if pos != bytes.len() {
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
        Ok((Self { scope, symbols }, key_meta))
    }
}

/// Candidate bytes that passed all object-fabric structural commitments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMicrosegment {
    scope: MicrosegmentScope,
    bytes: Vec<u8>,
}

impl VerifiedMicrosegment {
    /// Scope re-established from the quarantined candidate bytes.
    #[must_use]
    pub const fn scope(&self) -> &MicrosegmentScope {
        &self.scope
    }

    /// Exact canonical microsegment bytes, after verification.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Typed refusal from profile admission, symbol validation, reconstruction, or publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaptorRefusal {
    SourceTooLarge {
        offered: u64,
        maximum: u64,
    },
    RecordCountTooLarge,
    SourceSegmentInvalid,
    ScopeMismatch,
    EngineObjectIdMismatch,
    SourceBlockMismatch,
    EncodingSymbolKindMismatch,
    SymbolSizeMismatch {
        offered: usize,
        expected: usize,
    },
    DecodeBudgetExceeded {
        offered: usize,
        maximum: usize,
    },
    AuthenticationRejected,
    /// Every repair symbol the fixed profile provides was authenticated and
    /// accepted, but the decoder still has fewer independent symbols than the
    /// source block requires.  This is not a transient decoder failure: the
    /// declared repair envelope has been exhausted for this scope.
    UnrecoverableRegion {
        /// The immutable microsegment whose repair envelope was exhausted.
        scope: MicrosegmentScope,
        /// Distinct authenticated symbols the decoder accepted.
        symbols_available: usize,
        /// Distinct symbols required by the source block.
        symbols_required: u16,
        /// Accepted repair symbols, bounded by this profile's repair budget.
        repair_budget_consumed: usize,
    },
    DecodeFailed,
    CandidateLengthMismatch,
    CandidateCommitmentMismatch,
    CandidateStructureMismatch,
    ManifestScopeMismatch,
    ManifestRealityMismatch,
    ManifestIdentityUnavailable,
    AuthorityHeadMoved,
    RetentionExpired,
    PlacementPublicationRefused,
    RepairReservationRefused,
    RepairSettlementRefused,
    /// A `DUR-014` reconstruction was attempted with no AEAD verifier.
    AeadVerifierRequired,
    /// An AEAD verifier was offered for a class that carries no ciphertext.
    AeadVerifierNotPermitted,
    /// The decoded candidate did not authenticate under the caller's key.
    AeadUnauthenticated,
}

impl fmt::Display for RaptorRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceTooLarge { offered, maximum } => {
                write!(
                    formatter,
                    "RaptorQ source has {offered} bytes; profile allows {maximum}"
                )
            }
            Self::RecordCountTooLarge => {
                formatter.write_str("microsegment record count does not fit profile scope")
            }
            Self::SourceSegmentInvalid => {
                formatter.write_str("source bytes are not a verified canonical microsegment")
            }
            Self::ScopeMismatch => {
                formatter.write_str("symbol scope does not match the requested microsegment")
            }
            Self::EngineObjectIdMismatch => {
                formatter.write_str("symbol engine object key does not match its full digest scope")
            }
            Self::SourceBlockMismatch => {
                formatter.write_str("symbol belongs to an unsupported source block")
            }
            Self::EncodingSymbolKindMismatch => {
                formatter.write_str("symbol kind does not match its encoding symbol identifier")
            }
            Self::SymbolSizeMismatch { offered, expected } => write!(
                formatter,
                "symbol has {offered} bytes; profile requires {expected}"
            ),
            Self::DecodeBudgetExceeded { offered, maximum } => write!(
                formatter,
                "decode offered {offered} symbols; profile permits {maximum}"
            ),
            Self::AuthenticationRejected => {
                formatter.write_str("symbol authentication did not verify")
            }
            Self::UnrecoverableRegion {
                scope,
                symbols_available,
                symbols_required,
                repair_budget_consumed,
            } => write!(
                formatter,
                "microsegment region {:?} is unrecoverable: {symbols_available} symbols \
                 available of {symbols_required} required after consuming \
                 {repair_budget_consumed} repair symbols",
                scope.segment_digest(),
            ),
            Self::DecodeFailed => {
                formatter.write_str("RaptorQ could not reconstruct the source bytes")
            }
            Self::CandidateLengthMismatch => {
                formatter.write_str("decoded candidate length differs from its scope")
            }
            Self::CandidateCommitmentMismatch => formatter
                .write_str("decoded candidate differs from the original segment commitments"),
            Self::CandidateStructureMismatch => {
                formatter.write_str("decoded candidate failed canonical microsegment verification")
            }
            Self::ManifestScopeMismatch => formatter
                .write_str("repair scope disagrees with the authenticated segment manifest"),
            Self::ManifestRealityMismatch => formatter
                .write_str("candidate segment does not match authenticated manifest reality"),
            Self::ManifestIdentityUnavailable => {
                formatter.write_str("authenticated manifest identity cannot be derived")
            }
            Self::AuthorityHeadMoved => {
                formatter.write_str("repair basis head is stale; candidate was not published")
            }
            Self::RetentionExpired => {
                formatter.write_str("retention no longer permits the repaired placement")
            }
            Self::PlacementPublicationRefused => {
                formatter.write_str("verified repair placement could not be published")
            }
            Self::RepairReservationRefused => {
                formatter.write_str("repair permit reservation was refused")
            }
            Self::RepairSettlementRefused => {
                formatter.write_str("repair permit settlement was refused")
            }
            Self::AeadVerifierRequired => formatter.write_str(
                "DUR-014 reconstruction requires an AEAD verifier; digest agreement alone is not authentication",
            ),
            Self::AeadVerifierNotPermitted => formatter.write_str(
                "an AEAD verifier was offered for a checkpoint class that carries no ciphertext",
            ),
            Self::AeadUnauthenticated => formatter.write_str(
                "the decoded checkpoint candidate did not authenticate under the offered key",
            ),
        }
    }
}

impl Error for RaptorRefusal {}

/// Encodes a canonical microsegment with the registered `DUR-016` (`microsegment_v1`) profile.
///
/// The strict security context signs every emitted symbol.  The profile scope
/// is then checked independently before a receiver allocates decoder state.
pub fn protect_microsegment(
    bytes: &[u8],
    limits: &SegmentLimits,
    security: &SecurityContext,
) -> Result<ProtectedMicrosegment, RaptorRefusal> {
    protect_segment(
        bytes,
        limits,
        RaptorSegmentTier::MicrosegmentV1,
        DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
        security,
    )
}

/// Encodes a canonical object-fabric segment with an explicit registered
/// [`RaptorSegmentTier`] (`DUR-016` microsegment or `DUR-002` medium/large
/// striped segment) and bounded repair overhead ratio (`50..=500` per-mille).
pub fn protect_segment(
    bytes: &[u8],
    limits: &SegmentLimits,
    tier: RaptorSegmentTier,
    repair_overhead_per_mille: u16,
    security: &SecurityContext,
) -> Result<ProtectedMicrosegment, RaptorRefusal> {
    let reader = MicrosegmentReader::open(bytes, &CryptoDigest, limits)
        .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
    let max_bytes = tier.max_source_bytes();
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(RaptorRefusal::SourceTooLarge {
            offered: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            maximum: u64::try_from(max_bytes).unwrap_or(u64::MAX),
        });
    }
    let first_block_len = bytes.len().min(tier.max_block_bytes());
    let first_block_k = u16::try_from(first_block_len.div_ceil(usize::from(tier.symbol_bytes())))
        .map_err(|_| RaptorRefusal::SourceTooLarge {
        offered: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        maximum: u64::try_from(max_bytes).unwrap_or(u64::MAX),
    })?;
    let repair_per_block = tier.repair_symbols_for_block(first_block_k, repair_overhead_per_mille);
    let scope = MicrosegmentScope::from_verified_reader_for_tier(
        &reader,
        bytes.len(),
        tier,
        repair_per_block,
    )?;
    let num_blocks = scope.source_blocks()?;
    let total_source = scope.total_source_symbols()?;
    let mut encoder = EncodingPipeline::new(encoding_config_for(tier), symbol_pool_for(tier));
    let expected_cap = usize::try_from(total_source)
        .unwrap_or(0)
        .saturating_add(usize::from(num_blocks).saturating_mul(usize::from(repair_per_block)));
    let mut symbols = Vec::with_capacity(expected_cap);
    for encoded in encoder.encode_with_repair(
        scope.engine_object_id(),
        bytes,
        usize::from(repair_per_block),
    ) {
        let symbol = encoded
            .map_err(|_| RaptorRefusal::DecodeFailed)?
            .into_symbol();
        symbols.push(ScopedSymbol {
            scope: scope.clone(),
            tag: security.sign_symbol_tag(&symbol),
            symbol,
        });
    }
    let max_decode = tier.max_decode_symbols();
    if symbols.len() > max_decode {
        return Err(RaptorRefusal::DecodeBudgetExceeded {
            offered: symbols.len(),
            maximum: max_decode,
        });
    }
    Ok(ProtectedMicrosegment { scope, symbols })
}

/// What one more symbol did for its block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fed {
    /// The decoder keeps the symbol. The block has no solution yet.
    Kept,
    /// The decoder had the symbol already.
    Duplicate,
    /// The block is solved and needs no further symbol.
    BlockSolved,
}

/// Gives the decoder one more symbol.
///
/// The decoder solves a block as soon as it has as many symbols as the block has source symbols.
/// About one such set in a hundred has no solution (RFC 6330). The decoder then answers
/// `InsufficientRank`, keeps what it has, and solves again with the next symbol. So this answer asks
/// for one more symbol; it does not say that the block is lost. When the symbols run out,
/// `into_data` refuses.
pub(crate) fn feed(
    decoder: &mut DecodingPipeline,
    symbol: Symbol,
    tag: AuthenticationTag,
) -> Result<Fed, RaptorRefusal> {
    match decoder
        .feed(AuthenticatedSymbol::from_parts(symbol, tag))
        .map_err(|_| RaptorRefusal::DecodeFailed)?
    {
        SymbolAcceptResult::Accepted { .. }
        | SymbolAcceptResult::DecodingStarted { .. }
        | SymbolAcceptResult::Rejected(RejectReason::InsufficientRank) => Ok(Fed::Kept),
        SymbolAcceptResult::Duplicate => Ok(Fed::Duplicate),
        SymbolAcceptResult::BlockComplete { .. } => Ok(Fed::BlockSolved),
        SymbolAcceptResult::Rejected(RejectReason::AuthenticationFailed) => {
            Err(RaptorRefusal::AuthenticationRejected)
        }
        SymbolAcceptResult::Rejected(_) => Err(RaptorRefusal::DecodeFailed),
    }
}

/// Reconstructs into quarantine and re-verifies every original segment commitment
/// across all registered single-block and multi-block `RaptorSegmentTier`s.
pub fn reconstruct_microsegment(
    expected: &MicrosegmentScope,
    symbols: &[ScopedSymbol],
    limits: &SegmentLimits,
    security: &SecurityContext,
) -> Result<VerifiedMicrosegment, RaptorRefusal> {
    let tier = expected.tier();
    let num_blocks = expected.source_blocks()?;
    let max_k = expected.source_symbols()?;
    let max_decode = tier.max_decode_symbols();
    if symbols.len() > max_decode {
        return Err(RaptorRefusal::DecodeBudgetExceeded {
            offered: symbols.len(),
            maximum: max_decode,
        });
    }
    let mut decoder = DecodingPipeline::with_auth(decoding_config_for(tier), security.clone());
    decoder
        .set_object_params(ObjectParams::new(
            expected.engine_object_id(),
            expected.source_len(),
            tier.symbol_bytes(),
            u16::from(num_blocks),
            max_k,
        ))
        .map_err(|_| RaptorRefusal::DecodeFailed)?;
    let mut completed = [false; 4];
    let mut completed_blocks = 0_u8;
    let mut per_block_available = [0_usize; 4];
    let mut per_block_repair = [0_usize; 4];
    for scoped in symbols {
        validate_symbol(expected, scoped)?;
        let sbn = scoped.symbol.id().sbn();
        let sbn_idx = usize::from(sbn);
        if completed[sbn_idx] {
            continue;
        }
        match feed(&mut decoder, scoped.symbol.clone(), scoped.tag)? {
            Fed::Kept => {
                per_block_available[sbn_idx] = per_block_available[sbn_idx].saturating_add(1);
                if !scoped.symbol().kind().is_source() {
                    per_block_repair[sbn_idx] = per_block_repair[sbn_idx].saturating_add(1);
                }
            }
            Fed::Duplicate => {}
            Fed::BlockSolved => {
                if !completed[sbn_idx] {
                    completed[sbn_idx] = true;
                    completed_blocks = completed_blocks.saturating_add(1);
                }
                if completed_blocks == num_blocks {
                    break;
                }
            }
        }
    }
    let bytes = match decoder.into_data() {
        Ok(bytes) => bytes,
        Err(_) => {
            let declared_repair = usize::from(expected.repair_symbols_per_block());
            for sbn in 0..num_blocks {
                let idx = usize::from(sbn);
                let required = expected.block_source_symbols(sbn)?;
                if !completed[idx]
                    && per_block_repair[idx] == declared_repair
                    && per_block_available[idx] < usize::from(required)
                {
                    return Err(RaptorRefusal::UnrecoverableRegion {
                        scope: expected.clone(),
                        symbols_available: per_block_available[idx],
                        symbols_required: required,
                        repair_budget_consumed: per_block_repair[idx],
                    });
                }
            }
            return Err(RaptorRefusal::DecodeFailed);
        }
    };
    // DEFENSIVE, NOT INPUT-REACHABLE -- same argument as the checkpoint chain.
    // `ObjectParams` above carries `expected.source_len()`, which is exactly
    // what this compares against, so only an engine breaking its own contract
    // reaches this arm. Uncovered on purpose (frankengit-zrxa).
    if u64::try_from(bytes.len()).ok() != Some(expected.source_len()) {
        return Err(RaptorRefusal::CandidateLengthMismatch);
    }
    let reader = MicrosegmentReader::open(&bytes, &CryptoDigest, limits)
        .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
    let candidate_scope = MicrosegmentScope::from_verified_reader_for_tier(
        &reader,
        bytes.len(),
        tier,
        expected.repair_symbols_per_block(),
    )?;
    if candidate_scope != *expected {
        return Err(RaptorRefusal::CandidateCommitmentMismatch);
    }
    Ok(VerifiedMicrosegment {
        scope: candidate_scope,
        bytes,
    })
}

/// Authority-and-placement seam used after quarantine verification succeeds.
///
/// Storage listing never reaches this trait.  The implementation must read the
/// current authority/retention basis and perform a root-last placement publish.
pub trait RepairPlacementAuthority {
    /// Revalidates current authority and retention immediately before publication.
    fn revalidate(
        &self,
        manifest: &SegmentManifest,
        authority_basis: RepositoryAuthorityHeadId,
    ) -> AuthorityRevalidation;

    /// Publishes only a verified candidate under the revalidated authority basis.
    ///
    /// An `Ok(())` result means that the supplied manifest's existing identity
    /// is the placement identity. Implementations use body-first, root-last
    /// publication and return `Err` without partial visibility.
    fn publish_verified(
        &self,
        candidate: &VerifiedMicrosegment,
        manifest: &SegmentManifest,
        authority_basis: RepositoryAuthorityHeadId,
    ) -> Result<(), RaptorRefusal>;
}

/// Immutable authority inputs for one repair attempt.
#[derive(Clone, Copy)]
pub struct RepairPlan<'a> {
    /// The scope retained with the protected microsegment symbols.
    pub expected: &'a MicrosegmentScope,
    /// The authenticated location manifest; physical listings are not accepted.
    pub manifest: &'a SegmentManifest,
    /// The authority head against which the repair was planned.
    pub authority_basis: RepositoryAuthorityHeadId,
}

/// Quarantine repair followed by current-authority revalidation and publication.
pub fn repair_microsegment(
    plan: RepairPlan<'_>,
    symbols: &[ScopedSymbol],
    limits: &SegmentLimits,
    security: &SecurityContext,
    ledger: &ObligationLedger,
    budget: BudgetGrant,
    authority: &impl RepairPlacementAuthority,
) -> Result<SegmentManifestId, RaptorRefusal> {
    // UNREACHABLE BY CONSTRUCTION, caller-independent -- and the analysis is
    // worth keeping because the guard looks input-driven and is not.
    // `identity()` (fgit-object-fabric fabric.rs:620) fails only if `encode()`
    // fails or the domain check fails.
    //   * The domain check cannot fail: `identity()` passes
    //     `IdentityDomain::SegmentManifest` literally, and
    //     `from_internal_object_id` refuses only a MISMATCHED domain
    //     (fgit-types identity.rs:262).
    //   * `encode()` refuses only namespace > u16::MAX, entries > u32::MAX, or
    //     placements > u32::MAX -- and every construction path validates FIRST
    //     against strictly tighter bounds: `validate_manifest_parts`
    //     (fabric.rs:676) caps namespace at min(max_namespace_bytes, u16::MAX)
    //     and entries/placements at the `ManifestLimits` values, 256 / 65_536 /
    //     256 by default. The wire format also reads the namespace length as a
    //     u16, so a decoded manifest cannot exceed it either.
    // No `SegmentManifest` that can exist reaches this arm. Uncovered on
    // purpose (frankengit-zrxa); a fixture would have to fake a manifest whose
    // fields are private and validated on every path in.
    let manifest_id = match plan.manifest.identity() {
        Ok(identity) => identity,
        Err(_) => {
            let _receipt = budget.release();
            return Err(RaptorRefusal::ManifestIdentityUnavailable);
        }
    };
    if plan.manifest.namespace() != plan.expected.namespace()
        || plan.manifest.segment_digest() != plan.expected.segment_digest()
    {
        let _receipt = budget.release();
        return Err(RaptorRefusal::ManifestScopeMismatch);
    }
    let source_symbols = match plan.expected.total_source_symbols() {
        Ok(count) => count,
        Err(refusal) => {
            let _receipt = budget.release();
            return Err(refusal);
        }
    };
    let decode_budget_symbols = match u32::try_from(symbols.len()) {
        Ok(count) => count,
        Err(_) => {
            let _receipt = budget.release();
            return Err(RaptorRefusal::DecodeBudgetExceeded {
                offered: symbols.len(),
                maximum: plan.expected.tier().max_decode_symbols(),
            });
        }
    };
    // NOT EXERCISABLE THROUGH THE CURRENT SOLE CALLER, and the distinction
    // matters: this one is caller-DEPENDENT, unlike the two below.
    // `reserve` refuses when a grade in `RepairPermit::REQUIRED_GRADES`
    // (`fgit-resource` kinds.rs:915 -- `[Bytes, CpuMicros]`) is zero in the
    // grant. The only production caller is `fgit-repair` (lib.rs:795), which
    // passes a `ScrubProfile` budget, and `ScrubProfile::new` already rejects a
    // zero over `[Grade::Bytes, Grade::CpuMicros]` (fgit-repair lib.rs:131) --
    // the SAME two grades. The profile constructor therefore pre-empts this
    // refusal today.
    //
    // `repair_microsegment` is `pub` and takes `budget` as a parameter, so a
    // second caller supplying a zero-grade grant reaches this immediately. It
    // is uncovered because nothing can currently reach it, NOT because it
    // cannot be reached (frankengit-zrxa, frankengit-0om4).
    let reservation = ledger
        .reserve::<RepairPermit>(
            RepairRequest {
                target: manifest_id,
                decode_budget_symbols,
                source_symbols,
            },
            budget,
        )
        .map_err(|_| RaptorRefusal::RepairReservationRefused)?;
    let spent = reservation.reserved();
    let candidate = match reconstruct_microsegment(plan.expected, symbols, limits, security) {
        Ok(candidate) => candidate,
        Err(refusal) => {
            settle_abort(reservation, RepairAbortReason::DecodeFailed, &spent)?;
            return Err(refusal);
        }
    };
    let reader = match MicrosegmentReader::open(candidate.bytes(), &CryptoDigest, limits) {
        Ok(reader) => reader,
        Err(_) => {
            settle_abort(reservation, RepairAbortReason::CommitmentMismatch, &spent)?;
            return Err(RaptorRefusal::CandidateStructureMismatch);
        }
    };
    if plan.manifest.verify_segment_reality(&reader).is_err() {
        settle_abort(reservation, RepairAbortReason::CommitmentMismatch, &spent)?;
        return Err(RaptorRefusal::ManifestRealityMismatch);
    }
    match authority.revalidate(plan.manifest, plan.authority_basis) {
        AuthorityRevalidation::StillCurrent => {}
        AuthorityRevalidation::HeadMoved => {
            settle_abort(reservation, RepairAbortReason::AuthorityMoved, &spent)?;
            return Err(RaptorRefusal::AuthorityHeadMoved);
        }
        AuthorityRevalidation::RetentionExpired => {
            settle_abort(reservation, RepairAbortReason::RetentionExpired, &spent)?;
            return Err(RaptorRefusal::RetentionExpired);
        }
    }
    // UNREACHABLE BY CONSTRUCTION, caller-independent. `spent` is
    // `reservation.reserved()`, taken above, and `can_settle(actual)` is
    // `self.reserved().first_deficit(actual)` (fgit-resource twophase.rs:409),
    // where `first_deficit` yields `Some` only where `available < requested`
    // (algebra.rs:231). This compares the reservation against ITSELF, so no
    // grade can be short and no caller can change that. Kept as a
    // fail-closed guard against a future change that makes `spent` a real
    // measurement rather than the reservation (frankengit-zrxa).
    if reservation.can_settle(&spent).is_err() {
        let _settled = reservation.abort_unused(RepairNotPublished {
            reason: RepairAbortReason::PlacementWriteFailed,
        });
        return Err(RaptorRefusal::RepairSettlementRefused);
    }
    match authority.publish_verified(&candidate, plan.manifest, plan.authority_basis) {
        Ok(()) => {}
        Err(_) => {
            settle_abort(reservation, RepairAbortReason::PlacementWriteFailed, &spent)?;
            return Err(RaptorRefusal::PlacementPublicationRefused);
        }
    }
    let placement = manifest_id;
    // UNREACHABLE BY CONSTRUCTION, caller-independent. `RepairPublished::verified`
    // refuses only on its first three arguments, and all three are passed here
    // as literal accepting constants. The `Err` arm below is therefore dead
    // until one of them becomes a computed value -- which is exactly when it
    // starts earning its keep (frankengit-zrxa).
    let receipt = match RepairPublished::verified(
        DecodeOutcome::Succeeded,
        CommitmentCheck::AllVerified,
        AuthorityRevalidation::StillCurrent,
        placement,
        plan.authority_basis,
    ) {
        Ok(receipt) => receipt,
        Err(_) => {
            settle_abort(reservation, RepairAbortReason::CommitmentMismatch, &spent)?;
            return Err(RaptorRefusal::RepairSettlementRefused);
        }
    };
    let _settled = reservation
        .commit_internal(receipt, &spent)
        .map_err(|failure| {
            let _settled = failure.into_obligation().abort_unused(RepairNotPublished {
                reason: RepairAbortReason::PlacementWriteFailed,
            });
            RaptorRefusal::RepairSettlementRefused
        })?;
    Ok(placement)
}

fn settle_abort(
    reservation: fgit_resource::ReservedObligation<RepairPermit>,
    reason: RepairAbortReason,
    spent: &ResourceVector,
) -> Result<(), RaptorRefusal> {
    reservation
        .can_settle(spent)
        .map_err(|_| RaptorRefusal::RepairSettlementRefused)?;
    reservation
        .abort(RepairNotPublished { reason }, spent)
        .map(|_| ())
        .map_err(|failure| {
            let _settled = failure
                .into_obligation()
                .abort_unused(RepairNotPublished { reason });
            RaptorRefusal::RepairSettlementRefused
        })
}

fn validate_symbol(
    expected: &MicrosegmentScope,
    scoped: &ScopedSymbol,
) -> Result<(), RaptorRefusal> {
    if scoped.scope != *expected {
        return Err(RaptorRefusal::ScopeMismatch);
    }
    let id = scoped.symbol.id();
    if id.object_id() != expected.engine_object_id() {
        return Err(RaptorRefusal::EngineObjectIdMismatch);
    }
    let block_source_symbols = expected.block_source_symbols(id.sbn())?;
    let source = id.is_source(u32::from(block_source_symbols));
    if source != scoped.symbol.kind().is_source() {
        return Err(RaptorRefusal::EncodingSymbolKindMismatch);
    }
    let expected_size = usize::from(expected.tier().symbol_bytes());
    if scoped.symbol.len() != expected_size {
        return Err(RaptorRefusal::SymbolSizeMismatch {
            offered: scoped.symbol.len(),
            expected: expected_size,
        });
    }
    Ok(())
}

pub(crate) const fn encoding_config() -> EncodingConfig {
    encoding_config_for(RaptorSegmentTier::MicrosegmentV1)
}

pub(crate) const fn encoding_config_for(tier: RaptorSegmentTier) -> EncodingConfig {
    EncodingConfig {
        repair_overhead: 1.0,
        max_block_size: tier.max_block_bytes(),
        symbol_size: tier.symbol_bytes(),
        encoding_parallelism: 1,
        decoding_parallelism: 1,
    }
}

pub(crate) const fn decoding_config() -> DecodingConfig {
    decoding_config_for(RaptorSegmentTier::MicrosegmentV1)
}

pub(crate) const fn decoding_config_for(tier: RaptorSegmentTier) -> DecodingConfig {
    DecodingConfig {
        symbol_size: tier.symbol_bytes(),
        max_block_size: tier.max_block_bytes(),
        repair_overhead: 1.0,
        min_overhead: 0,
        max_buffered_symbols: tier.max_symbols_per_block(),
        block_timeout: Duration::from_secs(30),
        verify_auth: true,
    }
}

pub(crate) fn symbol_pool() -> SymbolPool {
    symbol_pool_for(RaptorSegmentTier::MicrosegmentV1)
}

pub(crate) fn symbol_pool_for(tier: RaptorSegmentTier) -> SymbolPool {
    let max_symbols = tier.max_decode_symbols();
    SymbolPool::new_with_pool_id(
        PoolConfig::new(tier.symbol_bytes(), max_symbols, max_symbols, false, 0),
        0,
    )
}

// Non-production fixture identity: this reserved tag deliberately has no registered digest width.
const FIXTURE_ALGORITHM_CODE_POINT: u16 = 0xfff1;
const _: () = assert!(FIXTURE_ALGORITHM_CODE_POINT >= 0xfff0);

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use fgit_object_fabric::fabric::{ManifestLimits, SegmentManifest as FabricManifest};
    use fgit_object_fabric::{
        DigestAlgorithm, MicrosegmentBuilder, ObjectEnvelope, ObjectKind, SegmentRecordInput,
    };
    use fgit_resource::{Grade, LeakDisposition, RegionId};
    use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, GitOid, GitOidSha1};

    use super::*;
    // Not imported by the parent: production reads symbol ids and kinds,
    // never constructs them. The forgeries below have to.
    use asupersync::types::{SymbolId, SymbolKind};

    fn canonical_segment() -> Vec<u8> {
        // Delegates so a second, DIFFERENT segment can be built for the
        // scope-divergence probe. The arguments reproduce the original literals
        // exactly, so every existing caller gets byte-identical output.
        segment_with(b"raptorq protected canonical microsegment", 7)
    }

    fn segment_with(payload: &[u8], oid_fill: u8) -> Vec<u8> {
        segment_with_limits(payload, oid_fill, SegmentLimits::default())
    }

    fn segment_with_limits(payload: &[u8], oid_fill: u8, limits: SegmentLimits) -> Vec<u8> {
        let digest = CryptoDigest;
        let envelope = ObjectEnvelope::new(
            b"tenant-a".to_vec(),
            GitOid::Sha1(GitOidSha1::from_bytes([oid_fill; GitOidSha1::LEN])),
            ObjectKind::Blob,
            u64::try_from(payload.len()).expect("test payload length fits u64"),
            digest
                .payload_commitment(ObjectKind::Blob, payload)
                .expect("test payload has a native commitment"),
            b"canonical-codec".to_vec(),
            [9; 32],
            None,
            &limits,
        )
        .expect("test envelope is canonical");
        let mut builder = MicrosegmentBuilder::new(&digest, limits);
        builder
            .push(SegmentRecordInput {
                envelope,
                payload: payload.to_vec(),
            })
            .expect("test record is canonical");
        builder
            .build()
            .expect("test microsegment builds")
            .as_bytes()
            .to_vec()
    }

    fn security() -> SecurityContext {
        SecurityContext::for_testing(24)
    }

    fn lossy_symbols(protected: &ProtectedMicrosegment) -> Vec<ScopedSymbol> {
        protected
            .symbols()
            .iter()
            .filter(|scoped| !(scoped.symbol.kind().is_source() && scoped.symbol.id().esi() < 2))
            .cloned()
            .collect()
    }

    fn manifest(bytes: &[u8]) -> SegmentManifest {
        let limits = SegmentLimits::default();
        let reader = MicrosegmentReader::open(bytes, &CryptoDigest, &limits)
            .expect("test microsegment verifies");
        SegmentManifest::from_verified_segment(&reader, Vec::new(), &ManifestLimits::default())
            .expect("test manifest comes from verified reality")
    }

    fn head(value: u8) -> RepositoryAuthorityHeadId {
        RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(FIXTURE_ALGORITHM_CODE_POINT)
                .expect("nonzero corpus fixture algorithm slot"),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[value; 32]).expect("32-byte corpus fixture body"),
        )
    }

    fn ledger(region: u64) -> ObligationLedger {
        ObligationLedger::root(
            RegionId::new(region),
            LeakDisposition::RecordAndContinue,
            ResourceVector::from_grades(&[(Grade::Bytes, 16_384), (Grade::CpuMicros, 1_000)]),
        )
    }

    #[derive(Debug)]
    struct TestAuthority {
        revalidation: AuthorityRevalidation,
        published: Cell<bool>,
    }

    impl RepairPlacementAuthority for TestAuthority {
        fn revalidate(
            &self,
            _manifest: &SegmentManifest,
            _authority_basis: RepositoryAuthorityHeadId,
        ) -> AuthorityRevalidation {
            self.revalidation
        }

        fn publish_verified(
            &self,
            _candidate: &VerifiedMicrosegment,
            _manifest: &SegmentManifest,
            _authority_basis: RepositoryAuthorityHeadId,
        ) -> Result<(), RaptorRefusal> {
            self.published.set(true);
            Ok(())
        }
    }

    #[test]
    fn encode_lose_symbols_repair_and_verify_byte_identical_microsegment() {
        let bytes = canonical_segment();
        let security = security();
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        let repaired = reconstruct_microsegment(
            protected.scope(),
            &lossy_symbols(&protected),
            &SegmentLimits::default(),
            &security,
        )
        .expect("repair symbols reconstruct the missing source symbols");
        assert_eq!(repaired.bytes(), bytes);
        assert_eq!(repaired.scope(), protected.scope());
    }

    #[test]
    fn wrong_scope_is_refused_before_decode_and_matching_scope_proceeds() {
        let bytes = canonical_segment();
        let security = security();
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        assert!(
            reconstruct_microsegment(
                protected.scope(),
                protected.symbols(),
                &SegmentLimits::default(),
                &security,
            )
            .is_ok()
        );
        let mut injected = protected.symbols().to_vec();
        injected[0].scope.namespace = b"tenant-b".to_vec();
        assert_eq!(
            reconstruct_microsegment(
                protected.scope(),
                &injected,
                &SegmentLimits::default(),
                &security,
            ),
            Err(RaptorRefusal::ScopeMismatch)
        );
    }

    #[test]
    fn corrupt_symbol_is_not_accepted_and_the_signed_twin_proceeds() {
        let bytes = canonical_segment();
        let security = security();
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        assert!(
            reconstruct_microsegment(
                protected.scope(),
                protected.symbols(),
                &SegmentLimits::default(),
                &security,
            )
            .is_ok()
        );
        let mut corrupt = protected.symbols().to_vec();
        corrupt[0].symbol.data_mut()[0] ^= 1;
        assert_eq!(
            reconstruct_microsegment(
                protected.scope(),
                &corrupt,
                &SegmentLimits::default(),
                &security,
            ),
            Err(RaptorRefusal::AuthenticationRejected)
        );
    }

    #[test]
    fn profile_encoding_is_deterministic_for_identical_scope_and_key() {
        let bytes = canonical_segment();
        let security = security();
        let first = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("first encoding succeeds");
        let second = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("second encoding succeeds");
        assert_eq!(first.scope(), second.scope());
        assert_eq!(first.symbols().len(), second.symbols().len());
        for (left, right) in first.symbols().iter().zip(second.symbols()) {
            assert_eq!(left.symbol, right.symbol);
            assert_eq!(left.tag, right.tag);
        }
    }

    #[test]
    fn stale_repair_is_discarded_and_current_authority_publishes_verified_candidate() {
        let bytes = canonical_segment();
        let security = security();
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        let manifest = manifest(&bytes);
        let plan = RepairPlan {
            expected: protected.scope(),
            manifest: &manifest,
            authority_basis: head(5),
        };
        let stale_ledger = ledger(1);
        let stale_authority = TestAuthority {
            revalidation: AuthorityRevalidation::HeadMoved,
            published: Cell::new(false),
        };
        let stale_budget = stale_ledger
            .grant(ResourceVector::from_grades(&[
                (Grade::Bytes, 4096),
                (Grade::CpuMicros, 100),
            ]))
            .expect("test repair budget is available");
        assert_eq!(
            repair_microsegment(
                plan,
                &lossy_symbols(&protected),
                &SegmentLimits::default(),
                &security,
                &stale_ledger,
                stale_budget,
                &stale_authority,
            ),
            Err(RaptorRefusal::AuthorityHeadMoved)
        );
        assert!(!stale_authority.published.get());
        assert!(stale_ledger.close().is_quiescent());

        let current_ledger = ledger(2);
        let current_authority = TestAuthority {
            revalidation: AuthorityRevalidation::StillCurrent,
            published: Cell::new(false),
        };
        let current_budget = current_ledger
            .grant(ResourceVector::from_grades(&[
                (Grade::Bytes, 4096),
                (Grade::CpuMicros, 100),
            ]))
            .expect("test repair budget is available");
        let placement = repair_microsegment(
            plan,
            &lossy_symbols(&protected),
            &SegmentLimits::default(),
            &security,
            &current_ledger,
            current_budget,
            &current_authority,
        )
        .expect("current authority permits verified repair publication");
        assert_eq!(placement, manifest.identity().expect("manifest identifies"));
        assert!(current_authority.published.get());
        assert!(current_ledger.close().is_quiescent());
    }

    /// The microsegment twins of the checkpoint accept-chain probes.
    ///
    /// These are NOT redundant with the ones in `checkpoint.rs`. The two chains
    /// are byte-for-byte indistinguishable from their refusals, payload
    /// included, because `CheckpointRaptorProfile::SYMBOL_BYTES` and
    /// `MicrosegmentRaptorProfile::SYMBOL_BYTES` are both 128. The only thing
    /// that tells the two sites apart is which entry point the caller invoked,
    /// so a probe against one chain says nothing about the other. If either
    /// profile constant ever diverges, these are the tests that keep the split
    /// honest.
    fn forged_scoped(
        scope: &MicrosegmentScope,
        sbn: u8,
        esi: u32,
        len: usize,
        kind: SymbolKind,
        security: &SecurityContext,
    ) -> ScopedSymbol {
        let data = vec![0x5a_u8; len];
        let symbol = Symbol::from_slice(
            SymbolId::new(scope.engine_object_id(), sbn, esi),
            &data,
            kind,
        );
        ScopedSymbol {
            scope: scope.clone(),
            tag: security.sign_symbol_tag(&symbol),
            symbol,
        }
    }

    #[test]
    fn a_microsegment_symbol_naming_a_second_source_block_is_refused_for_that_reason() {
        let security = security();
        let protected =
            protect_microsegment(&canonical_segment(), &SegmentLimits::default(), &security)
                .expect("canonical microsegment is profile-admitted");
        let scope = protected.scope();
        let size = usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES);

        let refusal = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                1,
                0,
                size,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            matches!(refusal, Err(RaptorRefusal::SourceBlockMismatch)),
            "a non-zero source block number must refuse as SourceBlockMismatch, got {refusal:?}"
        );

        let twin = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                0,
                size,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            !matches!(twin, Err(RaptorRefusal::SourceBlockMismatch)),
            "sbn 0 must clear the source-block guard on the microsegment chain too"
        );
    }

    #[test]
    fn a_microsegment_repair_symbol_in_a_source_slot_is_refused_as_a_kind_mismatch() {
        let security = security();
        let protected =
            protect_microsegment(&canonical_segment(), &SegmentLimits::default(), &security)
                .expect("canonical microsegment is profile-admitted");
        let scope = protected.scope();
        let size = usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES);
        let source_symbols = scope
            .source_symbols()
            .expect("a protected scope counts its source symbols");
        assert!(
            source_symbols > 0,
            "the denominator must be non-zero or esi 0 would not name a source slot"
        );

        let refusal = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                0,
                size,
                SymbolKind::Repair,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            matches!(refusal, Err(RaptorRefusal::EncodingSymbolKindMismatch)),
            "a repair-kind symbol in a source slot must refuse as EncodingSymbolKindMismatch, got {refusal:?}"
        );

        let twin = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                0,
                size,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            !matches!(twin, Err(RaptorRefusal::EncodingSymbolKindMismatch)),
            "an agreeing kind must clear the guard; it is keyed on the disagreement"
        );
    }

    #[test]
    fn a_short_microsegment_symbol_is_refused_with_both_sizes_named() {
        let security = security();
        let protected =
            protect_microsegment(&canonical_segment(), &SegmentLimits::default(), &security)
                .expect("canonical microsegment is profile-admitted");
        let scope = protected.scope();
        let size = usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES);

        let refusal = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                0,
                size - 1,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        match refusal {
            Err(RaptorRefusal::SymbolSizeMismatch { offered, expected }) => {
                assert_eq!(offered, size - 1, "the refusal must name the offered size");
                assert_eq!(
                    expected, size,
                    "the refusal must name this profile's symbol size"
                );
            }
            other => panic!("a short symbol must refuse as SymbolSizeMismatch, got {other:?}"),
        }
    }

    /// `protect_microsegment` refuses bytes that are not a readable segment
    /// before it derives a scope, so a malformed source can never acquire an
    /// identity it would then be encoded under.
    #[test]
    fn bytes_that_are_not_a_readable_segment_are_refused_before_a_scope_exists() {
        let security = security();
        let limits = SegmentLimits::default();

        let refusal = protect_microsegment(b"not a canonical microsegment", &limits, &security);
        assert!(
            matches!(refusal, Err(RaptorRefusal::SourceSegmentInvalid)),
            "unreadable source bytes must refuse as SourceSegmentInvalid, got {refusal:?}"
        );

        // Permitted twin: the canonical builder's output protects, so the guard
        // discriminates on readability rather than refusing every input.
        protect_microsegment(&canonical_segment(), &limits, &security)
            .expect("a canonical segment must still protect");
    }

    /// The SECOND axis of the kind guard, which the probe above does not reach.
    ///
    /// `validate_symbol` compares `id.is_source(k)` against
    /// `kind().is_source()` -- a DISAGREEMENT test, so it has two directions and
    /// a probe from one side leaves the other uncharacterised. The test above
    /// puts a repair-kind symbol in a source slot; this one puts a source-kind
    /// symbol in a repair slot (`esi >= k`, since `is_source` is `esi < k`).
    ///
    /// Both matter: an implementation that only checked "repair symbols must not
    /// claim source slots" would pass the first probe and fail this one.
    #[test]
    fn a_source_kind_microsegment_symbol_in_a_repair_slot_is_refused_the_same_way() {
        let security = security();
        let protected =
            protect_microsegment(&canonical_segment(), &SegmentLimits::default(), &security)
                .expect("canonical microsegment is profile-admitted");
        let scope = protected.scope();
        let size = usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES);
        let source_symbols = scope
            .source_symbols()
            .expect("a protected scope counts its source symbols");
        // The first repair slot. `is_source` is `esi < k`, so this is the exact
        // boundary at which the id stops claiming to be a source symbol.
        let repair_slot = u32::from(source_symbols);

        let refusal = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                repair_slot,
                size,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            matches!(refusal, Err(RaptorRefusal::EncodingSymbolKindMismatch)),
            "a source-kind symbol in a repair slot must refuse as EncodingSymbolKindMismatch, got {refusal:?}"
        );

        // Permitted twin at the exact boundary: same slot, kind corrected.
        let twin = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                repair_slot,
                size,
                SymbolKind::Repair,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            !matches!(twin, Err(RaptorRefusal::EncodingSymbolKindMismatch)),
            "a repair-kind symbol in a repair slot agrees with its id and must clear the guard"
        );
    }

    /// The oversize direction of the microsegment size guard, for the same
    /// reason as its checkpoint counterpart: the guard is an inequality and the
    /// short-side probe alone would not catch a `len <` implementation.
    #[test]
    fn an_oversized_microsegment_symbol_is_refused_and_reports_its_real_length() {
        let security = security();
        let protected =
            protect_microsegment(&canonical_segment(), &SegmentLimits::default(), &security)
                .expect("canonical microsegment is profile-admitted");
        let scope = protected.scope();
        let size = usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES);

        let refusal = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                0,
                size + 1,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        match refusal {
            Err(RaptorRefusal::SymbolSizeMismatch { offered, expected }) => {
                assert_eq!(
                    offered,
                    size + 1,
                    "the refusal must report the oversized length as offered"
                );
                assert_eq!(expected, size, "the expected size is the profile constant");
            }
            other => panic!("an oversized symbol must refuse as SymbolSizeMismatch, got {other:?}"),
        }
    }

    /// The microsegment twin of the `EngineObjectIdMismatch` probe. Same reason
    /// as every other paired probe in this crate: both profiles use
    /// `SYMBOL_BYTES` = 128, so no refusal payload separates the two chains and
    /// only the entry point does.
    #[test]
    fn a_microsegment_symbol_with_a_foreign_engine_object_id_is_refused() {
        let security = security();
        let victim =
            protect_microsegment(&canonical_segment(), &SegmentLimits::default(), &security)
                .expect("canonical microsegment is profile-admitted");
        let scope = victim.scope();
        let size = usize::from(MicrosegmentRaptorProfile::SYMBOL_BYTES);

        // A fixed object id that is not this scope's. The assertion below is
        // what makes it safe to pick one literally: if it ever collided with
        // the real id the probe would pass while testing nothing, so the
        // collision fails the test loudly instead.
        let foreign_id = ObjectId::new(0xdead_beef_dead_beef, 0xfeed_face_feed_face);
        assert_ne!(
            foreign_id,
            scope.engine_object_id(),
            "the chosen id must differ from the scope's or this probe is vacuous"
        );

        let data = vec![0x5a_u8; size];
        let symbol = Symbol::from_slice(SymbolId::new(foreign_id, 0, 0), &data, SymbolKind::Source);
        let foreign = ScopedSymbol {
            scope: scope.clone(),
            tag: security.sign_symbol_tag(&symbol),
            symbol,
        };

        let refusal =
            reconstruct_microsegment(scope, &[foreign], &SegmentLimits::default(), &security);
        assert!(
            matches!(refusal, Err(RaptorRefusal::EngineObjectIdMismatch)),
            "a foreign engine object id must refuse as EngineObjectIdMismatch, got {refusal:?}"
        );

        let twin = reconstruct_microsegment(
            scope,
            &[forged_scoped(
                scope,
                0,
                0,
                size,
                SymbolKind::Source,
                &security,
            )],
            &SegmentLimits::default(),
            &security,
        );
        assert!(
            !matches!(twin, Err(RaptorRefusal::EngineObjectIdMismatch)),
            "the scope's own engine object id must clear the guard"
        );
    }

    /// `RetentionExpired`, the sibling of the `AuthorityHeadMoved` case that the
    /// stale-repair test already covers.
    ///
    /// I previously recorded this variant as "tested in fgit-resource" and
    /// routed the repair-path gaps to another crate on the grounds that building
    /// a harness here would duplicate one. Both were wrong. The fgit-resource
    /// hits were `AuthorityRevalidation::RetentionExpired` -- a different type
    /// that merely shares the name -- and the harness is right here:
    /// `TestAuthority` already exposes `revalidation` as a plain field, so this
    /// arm is one value away from the arm beside it.
    ///
    /// The two arms settle the reservation with DIFFERENT abort reasons
    /// (`AuthorityMoved` vs `RetentionExpired`), so covering one says nothing
    /// about the other; the ledger-quiescence assertion below is what witnesses
    /// that this arm settles its obligation at all rather than leaking it.
    #[test]
    fn an_expired_retention_refuses_the_repair_and_leaves_no_obligation_open() {
        let bytes = canonical_segment();
        let security = security();
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        let manifest = manifest(&bytes);
        let plan = RepairPlan {
            expected: protected.scope(),
            manifest: &manifest,
            authority_basis: head(5),
        };

        let expired_ledger = ledger(11);
        let expired_authority = TestAuthority {
            revalidation: AuthorityRevalidation::RetentionExpired,
            published: Cell::new(false),
        };
        let expired_budget = expired_ledger
            .grant(ResourceVector::from_grades(&[
                (Grade::Bytes, 4096),
                (Grade::CpuMicros, 100),
            ]))
            .expect("test repair budget is available");

        assert_eq!(
            repair_microsegment(
                plan,
                &lossy_symbols(&protected),
                &SegmentLimits::default(),
                &security,
                &expired_ledger,
                expired_budget,
                &expired_authority,
            ),
            Err(RaptorRefusal::RetentionExpired)
        );
        assert!(
            !expired_authority.published.get(),
            "an expired retention must not publish; the refusal is the whole point"
        );
        assert!(
            expired_ledger.close().is_quiescent(),
            "the reservation must be settled on the retention-expired path, not leaked"
        );
    }

    /// `ManifestScopeMismatch`: a manifest that describes a DIFFERENT segment
    /// than the scope being repaired.
    ///
    /// This guard sits ahead of every decode, so the probe depends on no decoder
    /// behaviour at all -- it is settled entirely by the two accessors the guard
    /// compares.
    #[test]
    fn a_manifest_describing_a_different_segment_is_refused_before_any_decode() {
        let security = security();
        let bytes = canonical_segment();
        let other = segment_with(b"a divergent canonical body for the scope probe", 8);
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        let foreign = manifest(&other);

        // Vacuity guard on exactly what the production check compares.
        assert_ne!(
            foreign.segment_digest(),
            protected.scope().segment_digest(),
            "the two segments must differ or this probe asserts nothing"
        );

        let plan = RepairPlan {
            expected: protected.scope(),
            manifest: &foreign,
            authority_basis: head(6),
        };
        let led = ledger(12);
        let authority = TestAuthority {
            revalidation: AuthorityRevalidation::StillCurrent,
            published: Cell::new(false),
        };
        let budget = led
            .grant(ResourceVector::from_grades(&[
                (Grade::Bytes, 4096),
                (Grade::CpuMicros, 100),
            ]))
            .expect("test repair budget is available");

        assert_eq!(
            repair_microsegment(
                plan,
                &lossy_symbols(&protected),
                &SegmentLimits::default(),
                &security,
                &led,
                budget,
                &authority,
            ),
            Err(RaptorRefusal::ManifestScopeMismatch)
        );
        assert!(
            !authority.published.get(),
            "a mismatched manifest must never reach publication"
        );
        // This arm releases the grant rather than settling a reservation -- it
        // refuses before one is taken -- so quiescence witnesses the release.
        assert!(
            led.close().is_quiescent(),
            "the budget must be released on the scope-mismatch path, not leaked"
        );
    }

    /// `ManifestRealityMismatch`: a manifest that agrees with the scope on
    /// namespace and digest but describes DIFFERENT records.
    ///
    /// This is the arm the scope guard cannot catch. `SegmentManifest::new` is
    /// public and takes namespace, digest and entries independently, so a
    /// manifest can be assembled that clears
    /// `plan.manifest.namespace()/segment_digest()` against the expected scope
    /// and still disagrees with the decoded segment's actual reality. The
    /// entries are borrowed from a second genuinely built manifest rather than
    /// hand-rolled, so `validate_manifest_parts` sees canonical input and the
    /// probe fails at reality verification rather than at construction.
    ///
    /// Unlike the two `Candidate*` arms this bead leaves open, this one sits
    /// after a decode that is already known to succeed -- the existing
    /// stale/current repair test drives the same symbols to a published
    /// placement -- so it rests on an exercised path, not on a prediction about
    /// the decoder.
    #[test]
    fn a_manifest_agreeing_on_digest_but_not_on_records_is_refused_as_a_reality_mismatch() {
        let security = security();
        let bytes = canonical_segment();
        let other = segment_with(b"records that the victim segment does not contain", 9);
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");

        let truthful = manifest(&bytes);
        let divergent = manifest(&other);
        assert_ne!(
            truthful.entries(),
            divergent.entries(),
            "the two segments must describe different records or this probe is vacuous"
        );

        // Victim namespace and digest, stranger entries: clears the scope guard,
        // fails reality.
        let forged = FabricManifest::new(
            truthful.namespace().to_vec(),
            truthful.segment_digest(),
            divergent.entries().to_vec(),
            Vec::new(),
            &ManifestLimits::default(),
        )
        .expect("a manifest with canonical parts must build");
        assert_eq!(
            forged.segment_digest(),
            protected.scope().segment_digest(),
            "the forgery must clear the scope guard, or it would refuse earlier for another reason"
        );

        let plan = RepairPlan {
            expected: protected.scope(),
            manifest: &forged,
            authority_basis: head(7),
        };
        let led = ledger(13);
        let authority = TestAuthority {
            revalidation: AuthorityRevalidation::StillCurrent,
            published: Cell::new(false),
        };
        let budget = led
            .grant(ResourceVector::from_grades(&[
                (Grade::Bytes, 4096),
                (Grade::CpuMicros, 100),
            ]))
            .expect("test repair budget is available");

        assert_eq!(
            repair_microsegment(
                plan,
                &lossy_symbols(&protected),
                &SegmentLimits::default(),
                &security,
                &led,
                budget,
                &authority,
            ),
            Err(RaptorRefusal::ManifestRealityMismatch)
        );
        assert!(
            !authority.published.get(),
            "a manifest that misdescribes the segment must never reach publication"
        );
        assert!(
            led.close().is_quiescent(),
            "this arm settles the reservation via settle_abort; it must not leak it"
        );
    }

    #[test]
    fn wire_round_trip_reconstructs_and_refuses_malformed_or_tampered_payloads() {
        let bytes = canonical_segment();
        let security = security();
        let protected = protect_microsegment(&bytes, &SegmentLimits::default(), &security)
            .expect("canonical microsegment is profile-admitted");
        let wire = protected
            .encode_wire()
            .expect("protected microsegment encodes canonically");

        let decoded =
            ProtectedMicrosegment::decode_wire(&wire).expect("valid wire payload decodes cleanly");
        assert_eq!(decoded.scope(), protected.scope());
        assert_eq!(decoded.symbols().len(), protected.symbols().len());

        let repaired = reconstruct_microsegment(
            decoded.scope(),
            &lossy_symbols(&decoded),
            &SegmentLimits::default(),
            &security,
        )
        .expect("decoded wire symbols reconstruct after source erasures");
        assert_eq!(repaired.bytes(), bytes);

        let mut bad_magic = wire.clone();
        bad_magic[0] ^= 0xff;
        assert_eq!(
            ProtectedMicrosegment::decode_wire(&bad_magic).unwrap_err(),
            RaptorRefusal::CandidateStructureMismatch
        );

        let mut trailing = wire.clone();
        trailing.push(0);
        assert_eq!(
            ProtectedMicrosegment::decode_wire(&trailing).unwrap_err(),
            RaptorRefusal::CandidateStructureMismatch
        );

        assert_eq!(
            ProtectedMicrosegment::decode_wire(&wire[..wire.len() - 1]).unwrap_err(),
            RaptorRefusal::CandidateStructureMismatch
        );

        // Flip a payload byte inside the first symbol (which the decoder must
        // feed before completing the block): structural decode passes because
        // tags are checked during reconstruction, where authentication refuses.
        let mut tampered_symbol = wire;
        let first_symbol_payload_offset =
            8 + 2 + protected.scope().namespace().len() + 8 + 32 + 32 + 4 + 2 + 1 + 4 + 1 + 32 + 2;
        tampered_symbol[first_symbol_payload_offset] ^= 0x01;
        let decoded_tampered = ProtectedMicrosegment::decode_wire(&tampered_symbol)
            .expect("structural wire decode does not claim authenticity");
        assert_eq!(
            reconstruct_microsegment(
                decoded_tampered.scope(),
                decoded_tampered.symbols(),
                &SegmentLimits::default(),
                &security,
            ),
            Err(RaptorRefusal::AuthenticationRejected)
        );
    }

    #[test]
    fn medium_tier_64kib_segment_protects_reconstructs_with_erasures_and_low_amplification() {
        let payload = vec![0xA5_u8; 64 * 1024];
        let bytes = segment_with(&payload, 0x31);
        let security = security();
        let limits = SegmentLimits::default();
        let protected = protect_segment(
            &bytes,
            &limits,
            RaptorSegmentTier::MediumSegmentV1,
            DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
            &security,
        )
        .expect("64 KiB segment admitted under MediumSegmentV1");
        assert_eq!(protected.scope().tier(), RaptorSegmentTier::MediumSegmentV1);
        assert_eq!(protected.scope().durable_class(), REPOSITORY_SEGMENT_CLASS);
        assert_eq!(protected.scope().profile_id(), ADAPTIVE_SEGMENT_PROFILE_ID);
        assert_eq!(protected.scope().source_blocks().unwrap(), 1);
        let total_sym_bytes: usize = protected.symbols().iter().map(|s| s.symbol().len()).sum();
        let amp_per_mille = (total_sym_bytes as u64) * 1_000 / (payload.len() as u64);
        assert!(
            amp_per_mille < 1_300,
            "64 KiB medium segment amplification must stay well below 1.3x, saw {amp_per_mille}/1000"
        );

        let meta = ProtectedKeyMetadata {
            key_epoch: 2,
            key_commitment: [0x42; 32],
        };
        let wire = protected
            .encode_wire_v2(meta)
            .expect("FGRQSG02 wire encodes");
        let (decoded, decoded_meta) =
            ProtectedMicrosegment::decode_wire_v2(&wire).expect("FGRQSG02 decodes");
        assert_eq!(decoded_meta, Some(meta));
        assert_eq!(decoded.scope(), protected.scope());

        // Drop 4 source symbols and prove repair symbols reconstruct exact bytes.
        let lossy: Vec<ScopedSymbol> = decoded
            .symbols()
            .iter()
            .filter(|s| !(s.symbol().kind().is_source() && s.symbol().id().esi() < 4))
            .cloned()
            .collect();
        let verified = reconstruct_microsegment(decoded.scope(), &lossy, &limits, &security)
            .expect("medium tier reconstructs after 4 source erasures");
        assert_eq!(verified.bytes(), bytes);
    }

    #[test]
    fn large_tier_multiblock_segment_reconstructs_across_block_erasures_and_refuses_forgery() {
        // 1.5 MiB payload spans 2 source blocks under LargeSegmentV1 (block size 66 * 16 KiB).
        let payload: Vec<u8> = (0..(1_536 * 1024_usize))
            .map(|i| ((i.wrapping_mul(31) ^ (i >> 7)) & 0xff) as u8)
            .collect();
        let limits = SegmentLimits {
            max_segment_bytes: RaptorSegmentTier::LargeSegmentV1.max_source_bytes(),
            max_record_bytes: RaptorSegmentTier::LargeSegmentV1.max_source_bytes(),
            ..SegmentLimits::default()
        };
        let bytes = segment_with_limits(&payload, 0x55, limits.clone());
        let security = security();
        let attacker_security = SecurityContext::for_testing(99);
        let protected = protect_segment(
            &bytes,
            &limits,
            RaptorSegmentTier::LargeSegmentV1,
            DEFAULT_REPAIR_OVERHEAD_PER_MILLE,
            &security,
        )
        .expect("1.5 MiB segment admitted under LargeSegmentV1");
        assert_eq!(protected.scope().tier(), RaptorSegmentTier::LargeSegmentV1);
        assert_eq!(protected.scope().source_blocks().unwrap(), 2);

        let total_sym_bytes: usize = protected.symbols().iter().map(|s| s.symbol().len()).sum();
        let amp_per_mille = (total_sym_bytes as u64) * 1_000 / (payload.len() as u64);
        assert!(
            amp_per_mille < 1_300,
            "1.5 MiB large multi-block amplification must stay <1.3x, saw {amp_per_mille}/1000"
        );

        let meta = ProtectedKeyMetadata {
            key_epoch: 3,
            key_commitment: [0x99; 32],
        };
        let wire = protected.encode_wire_v2(meta).expect("FGRQSG02 encodes");
        let (decoded, decoded_meta) =
            ProtectedMicrosegment::decode_wire_v2(&wire).expect("FGRQSG02 decodes");
        assert_eq!(decoded_meta, Some(meta));

        // Drop 3 source symbols from EACH source block (sbn 0 and sbn 1).
        let lossy: Vec<ScopedSymbol> = decoded
            .symbols()
            .iter()
            .filter(|s| !(s.symbol().kind().is_source() && s.symbol().id().esi() < 3))
            .cloned()
            .collect();
        let verified = reconstruct_microsegment(decoded.scope(), &lossy, &limits, &security)
            .expect("multi-block large segment reconstructs across per-block erasures");
        assert_eq!(verified.bytes(), bytes);

        // Forgery twin: symbols signed with wrong key fail authentication BEFORE decode.
        assert_eq!(
            reconstruct_microsegment(decoded.scope(), &lossy, &limits, &attacker_security),
            Err(RaptorRefusal::AuthenticationRejected)
        );

        // Zero key epoch in FGRQSG02 wire header must fail closed.
        assert_eq!(
            protected.encode_wire_v2(ProtectedKeyMetadata {
                key_epoch: 0,
                key_commitment: [0x11; 32],
            }),
            Err(RaptorRefusal::AuthenticationRejected)
        );
    }
}
