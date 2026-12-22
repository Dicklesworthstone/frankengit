//! Per-symbol SHA-256 Merkle anti-pollution guard for fountain-coded ATP-Git
//! transfers (`frankengit-h12z`).
//!
//! Pure Rust (`#![forbid(unsafe_code)]`), reusing FrankenGit's ONE canonical
//! Merkle construction ([`fgit_crypto::merkle_leaf`], [`fgit_crypto::merkle_root`],
//! [`fgit_crypto::merkle_proof`], [`fgit_crypto::verify_merkle_proof`]),
//! Ed25519 DSSE manifest signing ([`fgit_crypto::DsseEd25519SigningKey`],
//! [`fgit_crypto::verify_dsse_ed25519`], `DEP-051`), and RFC 6330 RaptorQ
//! encoding/decoding (`asupersync`, `DEP-001`).
//!
//! Every fountain symbol carries a compact `O(log N)` Merkle inclusion proof
//! (`<= 16` sibling digests = `<= 512 B` for up to 65,536 symbols) verified
//! against the Ed25519-signed [`SignedSymbolManifest`] BEFORE a single byte is
//! admitted into the RaptorQ decoder. Poisoned symbols are dropped immediately,
//! emitting typed [`SymbolPollutionRejected`] telemetry, penalizing and
//! demoting the misbehaving path, failing over to clean paths, and falling back
//! to standard Git Smart HTTP/SSH if every ATP path fails.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use asupersync::EncodingPipeline;
use asupersync::config::EncodingConfig;
use asupersync::decoding::{DecodingConfig, DecodingPipeline, SymbolAcceptResult};
use asupersync::security::{AuthenticatedSymbol, AuthenticationTag};
use asupersync::types::resource::{PoolConfig, SymbolPool};
use asupersync::types::{ObjectId, ObjectParams, Symbol, SymbolId, SymbolKind};
use fgit_crypto::{
    DigestBytes, DsseEd25519SigningKey, DsseSignatureError, MerkleProof, MerkleRefusal,
    SIGNATURE_BYTES, SchemaFamily, SchemaId, VerifyingKey, merkle_leaf, merkle_proof, merkle_root,
    sha256_digest, verify_dsse_ed25519, verify_merkle_proof,
};
use fgit_statistics::FallbackTrigger;
use fgit_types::{GitHashAlgorithm, RepositoryAuthorityHeadId};

use crate::{PathId, PeerIdentity};

/// Domain-separated DSSE payload type for Ed25519-signed ATP symbol manifests.
pub const SYMBOL_MANIFEST_PAYLOAD_TYPE: &str = "application/vnd.frankengit.atp-symbol-manifest.v1";

/// Schema family for canonical per-symbol Merkle leaves and interior nodes.
pub const SYMBOL_TREE_SCHEMA_FAMILY: &str = "frankengit.atp.symbol-tree";

/// Schema ID binding every ATP fountain-symbol Merkle tree.
pub const SYMBOL_TREE_SCHEMA: SchemaId =
    SchemaId::new(SchemaFamily::from_static(SYMBOL_TREE_SCHEMA_FAMILY), 1, 0);

/// Wire magic for serialized [`SignedSymbolManifest`].
pub const SYMBOL_MANIFEST_MAGIC: &[u8; 8] = b"FGATPM01";

/// Wire magic for serialized [`AuthenticatedSymbolFrame`].
pub const SYMBOL_FRAME_MAGIC: &[u8; 8] = b"FGATPS01";

/// Wire version for Merkle-authenticated symbol manifests and frames.
pub const SYMBOL_AUTH_WIRE_VERSION: u16 = 1;

/// Maximum Merkle proof depth (`2^16 = 65,536` symbols; `16 * 32 = 512 B` max
/// proof sibling bytes per symbol frame).
pub const MAX_MERKLE_PROOF_DEPTH: usize = 16;

/// Maximum serialized sibling bytes carried in one Merkle proof (`512 B`).
pub const MAX_MERKLE_PROOF_BYTES: usize = MAX_MERKLE_PROOF_DEPTH * 32;

/// Maximum symbol count per single-block authenticated fountain manifest.
pub const MAX_SYMBOLS_PER_BLOCK: usize = 4096;

/// Maximum symbol payload bytes per frame (`16 KiB`, matching `LargeSegmentV1`).
pub const MAX_SYMBOL_SIZE_BYTES: usize = 16 * 1024;

/// Maximum single-block transfer payload admitted by one fountain manifest
/// (`1 MiB` per source block).
pub const MAX_FOUNTAIN_BLOCK_BYTES: usize = 1024 * 1024;

/// Default symbol size for ATP fountain blocks (`1 KiB`).
pub const DEFAULT_ATP_SYMBOL_SIZE: u16 = 1024;

/// Default per-path pollution rejections before hard path demotion.
pub const DEFAULT_POLLUTION_DEMOTION_THRESHOLD: u32 = 1;

/// Reason a candidate fountain symbol was rejected before RaptorQ decoding.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum SymbolPollutionReason {
    /// Frame `block_id` did not match the signed manifest.
    BlockIdMismatch,
    /// Frame `esi` fell outside `0..manifest.total_symbol_count`.
    EsiOutOfRange,
    /// Frame `is_repair` disagreed with `esi >= source_symbol_count`.
    SymbolKindMismatch,
    /// Frame payload exceeded the manifest's `symbol_size` or was empty.
    InvalidSymbolLength,
    /// Merkle proof exceeded `MAX_MERKLE_PROOF_DEPTH` (`<= 512 B` budget).
    ProofTooDeep,
    /// Merkle proof `index` or `leaf_count` disagreed with `(esi, total_symbol_count)`.
    ProofCoordinatesMismatch,
    /// Canonical `fgit_crypto::verify_merkle_proof` failed against the signed
    /// manifest's `merkle_root` (corrupted or maliciously injected symbol).
    MerkleProofInvalid,
    /// Duplicate `esi` already admitted for this source block.
    DuplicateSymbol,
}

impl SymbolPollutionReason {
    /// Stable diagnostic code for telemetry and E2E assertions.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BlockIdMismatch => "block-id-mismatch",
            Self::EsiOutOfRange => "esi-out-of-range",
            Self::SymbolKindMismatch => "symbol-kind-mismatch",
            Self::InvalidSymbolLength => "invalid-symbol-length",
            Self::ProofTooDeep => "proof-too-deep",
            Self::ProofCoordinatesMismatch => "proof-coordinates-mismatch",
            Self::MerkleProofInvalid => "merkle-proof-invalid",
            Self::DuplicateSymbol => "duplicate-symbol",
        }
    }
}

impl fmt::Display for SymbolPollutionReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Typed telemetry event emitted whenever a poisoned or malformed fountain
/// symbol is rejected BEFORE entering `RaptorQDecoder`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SymbolPollutionRejected {
    /// Peer identity that delivered the bad symbol.
    pub peer_id: PeerIdentity,
    /// Multipath transport path identifier (when available).
    pub path_id: Option<PathId>,
    /// Source block identifier committed by the signed manifest.
    pub block_id: u32,
    /// Encoding Symbol Identifier (`0..total_symbol_count`).
    pub esi: u32,
    /// Exact pre-decode refusal reason.
    pub reason: SymbolPollutionReason,
}

impl fmt::Display for SymbolPollutionRejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "symbol pollution rejected: block={} esi={} reason={}",
            self.block_id, self.esi, self.reason
        )
    }
}

/// Typed errors for fountain encoding, manifest signing/verification, and
/// wire framing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SymbolAuthError {
    /// Source payload was empty or exceeded [`MAX_FOUNTAIN_BLOCK_BYTES`].
    InvalidBlockLength {
        /// Offered byte count.
        offered: usize,
        /// Allowed maximum.
        maximum: usize,
    },
    /// Requested symbol size or symbol count violated finite bounds.
    InvalidCodingParams(&'static str),
    /// Canonical Merkle proof construction failed.
    Merkle(MerkleRefusal),
    /// Ed25519 manifest signing or verification failed.
    ManifestSignature(DsseSignatureError),
    /// Wire envelope was truncated, malformed, or exceeded limits.
    MalformedWire(&'static str),
    /// RFC 6330 RaptorQ encoder failed.
    RaptorEncodeFailed,
    /// RFC 6330 RaptorQ decoder failed or lacked sufficient clean symbols.
    RaptorDecodeFailed,
    /// Decoded block SHA-256 payload digest disagreed with the signed manifest.
    PayloadDigestMismatch,
    /// All ATP paths were polluted or exhausted; fall back to standard Git
    /// Smart HTTP / SSH transport.
    AllAtpPathsFailedFallbackToGit {
        /// Statistical fallback trigger (`FallbackTrigger::RegimeAlarm`).
        trigger: FallbackTrigger,
        /// Total poisoned symbols rejected across all attempted paths.
        total_polluted_symbols: u64,
        /// Number of ATP paths demoted due to pollution or transport failure.
        demoted_paths: usize,
    },
}

impl fmt::Display for SymbolAuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBlockLength { offered, maximum } => write!(
                formatter,
                "fountain block length {offered} outside 1..={maximum}"
            ),
            Self::InvalidCodingParams(detail) => {
                write!(formatter, "invalid RaptorQ coding parameters: {detail}")
            }
            Self::Merkle(err) => err.fmt(formatter),
            Self::ManifestSignature(err) => err.fmt(formatter),
            Self::MalformedWire(detail) => {
                write!(formatter, "malformed ATP symbol auth wire frame: {detail}")
            }
            Self::RaptorEncodeFailed => formatter.write_str("RFC 6330 RaptorQ encoding failed"),
            Self::RaptorDecodeFailed => formatter
                .write_str("RFC 6330 RaptorQ decoding failed or insufficient clean symbols"),
            Self::PayloadDigestMismatch => formatter.write_str(
                "decoded fountain payload SHA-256 disagreed with signed manifest commitment",
            ),
            Self::AllAtpPathsFailedFallbackToGit {
                total_polluted_symbols,
                demoted_paths,
                ..
            } => write!(
                formatter,
                "all {demoted_paths} ATP paths failed/polluted ({total_polluted_symbols} symbols rejected); falling back to standard Git HTTP/SSH"
            ),
        }
    }
}

impl std::error::Error for SymbolAuthError {}

impl From<MerkleRefusal> for SymbolAuthError {
    fn from(err: MerkleRefusal) -> Self {
        Self::Merkle(err)
    }
}

impl From<DsseSignatureError> for SymbolAuthError {
    fn from(err: DsseSignatureError) -> Self {
        Self::ManifestSignature(err)
    }
}

/// Unsigned metadata body committed into the Ed25519-signed
/// [`SignedSymbolManifest`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SymbolBlockManifestBody {
    /// Wire version (`SYMBOL_AUTH_WIRE_VERSION`).
    pub version: u16,
    /// Deterministic source block identifier within the transfer.
    pub block_id: u32,
    /// Repository Git object format (SHA-1 vs SHA-256).
    pub object_format: GitHashAlgorithm,
    /// Canonical authority head digest the source block was exported from.
    pub source_head: RepositoryAuthorityHeadId,
    /// Exact original source block byte length.
    pub transfer_length: u32,
    /// Fixed RFC 6330 symbol size in bytes.
    pub symbol_size: u16,
    /// Number of systematic source symbols `K`.
    pub source_symbol_count: u32,
    /// Total committed encoding symbols (`K + R`) forming the Merkle tree leaves.
    pub total_symbol_count: u32,
    /// SHA-256 digest of the original source block payload bytes.
    pub payload_sha256: [u8; 32],
    /// Canonical `fgit_crypto::merkle_root` over all `total_symbol_count` leaves.
    pub symbol_merkle_root: DigestBytes,
    /// Peer identity of the block publisher.
    pub sender_peer: PeerIdentity,
}

impl SymbolBlockManifestBody {
    /// Fixed canonical byte length of the signed manifest payload.
    pub const CANONICAL_BYTES: usize = 2 + 4 + 1 + 2 + 32 + 4 + 2 + 4 + 4 + 32 + 32 + 32;

    /// Serialize to canonical big-endian bytes for Ed25519 DSSE signing.
    #[must_use]
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::CANONICAL_BYTES);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.block_id.to_be_bytes());
        out.push(match self.object_format {
            GitHashAlgorithm::Sha1 => 1,
            GitHashAlgorithm::Sha256 => 2,
        });
        let inner = self.source_head.as_internal_object_id();
        out.extend_from_slice(&inner.algorithm().code_point().to_be_bytes());
        out.extend_from_slice(inner.digest().as_bytes());
        out.extend_from_slice(&self.transfer_length.to_be_bytes());
        out.extend_from_slice(&self.symbol_size.to_be_bytes());
        out.extend_from_slice(&self.source_symbol_count.to_be_bytes());
        out.extend_from_slice(&self.total_symbol_count.to_be_bytes());
        out.extend_from_slice(&self.payload_sha256);
        out.extend_from_slice(self.symbol_merkle_root.as_bytes());
        out.extend_from_slice(self.sender_peer.as_bytes());
        debug_assert_eq!(out.len(), Self::CANONICAL_BYTES);
        out
    }

    /// Decode canonical big-endian bytes with strict bounds checks.
    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self, SymbolAuthError> {
        if raw.len() != Self::CANONICAL_BYTES {
            return Err(SymbolAuthError::MalformedWire("manifest body length"));
        }
        let version = u16::from_be_bytes([raw[0], raw[1]]);
        if version != SYMBOL_AUTH_WIRE_VERSION {
            return Err(SymbolAuthError::MalformedWire("manifest version"));
        }
        let block_id = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
        let object_format = match raw[6] {
            1 => GitHashAlgorithm::Sha1,
            2 => GitHashAlgorithm::Sha256,
            _ => return Err(SymbolAuthError::MalformedWire("object format")),
        };
        let head_alg =
            fgit_types::hash::DigestAlgorithmId::try_new(u16::from_be_bytes([raw[7], raw[8]]))
                .map_err(|_| SymbolAuthError::MalformedWire("source head alg"))?;
        let head_digest = DigestBytes::try_new(&raw[9..41])
            .map_err(|_| SymbolAuthError::MalformedWire("source head digest"))?;
        let source_head = RepositoryAuthorityHeadId::from_digest(
            head_alg,
            fgit_types::CANONICAL_CODEC_VERSION,
            head_digest,
        );
        let transfer_length = u32::from_be_bytes([raw[41], raw[42], raw[43], raw[44]]);
        let symbol_size = u16::from_be_bytes([raw[45], raw[46]]);
        let source_symbol_count = u32::from_be_bytes([raw[47], raw[48], raw[49], raw[50]]);
        let total_symbol_count = u32::from_be_bytes([raw[51], raw[52], raw[53], raw[54]]);
        let payload_sha256: [u8; 32] = raw[55..87]
            .try_into()
            .map_err(|_| SymbolAuthError::MalformedWire("payload digest"))?;
        let symbol_merkle_root = DigestBytes::try_new(&raw[87..119])
            .map_err(|_| SymbolAuthError::MalformedWire("merkle root"))?;
        let peer_arr: [u8; 32] = raw[119..151]
            .try_into()
            .map_err(|_| SymbolAuthError::MalformedWire("sender peer"))?;

        let transfer_usize = usize::try_from(transfer_length)
            .map_err(|_| SymbolAuthError::MalformedWire("transfer length"))?;
        if transfer_usize == 0 || transfer_usize > MAX_FOUNTAIN_BLOCK_BYTES {
            return Err(SymbolAuthError::InvalidBlockLength {
                offered: transfer_usize,
                maximum: MAX_FOUNTAIN_BLOCK_BYTES,
            });
        }
        if symbol_size == 0 || usize::from(symbol_size) > MAX_SYMBOL_SIZE_BYTES {
            return Err(SymbolAuthError::InvalidCodingParams("symbol_size"));
        }
        let total_usize = usize::try_from(total_symbol_count)
            .map_err(|_| SymbolAuthError::InvalidCodingParams("total_symbol_count"))?;
        if source_symbol_count == 0
            || total_symbol_count < source_symbol_count
            || total_usize > MAX_SYMBOLS_PER_BLOCK
        {
            return Err(SymbolAuthError::InvalidCodingParams("symbol_counts"));
        }

        Ok(Self {
            version,
            block_id,
            object_format,
            source_head,
            transfer_length,
            symbol_size,
            source_symbol_count,
            total_symbol_count,
            payload_sha256,
            symbol_merkle_root,
            sender_peer: PeerIdentity::from_bytes(peer_arr),
        })
    }
}

/// Ed25519-signed ATP fountain block manifest binding the per-symbol SHA-256
/// Merkle root (`DEP-051`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SignedSymbolManifest {
    /// Canonical block metadata and symbol Merkle root.
    pub body: SymbolBlockManifestBody,
    /// Detached Ed25519 DSSE signature over `body.to_canonical_bytes()`.
    pub signature: [u8; SIGNATURE_BYTES],
}

impl SignedSymbolManifest {
    /// Sign `body` with the publisher's Ed25519 signing key.
    pub fn sign(
        body: SymbolBlockManifestBody,
        signing_key: &DsseEd25519SigningKey,
    ) -> Result<Self, SymbolAuthError> {
        let canonical = body.to_canonical_bytes();
        let signature = signing_key.sign(SYMBOL_MANIFEST_PAYLOAD_TYPE, &canonical)?;
        Ok(Self { body, signature })
    }

    /// Verify the Ed25519 DSSE signature against a caller-trusted verifying key.
    pub fn verify(&self, trusted_key: &VerifyingKey) -> Result<(), SymbolAuthError> {
        let canonical = self.body.to_canonical_bytes();
        verify_dsse_ed25519(
            trusted_key,
            SYMBOL_MANIFEST_PAYLOAD_TYPE,
            &canonical,
            &self.signature,
        )?;
        Ok(())
    }

    /// Serialize to wire bytes (`SYMBOL_MANIFEST_MAGIC || body || signature`).
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let body_bytes = self.body.to_canonical_bytes();
        let mut out = Vec::with_capacity(8 + body_bytes.len() + SIGNATURE_BYTES);
        out.extend_from_slice(SYMBOL_MANIFEST_MAGIC);
        out.extend_from_slice(&body_bytes);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode wire bytes (does NOT verify signature; call [`Self::verify`]).
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, SymbolAuthError> {
        let expected_len = 8 + SymbolBlockManifestBody::CANONICAL_BYTES + SIGNATURE_BYTES;
        if raw.len() != expected_len {
            return Err(SymbolAuthError::MalformedWire("signed manifest length"));
        }
        if &raw[0..8] != SYMBOL_MANIFEST_MAGIC {
            return Err(SymbolAuthError::MalformedWire("signed manifest magic"));
        }
        let body_end = 8 + SymbolBlockManifestBody::CANONICAL_BYTES;
        let body = SymbolBlockManifestBody::from_canonical_bytes(&raw[8..body_end])?;
        let signature: [u8; SIGNATURE_BYTES] = raw[body_end..]
            .try_into()
            .map_err(|_| SymbolAuthError::MalformedWire("manifest signature"))?;
        Ok(Self { body, signature })
    }
}

/// One fountain symbol paired with its compact `O(log N)` SHA-256 Merkle
/// inclusion proof (`<= 512 B` sibling digests).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedSymbolFrame {
    /// Block identifier matching `SignedSymbolManifest::body.block_id`.
    pub block_id: u32,
    /// Encoding Symbol Identifier (`0..total_symbol_count`).
    pub esi: u32,
    /// `false` for systematic source symbols (`esi < K`), `true` for repair.
    pub is_repair: bool,
    /// Raw RFC 6330 symbol payload bytes.
    pub payload: Vec<u8>,
    /// Canonical `fgit_crypto::MerkleProof` proving leaf membership.
    pub proof: MerkleProof,
}

impl AuthenticatedSymbolFrame {
    /// Total encoded sibling bytes in the Merkle proof (`siblings.len() * 32`).
    #[must_use]
    pub fn proof_sibling_bytes(&self) -> usize {
        self.proof.siblings().len().saturating_mul(32)
    }

    /// Serialize to canonical wire bytes.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, SymbolAuthError> {
        let siblings = self.proof.siblings();
        if siblings.len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(SymbolAuthError::MalformedWire("proof depth exceeds 16"));
        }
        if self.payload.len() > MAX_SYMBOL_SIZE_BYTES {
            return Err(SymbolAuthError::InvalidCodingParams(
                "symbol payload too large",
            ));
        }
        let payload_len = u16::try_from(self.payload.len())
            .map_err(|_| SymbolAuthError::InvalidCodingParams("payload u16"))?;
        let proof_index = u32::try_from(self.proof.index())
            .map_err(|_| SymbolAuthError::MalformedWire("proof index"))?;
        let proof_leaves = u32::try_from(self.proof.leaf_count())
            .map_err(|_| SymbolAuthError::MalformedWire("proof leaf_count"))?;
        let depth = u8::try_from(siblings.len())
            .map_err(|_| SymbolAuthError::MalformedWire("proof depth"))?;

        let mut out = Vec::with_capacity(
            8 + 2 + 4 + 4 + 1 + 2 + self.payload.len() + 4 + 4 + 1 + siblings.len() * 32,
        );
        out.extend_from_slice(SYMBOL_FRAME_MAGIC);
        out.extend_from_slice(&SYMBOL_AUTH_WIRE_VERSION.to_be_bytes());
        out.extend_from_slice(&self.block_id.to_be_bytes());
        out.extend_from_slice(&self.esi.to_be_bytes());
        out.push(u8::from(self.is_repair));
        out.extend_from_slice(&payload_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&proof_index.to_be_bytes());
        out.extend_from_slice(&proof_leaves.to_be_bytes());
        out.push(depth);
        for sibling in siblings {
            out.extend_from_slice(sibling.as_bytes());
        }
        Ok(out)
    }

    /// Decode canonical wire bytes with strict pre-allocation bounds.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, SymbolAuthError> {
        if raw.len() < 8 + 2 + 4 + 4 + 1 + 2 + 4 + 4 + 1 {
            return Err(SymbolAuthError::MalformedWire("truncated symbol frame"));
        }
        if &raw[0..8] != SYMBOL_FRAME_MAGIC {
            return Err(SymbolAuthError::MalformedWire("symbol frame magic"));
        }
        let version = u16::from_be_bytes([raw[8], raw[9]]);
        if version != SYMBOL_AUTH_WIRE_VERSION {
            return Err(SymbolAuthError::MalformedWire("symbol frame version"));
        }
        let block_id = u32::from_be_bytes([raw[10], raw[11], raw[12], raw[13]]);
        let esi = u32::from_be_bytes([raw[14], raw[15], raw[16], raw[17]]);
        let is_repair = match raw[18] {
            0 => false,
            1 => true,
            _ => return Err(SymbolAuthError::MalformedWire("symbol kind flag")),
        };
        let payload_len = usize::from(u16::from_be_bytes([raw[19], raw[20]]));
        if payload_len == 0 || payload_len > MAX_SYMBOL_SIZE_BYTES {
            return Err(SymbolAuthError::MalformedWire("symbol payload length"));
        }
        let payload_end = 21 + payload_len;
        if raw.len() < payload_end + 9 {
            return Err(SymbolAuthError::MalformedWire("truncated proof header"));
        }
        let payload = raw[21..payload_end].to_vec();
        let proof_index = usize::try_from(u32::from_be_bytes([
            raw[payload_end],
            raw[payload_end + 1],
            raw[payload_end + 2],
            raw[payload_end + 3],
        ]))
        .map_err(|_| SymbolAuthError::MalformedWire("proof index"))?;
        let proof_leaves = usize::try_from(u32::from_be_bytes([
            raw[payload_end + 4],
            raw[payload_end + 5],
            raw[payload_end + 6],
            raw[payload_end + 7],
        ]))
        .map_err(|_| SymbolAuthError::MalformedWire("proof leaf count"))?;
        let depth = usize::from(raw[payload_end + 8]);
        if depth > MAX_MERKLE_PROOF_DEPTH {
            return Err(SymbolAuthError::MalformedWire("proof depth > 16"));
        }
        let siblings_start = payload_end + 9;
        let expected_len = siblings_start + depth * 32;
        if raw.len() != expected_len {
            return Err(SymbolAuthError::MalformedWire(
                "symbol frame trailing/short bytes",
            ));
        }
        let mut siblings = Vec::with_capacity(depth);
        for chunk in raw[siblings_start..].as_chunks::<32>().0 {
            let digest = DigestBytes::try_new(chunk)
                .map_err(|_| SymbolAuthError::MalformedWire("sibling digest"))?;
            siblings.push(digest);
        }
        Ok(Self {
            block_id,
            esi,
            is_repair,
            payload,
            proof: MerkleProof::new(proof_index, proof_leaves, siblings),
        })
    }
}

/// Compute the canonical domain-separated SHA-256 Merkle leaf digest for one
/// fountain symbol using FrankenGit's single Merkle construction.
#[must_use]
pub fn symbol_merkle_leaf(
    block_id: u32,
    esi: u32,
    is_repair: bool,
    transfer_length: u32,
    payload: &[u8],
) -> DigestBytes {
    let block_bytes = block_id.to_be_bytes();
    let esi_bytes = esi.to_be_bytes();
    let kind_byte = [u8::from(is_repair)];
    let transfer_bytes = transfer_length.to_be_bytes();
    let len_bytes = u32::try_from(payload.len())
        .expect("symbol payload length fits u32")
        .to_be_bytes();
    merkle_leaf(
        SYMBOL_TREE_SCHEMA,
        &[
            &block_bytes,
            &esi_bytes,
            &kind_byte,
            &transfer_bytes,
            &len_bytes,
            payload,
        ],
    )
}

/// Complete Merkle-authenticated RFC 6330 fountain block ready for transmission
/// over one or more ATP paths.
#[derive(Clone, Debug)]
pub struct AuthenticatedFountainBlock {
    /// Ed25519-signed manifest committing to the symbol Merkle root.
    pub manifest: SignedSymbolManifest,
    /// Systematic + repair symbol frames, each carrying its `O(log N)` proof.
    pub frames: Vec<AuthenticatedSymbolFrame>,
}

fn engine_object_id(block_id: u32, payload_sha256: &[u8; 32]) -> ObjectId {
    let hi = u64::from_be_bytes([
        payload_sha256[0],
        payload_sha256[1],
        payload_sha256[2],
        payload_sha256[3],
        payload_sha256[4],
        payload_sha256[5],
        payload_sha256[6],
        payload_sha256[7],
    ]);
    let lo = u64::from(block_id);
    ObjectId::new(hi, lo)
}

/// Encode `payload` into a real RFC 6330 RaptorQ source block (`K` systematic
/// and `repair_symbols` repair symbols), build its canonical `fgit_crypto::merkle`
/// tree, sign the [`SignedSymbolManifest`] with Ed25519 (`DEP-051`), and attach
/// a compact `O(log N)` Merkle proof (`<= 512 B`) to every symbol frame.
pub fn encode_authenticated_fountain_block(
    block_id: u32,
    object_format: GitHashAlgorithm,
    source_head: RepositoryAuthorityHeadId,
    sender_peer: PeerIdentity,
    signing_key: &DsseEd25519SigningKey,
    payload: &[u8],
    symbol_size: u16,
    repair_symbols: u16,
) -> Result<AuthenticatedFountainBlock, SymbolAuthError> {
    if payload.is_empty() || payload.len() > MAX_FOUNTAIN_BLOCK_BYTES {
        return Err(SymbolAuthError::InvalidBlockLength {
            offered: payload.len(),
            maximum: MAX_FOUNTAIN_BLOCK_BYTES,
        });
    }
    if symbol_size == 0 || usize::from(symbol_size) > MAX_SYMBOL_SIZE_BYTES {
        return Err(SymbolAuthError::InvalidCodingParams("symbol_size"));
    }
    let transfer_length = u32::try_from(payload.len())
        .map_err(|_| SymbolAuthError::InvalidCodingParams("transfer_length"))?;
    let source_k = payload.len().div_ceil(usize::from(symbol_size));
    let total_symbols = source_k.saturating_add(usize::from(repair_symbols));
    if source_k == 0 || total_symbols > MAX_SYMBOLS_PER_BLOCK {
        return Err(SymbolAuthError::InvalidCodingParams("symbol_count"));
    }

    let payload_sha256 = sha256_digest(payload);
    let obj_id = engine_object_id(block_id, &payload_sha256);

    let enc_cfg = EncodingConfig {
        max_block_size: MAX_FOUNTAIN_BLOCK_BYTES,
        symbol_size,
        encoding_parallelism: 1,
        decoding_parallelism: 1,
        ..EncodingConfig::default()
    };
    let pool = SymbolPool::new_with_pool_id(
        PoolConfig::new(
            symbol_size,
            total_symbols.saturating_add(8),
            total_symbols.saturating_add(8),
            false,
            0,
        ),
        0,
    );
    let mut encoder = EncodingPipeline::new(enc_cfg, pool);

    let mut raw_symbols: Vec<(u32, bool, Vec<u8>)> = Vec::with_capacity(total_symbols);
    for encoded in encoder.encode_with_repair(obj_id, payload, usize::from(repair_symbols)) {
        let sym = encoded
            .map_err(|_| SymbolAuthError::RaptorEncodeFailed)?
            .into_symbol();
        if sym.id().sbn() != 0 {
            return Err(SymbolAuthError::InvalidCodingParams(
                "expected single source block",
            ));
        }
        raw_symbols.push((sym.id().esi(), !sym.kind().is_source(), sym.data().to_vec()));
    }
    raw_symbols.sort_by_key(|(esi, _, _)| *esi);

    let observed_total = raw_symbols.len();
    if observed_total < source_k || observed_total > MAX_SYMBOLS_PER_BLOCK {
        return Err(SymbolAuthError::RaptorEncodeFailed);
    }
    for (idx, (esi, _, _)) in raw_symbols.iter().enumerate() {
        let expected_esi =
            u32::try_from(idx).map_err(|_| SymbolAuthError::InvalidCodingParams("esi overflow"))?;
        if *esi != expected_esi {
            return Err(SymbolAuthError::RaptorEncodeFailed);
        }
    }

    let mut leaves = Vec::with_capacity(observed_total);
    for (esi, is_repair, bytes) in &raw_symbols {
        leaves.push(symbol_merkle_leaf(
            block_id,
            *esi,
            *is_repair,
            transfer_length,
            bytes,
        ));
    }
    let root = merkle_root(SYMBOL_TREE_SCHEMA, &leaves);

    let body = SymbolBlockManifestBody {
        version: SYMBOL_AUTH_WIRE_VERSION,
        block_id,
        object_format,
        source_head,
        transfer_length,
        symbol_size,
        source_symbol_count: u32::try_from(source_k)
            .map_err(|_| SymbolAuthError::InvalidCodingParams("source_symbol_count"))?,
        total_symbol_count: u32::try_from(observed_total)
            .map_err(|_| SymbolAuthError::InvalidCodingParams("total_symbol_count"))?,
        payload_sha256,
        symbol_merkle_root: root,
        sender_peer,
    };
    let manifest = SignedSymbolManifest::sign(body, signing_key)?;

    let mut frames = Vec::with_capacity(observed_total);
    for (idx, (esi, is_repair, bytes)) in raw_symbols.into_iter().enumerate() {
        let proof = merkle_proof(SYMBOL_TREE_SCHEMA, &leaves, idx)?;
        debug_assert!(proof.siblings().len() <= MAX_MERKLE_PROOF_DEPTH);
        frames.push(AuthenticatedSymbolFrame {
            block_id,
            esi,
            is_repair,
            payload: bytes,
            proof,
        });
    }

    Ok(AuthenticatedFountainBlock { manifest, frames })
}

/// Per-path pollution scorecard used to penalize and demote misbehaving ATP
/// peers while routing clean traffic to healthy peers (or falling back to Git
/// Smart HTTP/SSH if every ATP path is demoted).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PathPollutionScore {
    /// Count of clean Merkle-verified symbols accepted from this path.
    pub accepted_symbols: u64,
    /// Count of poisoned symbols rejected before decode from this path.
    pub rejected_symbols: u64,
    /// Accumulated integer penalty score (basis points, 0..=1_000_000).
    pub penalty_bps: u64,
    /// Whether this path has been demoted due to pollution.
    pub demoted: bool,
}

/// Multipath pre-decode Merkle anti-pollution guard + real RFC 6330 RaptorQ
/// decoder (`asupersync::decoding::DecodingPipeline`).
///
/// Guarantees:
/// - **Zero polluted bytes ever enter `DecodingPipeline`:** every incoming
///   [`AuthenticatedSymbolFrame`] is verified against the Ed25519-verified
///   `manifest.body.symbol_merkle_root` in `O(log N)` first.
/// - Emits typed [`SymbolPollutionRejected`] events for every bad symbol.
/// - Penalizes and demotes polluted paths deterministically.
/// - Re-verifies the full decoded payload SHA-256 against `manifest.body.payload_sha256`.
pub struct MerkleGuardedRaptorDecoder {
    manifest: SymbolBlockManifestBody,
    decoder: DecodingPipeline,
    seen_esis: BTreeSet<u32>,
    complete: bool,
    admitted_symbols: u64,
    rejected_events: Vec<SymbolPollutionRejected>,
    path_scores: BTreeMap<PathId, PathPollutionScore>,
    demotion_threshold: u32,
}

impl MerkleGuardedRaptorDecoder {
    /// Verify `manifest` against `trusted_key` and initialize a bounded RFC 6330
    /// RaptorQ decoder for that single source block.
    pub fn new(
        manifest: &SignedSymbolManifest,
        trusted_key: &VerifyingKey,
    ) -> Result<Self, SymbolAuthError> {
        manifest.verify(trusted_key)?;
        let body = manifest.body;
        let max_buffered = usize::try_from(body.total_symbol_count)
            .map_err(|_| SymbolAuthError::InvalidCodingParams("total_symbol_count"))?
            .saturating_add(8);
        let dec_cfg = DecodingConfig {
            symbol_size: body.symbol_size,
            max_block_size: MAX_FOUNTAIN_BLOCK_BYTES,
            min_overhead: 0,
            max_buffered_symbols: max_buffered,
            block_timeout: Duration::from_secs(30),
            verify_auth: false,
            ..DecodingConfig::default()
        };
        let mut decoder = DecodingPipeline::new(dec_cfg);
        let obj_id = engine_object_id(body.block_id, &body.payload_sha256);
        let max_k = u16::try_from(body.source_symbol_count)
            .map_err(|_| SymbolAuthError::InvalidCodingParams("source_symbol_count u16"))?;
        decoder
            .set_object_params(ObjectParams::new(
                obj_id,
                u64::from(body.transfer_length),
                body.symbol_size,
                1,
                max_k,
            ))
            .map_err(|_| SymbolAuthError::RaptorDecodeFailed)?;

        Ok(Self {
            manifest: body,
            decoder,
            seen_esis: BTreeSet::new(),
            complete: false,
            admitted_symbols: 0,
            rejected_events: Vec::new(),
            path_scores: BTreeMap::new(),
            demotion_threshold: DEFAULT_POLLUTION_DEMOTION_THRESHOLD,
        })
    }

    /// Configure how many polluted symbols trigger path demotion (default: 1).
    pub const fn set_demotion_threshold(&mut self, threshold: u32) {
        self.demotion_threshold = if threshold == 0 { 1 } else { threshold };
    }

    /// Verified manifest body governing this decoder.
    #[must_use]
    pub const fn manifest(&self) -> &SymbolBlockManifestBody {
        &self.manifest
    }

    /// Whether enough clean symbols have been admitted to complete decoding.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Total clean symbols verified and admitted into `DecodingPipeline`.
    #[must_use]
    pub const fn admitted_symbols(&self) -> u64 {
        self.admitted_symbols
    }

    /// All [`SymbolPollutionRejected`] events emitted before decode.
    #[must_use]
    pub fn rejected_events(&self) -> &[SymbolPollutionRejected] {
        &self.rejected_events
    }

    /// Per-path pollution scores and demotion flags.
    #[must_use]
    pub const fn path_scores(&self) -> &BTreeMap<PathId, PathPollutionScore> {
        &self.path_scores
    }

    /// Returns `true` if `path_id` has been demoted due to pollution.
    #[must_use]
    pub fn is_path_demoted(&self, path_id: PathId) -> bool {
        self.path_scores
            .get(&path_id)
            .is_some_and(|score| score.demoted)
    }

    fn record_rejection(
        &mut self,
        peer_id: PeerIdentity,
        path_id: Option<PathId>,
        esi: u32,
        reason: SymbolPollutionReason,
    ) -> SymbolPollutionRejected {
        let event = SymbolPollutionRejected {
            peer_id,
            path_id,
            block_id: self.manifest.block_id,
            esi,
            reason,
        };
        self.rejected_events.push(event);
        if let Some(pid) = path_id {
            let entry = self.path_scores.entry(pid).or_default();
            entry.rejected_symbols = entry.rejected_symbols.saturating_add(1);
            entry.penalty_bps = entry.penalty_bps.saturating_add(250_000).min(1_000_000);
            if entry.rejected_symbols >= u64::from(self.demotion_threshold) {
                entry.demoted = true;
            }
        }
        event
    }

    /// Verify one incoming symbol frame in `O(log N)` against the signed
    /// Merkle root BEFORE admitting it to `DecodingPipeline`.
    ///
    /// Returns `Ok(true)` if the block is now complete, `Ok(false)` if the clean
    /// symbol was admitted (or block already complete), or
    /// `Err(SymbolPollutionRejected)` if the symbol was rejected before decode.
    pub fn admit_symbol(
        &mut self,
        peer_id: PeerIdentity,
        path_id: Option<PathId>,
        frame: &AuthenticatedSymbolFrame,
    ) -> Result<bool, SymbolPollutionRejected> {
        if frame.block_id != self.manifest.block_id {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::BlockIdMismatch,
            ));
        }
        if frame.esi >= self.manifest.total_symbol_count {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::EsiOutOfRange,
            ));
        }
        let expected_repair = frame.esi >= self.manifest.source_symbol_count;
        if frame.is_repair != expected_repair {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::SymbolKindMismatch,
            ));
        }
        if frame.payload.is_empty() || frame.payload.len() > usize::from(self.manifest.symbol_size)
        {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::InvalidSymbolLength,
            ));
        }
        if frame.proof.siblings().len() > MAX_MERKLE_PROOF_DEPTH {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::ProofTooDeep,
            ));
        }
        let expected_idx = usize::try_from(frame.esi).unwrap_or(usize::MAX);
        let expected_leaves =
            usize::try_from(self.manifest.total_symbol_count).unwrap_or(usize::MAX);
        if frame.proof.index() != expected_idx || frame.proof.leaf_count() != expected_leaves {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::ProofCoordinatesMismatch,
            ));
        }

        let leaf = symbol_merkle_leaf(
            frame.block_id,
            frame.esi,
            frame.is_repair,
            self.manifest.transfer_length,
            &frame.payload,
        );
        if !verify_merkle_proof(
            SYMBOL_TREE_SCHEMA,
            &self.manifest.symbol_merkle_root,
            &leaf,
            &frame.proof,
        ) {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::MerkleProofInvalid,
            ));
        }

        if !self.seen_esis.insert(frame.esi) {
            return Err(self.record_rejection(
                peer_id,
                path_id,
                frame.esi,
                SymbolPollutionReason::DuplicateSymbol,
            ));
        }

        if let Some(pid) = path_id {
            let entry = self.path_scores.entry(pid).or_default();
            entry.accepted_symbols = entry.accepted_symbols.saturating_add(1);
        }

        if self.complete {
            return Ok(true);
        }

        let obj_id = engine_object_id(self.manifest.block_id, &self.manifest.payload_sha256);
        let kind = if frame.is_repair {
            SymbolKind::Repair
        } else {
            SymbolKind::Source
        };
        let sym = Symbol::new(
            SymbolId::new(obj_id, 0, frame.esi),
            frame.payload.clone(),
            kind,
        );
        let auth_sym = AuthenticatedSymbol::from_parts(sym, AuthenticationTag::zero());
        if let Ok(result) = self.decoder.feed(auth_sym) {
            self.admitted_symbols = self.admitted_symbols.saturating_add(1);
            if matches!(result, SymbolAcceptResult::BlockComplete { .. }) {
                self.complete = true;
            }
        }
        Ok(self.complete)
    }

    /// Finalize decoding into quarantine and re-verify the full SHA-256 payload
    /// commitment against `manifest.payload_sha256`.
    ///
    /// If the block could not complete because every attempted path was demoted
    /// or polluted, returns [`SymbolAuthError::AllAtpPathsFailedFallbackToGit`]
    /// with [`FallbackTrigger::RegimeAlarm`] so the caller falls back cleanly
    /// to standard Git Smart HTTP / SSH.
    pub fn finish_decode(self) -> Result<Vec<u8>, SymbolAuthError> {
        if !self.complete {
            let demoted_paths = self.path_scores.values().filter(|s| s.demoted).count();
            let total_polluted = u64::try_from(self.rejected_events.len()).unwrap_or(u64::MAX);
            if demoted_paths > 0 && demoted_paths == self.path_scores.len() {
                return Err(SymbolAuthError::AllAtpPathsFailedFallbackToGit {
                    trigger: FallbackTrigger::RegimeAlarm,
                    total_polluted_symbols: total_polluted,
                    demoted_paths,
                });
            }
            return Err(SymbolAuthError::RaptorDecodeFailed);
        }
        let mut decoded = self
            .decoder
            .into_data()
            .map_err(|_| SymbolAuthError::RaptorDecodeFailed)?;
        let expected_len = usize::try_from(self.manifest.transfer_length)
            .map_err(|_| SymbolAuthError::RaptorDecodeFailed)?;
        if decoded.len() < expected_len {
            return Err(SymbolAuthError::RaptorDecodeFailed);
        }
        decoded.truncate(expected_len);
        if sha256_digest(&decoded) != self.manifest.payload_sha256 {
            return Err(SymbolAuthError::PayloadDigestMismatch);
        }
        Ok(decoded)
    }
}
