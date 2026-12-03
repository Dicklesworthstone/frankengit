//! Bounded, canonical, SHA-256-checksummed wire envelopes for ATP-Git transfer.
//!
//! Every envelope is pure data: it never confers authorization, visibility, or
//! canonical commitment. Receivers verify checksums, bounds, decompression
//! limits, native Git object identities, and graph connectivity before staging.

use std::collections::BTreeSet;

use fgit_atp_git::{
    BloomHaveSummary, HaveSummary, PeerIdentity, TransferLimits, TransferManifest,
    TransferObjectEntry,
};
use fgit_crypto::sha256_digest;
use fgit_deflate::{DeflateLimits, DeflateProfile, InflateLimits, deflate_zlib, inflate_zlib};
use fgit_object_fabric::ObjectKind;
use fgit_statistics::FallbackTrigger;
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, InternalObjectId,
    RefName, RepositoryAuthorityHeadId, RepositoryId,
};

pub const MAX_ATP_WIRE_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_ATP_REFS: usize = 4096;
pub const MAX_ATP_REF_NAME_BYTES: usize = 4096;

const INVENTORY_MAGIC: &[u8; 8] = b"FGATPI01";
const PACKAGE_MAGIC: &[u8; 8] = b"FGATPP01";
const REPAIR_MAGIC: &[u8; 8] = b"FGATPR01";
const CHECKSUM_BYTES: usize = 32;

const FORMAT_SHA1: u8 = 1;
const FORMAT_SHA256: u8 = 2;

const INV_EXACT_OBJECTS: u8 = 1;
const INV_PROBABILISTIC_BLOOM: u8 = 2;

const PAYLOAD_ENCODING_RAW: u8 = 0;
const PAYLOAD_ENCODING_ZLIB: u8 = 1;

const KIND_COMMIT: u8 = 1;
const KIND_TREE: u8 = 2;
const KIND_BLOB: u8 = 3;
const KIND_TAG: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtpWireError {
    TooLarge { offered: usize, maximum: usize },
    Truncated,
    InvalidMagic,
    ChecksumMismatch,
    TrailingBytes,
    InvalidFormat(u8),
    InvalidTag(&'static str, u8),
    LimitExceeded(&'static str),
    InvalidRefName,
    InvalidObjectOrder,
    InvalidAuthorityHead,
    DeflateFailed,
    InflateFailed,
    CorruptPayloadEncoding,
    Atp(String),
}

impl std::fmt::Display for AtpWireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { offered, maximum } => {
                write!(
                    f,
                    "ATP wire envelope too large ({offered} > {maximum} bytes)"
                )
            }
            Self::Truncated => write!(f, "ATP wire envelope truncated"),
            Self::InvalidMagic => write!(f, "invalid ATP wire envelope magic"),
            Self::ChecksumMismatch => write!(f, "ATP wire envelope SHA-256 checksum mismatch"),
            Self::TrailingBytes => write!(f, "unexpected trailing bytes in ATP wire envelope"),
            Self::InvalidFormat(tag) => write!(f, "invalid Git object format tag {tag}"),
            Self::InvalidTag(field, tag) => write!(f, "invalid ATP wire tag {tag} for {field}"),
            Self::LimitExceeded(what) => write!(f, "ATP wire limit exceeded: {what}"),
            Self::InvalidRefName => write!(f, "invalid Git ref name in ATP wire envelope"),
            Self::InvalidObjectOrder => write!(f, "non-canonical order in ATP wire envelope"),
            Self::InvalidAuthorityHead => {
                write!(f, "invalid authority head id in ATP wire envelope")
            }
            Self::DeflateFailed => write!(f, "bounded zlib compression failed"),
            Self::InflateFailed => write!(f, "bounded zlib decompression failed"),
            Self::CorruptPayloadEncoding => {
                write!(
                    f,
                    "decoded payload length disagrees with declared logical size"
                )
            }
            Self::Atp(detail) => write!(f, "ATP wire invariant rejected: {detail}"),
        }
    }
}

impl std::error::Error for AtpWireError {}

/// Decoded receiver inventory summary sent to the source before ATP-Git export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireInventoryEnvelope {
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub receiver_peer: PeerIdentity,
    pub authority_head: RepositoryAuthorityHeadId,
    pub have: HaveSummary,
}

/// One wire-encoded object descriptor inside an ATP transfer package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireManifestEntry {
    pub identity: GitOid,
    pub object_kind: ObjectKind,
    pub logical_size: u64,
    pub payload_identity: [u8; 32],
    pub payload_commitment: [u8; 32],
}

/// One deduplicated payload record inside an ATP transfer or repair package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WirePayloadRecord {
    pub payload_identity: [u8; 32],
    pub logical_size: u64,
    pub compressed: bool,
    pub wire_bytes: Vec<u8>,
}

/// Complete ATP-Git transfer package produced by export and consumed by import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireTransferPackage {
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub source_peer: PeerIdentity,
    pub receiver_peer: PeerIdentity,
    pub source_head: RepositoryAuthorityHeadId,
    pub controller_fallback: Option<FallbackTrigger>,
    pub advertised_refs: Vec<(RefName, GitOid)>,
    pub requested_roots: Vec<GitOid>,
    pub manifest_entries: Vec<WireManifestEntry>,
    pub payloads: Vec<WirePayloadRecord>,
}

/// Exact repair response carrying only the missing unique payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireRepairPackage {
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub source_peer: PeerIdentity,
    pub source_head: RepositoryAuthorityHeadId,
    pub payloads: Vec<WirePayloadRecord>,
}

pub fn compress_wire_payload(
    payload_identity: [u8; 32],
    raw: &[u8],
    allow_compression: bool,
) -> Result<WirePayloadRecord, AtpWireError> {
    let logical_size = u64::try_from(raw.len()).map_err(|_| AtpWireError::LimitExceeded("size"))?;
    if allow_compression && raw.len() >= 32 {
        let mut limits = DeflateLimits::GIT_OBJECT;
        limits.max_input_bytes = limits.max_input_bytes.max(raw.len());
        limits.max_output_bytes = limits.max_output_bytes.max(raw.len().saturating_add(1024));
        if let Ok(compressed) = deflate_zlib(raw, limits, DeflateProfile::DEFAULT)
            && compressed.len() < raw.len()
        {
            return Ok(WirePayloadRecord {
                payload_identity,
                logical_size,
                compressed: true,
                wire_bytes: compressed,
            });
        }
    }
    Ok(WirePayloadRecord {
        payload_identity,
        logical_size,
        compressed: false,
        wire_bytes: raw.to_vec(),
    })
}

pub fn decode_wire_payload(
    record: &WirePayloadRecord,
    max_payload_bytes: u64,
) -> Result<Vec<u8>, AtpWireError> {
    if record.logical_size > max_payload_bytes {
        return Err(AtpWireError::LimitExceeded("payload logical size"));
    }
    let expected_len =
        usize::try_from(record.logical_size).map_err(|_| AtpWireError::LimitExceeded("size"))?;
    let raw = if record.compressed {
        let mut limits = InflateLimits::GIT_OBJECT;
        limits.max_input_bytes = limits.max_input_bytes.max(record.wire_bytes.len());
        limits.max_output_bytes = expected_len;
        inflate_zlib(&record.wire_bytes, limits).map_err(|_| AtpWireError::InflateFailed)?
    } else {
        record.wire_bytes.clone()
    };
    if raw.len() != expected_len {
        return Err(AtpWireError::CorruptPayloadEncoding);
    }
    Ok(raw)
}

pub fn encode_inventory(envelope: &WireInventoryEnvelope) -> Result<Vec<u8>, AtpWireError> {
    let mut out = Vec::new();
    out.extend_from_slice(INVENTORY_MAGIC);
    out.extend_from_slice(envelope.repository_id.as_bytes());
    out.push(encode_format(envelope.object_format));
    out.extend_from_slice(envelope.receiver_peer.as_bytes());
    write_head_id(&mut out, envelope.authority_head);
    match &envelope.have {
        HaveSummary::ExactObjects(objects) => {
            out.push(INV_EXACT_OBJECTS);
            write_u32(&mut out, objects.len(), "inventory objects")?;
            for oid in objects {
                if oid.algorithm() != envelope.object_format {
                    return Err(AtpWireError::InvalidFormat(encode_format(oid.algorithm())));
                }
                out.extend_from_slice(oid.as_bytes());
            }
        }
        HaveSummary::Probabilistic(bloom) => {
            out.push(INV_PROBABILISTIC_BLOOM);
            out.extend_from_slice(&bloom.bit_count().to_be_bytes());
            write_u32(&mut out, bloom.bytes().len(), "bloom bytes")?;
            out.extend_from_slice(bloom.bytes());
        }
        HaveSummary::ExactSegments(_) => {
            return Err(AtpWireError::InvalidTag("inventory", 0));
        }
    }
    finalize_envelope(out)
}

pub fn decode_inventory(
    bytes: &[u8],
    limits: TransferLimits,
) -> Result<WireInventoryEnvelope, AtpWireError> {
    let body = verify_envelope(bytes, INVENTORY_MAGIC, MAX_ATP_WIRE_BYTES)?;
    let mut cursor = Cursor::new(body);
    let repository_id = RepositoryId::from_bytes(cursor.read_array::<16>()?);
    let object_format = decode_format(cursor.read_u8()?)?;
    let receiver_peer = PeerIdentity::from_bytes(cursor.read_array::<32>()?);
    let authority_head = read_head_id(&mut cursor)?;
    let inv_tag = cursor.read_u8()?;
    let have = match inv_tag {
        INV_EXACT_OBJECTS => {
            let count = cursor.read_u32()?;
            if count > limits.max_objects() {
                return Err(AtpWireError::LimitExceeded("inventory object count"));
            }
            let count_usize =
                usize::try_from(count).map_err(|_| AtpWireError::LimitExceeded("count"))?;
            let mut objects = Vec::new();
            objects
                .try_reserve_exact(count_usize)
                .map_err(|_| AtpWireError::LimitExceeded("inventory allocation"))?;
            for _ in 0..count_usize {
                objects.push(read_oid(&mut cursor, object_format)?);
            }
            HaveSummary::exact_objects(objects, limits)
                .map_err(|e| AtpWireError::Atp(e.to_string()))?
        }
        INV_PROBABILISTIC_BLOOM => {
            let bit_count = cursor.read_u32()?;
            let byte_len = usize::try_from(cursor.read_u32()?)
                .map_err(|_| AtpWireError::LimitExceeded("len"))?;
            if byte_len > limits.max_probabilistic_summary_bytes() {
                return Err(AtpWireError::LimitExceeded("bloom summary bytes"));
            }
            let raw = cursor.read_slice(byte_len)?.to_vec();
            let bloom = BloomHaveSummary::from_wire(bit_count, &raw, limits)
                .map_err(|e| AtpWireError::Atp(e.to_string()))?;
            HaveSummary::Probabilistic(bloom)
        }
        other => return Err(AtpWireError::InvalidTag("inventory", other)),
    };
    cursor.finish()?;
    Ok(WireInventoryEnvelope {
        repository_id,
        object_format,
        receiver_peer,
        authority_head,
        have,
    })
}

pub fn encode_transfer_package(package: &WireTransferPackage) -> Result<Vec<u8>, AtpWireError> {
    let mut out = Vec::new();
    out.extend_from_slice(PACKAGE_MAGIC);
    out.extend_from_slice(package.repository_id.as_bytes());
    out.push(encode_format(package.object_format));
    out.extend_from_slice(package.source_peer.as_bytes());
    out.extend_from_slice(package.receiver_peer.as_bytes());
    write_head_id(&mut out, package.source_head);
    out.push(encode_fallback_trigger(package.controller_fallback));

    write_u32(&mut out, package.advertised_refs.len(), "advertised refs")?;
    for (name, target) in &package.advertised_refs {
        let raw_name = name.as_bytes();
        write_u32(&mut out, raw_name.len(), "ref name")?;
        out.extend_from_slice(raw_name);
        if target.algorithm() != package.object_format {
            return Err(AtpWireError::InvalidFormat(encode_format(
                target.algorithm(),
            )));
        }
        out.extend_from_slice(target.as_bytes());
    }

    write_u32(&mut out, package.requested_roots.len(), "requested roots")?;
    for root in &package.requested_roots {
        if root.algorithm() != package.object_format {
            return Err(AtpWireError::InvalidFormat(encode_format(root.algorithm())));
        }
        out.extend_from_slice(root.as_bytes());
    }

    write_u32(&mut out, package.manifest_entries.len(), "manifest entries")?;
    for entry in &package.manifest_entries {
        if entry.identity.algorithm() != package.object_format {
            return Err(AtpWireError::InvalidFormat(encode_format(
                entry.identity.algorithm(),
            )));
        }
        out.extend_from_slice(entry.identity.as_bytes());
        out.push(encode_object_kind(entry.object_kind)?);
        out.extend_from_slice(&entry.logical_size.to_be_bytes());
        out.extend_from_slice(&entry.payload_identity);
        out.extend_from_slice(&entry.payload_commitment);
    }

    encode_payload_records(&mut out, &package.payloads)?;
    finalize_envelope(out)
}

pub fn decode_transfer_package(
    bytes: &[u8],
    limits: TransferLimits,
) -> Result<WireTransferPackage, AtpWireError> {
    let body = verify_envelope(bytes, PACKAGE_MAGIC, MAX_ATP_WIRE_BYTES)?;
    let mut cursor = Cursor::new(body);
    let repository_id = RepositoryId::from_bytes(cursor.read_array::<16>()?);
    let object_format = decode_format(cursor.read_u8()?)?;
    let source_peer = PeerIdentity::from_bytes(cursor.read_array::<32>()?);
    let receiver_peer = PeerIdentity::from_bytes(cursor.read_array::<32>()?);
    let source_head = read_head_id(&mut cursor)?;
    let controller_fallback = decode_fallback_trigger(cursor.read_u8()?)?;

    let ref_count =
        usize::try_from(cursor.read_u32()?).map_err(|_| AtpWireError::LimitExceeded("refs"))?;
    if ref_count > MAX_ATP_REFS {
        return Err(AtpWireError::LimitExceeded("advertised ref count"));
    }
    let mut advertised_refs = Vec::new();
    advertised_refs
        .try_reserve_exact(ref_count)
        .map_err(|_| AtpWireError::LimitExceeded("refs allocation"))?;
    let mut seen_refs = BTreeSet::new();
    for _ in 0..ref_count {
        let name_len = usize::try_from(cursor.read_u32()?)
            .map_err(|_| AtpWireError::LimitExceeded("ref name"))?;
        if name_len == 0 || name_len > MAX_ATP_REF_NAME_BYTES {
            return Err(AtpWireError::InvalidRefName);
        }
        let raw_name = cursor.read_slice(name_len)?;
        let name = RefName::try_new(raw_name).map_err(|_| AtpWireError::InvalidRefName)?;
        if !seen_refs.insert(name.clone()) {
            return Err(AtpWireError::InvalidObjectOrder);
        }
        let target = read_oid(&mut cursor, object_format)?;
        if target.is_zero() {
            return Err(AtpWireError::InvalidObjectOrder);
        }
        advertised_refs.push((name, target));
    }
    if advertised_refs
        .windows(2)
        .any(|pair| pair[0].0.as_bytes() >= pair[1].0.as_bytes())
    {
        return Err(AtpWireError::InvalidObjectOrder);
    }

    let root_count = cursor.read_u32()?;
    if root_count > limits.max_objects() {
        return Err(AtpWireError::LimitExceeded("requested root count"));
    }
    let root_count_usize =
        usize::try_from(root_count).map_err(|_| AtpWireError::LimitExceeded("roots"))?;
    let mut requested_roots = Vec::new();
    requested_roots
        .try_reserve_exact(root_count_usize)
        .map_err(|_| AtpWireError::LimitExceeded("roots allocation"))?;
    for _ in 0..root_count_usize {
        requested_roots.push(read_oid(&mut cursor, object_format)?);
    }

    let entry_count = cursor.read_u32()?;
    if entry_count > limits.max_objects() {
        return Err(AtpWireError::LimitExceeded("manifest entry count"));
    }
    let entry_count_usize =
        usize::try_from(entry_count).map_err(|_| AtpWireError::LimitExceeded("entries"))?;
    let mut manifest_entries = Vec::new();
    manifest_entries
        .try_reserve_exact(entry_count_usize)
        .map_err(|_| AtpWireError::LimitExceeded("entries allocation"))?;
    for _ in 0..entry_count_usize {
        let identity = read_oid(&mut cursor, object_format)?;
        let object_kind = decode_object_kind(cursor.read_u8()?)?;
        let logical_size = cursor.read_u64()?;
        let payload_identity = cursor.read_array::<32>()?;
        let payload_commitment = cursor.read_array::<32>()?;
        manifest_entries.push(WireManifestEntry {
            identity,
            object_kind,
            logical_size,
            payload_identity,
            payload_commitment,
        });
    }

    let payloads = decode_payload_records(&mut cursor, limits)?;
    cursor.finish()?;
    Ok(WireTransferPackage {
        repository_id,
        object_format,
        source_peer,
        receiver_peer,
        source_head,
        controller_fallback,
        advertised_refs,
        requested_roots,
        manifest_entries,
        payloads,
    })
}

pub fn encode_repair_package(package: &WireRepairPackage) -> Result<Vec<u8>, AtpWireError> {
    let mut out = Vec::new();
    out.extend_from_slice(REPAIR_MAGIC);
    out.extend_from_slice(package.repository_id.as_bytes());
    out.push(encode_format(package.object_format));
    out.extend_from_slice(package.source_peer.as_bytes());
    write_head_id(&mut out, package.source_head);
    encode_payload_records(&mut out, &package.payloads)?;
    finalize_envelope(out)
}

pub fn decode_repair_package(
    bytes: &[u8],
    limits: TransferLimits,
) -> Result<WireRepairPackage, AtpWireError> {
    let body = verify_envelope(bytes, REPAIR_MAGIC, MAX_ATP_WIRE_BYTES)?;
    let mut cursor = Cursor::new(body);
    let repository_id = RepositoryId::from_bytes(cursor.read_array::<16>()?);
    let object_format = decode_format(cursor.read_u8()?)?;
    let source_peer = PeerIdentity::from_bytes(cursor.read_array::<32>()?);
    let source_head = read_head_id(&mut cursor)?;
    let payloads = decode_payload_records(&mut cursor, limits)?;
    cursor.finish()?;
    Ok(WireRepairPackage {
        repository_id,
        object_format,
        source_peer,
        source_head,
        payloads,
    })
}

/// Computes a stable SHA-256 digest of a canonical `TransferManifest` for admission provenance.
pub fn manifest_digest(manifest: &TransferManifest) -> [u8; 32] {
    let mut out = Vec::new();
    out.extend_from_slice(b"fgit.atp.manifest.v1\0");
    out.extend_from_slice(manifest.repository().as_bytes());
    out.push(encode_format(manifest.object_format()));
    out.extend_from_slice(&(manifest.requested_roots().len() as u64).to_be_bytes());
    for root in manifest.requested_roots() {
        out.extend_from_slice(root.as_bytes());
    }
    out.extend_from_slice(&(manifest.objects().len() as u64).to_be_bytes());
    for entry in manifest.objects() {
        out.extend_from_slice(entry.identity().as_bytes());
        out.push(encode_object_kind(entry.object_kind()).unwrap_or(0));
        out.extend_from_slice(&entry.logical_size().to_be_bytes());
        out.extend_from_slice(&entry.payload_identity());
        out.extend_from_slice(&entry.payload_commitment());
    }
    sha256_digest(&out)
}

pub fn manifest_from_wire(
    package: &WireTransferPackage,
    limits: TransferLimits,
) -> Result<TransferManifest, AtpWireError> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(package.manifest_entries.len())
        .map_err(|_| AtpWireError::LimitExceeded("manifest entries"))?;
    for wire_entry in &package.manifest_entries {
        let entry = TransferObjectEntry::from_wire(
            wire_entry.identity,
            wire_entry.object_kind,
            wire_entry.logical_size,
            wire_entry.payload_identity,
            wire_entry.payload_commitment,
            None,
        )
        .map_err(|e| AtpWireError::Atp(e.to_string()))?;
        entries.push(entry);
    }
    TransferManifest::new(
        package.repository_id,
        package.object_format,
        package.requested_roots.clone(),
        entries,
        limits,
    )
    .map_err(|e| AtpWireError::Atp(e.to_string()))
}

fn encode_payload_records(
    out: &mut Vec<u8>,
    payloads: &[WirePayloadRecord],
) -> Result<(), AtpWireError> {
    write_u32(out, payloads.len(), "payload count")?;
    for record in payloads {
        out.extend_from_slice(&record.payload_identity);
        out.extend_from_slice(&record.logical_size.to_be_bytes());
        out.push(if record.compressed {
            PAYLOAD_ENCODING_ZLIB
        } else {
            PAYLOAD_ENCODING_RAW
        });
        write_u32(out, record.wire_bytes.len(), "payload wire bytes")?;
        out.extend_from_slice(&record.wire_bytes);
    }
    Ok(())
}

fn decode_payload_records(
    cursor: &mut Cursor<'_>,
    limits: TransferLimits,
) -> Result<Vec<WirePayloadRecord>, AtpWireError> {
    let count = cursor.read_u32()?;
    if count > limits.max_objects() {
        return Err(AtpWireError::LimitExceeded("payload record count"));
    }
    let count_usize =
        usize::try_from(count).map_err(|_| AtpWireError::LimitExceeded("payload count"))?;
    let mut payloads = Vec::new();
    payloads
        .try_reserve_exact(count_usize)
        .map_err(|_| AtpWireError::LimitExceeded("payloads allocation"))?;
    let mut total_logical = 0_u64;
    for _ in 0..count_usize {
        let payload_identity = cursor.read_array::<32>()?;
        let logical_size = cursor.read_u64()?;
        if logical_size > limits.max_payload_bytes() {
            return Err(AtpWireError::LimitExceeded("payload logical size"));
        }
        total_logical = total_logical
            .checked_add(logical_size)
            .ok_or(AtpWireError::LimitExceeded("total payload bytes"))?;
        if total_logical > limits.max_total_reconstruction_bytes() {
            return Err(AtpWireError::LimitExceeded("reconstruction budget"));
        }
        let encoding = cursor.read_u8()?;
        let compressed = match encoding {
            PAYLOAD_ENCODING_RAW => false,
            PAYLOAD_ENCODING_ZLIB => true,
            other => return Err(AtpWireError::InvalidTag("payload_encoding", other)),
        };
        let wire_len = usize::try_from(cursor.read_u32()?)
            .map_err(|_| AtpWireError::LimitExceeded("wire payload length"))?;
        if wire_len as u64 > limits.max_payload_bytes().saturating_add(1024) {
            return Err(AtpWireError::LimitExceeded("wire payload length"));
        }
        let wire_bytes = cursor.read_slice(wire_len)?.to_vec();
        payloads.push(WirePayloadRecord {
            payload_identity,
            logical_size,
            compressed,
            wire_bytes,
        });
    }
    Ok(payloads)
}

fn finalize_envelope(mut out: Vec<u8>) -> Result<Vec<u8>, AtpWireError> {
    let digest = sha256_digest(&out);
    out.extend_from_slice(&digest);
    if out.len() > MAX_ATP_WIRE_BYTES {
        return Err(AtpWireError::TooLarge {
            offered: out.len(),
            maximum: MAX_ATP_WIRE_BYTES,
        });
    }
    Ok(out)
}

fn verify_envelope<'a>(
    bytes: &'a [u8],
    magic: &[u8; 8],
    max_bytes: usize,
) -> Result<&'a [u8], AtpWireError> {
    if bytes.len() > max_bytes {
        return Err(AtpWireError::TooLarge {
            offered: bytes.len(),
            maximum: max_bytes,
        });
    }
    if bytes.len() < magic.len() + CHECKSUM_BYTES {
        return Err(AtpWireError::Truncated);
    }
    let split = bytes.len() - CHECKSUM_BYTES;
    let payload = &bytes[..split];
    let trailing = &bytes[split..];
    if sha256_digest(payload) != trailing {
        return Err(AtpWireError::ChecksumMismatch);
    }
    if &payload[..magic.len()] != magic {
        return Err(AtpWireError::InvalidMagic);
    }
    Ok(&payload[magic.len()..])
}

fn write_u32(out: &mut Vec<u8>, value: usize, label: &'static str) -> Result<(), AtpWireError> {
    let encoded = u32::try_from(value).map_err(|_| AtpWireError::LimitExceeded(label))?;
    out.extend_from_slice(&encoded.to_be_bytes());
    Ok(())
}

fn write_head_id(out: &mut Vec<u8>, head: RepositoryAuthorityHeadId) {
    let inner = head.as_internal_object_id();
    out.extend_from_slice(&inner.algorithm().code_point().to_be_bytes());
    out.extend_from_slice(inner.digest().as_bytes());
}

fn read_head_id(cursor: &mut Cursor<'_>) -> Result<RepositoryAuthorityHeadId, AtpWireError> {
    let alg_raw = u16::from_be_bytes(cursor.read_array::<2>()?);
    let alg =
        DigestAlgorithmId::try_new(alg_raw).map_err(|_| AtpWireError::InvalidAuthorityHead)?;
    let digest_raw = cursor.read_array::<32>()?;
    let digest =
        DigestBytes::try_new(&digest_raw).map_err(|_| AtpWireError::InvalidAuthorityHead)?;
    let internal = InternalObjectId::new(
        alg,
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        digest,
    );
    RepositoryAuthorityHeadId::from_internal_object_id(internal)
        .map_err(|_| AtpWireError::InvalidAuthorityHead)
}

const fn encode_format(format: GitHashAlgorithm) -> u8 {
    match format {
        GitHashAlgorithm::Sha1 => FORMAT_SHA1,
        GitHashAlgorithm::Sha256 => FORMAT_SHA256,
    }
}

const fn decode_format(tag: u8) -> Result<GitHashAlgorithm, AtpWireError> {
    match tag {
        FORMAT_SHA1 => Ok(GitHashAlgorithm::Sha1),
        FORMAT_SHA256 => Ok(GitHashAlgorithm::Sha256),
        other => Err(AtpWireError::InvalidFormat(other)),
    }
}

const fn encode_object_kind(kind: ObjectKind) -> Result<u8, AtpWireError> {
    match kind {
        ObjectKind::Commit => Ok(KIND_COMMIT),
        ObjectKind::Tree => Ok(KIND_TREE),
        ObjectKind::Blob => Ok(KIND_BLOB),
        ObjectKind::Tag => Ok(KIND_TAG),
        ObjectKind::Internal => Err(AtpWireError::InvalidTag("object_kind", 0)),
    }
}

const fn decode_object_kind(tag: u8) -> Result<ObjectKind, AtpWireError> {
    match tag {
        KIND_COMMIT => Ok(ObjectKind::Commit),
        KIND_TREE => Ok(ObjectKind::Tree),
        KIND_BLOB => Ok(ObjectKind::Blob),
        KIND_TAG => Ok(ObjectKind::Tag),
        other => Err(AtpWireError::InvalidTag("object_kind", other)),
    }
}

const fn encode_fallback_trigger(trigger: Option<FallbackTrigger>) -> u8 {
    match trigger {
        None => 0,
        Some(FallbackTrigger::EvidenceGap) => 1,
        Some(FallbackTrigger::SupportFailure) => 2,
        Some(FallbackTrigger::RegimeAlarm) => 3,
        Some(FallbackTrigger::NumericBoundViolation) => 4,
        Some(FallbackTrigger::StaleWindow) => 5,
    }
}

const fn decode_fallback_trigger(tag: u8) -> Result<Option<FallbackTrigger>, AtpWireError> {
    match tag {
        0 => Ok(None),
        1 => Ok(Some(FallbackTrigger::EvidenceGap)),
        2 => Ok(Some(FallbackTrigger::SupportFailure)),
        3 => Ok(Some(FallbackTrigger::RegimeAlarm)),
        4 => Ok(Some(FallbackTrigger::NumericBoundViolation)),
        5 => Ok(Some(FallbackTrigger::StaleWindow)),
        other => Err(AtpWireError::InvalidTag("fallback_trigger", other)),
    }
}

fn read_oid(cursor: &mut Cursor<'_>, format: GitHashAlgorithm) -> Result<GitOid, AtpWireError> {
    match format {
        GitHashAlgorithm::Sha1 => Ok(GitOid::Sha1(GitOidSha1::from_bytes(
            cursor.read_array::<20>()?,
        ))),
        GitHashAlgorithm::Sha256 => Ok(GitOid::Sha256(GitOidSha256::from_bytes(
            cursor.read_array::<32>()?,
        ))),
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], AtpWireError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(AtpWireError::Truncated)?;
        if end > self.bytes.len() {
            return Err(AtpWireError::Truncated);
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], AtpWireError> {
        let slice = self.read_slice(N)?;
        let mut out = [0_u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, AtpWireError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u32(&mut self) -> Result<u32, AtpWireError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    fn read_u64(&mut self) -> Result<u64, AtpWireError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    fn finish(self) -> Result<(), AtpWireError> {
        if self.offset != self.bytes.len() {
            return Err(AtpWireError::TrailingBytes);
        }
        Ok(())
    }
}
