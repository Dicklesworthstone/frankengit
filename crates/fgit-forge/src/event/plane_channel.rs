//! Canonical per-key high-water sequence records for the signed web-plane channel
//! (`frankengit-epic-zy8q.25`).
//!
//! Each pinned sender key owns one canonical aggregate stream (`plane/<base32>`)
//! whose latest event records the monotonically increasing high-water `sequence`
//! number committed atomically in the same `RepositoryCommitRecord` as the
//! accepted intent. Assertion/intent bodies are never stored here; only the
//! canonical message SHA-256 digest and optional staged-file digest/length are
//! recorded.

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::AggregateId;
use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_crypto::sha256_digest;

/// Maximum UTF-8 byte length of a canonical plane sender `key_id` or `intent_kind`.
pub const MAX_PLANE_LABEL_BYTES: usize = 64;
const LABEL_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Validates a canonical plane sender `key_id` or `intent_kind` token:
/// 1..=64 ASCII characters in `[a-z0-9._-]`, starting with `[a-z0-9]`.
#[must_use]
pub fn is_valid_plane_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_PLANE_LABEL_BYTES
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// SHA-256 commitment to a canonical plane sender `key_id`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PlaneKeyId([u8; 32]);

impl PlaneKeyId {
    /// Construct directly from a 32-byte digest, rejecting the reserved all-zero value.
    #[must_use]
    pub fn try_new(bytes: [u8; 32]) -> Option<Self> {
        bytes.iter().any(|&b| b != 0).then_some(Self(bytes))
    }

    /// Derive the canonical stream identity for a validated `key_id` string.
    #[must_use]
    pub fn from_key_id(key_id: &str) -> Option<Self> {
        if !is_valid_plane_label(key_id) {
            return None;
        }
        let mut preimage = Vec::with_capacity(28 + key_id.len());
        preimage.extend_from_slice(b"frankengit-plane-key-id-v1\0");
        preimage.extend_from_slice(key_id.as_bytes());
        Self::try_new(sha256_digest(&preimage))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lossless lowercase RFC 4648 base32 label (`plane/<52-chars>`, 58 B <= 64 B).
    #[must_use]
    pub fn aggregate_label(&self) -> String {
        let mut label = String::with_capacity(58);
        label.push_str("plane/");
        for index in 0..52 {
            let mut value = 0usize;
            for shift in 0..5 {
                let bit_index = index * 5 + shift;
                value <<= 1;
                if bit_index < 256 {
                    value |= usize::from((self.0[bit_index / 8] >> (7 - bit_index % 8)) & 1);
                }
            }
            label.push(char::from(LABEL_ALPHABET[value]));
        }
        label
    }

    /// Parse a canonical `plane/<52-char-base32>` aggregate stream label.
    #[must_use]
    pub fn from_aggregate_label(label: &str) -> Option<Self> {
        let encoded = label.strip_prefix("plane/")?.as_bytes();
        if encoded.len() != 52 {
            return None;
        }
        let mut result = [0_u8; 32];
        for (index, &byte) in encoded.iter().enumerate() {
            let value = LABEL_ALPHABET
                .iter()
                .position(|candidate| *candidate == byte)?;
            for shift in 0..5 {
                let bit_index = index * 5 + shift;
                let bit = (value >> (4 - shift)) & 1;
                if bit_index >= 256 {
                    if bit != 0 {
                        return None;
                    }
                } else {
                    result[bit_index / 8] |= u8::try_from(bit).ok()? << (7 - bit_index % 8);
                }
            }
        }
        Self::try_new(result)
    }
}

impl core::fmt::Display for PlaneKeyId {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for byte in self.0 {
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Canonical event recording one strictly increasing per-key sequence advance
/// on the signed web-plane channel. Never carries raw assertion bodies.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePlaneChannelEvent {
    pub key_id: String,
    pub sequence: u64,
    pub intent_kind: String,
    pub message_sha256: [u8; 32],
    pub staged_file_sha256: Option<[u8; 32]>,
    pub staged_file_bytes: Option<u64>,
}

impl NativePlaneChannelEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if !is_valid_plane_label(&self.key_id) {
            return Err(invalid_native("plane_channel.key_id"));
        }
        if self.sequence == 0 {
            return Err(invalid_native("plane_channel.sequence"));
        }
        if !is_valid_plane_label(&self.intent_kind) {
            return Err(invalid_native("plane_channel.intent_kind"));
        }
        if self.staged_file_sha256.is_some() != self.staged_file_bytes.is_some() {
            return Err(invalid_native("plane_channel.staged_file"));
        }
        Ok(())
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_bytes("plane_channel.key_id", self.key_id.as_bytes())?;
        out.write_scalar(self.sequence);
        out.write_bytes("plane_channel.intent_kind", self.intent_kind.as_bytes())?;
        out.write_raw(&self.message_sha256);
        match (self.staged_file_sha256, self.staged_file_bytes) {
            (Some(digest), Some(length)) => {
                out.write_bool(true);
                out.write_raw(&digest);
                out.write_scalar(length);
            }
            (None, None) => {
                out.write_bool(false);
            }
            _ => return Err(invalid_native("plane_channel.staged_file")),
        }
        Ok(())
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let key_bytes = input.read_bytes("plane_channel.key_id")?;
        let key_id = std::str::from_utf8(key_bytes)
            .map_err(|_| invalid_native("plane_channel.key_id"))?
            .to_owned();
        let sequence = input.read_scalar::<u64>("plane_channel.sequence")?;
        let intent_bytes = input.read_bytes("plane_channel.intent_kind")?;
        let intent_kind = std::str::from_utf8(intent_bytes)
            .map_err(|_| invalid_native("plane_channel.intent_kind"))?
            .to_owned();
        let mut message_sha256 = [0_u8; 32];
        message_sha256.copy_from_slice(input.take("plane_channel.message_sha256", 32)?);
        let has_staged = input.read_bool("plane_channel.has_staged_file")?;
        let (staged_file_sha256, staged_file_bytes) = if has_staged {
            let mut digest = [0_u8; 32];
            digest.copy_from_slice(input.take("plane_channel.staged_file_sha256", 32)?);
            let length = input.read_scalar::<u64>("plane_channel.staged_file_bytes")?;
            (Some(digest), Some(length))
        } else {
            (None, None)
        };
        let event = Self {
            key_id,
            sequence,
            intent_kind,
            message_sha256,
            staged_file_sha256,
            staged_file_bytes,
        };
        event.validate()?;
        Ok(event)
    }
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_plane_agg = matches!(event.aggregate, AggregateId::PlaneChannelKey(_));
    let is_plane_payload = matches!(
        event.payload,
        ForgeEventPayload::PlaneChannelSequenceAdvancedNative(_)
    );
    if is_plane_agg != is_plane_payload {
        return Err(invalid_native("plane_channel.aggregate_kind"));
    }
    if let (
        AggregateId::PlaneChannelKey(key_hash),
        ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record),
    ) = (event.aggregate, &event.payload)
    {
        record.validate()?;
        let expected = PlaneKeyId::from_key_id(&record.key_id)
            .ok_or_else(|| invalid_native("plane_channel.key_id"))?;
        if key_hash != expected {
            return Err(invalid_native("plane_channel.key_id_mismatch"));
        }
    }
    Ok(())
}
