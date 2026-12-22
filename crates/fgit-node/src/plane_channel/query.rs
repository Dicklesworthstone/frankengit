//! Capability-gated, replayable reads over the existing pinned plane channel.
//!
//! Query signatures have their own DSSE domain and canonical magic. They carry
//! no mutation sequence and never consume one. A fresh query may observe a
//! newer authenticated head; its response binds the exact signed query digest.

use fgit_crypto::{DsseEd25519SigningKey, SIGNATURE_BYTES, sha256_digest, verify_dsse_ed25519};
use fgit_forge::event::account::AccountIdentityKey;
use fgit_forge::event::plane_channel::is_valid_plane_label;
use fgit_types::{PrincipalId, RepositoryId, TenantId};

use super::{
    MAX_CANONICAL_MESSAGE_BYTES, MAX_INTENT_BODY_BYTES, MAX_SIGNED_FRAME_BYTES,
    MAX_VALIDITY_WINDOW_SECONDS, PlaneChannelRefusal, PlaneKeyRing, take_array_16, take_array_32,
    take_slice, take_u16, take_u32, take_u64,
};

pub const PLANE_QUERY_PAYLOAD_TYPE: &str = "application/vnd.frankengit.plane-query.v1";
pub const PLANE_QUERY_RESPONSE_SCHEMA: &str = "frankengit.plane-query.v1";
const MAGIC: &[u8; 8] = b"FGPLQ001";

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PlaneQueryKind {
    LookupAccountIdentity,
    ResolveOwnOutcome,
}

impl PlaneQueryKind {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::LookupAccountIdentity => "lookup_account_identity",
            Self::ResolveOwnOutcome => "resolve_own_outcome",
        }
    }

    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name {
            "lookup_account_identity" => Some(Self::LookupAccountIdentity),
            "resolve_own_outcome" => Some(Self::ResolveOwnOutcome),
            _ => None,
        }
    }
}

/// A unique external identity, never an editable display login or email guess.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LookupAccountIdentityQuery {
    pub provider: String,
    pub external_id: u64,
    pub session_id: Option<u64>,
}

impl LookupAccountIdentityQuery {
    fn validate(&self) -> Result<(), PlaneChannelRefusal> {
        // Reuse the canonical identity validator. The fixed login only fills
        // its attribution field; it is neither searched nor returned.
        AccountIdentityKey::ExternalNumericId {
            provider: self.provider.clone(),
            external_id: self.external_id,
            login: "query".to_owned(),
        }
        .validate()
        .map_err(|_| malformed("invalid canonical external identity"))?;
        if self.session_id == Some(0) {
            return Err(malformed("selected session_id must be positive"));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        self.validate()?;
        let mut out = Vec::with_capacity(83);
        put_string(&mut out, &self.provider)?;
        out.extend_from_slice(&self.external_id.to_be_bytes());
        match self.session_id {
            None => out.push(0),
            Some(id) => {
                out.push(1);
                out.extend_from_slice(&id.to_be_bytes());
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        let mut cursor = 0;
        let provider = take_string(bytes, &mut cursor, "provider")?;
        let external_id = take_u64(bytes, &mut cursor, "external_id")?;
        let session_id = match take_slice(bytes, &mut cursor, 1, "session selector")?[0] {
            0 => None,
            1 => Some(take_u64(bytes, &mut cursor, "session_id")?),
            _ => return Err(malformed("invalid session selector")),
        };
        finish(bytes, cursor)?;
        let query = Self {
            provider,
            external_id,
            session_id,
        };
        query.validate()?;
        Ok(query)
    }
}

/// Recovery is restricted to the authenticated sender label. The full frame
/// digest must match canonical plane evidence before a commit is disclosed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveOwnOutcomeQuery {
    pub original_actor: PrincipalId,
    pub original_sequence: u64,
    pub original_body_sha256: [u8; 32],
    pub original_message_sha256: [u8; 32],
}

impl ResolveOwnOutcomeQuery {
    pub fn encode(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        if self.original_sequence == 0 {
            return Err(malformed("original_sequence must be positive"));
        }
        let mut out = Vec::with_capacity(88);
        out.extend_from_slice(self.original_actor.as_bytes());
        out.extend_from_slice(&self.original_sequence.to_be_bytes());
        out.extend_from_slice(&self.original_body_sha256);
        out.extend_from_slice(&self.original_message_sha256);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        let mut cursor = 0;
        let query = Self {
            original_actor: PrincipalId::from_bytes(take_array_16(
                bytes,
                &mut cursor,
                "original_actor",
            )?),
            original_sequence: take_u64(bytes, &mut cursor, "original_sequence")?,
            original_body_sha256: take_array_32(bytes, &mut cursor, "original_body_sha256")?,
            original_message_sha256: take_array_32(bytes, &mut cursor, "original_message_sha256")?,
        };
        finish(bytes, cursor)?;
        query.encode()?;
        Ok(query)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaneQueryMessage {
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub key_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub query_kind: String,
    pub query_body: Vec<u8>,
}

impl PlaneQueryMessage {
    pub fn encode_canonical(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        if !is_valid_plane_label(&self.key_id) {
            return Err(malformed("invalid query key_id"));
        }
        if self.query_kind.is_empty() || self.query_kind.len() > 64 {
            return Err(malformed("query_kind length outside 1..=64"));
        }
        if self.query_body.len() > MAX_INTENT_BODY_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: self.query_body.len(),
                limit: MAX_INTENT_BODY_BYTES,
            });
        }
        let mut out = Vec::with_capacity(128 + self.query_body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&1_u32.to_be_bytes());
        out.extend_from_slice(self.tenant_id.as_bytes());
        out.extend_from_slice(self.repository_id.as_bytes());
        put_string(&mut out, &self.key_id)?;
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        put_string(&mut out, &self.query_kind)?;
        out.extend_from_slice(&(self.query_body.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.query_body);
        Ok(out)
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        if bytes.len() > MAX_CANONICAL_MESSAGE_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: bytes.len(),
                limit: MAX_CANONICAL_MESSAGE_BYTES,
            });
        }
        let mut cursor = 0;
        if take_slice(bytes, &mut cursor, 8, "query magic")? != MAGIC
            || take_u32(bytes, &mut cursor, "query version")? != 1
        {
            return Err(malformed("unsupported plane query framing"));
        }
        let tenant_id = TenantId::from_bytes(take_array_16(bytes, &mut cursor, "tenant_id")?);
        let repository_id =
            RepositoryId::from_bytes(take_array_16(bytes, &mut cursor, "repository_id")?);
        let key_id = take_string(bytes, &mut cursor, "key_id")?;
        let issued_at = take_u64(bytes, &mut cursor, "issued_at")?;
        let expires_at = take_u64(bytes, &mut cursor, "expires_at")?;
        let query_kind = take_string(bytes, &mut cursor, "query_kind")?;
        let body_len = take_u32(bytes, &mut cursor, "query_body length")? as usize;
        if body_len > MAX_INTENT_BODY_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: body_len,
                limit: MAX_INTENT_BODY_BYTES,
            });
        }
        let query_body = take_slice(bytes, &mut cursor, body_len, "query_body")?.to_vec();
        finish(bytes, cursor)?;
        let message = Self {
            tenant_id,
            repository_id,
            key_id,
            issued_at,
            expires_at,
            query_kind,
            query_body,
        };
        if message.encode_canonical()? != bytes {
            return Err(malformed("noncanonical plane query"));
        }
        Ok(message)
    }

    pub fn sign_frame(
        &self,
        signing_key: &DsseEd25519SigningKey,
    ) -> Result<Vec<u8>, PlaneChannelRefusal> {
        let canonical = self.encode_canonical()?;
        let signature = signing_key
            .sign(PLANE_QUERY_PAYLOAD_TYPE, &canonical)
            .map_err(|_| PlaneChannelRefusal::BadSignature)?;
        let mut frame = Vec::with_capacity(SIGNATURE_BYTES + canonical.len());
        frame.extend_from_slice(&signature);
        frame.extend_from_slice(&canonical);
        Ok(frame)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlaneQuery {
    LookupAccountIdentity(LookupAccountIdentityQuery),
    ResolveOwnOutcome(ResolveOwnOutcomeQuery),
}

/// Private fields ensure native readers can only consume verified queries.
#[derive(Clone, Debug)]
pub struct VerifiedPlaneQuery {
    pub(super) message: PlaneQueryMessage,
    pub(super) kind: PlaneQueryKind,
    pub(super) query: PlaneQuery,
    pub(super) query_sha256: [u8; 32],
}

impl VerifiedPlaneQuery {
    #[must_use]
    pub fn message(&self) -> &PlaneQueryMessage {
        &self.message
    }
    #[must_use]
    pub const fn kind(&self) -> PlaneQueryKind {
        self.kind
    }
    #[must_use]
    pub const fn query_sha256(&self) -> [u8; 32] {
        self.query_sha256
    }
}

pub fn verify_signed_query_frame(
    raw: &[u8],
    keyring: &PlaneKeyRing,
    now: u64,
) -> Result<VerifiedPlaneQuery, PlaneChannelRefusal> {
    if raw.len() > MAX_SIGNED_FRAME_BYTES {
        return Err(PlaneChannelRefusal::OversizedBody {
            observed: raw.len(),
            limit: MAX_SIGNED_FRAME_BYTES,
        });
    }
    if raw.len() <= SIGNATURE_BYTES {
        return Err(malformed("query is shorter than its signature"));
    }
    let signature: [u8; SIGNATURE_BYTES] = raw[..SIGNATURE_BYTES]
        .try_into()
        .map_err(|_| PlaneChannelRefusal::BadSignature)?;
    let canonical = &raw[SIGNATURE_BYTES..];
    let message = PlaneQueryMessage::decode_canonical(canonical)?;
    if message.tenant_id != keyring.tenant_id || message.repository_id != keyring.repository_id {
        return Err(PlaneChannelRefusal::WrongKey {
            claimed_key_id: message.key_id,
        });
    }
    let mut matched = None;
    let mut time_error = None;
    let mut known = false;
    for entry in keyring.entries_for(&message.key_id) {
        known = true;
        if verify_dsse_ed25519(
            &entry.verifying_key,
            PLANE_QUERY_PAYLOAD_TYPE,
            canonical,
            &signature,
        )
        .is_ok()
        {
            if entry.is_valid_at(now) {
                matched = Some(entry);
                break;
            }
            time_error = Some(if now >= entry.not_after {
                PlaneChannelRefusal::Expired {
                    now,
                    expires_at: entry.not_after,
                }
            } else {
                PlaneChannelRefusal::NotYetValid {
                    now,
                    issued_at: entry.not_before,
                }
            });
        }
    }
    let entry = match matched {
        Some(entry) => entry,
        None if !known => {
            return Err(PlaneChannelRefusal::UnknownKey {
                key_id: message.key_id,
            });
        }
        None => {
            if let Some(error) = time_error {
                return Err(error);
            }
            if keyring.keys.iter().any(|other| {
                other.key_id != message.key_id
                    && verify_dsse_ed25519(
                        &other.verifying_key,
                        PLANE_QUERY_PAYLOAD_TYPE,
                        canonical,
                        &signature,
                    )
                    .is_ok()
            }) {
                return Err(PlaneChannelRefusal::WrongKey {
                    claimed_key_id: message.key_id,
                });
            }
            return Err(PlaneChannelRefusal::BadSignature);
        }
    };
    if message.issued_at == 0
        || message.expires_at <= message.issued_at
        || message.expires_at - message.issued_at > MAX_VALIDITY_WINDOW_SECONDS
    {
        return Err(malformed("query validity window must be 1..=300 seconds"));
    }
    if now < message.issued_at {
        return Err(PlaneChannelRefusal::NotYetValid {
            now,
            issued_at: message.issued_at,
        });
    }
    if now >= message.expires_at {
        return Err(PlaneChannelRefusal::Expired {
            now,
            expires_at: message.expires_at,
        });
    }
    let kind = PlaneQueryKind::from_wire_name(&message.query_kind).ok_or_else(|| {
        PlaneChannelRefusal::UnknownQueryKind {
            query_kind: message.query_kind.clone(),
        }
    })?;
    if !keyring.permits_query(entry, kind) {
        return Err(PlaneChannelRefusal::QueryKindNotGranted {
            key_id: message.key_id.clone(),
            query_kind: kind,
        });
    }
    // Capability verification deliberately precedes all typed identity/outcome
    // parsing, authority reads and node startup.
    let query = match kind {
        PlaneQueryKind::LookupAccountIdentity => PlaneQuery::LookupAccountIdentity(
            LookupAccountIdentityQuery::decode(&message.query_body)?,
        ),
        PlaneQueryKind::ResolveOwnOutcome => {
            PlaneQuery::ResolveOwnOutcome(ResolveOwnOutcomeQuery::decode(&message.query_body)?)
        }
    };
    Ok(VerifiedPlaneQuery {
        message,
        kind,
        query,
        query_sha256: sha256_digest(raw),
    })
}

fn malformed(detail: &str) -> PlaneChannelRefusal {
    PlaneChannelRefusal::MalformedMessage {
        detail: detail.to_owned(),
    }
}

fn put_string(out: &mut Vec<u8>, value: &str) -> Result<(), PlaneChannelRefusal> {
    let len = u16::try_from(value.len()).map_err(|_| malformed("query string too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

fn take_string(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<String, PlaneChannelRefusal> {
    let len = usize::from(take_u16(bytes, cursor, field)?);
    if len == 0 || len > 64 {
        return Err(malformed("query label length outside 1..=64"));
    }
    let raw = take_slice(bytes, cursor, len, field)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| malformed("query label is not UTF-8"))
}

fn finish(bytes: &[u8], cursor: usize) -> Result<(), PlaneChannelRefusal> {
    if cursor != bytes.len() {
        return Err(malformed("trailing query bytes"));
    }
    Ok(())
}
