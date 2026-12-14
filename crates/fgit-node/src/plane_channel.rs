//! Signed, replay-protected inbound plane channel (`frankengit-epic-zy8q.25`).
//!
//! # Purpose and authority boundary
//!
//! `fg` has no TLS client and makes no outbound network calls. Outbound and
//! browser-facing product-plane components (see `docs/ADR-0018-PRODUCT-PLANE-PROFILE.md`)
//! hand `fg` only typed intents, short-lived signed assertions, or local staged
//! files over this one loopback-only channel. No plane component ever writes
//! repository state; only `fg` publishes through conditional replacement of
//! `RepositoryAuthorityHead` (`AGENTS.md` §5.1).
//!
//! # Sender contract (normative)
//!
//! - Sequences strictly increase per pinned sender key (`sequence >= 1`).
//! - Each sender key has **at most one serialized sender**. A stateless plane
//!   component running many instances (such as a Cloudflare Worker) MUST either
//!   serialize all messages for a key through a single sequencer or assign a
//!   distinct pinned key to each instance.
//! - Out-of-order messages (`sequence < high_water`) are refused immediately as
//!   `reordered` and are **never queued**; duplicates (`sequence == high_water`)
//!   are refused as `replayed`.
//! - The per-key high-water mark is canonical repository state
//!   (`AggregateId::PlaneChannelKey`) that advances atomically in the exact same
//!   `RepositoryCommitRecord` as the accepted intent.
//! - Each message derives its admission `IdempotencyKey` from
//!   `(key_id, sequence, sha256(intent_body))`, so an accepted intent's outcome
//!   is recoverable through the ordinary outcome lookup path with zero second
//!   effect.
//!
//! # Wire framing (`application/vnd.frankengit.plane-message.v1`)
//!
//! ```text
//! [0..64]   raw 64-byte Ed25519 signature over DSSEv1 PAE(PLANE_MESSAGE_PAYLOAD_TYPE, canonical_bytes)
//! [64..]    canonical_bytes (<= 4096 bytes):
//!             magic[8]         = b"FGPLN001"
//!             channel_version  = u32 BE (1)
//!             tenant_id        = [u8; 16]
//!             repository_id    = [u8; 16]
//!             key_id           = u16 BE len || UTF-8 bytes (1..=64 [a-z0-9._-])
//!             sequence         = u64 BE (>= 1)
//!             issued_at        = u64 BE (Unix epoch seconds)
//!             expires_at       = u64 BE (half-open [issued_at, expires_at), <= 300 s)
//!             intent_kind      = u16 BE len || UTF-8 bytes
//!             intent_body      = u32 BE len (<= 2048) || raw canonical bytes
//!             has_staged_file  = u8 (0 | 1)
//!             if has_staged_file == 1:
//!               relative_path  = u16 BE len || UTF-8 bytes
//!               byte_length    = u64 BE
//!               sha256         = [u8; 32]
//! ```

#[cfg(test)]
mod account_tests;
mod accounts;
mod agent_issuance;
#[cfg(test)]
mod agent_issuance_tests;
mod agent_preparation;
mod credential_key;
#[cfg(test)]
mod credential_tests;
mod credentials;
#[cfg(all(test, unix))]
mod http_credential_tests;
mod issuance;
pub mod keyring;
mod query;
mod query_read;
#[cfg(test)]
mod query_tests;
pub mod staging;
#[cfg(test)]
mod tests;

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fgit_admission::merge::native::plane_channel::{
    self as admission_plane, PlaneAdmissionRefusal,
};
use fgit_admission::{AdmissionContext, AdmissionLimits};
use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_crypto::{DsseEd25519SigningKey, SIGNATURE_BYTES, sha256_digest, verify_dsse_ed25519};
use fgit_forge::AggregateVersion;
use fgit_forge::ExpectedVersion;
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialId,
};
use fgit_forge::event::plane_channel::{NativePlaneChannelEvent, is_valid_plane_label};
use fgit_types::{PrincipalId, RefusalCode, RepositoryId, TenantId, TxId};

use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{LoopbackReceiveSession, NodeRequestContext, OneNode};

pub use accounts::AccountPlaneIntent;
pub use agent_issuance::CreateAgentCredentialIntent;
pub use credential_key::PlaneCredentialKey;
pub use credentials::{
    CreateAccountTokenIntent, RevokeAccountTokenIntent, StartAccountSessionIntent,
};
pub use issuance::IssuedPlaneCredential;
pub use keyring::{PinnedPlaneKey, PlaneKeyRing};
pub use query::{
    LookupAccountIdentityQuery, PLANE_QUERY_PAYLOAD_TYPE, PLANE_QUERY_RESPONSE_SCHEMA, PlaneQuery,
    PlaneQueryKind, PlaneQueryMessage, ResolveOwnOutcomeQuery, VerifiedPlaneQuery,
    verify_signed_query_frame,
};
pub use query_read::PlaneQueryReceipt;
pub use staging::{MAX_STAGED_PATH_BYTES, VerifiedStagedFile, verify_staged_file};

/// HTTP media type and DSSE v1 payload type for signed plane messages.
pub const PLANE_MESSAGE_PAYLOAD_TYPE: &str = "application/vnd.frankengit.plane-message.v1";
/// Response schema identifier for the plane HTTP endpoint.
pub const PLANE_CHANNEL_RESPONSE_SCHEMA: &str = "frankengit.plane-channel.v1";
/// Structured NDJSON audit log schema identifier (assertion bodies never logged).
pub const PLANE_CHANNEL_LOG_SCHEMA: &str = "frankengit.plane-channel-log.v1";
/// Current canonical channel protocol version.
pub const PLANE_CHANNEL_VERSION: u32 = 1;
/// Hard maximum half-open validity window (`expires_at - issued_at <= 300s`).
pub const MAX_VALIDITY_WINDOW_SECONDS: u64 = 300;
/// Hard ceiling on raw `intent_body` bytes inside a signed message.
pub const MAX_INTENT_BODY_BYTES: usize = 2048;
/// Hard ceiling on canonical unsigned message bytes (matches `fgit_crypto::MAX_DSSE_PAYLOAD_BYTES`).
pub const MAX_CANONICAL_MESSAGE_BYTES: usize = 4096;
/// Hard ceiling on the signed HTTP wire frame (`64 + 4096 = 4160` bytes).
pub const MAX_SIGNED_FRAME_BYTES: usize = SIGNATURE_BYTES + MAX_CANONICAL_MESSAGE_BYTES;

const MAGIC: &[u8; 8] = b"FGPLN001";

/// Closed set of typed intent kinds admitted by the plane channel.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PlaneIntentKind {
    CreateAccount,
    UpdateAccountAttribution,
    StartAccountSession,
    EndAccountSession,
    EndAllAccountSessions,
    AddAccountSshKey,
    RemoveAccountSshKey,
    CreateAccountToken,
    RevokeAccountToken,
    CreateAgentCredential,

    /// Revoke an active canonical sponsored agent credential through the exact
    /// same admission path as `fg agent-credential revoke`.
    RevokeAgentCredential,
}

impl PlaneIntentKind {
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::CreateAccount => "create_account",
            Self::UpdateAccountAttribution => "update_account_attribution",
            Self::StartAccountSession => "start_account_session",
            Self::EndAccountSession => "end_account_session",
            Self::EndAllAccountSessions => "end_all_account_sessions",
            Self::AddAccountSshKey => "add_account_ssh_key",
            Self::RemoveAccountSshKey => "remove_account_ssh_key",
            Self::CreateAccountToken => "create_account_token",
            Self::RevokeAccountToken => "revoke_account_token",
            Self::CreateAgentCredential => "create_agent_credential",
            Self::RevokeAgentCredential => "revoke_agent_credential",
        }
    }

    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name {
            "create_account" => Some(Self::CreateAccount),
            "update_account_attribution" => Some(Self::UpdateAccountAttribution),
            "start_account_session" => Some(Self::StartAccountSession),
            "end_account_session" => Some(Self::EndAccountSession),
            "end_all_account_sessions" => Some(Self::EndAllAccountSessions),
            "add_account_ssh_key" => Some(Self::AddAccountSshKey),
            "remove_account_ssh_key" => Some(Self::RemoveAccountSshKey),
            "create_account_token" => Some(Self::CreateAccountToken),
            "revoke_account_token" => Some(Self::RevokeAccountToken),
            "create_agent_credential" => Some(Self::CreateAgentCredential),
            "revoke_agent_credential" => Some(Self::RevokeAgentCredential),
            _ => None,
        }
    }
}

/// Optional reference to an operator-staged local file verified before quarantine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StagedFileRef {
    pub relative_path: String,
    pub byte_length: u64,
    pub sha256: [u8; 32],
}

/// Canonical unsigned plane channel message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaneMessage {
    pub channel_version: u32,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub key_id: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub intent_kind: String,
    pub intent_body: Vec<u8>,
    pub staged_file: Option<StagedFileRef>,
}

/// Exact canonical 56-byte body for `revoke_agent_credential`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RevokeAgentCredentialIntent {
    pub actor: PrincipalId,
    pub credential_id: AgentCredentialId,
    pub expected_version: AggregateVersion,
}

impl RevokeAgentCredentialIntent {
    /// Exact canonical body width: `16 (actor) + 32 (credential_id) + 8 (expected_version)`.
    pub const ENCODED_BYTES: usize = 56;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_BYTES);
        out.extend_from_slice(self.actor.as_bytes());
        out.extend_from_slice(self.credential_id.as_bytes());
        out.extend_from_slice(&self.expected_version.get().to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        if bytes.len() != Self::ENCODED_BYTES {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: format!(
                    "revoke_agent_credential body must be exactly {} bytes (observed {})",
                    Self::ENCODED_BYTES,
                    bytes.len()
                ),
            });
        }
        let mut actor_bytes = [0_u8; 16];
        actor_bytes.copy_from_slice(&bytes[0..16]);
        let mut cred_bytes = [0_u8; 32];
        cred_bytes.copy_from_slice(&bytes[16..48]);
        let credential_id = AgentCredentialId::try_new(cred_bytes).ok_or_else(|| {
            PlaneChannelRefusal::MalformedMessage {
                detail: "revoke_agent_credential credential_id must not be all-zero".to_owned(),
            }
        })?;
        let mut ver_bytes = [0_u8; 8];
        ver_bytes.copy_from_slice(&bytes[48..56]);
        let ver_raw = u64::from_be_bytes(ver_bytes);
        let expected_version = AggregateVersion::try_new(ver_raw).ok_or_else(|| {
            PlaneChannelRefusal::MalformedMessage {
                detail: "revoke_agent_credential expected_version must be >= 1".to_owned(),
            }
        })?;
        Ok(Self {
            actor: PrincipalId::from_bytes(actor_bytes),
            credential_id,
            expected_version,
        })
    }
}

/// Decoded, authenticated, capability-checked, staged-file-verified intent ready
/// for atomic canonical authority admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VerifiedPlaneIntent {
    Account(AccountPlaneIntent),
    StartAccountSession(StartAccountSessionIntent),
    CreateAccountToken(CreateAccountTokenIntent),
    RevokeAccountToken(RevokeAccountTokenIntent),
    CreateAgentCredential(CreateAgentCredentialIntent),
    RevokeAgentCredential(RevokeAgentCredentialIntent),
}

/// Complete verified plane message with deterministic digests and optional staged file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPlaneMessage {
    pub message: PlaneMessage,
    pub intent_kind: PlaneIntentKind,
    pub intent: VerifiedPlaneIntent,
    pub message_sha256: [u8; 32],
    pub body_sha256: [u8; 32],
    pub idempotency_key: IdempotencyKey,
    pub staged_file: Option<VerifiedStagedFile>,
}

/// Operator configuration for the inbound loopback plane channel on `fg serve-http`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaneChannelConfig {
    pub keys_file: PathBuf,
    pub staging_root: Option<PathBuf>,
    /// Private core-side key for restart-stable credential minting. Non-secret
    /// account operations remain available when no minting key is configured.
    pub credential_key_file: Option<PathBuf>,
}

/// Result of admitting one accepted plane message into canonical authority state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlaneAdmissionReceipt {
    pub key_id: String,
    pub sequence: u64,
    pub intent_kind: PlaneIntentKind,
    pub message_sha256: [u8; 32],
    pub staged_bytes: u64,
    pub tx_id: TxId,
    pub idempotency_key: IdempotencyKey,
    pub outcome: TerminalOutcome,
    /// Present only after this request confirms a credential's canonical commit.
    /// Debug and audit output redact the secret; replay never returns it again.
    pub credential: Option<IssuedPlaneCredential>,
}

/// Closed typed refusal vocabulary for the signed plane channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlaneChannelRefusal {
    OversizedBody {
        observed: usize,
        limit: usize,
    },
    MalformedMessage {
        detail: String,
    },
    UnknownKey {
        key_id: String,
    },
    WrongKey {
        claimed_key_id: String,
    },
    BadSignature,
    Expired {
        now: u64,
        expires_at: u64,
    },
    NotYetValid {
        now: u64,
        issued_at: u64,
    },
    UnknownIntentKind {
        intent_kind: String,
    },
    UnknownQueryKind {
        query_kind: String,
    },
    QueryKindNotGranted {
        key_id: String,
        query_kind: PlaneQueryKind,
    },
    IntentKindNotGranted {
        key_id: String,
        intent_kind: PlaneIntentKind,
    },
    StagedFileMissing {
        detail: String,
    },
    StagedLengthMismatch {
        declared: u64,
        observed: u64,
    },
    StagedDigestMismatch {
        declared: [u8; 32],
        observed: [u8; 32],
    },
    Replayed {
        sequence: u64,
        high_water: u64,
    },
    Reordered {
        sequence: u64,
        high_water: u64,
    },
    IntentRefused {
        code: RefusalCode,
    },
    /// Positive canonical terminal knowledge for this exact signed frame.
    /// Validation failure or an unobserved outcome is not a terminal refusal.
    TerminalIntentRefused {
        tx_id: TxId,
        code: RefusalCode,
    },
    CredentialKeyUnavailable,
    CredentialKeyMismatch,
    InterruptedBeforePublication,
    Unavailable {
        detail: String,
    },
}

impl PlaneChannelRefusal {
    /// Stable machine-readable refusal cause code for HTTP responses and NDJSON logs.
    #[must_use]
    pub const fn cause_code(&self) -> &'static str {
        match self {
            Self::OversizedBody { .. } => "oversized_body",
            Self::MalformedMessage { .. } => "malformed_message",
            Self::UnknownKey { .. } => "unknown_key",
            Self::WrongKey { .. } => "wrong_key",
            Self::BadSignature => "bad_signature",
            Self::Expired { .. } => "expired",
            Self::NotYetValid { .. } => "not_yet_valid",
            Self::UnknownIntentKind { .. } => "unknown_intent_kind",
            Self::UnknownQueryKind { .. } => "unknown_query_kind",
            Self::QueryKindNotGranted { .. } => "query_kind_not_granted",
            Self::IntentKindNotGranted { .. } => "intent_kind_not_granted",
            Self::StagedFileMissing { .. } => "staged_file_missing",
            Self::StagedLengthMismatch { .. } => "staged_length_mismatch",
            Self::StagedDigestMismatch { .. } => "staged_digest_mismatch",
            Self::Replayed { .. } => "replayed",
            Self::Reordered { .. } => "reordered",
            Self::IntentRefused { .. } => "intent_refused",
            Self::TerminalIntentRefused { .. } => "terminal_intent_refused",
            Self::CredentialKeyUnavailable => "credential_key_unavailable",
            Self::CredentialKeyMismatch => "credential_key_mismatch",
            Self::InterruptedBeforePublication => "interrupted_before_publication",
            Self::Unavailable { .. } => "channel_unavailable",
        }
    }

    /// HTTP status code paired with each typed refusal.
    #[must_use]
    pub const fn http_status_code(&self) -> u16 {
        match self {
            Self::OversizedBody { .. } => 413,
            Self::MalformedMessage { .. }
            | Self::UnknownIntentKind { .. }
            | Self::UnknownQueryKind { .. } => 400,
            Self::UnknownKey { .. }
            | Self::WrongKey { .. }
            | Self::BadSignature
            | Self::Expired { .. }
            | Self::NotYetValid { .. } => 401,
            Self::IntentKindNotGranted { .. } | Self::QueryKindNotGranted { .. } => 403,
            Self::StagedFileMissing { .. }
            | Self::StagedLengthMismatch { .. }
            | Self::StagedDigestMismatch { .. } => 422,
            Self::Replayed { .. }
            | Self::Reordered { .. }
            | Self::IntentRefused { .. }
            | Self::TerminalIntentRefused { .. }
            | Self::CredentialKeyMismatch => 409,
            Self::InterruptedBeforePublication
            | Self::Unavailable { .. }
            | Self::CredentialKeyUnavailable => 503,
        }
    }
}

impl Display for PlaneChannelRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::OversizedBody { observed, limit } => {
                write!(f, "plane message exceeds byte limit ({observed} > {limit})")
            }
            Self::MalformedMessage { detail } => write!(f, "malformed plane message: {detail}"),
            Self::UnknownKey { key_id } => write!(f, "unknown plane sender key_id {key_id:?}"),
            Self::WrongKey { claimed_key_id } => {
                write!(
                    f,
                    "plane message signed by a different key than {claimed_key_id:?}"
                )
            }
            Self::BadSignature => {
                f.write_str("plane message Ed25519 signature verification failed")
            }
            Self::Expired { now, expires_at } => {
                write!(
                    f,
                    "plane message or key expired (now={now}, expires_at={expires_at})"
                )
            }
            Self::NotYetValid { now, issued_at } => {
                write!(
                    f,
                    "plane message or key is not yet valid (now={now}, not_before={issued_at})"
                )
            }
            Self::UnknownIntentKind { intent_kind } => {
                write!(f, "unknown plane intent kind {intent_kind:?}")
            }
            Self::UnknownQueryKind { query_kind } => {
                write!(f, "unknown plane query kind {query_kind:?}")
            }
            Self::QueryKindNotGranted { key_id, query_kind } => {
                write!(
                    f,
                    "plane key {key_id:?} is not granted query kind {:?}",
                    query_kind.wire_name()
                )
            }
            Self::IntentKindNotGranted {
                key_id,
                intent_kind,
            } => write!(
                f,
                "plane key {key_id:?} is not granted intent kind {:?}",
                intent_kind.wire_name()
            ),
            Self::StagedFileMissing { detail } => {
                write!(f, "staged file missing or invalid: {detail}")
            }
            Self::StagedLengthMismatch { declared, observed } => write!(
                f,
                "staged file byte length mismatch (declared={declared}, observed={observed})"
            ),
            Self::StagedDigestMismatch { .. } => {
                f.write_str("staged file SHA-256 digest mismatch before quarantine")
            }
            Self::Replayed {
                sequence,
                high_water,
            } => write!(
                f,
                "replayed plane message sequence {sequence} (high_water={high_water})"
            ),
            Self::Reordered {
                sequence,
                high_water,
            } => write!(
                f,
                "reordered plane message sequence {sequence} < high_water {high_water}"
            ),
            Self::IntentRefused { code } => write!(f, "canonical intent refused: {code:?}"),
            Self::TerminalIntentRefused { tx_id, code } => {
                write!(f, "canonical intent terminally refused ({tx_id}): {code:?}")
            }
            Self::CredentialKeyUnavailable => {
                f.write_str("credential issuance requires a configured private core minting key")
            }
            Self::CredentialKeyMismatch => {
                f.write_str("credential intent names a different core minting key")
            }
            Self::InterruptedBeforePublication => {
                f.write_str("plane admission interrupted before canonical publication")
            }
            Self::Unavailable { detail } => write!(f, "plane channel unavailable: {detail}"),
        }
    }
}

impl Error for PlaneChannelRefusal {}

impl PlaneMessage {
    /// Encode the canonical unsigned message bytes deterministically.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, PlaneChannelRefusal> {
        if self.channel_version != PLANE_CHANNEL_VERSION {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: format!("unsupported channel_version {}", self.channel_version),
            });
        }
        if !is_valid_plane_label(&self.key_id) {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "invalid key_id syntax".to_owned(),
            });
        }
        if self.sequence == 0 {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "sequence must be >= 1".to_owned(),
            });
        }
        if self.intent_kind.is_empty() || self.intent_kind.len() > 64 {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "intent_kind length outside 1..=64".to_owned(),
            });
        }
        if self.intent_body.len() > MAX_INTENT_BODY_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: self.intent_body.len(),
                limit: MAX_INTENT_BODY_BYTES,
            });
        }

        let mut out = Vec::with_capacity(128 + self.intent_body.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.channel_version.to_be_bytes());
        out.extend_from_slice(self.tenant_id.as_bytes());
        out.extend_from_slice(self.repository_id.as_bytes());
        let key_len = u16::try_from(self.key_id.len()).map_err(|_| {
            PlaneChannelRefusal::MalformedMessage {
                detail: "key_id too long".to_owned(),
            }
        })?;
        out.extend_from_slice(&key_len.to_be_bytes());
        out.extend_from_slice(self.key_id.as_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        let kind_len = u16::try_from(self.intent_kind.len()).map_err(|_| {
            PlaneChannelRefusal::MalformedMessage {
                detail: "intent_kind too long".to_owned(),
            }
        })?;
        out.extend_from_slice(&kind_len.to_be_bytes());
        out.extend_from_slice(self.intent_kind.as_bytes());
        let body_len = u32::try_from(self.intent_body.len()).map_err(|_| {
            PlaneChannelRefusal::OversizedBody {
                observed: self.intent_body.len(),
                limit: MAX_INTENT_BODY_BYTES,
            }
        })?;
        out.extend_from_slice(&body_len.to_be_bytes());
        out.extend_from_slice(&self.intent_body);
        match &self.staged_file {
            None => out.push(0),
            Some(sf) => {
                if sf.relative_path.is_empty() || sf.relative_path.len() > MAX_STAGED_PATH_BYTES {
                    return Err(PlaneChannelRefusal::MalformedMessage {
                        detail: "staged file relative path outside 1..=512 bytes".to_owned(),
                    });
                }
                let path_len = u16::try_from(sf.relative_path.len()).map_err(|_| {
                    PlaneChannelRefusal::MalformedMessage {
                        detail: "staged path too long".to_owned(),
                    }
                })?;
                out.push(1);
                out.extend_from_slice(&path_len.to_be_bytes());
                out.extend_from_slice(sf.relative_path.as_bytes());
                out.extend_from_slice(&sf.byte_length.to_be_bytes());
                out.extend_from_slice(&sf.sha256);
            }
        }
        if out.len() > MAX_CANONICAL_MESSAGE_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: out.len(),
                limit: MAX_CANONICAL_MESSAGE_BYTES,
            });
        }
        Ok(out)
    }

    /// Decode canonical unsigned message bytes strictly (no trailing bytes).
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, PlaneChannelRefusal> {
        if bytes.len() > MAX_CANONICAL_MESSAGE_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: bytes.len(),
                limit: MAX_CANONICAL_MESSAGE_BYTES,
            });
        }
        let mut cursor = 0usize;
        let magic = take_slice(bytes, &mut cursor, 8, "magic")?;
        if magic != MAGIC {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "invalid plane channel magic".to_owned(),
            });
        }
        let channel_version = take_u32(bytes, &mut cursor, "channel_version")?;
        if channel_version != PLANE_CHANNEL_VERSION {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: format!("unsupported channel_version {channel_version}"),
            });
        }
        let tenant_id = TenantId::from_bytes(take_array_16(bytes, &mut cursor, "tenant_id")?);
        let repository_id =
            RepositoryId::from_bytes(take_array_16(bytes, &mut cursor, "repository_id")?);

        let key_len = usize::from(take_u16(bytes, &mut cursor, "key_id_len")?);
        let key_raw = take_slice(bytes, &mut cursor, key_len, "key_id")?;
        let key_id = std::str::from_utf8(key_raw)
            .map_err(|_| PlaneChannelRefusal::MalformedMessage {
                detail: "key_id is not UTF-8".to_owned(),
            })?
            .to_owned();
        if !is_valid_plane_label(&key_id) {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "invalid key_id syntax".to_owned(),
            });
        }

        let sequence = take_u64(bytes, &mut cursor, "sequence")?;
        if sequence == 0 {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "sequence must be >= 1".to_owned(),
            });
        }
        let issued_at = take_u64(bytes, &mut cursor, "issued_at")?;
        let expires_at = take_u64(bytes, &mut cursor, "expires_at")?;

        let kind_len = usize::from(take_u16(bytes, &mut cursor, "intent_kind_len")?);
        if kind_len == 0 || kind_len > 64 {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "intent_kind length outside 1..=64".to_owned(),
            });
        }
        let kind_raw = take_slice(bytes, &mut cursor, kind_len, "intent_kind")?;
        let intent_kind = std::str::from_utf8(kind_raw)
            .map_err(|_| PlaneChannelRefusal::MalformedMessage {
                detail: "intent_kind is not UTF-8".to_owned(),
            })?
            .to_owned();

        let body_len = take_u32(bytes, &mut cursor, "intent_body_len")? as usize;
        if body_len > MAX_INTENT_BODY_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: body_len,
                limit: MAX_INTENT_BODY_BYTES,
            });
        }
        let intent_body = take_slice(bytes, &mut cursor, body_len, "intent_body")?.to_vec();

        let has_staged = take_slice(bytes, &mut cursor, 1, "has_staged_file")?[0];
        let staged_file = match has_staged {
            0 => None,
            1 => {
                let path_len = usize::from(take_u16(bytes, &mut cursor, "staged_path_len")?);
                if path_len == 0 || path_len > MAX_STAGED_PATH_BYTES {
                    return Err(PlaneChannelRefusal::MalformedMessage {
                        detail: "staged path length outside 1..=512".to_owned(),
                    });
                }
                let path_raw = take_slice(bytes, &mut cursor, path_len, "staged_path")?;
                let relative_path = std::str::from_utf8(path_raw)
                    .map_err(|_| PlaneChannelRefusal::MalformedMessage {
                        detail: "staged path is not UTF-8".to_owned(),
                    })?
                    .to_owned();
                let byte_length = take_u64(bytes, &mut cursor, "staged_byte_length")?;
                let sha256 = take_array_32(bytes, &mut cursor, "staged_sha256")?;
                Some(StagedFileRef {
                    relative_path,
                    byte_length,
                    sha256,
                })
            }
            other => {
                return Err(PlaneChannelRefusal::MalformedMessage {
                    detail: format!("invalid has_staged_file flag {other}"),
                });
            }
        };
        if cursor != bytes.len() {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: format!(
                    "trailing unparsed bytes in canonical plane message ({} extra bytes)",
                    bytes.len() - cursor
                ),
            });
        }

        Ok(Self {
            channel_version,
            tenant_id,
            repository_id,
            key_id,
            sequence,
            issued_at,
            expires_at,
            intent_kind,
            intent_body,
            staged_file,
        })
    }

    /// Encode and sign the complete 64-byte-signature + canonical-payload wire frame.
    pub fn sign_frame(
        &self,
        signing_key: &DsseEd25519SigningKey,
    ) -> Result<Vec<u8>, PlaneChannelRefusal> {
        let canonical = self.encode_canonical()?;
        let sig = signing_key
            .sign(PLANE_MESSAGE_PAYLOAD_TYPE, &canonical)
            .map_err(|_| PlaneChannelRefusal::BadSignature)?;
        let mut frame = Vec::with_capacity(SIGNATURE_BYTES + canonical.len());
        frame.extend_from_slice(&sig);
        frame.extend_from_slice(&canonical);
        Ok(frame)
    }
}

/// Extracted metadata for logging even when verification refuses a frame.
/// Never carries `intent_body` or any assertion/credential secret.
#[derive(Clone, Debug, Default)]
pub struct PlaneAuditEnvelope {
    pub key_id: String,
    pub sequence: u64,
    pub intent_kind: String,
    pub message_sha256: [u8; 32],
    pub staged_bytes: u64,
}

impl PlaneAuditEnvelope {
    /// Best-effort non-secret metadata extraction for refusal audit logs.
    #[must_use]
    pub fn from_raw_frame(raw: &[u8]) -> Self {
        let message_sha256 = sha256_digest(raw);
        let mut env = Self {
            key_id: String::new(),
            sequence: 0,
            intent_kind: String::new(),
            message_sha256,
            staged_bytes: 0,
        };
        if raw.len() > SIGNATURE_BYTES
            && let Ok(msg) = PlaneMessage::decode_canonical(&raw[SIGNATURE_BYTES..])
        {
            env.key_id = msg.key_id;
            env.sequence = msg.sequence;
            env.intent_kind = msg.intent_kind;
            env.staged_bytes = msg.staged_file.map_or(0, |s| s.byte_length);
        }
        env
    }

    #[must_use]
    pub fn format_ndjson(
        &self,
        sha: &str,
        outcome: &str,
        refusal_cause: Option<&str>,
        elapsed_ms: u64,
    ) -> String {
        let refusal_json = match refusal_cause {
            Some(c) => json_quote(c),
            None => "null".to_owned(),
        };
        format!(
            concat!(
                "{{\"schema\":{},\"schema_version\":1,\"sha\":{},\"key_id\":{},\"sequence\":{},",
                "\"intent_kind\":{},\"message_sha256\":{},\"staged_bytes\":{},",
                "\"outcome\":{},\"refusal_cause\":{},\"elapsed_ms\":{}}}"
            ),
            json_quote(PLANE_CHANNEL_LOG_SCHEMA),
            json_quote(sha),
            json_quote(&self.key_id),
            self.sequence,
            json_quote(&self.intent_kind),
            json_quote(&hex_32(&self.message_sha256)),
            self.staged_bytes,
            json_quote(outcome),
            refusal_json,
            elapsed_ms,
        )
    }
}

/// Strictly decode, authenticate, window-check, capability-check, staged-file-verify,
/// and parse one signed wire frame against `keyring` at `now_epoch_secs`.
///
/// Order of enforcement:
/// 1. Outer frame and `intent_body` byte ceilings (`oversized_body`).
/// 2. Canonical envelope decode (without parsing `intent_body`).
/// 3. Repository binding + pinned key lookup (`unknown_key`).
/// 4. Strict Ed25519 DSSE verification (`wrong_key` if signed by another pinned
///    key, `bad_signature` if forged/tampered, `expired`/`not_yet_valid` if
///    signed by an inactive rotated key).
/// 5. Half-open message validity window `[issued_at, expires_at)` (`not_yet_valid`, `expired`).
/// 6. Closed intent vocabulary check (`unknown_intent_kind`) BEFORE body parse.
/// 7. Per-key capability grant check (`intent_kind_not_granted`) BEFORE body parse.
/// 8. Staged-file length & SHA-256 verification BEFORE quarantine.
/// 9. Typed `intent_body` decode.
pub fn verify_signed_frame(
    raw_frame: &[u8],
    keyring: &PlaneKeyRing,
    staging_root: Option<&Path>,
    now_epoch_secs: u64,
) -> Result<VerifiedPlaneMessage, PlaneChannelRefusal> {
    if raw_frame.len() > MAX_SIGNED_FRAME_BYTES {
        return Err(PlaneChannelRefusal::OversizedBody {
            observed: raw_frame.len(),
            limit: MAX_SIGNED_FRAME_BYTES,
        });
    }
    if raw_frame.len() <= SIGNATURE_BYTES {
        return Err(PlaneChannelRefusal::MalformedMessage {
            detail: "signed plane frame shorter than 64-byte Ed25519 signature".to_owned(),
        });
    }
    let mut signature = [0_u8; SIGNATURE_BYTES];
    signature.copy_from_slice(&raw_frame[..SIGNATURE_BYTES]);
    let canonical = &raw_frame[SIGNATURE_BYTES..];

    let message = PlaneMessage::decode_canonical(canonical)?;
    if message.tenant_id != keyring.tenant_id || message.repository_id != keyring.repository_id {
        return Err(PlaneChannelRefusal::WrongKey {
            claimed_key_id: message.key_id,
        });
    }

    let matching_entries: Vec<&PinnedPlaneKey> = keyring.entries_for(&message.key_id).collect();
    if matching_entries.is_empty() {
        return Err(PlaneChannelRefusal::UnknownKey {
            key_id: message.key_id,
        });
    }

    // Verify signature against pinned entries for claimed `key_id` (supports key rotation
    // where predecessor and successor share overlapping validity windows).
    let mut active_verified: Option<&PinnedPlaneKey> = None;
    let mut expired_match: Option<&PinnedPlaneKey> = None;
    let mut not_yet_valid_match: Option<&PinnedPlaneKey> = None;

    for entry in &matching_entries {
        if verify_dsse_ed25519(
            &entry.verifying_key,
            PLANE_MESSAGE_PAYLOAD_TYPE,
            canonical,
            &signature,
        )
        .is_ok()
        {
            if entry.is_valid_at(now_epoch_secs) {
                active_verified = Some(entry);
                break;
            } else if now_epoch_secs >= entry.not_after {
                expired_match = Some(entry);
            } else {
                not_yet_valid_match = Some(entry);
            }
        }
    }

    let verified_key = if let Some(key) = active_verified {
        key
    } else if let Some(key) = expired_match {
        return Err(PlaneChannelRefusal::Expired {
            now: now_epoch_secs,
            expires_at: key.not_after,
        });
    } else if let Some(key) = not_yet_valid_match {
        return Err(PlaneChannelRefusal::NotYetValid {
            now: now_epoch_secs,
            issued_at: key.not_before,
        });
    } else {
        // Distinguish key confusion (`wrong_key`: validly signed by another pinned key)
        // from forgery/corruption (`bad_signature`).
        let signed_by_other_pinned_key = keyring
            .keys
            .iter()
            .filter(|k| k.key_id != message.key_id)
            .any(|other| {
                verify_dsse_ed25519(
                    &other.verifying_key,
                    PLANE_MESSAGE_PAYLOAD_TYPE,
                    canonical,
                    &signature,
                )
                .is_ok()
            });
        if signed_by_other_pinned_key {
            return Err(PlaneChannelRefusal::WrongKey {
                claimed_key_id: message.key_id,
            });
        }
        return Err(PlaneChannelRefusal::BadSignature);
    };

    // Enforce bounded half-open message validity window `[issued_at, expires_at)`.
    if message.issued_at == 0
        || message.expires_at <= message.issued_at
        || message.expires_at.saturating_sub(message.issued_at) > MAX_VALIDITY_WINDOW_SECONDS
    {
        return Err(PlaneChannelRefusal::MalformedMessage {
            detail: format!(
                "message validity window [{}, {}) violates 1..={MAX_VALIDITY_WINDOW_SECONDS}s bound",
                message.issued_at, message.expires_at
            ),
        });
    }
    if now_epoch_secs < message.issued_at {
        return Err(PlaneChannelRefusal::NotYetValid {
            now: now_epoch_secs,
            issued_at: message.issued_at,
        });
    }
    if now_epoch_secs >= message.expires_at {
        return Err(PlaneChannelRefusal::Expired {
            now: now_epoch_secs,
            expires_at: message.expires_at,
        });
    }

    // Check closed intent vocabulary AND per-key capability BEFORE parsing `intent_body`.
    let intent_kind = PlaneIntentKind::from_wire_name(&message.intent_kind).ok_or_else(|| {
        PlaneChannelRefusal::UnknownIntentKind {
            intent_kind: message.intent_kind.clone(),
        }
    })?;
    if !verified_key.permits(intent_kind) {
        return Err(PlaneChannelRefusal::IntentKindNotGranted {
            key_id: message.key_id.clone(),
            intent_kind,
        });
    }

    if intent_kind != PlaneIntentKind::RevokeAgentCredential && message.staged_file.is_some() {
        return Err(accounts::malformed(
            "account intents do not consume staged files",
        ));
    }
    // Verify staged file length and SHA-256 BEFORE any bytes enter quarantine.
    let staged_file = match &message.staged_file {
        Some(sf) => Some(verify_staged_file(staging_root, sf)?),
        None => None,
    };

    // Parse intent body ONLY after authentication, window, capability, and staged checks pass.
    let intent = match intent_kind {
        PlaneIntentKind::CreateAgentCredential => VerifiedPlaneIntent::CreateAgentCredential(
            CreateAgentCredentialIntent::decode(&message.intent_body)?,
        ),
        PlaneIntentKind::StartAccountSession => VerifiedPlaneIntent::StartAccountSession(
            StartAccountSessionIntent::decode(&message.intent_body)?,
        ),
        PlaneIntentKind::CreateAccountToken => VerifiedPlaneIntent::CreateAccountToken(
            CreateAccountTokenIntent::decode(&message.intent_body)?,
        ),
        PlaneIntentKind::RevokeAccountToken => VerifiedPlaneIntent::RevokeAccountToken(
            RevokeAccountTokenIntent::decode(&message.intent_body)?,
        ),
        PlaneIntentKind::RevokeAgentCredential => VerifiedPlaneIntent::RevokeAgentCredential(
            RevokeAgentCredentialIntent::decode(&message.intent_body)?,
        ),
        PlaneIntentKind::CreateAccount
        | PlaneIntentKind::UpdateAccountAttribution
        | PlaneIntentKind::EndAccountSession
        | PlaneIntentKind::EndAllAccountSessions
        | PlaneIntentKind::AddAccountSshKey
        | PlaneIntentKind::RemoveAccountSshKey => VerifiedPlaneIntent::Account(
            AccountPlaneIntent::decode(intent_kind, &message.intent_body)?,
        ),
    };

    let message_sha256 = sha256_digest(raw_frame);
    let body_sha256 = sha256_digest(&message.intent_body);
    let idempotency_key = admission_plane::plane_channel_idempotency_key(
        &message.key_id,
        message.sequence,
        &body_sha256,
    )
    .map_err(|e| PlaneChannelRefusal::Unavailable {
        detail: e.to_string(),
    })?;

    Ok(VerifiedPlaneMessage {
        message,
        intent_kind,
        intent,
        message_sha256,
        body_sha256,
        idempotency_key,
        staged_file,
    })
}

/// Derive the canonical admission `IdempotencyKey` for `(key_id, sequence, body_bytes)`.
pub fn derive_plane_idempotency_key(
    key_id: &str,
    sequence: u64,
    intent_body: &[u8],
) -> Result<IdempotencyKey, PlaneChannelRefusal> {
    let body_sha256 = sha256_digest(intent_body);
    admission_plane::plane_channel_idempotency_key(key_id, sequence, &body_sha256).map_err(|e| {
        PlaneChannelRefusal::Unavailable {
            detail: e.to_string(),
        }
    })
}

pub(crate) fn now_epoch_seconds() -> Result<u64, PlaneChannelRefusal> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| PlaneChannelRefusal::Unavailable {
            detail: "system clock precedes UNIX epoch".to_owned(),
        })
}

impl OneNode {
    /// Read the canonical committed high-water sequence for `key_id` at the
    /// current authenticated `RepositoryAuthorityHead`.
    pub async fn read_plane_high_water_in(
        &self,
        request: &NodeRequestContext,
        key_id: &str,
    ) -> Result<Option<u64>, PlaneChannelRefusal> {
        fgit_types::cell::admits_read(self.cell_state(), fgit_types::cell::ReadMode::Current)
            .map_err(|e| PlaneChannelRefusal::Unavailable {
                detail: e.to_string(),
            })?;
        let selected = self.materialize_admission_in(request).await.map_err(|e| {
            PlaneChannelRefusal::Unavailable {
                detail: e.to_string(),
            }
        })?;
        let hw = admission_plane::read_high_water_at(
            &self.authority,
            request.authority(),
            selected.basis(),
            key_id,
            &|| !request.is_live(),
        )
        .await
        .map_err(|e| PlaneChannelRefusal::Unavailable {
            detail: e.to_string(),
        })?;
        Ok(hw.map(|(_, seq)| seq))
    }

    /// Verify and atomically admit one signed plane channel frame into this node's
    /// canonical authority state.
    pub async fn admit_plane_frame_in(
        &self,
        request: &NodeRequestContext,
        raw_frame: &[u8],
        keyring: &PlaneKeyRing,
        staging_root: Option<&Path>,
        now_epoch_secs: u64,
        limits: AdmissionLimits,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
        self.admit_plane_frame_with_hook_in(
            request,
            raw_frame,
            keyring,
            staging_root,
            now_epoch_secs,
            limits,
            &|| Ok(()),
        )
        .await
    }

    /// Atomically admit a pre-verified signed plane message into canonical
    /// authority state (used by HTTP ingress after verifying Ed25519 signature,
    /// window, capability, and staged file before booting `OneNode`).
    pub async fn admit_verified_plane_message_in(
        &self,
        request: &NodeRequestContext,
        verified: VerifiedPlaneMessage,
        limits: AdmissionLimits,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
        self.admit_verified_plane_message_with_hook_in(request, verified, limits, None, &|| Ok(()))
            .await
    }

    /// Admit a signed credential-issuance request using an explicit private core
    /// key. The same key and exact frame reproduce the same sealed command after
    /// an interrupted pre-publication attempt; the sender never chooses a secret.
    pub async fn admit_plane_frame_with_credential_key_in(
        &self,
        request: &NodeRequestContext,
        raw_frame: &[u8],
        keyring: &PlaneKeyRing,
        staging_root: Option<&Path>,
        now_epoch_secs: u64,
        limits: AdmissionLimits,
        credential_key: &PlaneCredentialKey,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
        self.admit_plane_frame_with_credential_key_and_hook_in(
            request,
            raw_frame,
            keyring,
            staging_root,
            now_epoch_secs,
            limits,
            credential_key,
            &|| Ok(()),
        )
        .await
    }

    /// HTTP ingress calls this only after verifying the signed frame and sender
    /// capability. Secret release still waits for canonical publication.
    pub async fn admit_verified_plane_message_with_credential_key_in(
        &self,
        request: &NodeRequestContext,
        verified: VerifiedPlaneMessage,
        limits: AdmissionLimits,
        credential_key: &PlaneCredentialKey,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal> {
        self.admit_verified_plane_message_with_hook_in(
            request,
            verified,
            limits,
            Some(credential_key),
            &|| Ok(()),
        )
        .await
    }

    pub(crate) async fn admit_plane_frame_with_credential_key_and_hook_in<F>(
        &self,
        request: &NodeRequestContext,
        raw_frame: &[u8],
        keyring: &PlaneKeyRing,
        staging_root: Option<&Path>,
        now_epoch_secs: u64,
        limits: AdmissionLimits,
        credential_key: &PlaneCredentialKey,
        before_publish: &F,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal>
    where
        F: Fn() -> Result<(), ()> + Sync,
    {
        let verified = verify_signed_frame(raw_frame, keyring, staging_root, now_epoch_secs)?;
        self.admit_verified_plane_message_with_hook_in(
            request,
            verified,
            limits,
            Some(credential_key),
            before_publish,
        )
        .await
    }

    pub(crate) async fn admit_plane_frame_with_hook_in<F>(
        &self,
        request: &NodeRequestContext,
        raw_frame: &[u8],
        keyring: &PlaneKeyRing,
        staging_root: Option<&Path>,
        now_epoch_secs: u64,
        limits: AdmissionLimits,
        before_publish: &F,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal>
    where
        F: Fn() -> Result<(), ()> + Sync,
    {
        let verified = verify_signed_frame(raw_frame, keyring, staging_root, now_epoch_secs)?;
        self.admit_verified_plane_message_with_hook_in(
            request,
            verified,
            limits,
            None,
            before_publish,
        )
        .await
    }

    async fn admit_verified_plane_message_with_hook_in<F>(
        &self,
        request: &NodeRequestContext,
        verified: VerifiedPlaneMessage,
        limits: AdmissionLimits,
        credential_key: Option<&PlaneCredentialKey>,
        before_publish: &F,
    ) -> Result<PlaneAdmissionReceipt, PlaneChannelRefusal>
    where
        F: Fn() -> Result<(), ()> + Sync,
    {
        if verified.message.tenant_id != self.tenant_id
            || verified.message.repository_id != self.repository_id
        {
            return Err(PlaneChannelRefusal::WrongKey {
                claimed_key_id: verified.message.key_id,
            });
        }
        // A replay reports its canonical sequence status before stale intent checks.
        if let Some(hw) = self
            .read_plane_high_water_in(request, &verified.message.key_id)
            .await?
        {
            if verified.message.sequence == hw {
                return Err(PlaneChannelRefusal::Replayed {
                    sequence: verified.message.sequence,
                    high_water: hw,
                });
            }
            if verified.message.sequence < hw {
                return Err(PlaneChannelRefusal::Reordered {
                    sequence: verified.message.sequence,
                    high_water: hw,
                });
            }
        }
        let record = NativePlaneChannelEvent {
            key_id: verified.message.key_id.clone(),
            sequence: verified.message.sequence,
            intent_kind: verified.intent_kind.wire_name().to_owned(),
            message_sha256: verified.message_sha256,
            staged_file_sha256: verified.staged_file.as_ref().map(|s| s.sha256),
            staged_file_bytes: verified.staged_file.as_ref().map(|s| s.byte_length),
        };
        let (actor, command, credential) = match &verified.intent {
            VerifiedPlaneIntent::Account(intent) => (
                intent.actor,
                admission_plane::PlaneCommand::Account(intent.command.clone()),
                None,
            ),
            VerifiedPlaneIntent::StartAccountSession(_)
            | VerifiedPlaneIntent::CreateAccountToken(_)
            | VerifiedPlaneIntent::CreateAgentCredential(_)
            | VerifiedPlaneIntent::RevokeAccountToken(_) => {
                self.prepare_plane_credential_in(request, &verified, credential_key)
                    .await?
            }
            VerifiedPlaneIntent::RevokeAgentCredential(revoke) => {
                let current_state = self
                    .read_agent_credential_in(request, revoke.credential_id)
                    .await
                    .map_err(|e| PlaneChannelRefusal::Unavailable {
                        detail: e.to_string(),
                    })?
                    .ok_or(PlaneChannelRefusal::IntentRefused {
                        code: RefusalCode::EvidenceStale,
                    })?;
                (
                    revoke.actor,
                    admission_plane::PlaneCommand::AgentCredential(AgentCredentialCommand {
                        id: revoke.credential_id,
                        expected_version: ExpectedVersion::Exactly(revoke.expected_version),
                        action: AgentCredentialAction::revocation(
                            current_state.grant,
                            current_state.source_scope,
                        ),
                    }),
                    None,
                )
            }
        };
        self.receive_publication_admitted()
            .map_err(|e| PlaneChannelRefusal::Unavailable {
                detail: e.to_string(),
            })?;
        self.push_quota
            .evaluate(&actor)
            .map_err(|_| PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::QuotaExceeded,
            })?;
        let session =
            LoopbackReceiveSession::authenticated(actor, verified.idempotency_key.clone());
        let authenticated =
            session
                .authenticated_session()
                .ok_or_else(|| PlaneChannelRefusal::Unavailable {
                    detail: "cannot construct operator session for plane admission".to_owned(),
                })?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: actor,
            idempotency_key: verified.idempotency_key.clone(),
            object_format: self.object_format,
        };
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| PlaneChannelRefusal::Unavailable {
                detail: e.to_string(),
            })?;
        let (tx_id, outcome) = Box::pin(admission_plane::admit_plane_command_async(
            &self.authority,
            request.authority(),
            &context,
            &record,
            &command,
            limits,
            &projection,
            before_publish,
        ))
        .await
        .map_err(map_admission_refusal)?;
        match &outcome.outcome {
            fgit_types::DecisionOutcome::Committed { .. } => {}
            fgit_types::DecisionOutcome::Refused { code, .. } => {
                return Err(PlaneChannelRefusal::TerminalIntentRefused { tx_id, code: *code });
            }
        }
        if let admission_plane::PlaneCommand::AgentCredential(command) = &command {
            // This ledger is a usage projection, never the deciding authority.
            // Failure to refresh it cannot hide an already committed outcome.
            self.refresh_plane_agent_capacity_in(request, command.action.grant().sponsor)
                .await;
        }
        Ok(PlaneAdmissionReceipt {
            key_id: verified.message.key_id,
            sequence: verified.message.sequence,
            intent_kind: verified.intent_kind,
            message_sha256: verified.message_sha256,
            staged_bytes: verified.staged_file.map_or(0, |s| s.byte_length),
            tx_id,
            idempotency_key: verified.idempotency_key,
            outcome,
            credential,
        })
    }
}

fn map_admission_refusal(error: PlaneAdmissionRefusal) -> PlaneChannelRefusal {
    match error {
        PlaneAdmissionRefusal::Replayed {
            sequence,
            high_water,
        } => PlaneChannelRefusal::Replayed {
            sequence,
            high_water,
        },
        PlaneAdmissionRefusal::Reordered {
            sequence,
            high_water,
        } => PlaneChannelRefusal::Reordered {
            sequence,
            high_water,
        },
        PlaneAdmissionRefusal::IntentRefused(code) => PlaneChannelRefusal::IntentRefused { code },
        PlaneAdmissionRefusal::TerminalIntentRefused { tx_id, outcome } => match outcome.outcome {
            fgit_types::DecisionOutcome::Refused { code, .. } => {
                PlaneChannelRefusal::TerminalIntentRefused { tx_id, code }
            }
            fgit_types::DecisionOutcome::Committed { .. } => PlaneChannelRefusal::Unavailable {
                detail: "terminal refusal carried a committed outcome".to_owned(),
            },
        },
        PlaneAdmissionRefusal::InterruptedBeforePublication => {
            PlaneChannelRefusal::InterruptedBeforePublication
        }
        PlaneAdmissionRefusal::Admission(inner) => PlaneChannelRefusal::Unavailable {
            detail: inner.to_string(),
        },
    }
}

/// Helper to emit one structured NDJSON audit line for a plane channel attempt.
pub(crate) fn emit_plane_audit_log(
    sha: &str,
    envelope: &PlaneAuditEnvelope,
    outcome: &str,
    refusal_cause: Option<&str>,
    started: Instant,
) {
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    eprintln!(
        "{}",
        envelope.format_ndjson(sha, outcome, refusal_cause, elapsed_ms)
    );
}

fn take_slice<'a>(
    bytes: &'a [u8],
    cursor: &mut usize,
    len: usize,
    field: &'static str,
) -> Result<&'a [u8], PlaneChannelRefusal> {
    let end = cursor
        .checked_add(len)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| PlaneChannelRefusal::MalformedMessage {
            detail: format!("truncated field {field}"),
        })?;
    let slice = &bytes[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn take_u16(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<u16, PlaneChannelRefusal> {
    let slice = take_slice(bytes, cursor, 2, field)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn take_u32(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<u32, PlaneChannelRefusal> {
    let slice = take_slice(bytes, cursor, 4, field)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn take_u64(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<u64, PlaneChannelRefusal> {
    let slice = take_slice(bytes, cursor, 8, field)?;
    let mut arr = [0_u8; 8];
    arr.copy_from_slice(slice);
    Ok(u64::from_be_bytes(arr))
}

fn take_array_16(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<[u8; 16], PlaneChannelRefusal> {
    let slice = take_slice(bytes, cursor, 16, field)?;
    let mut arr = [0_u8; 16];
    arr.copy_from_slice(slice);
    Ok(arr)
}

fn take_array_32(
    bytes: &[u8],
    cursor: &mut usize,
    field: &'static str,
) -> Result<[u8; 32], PlaneChannelRefusal> {
    let slice = take_slice(bytes, cursor, 32, field)?;
    let mut arr = [0_u8; 32];
    arr.copy_from_slice(slice);
    Ok(arr)
}

pub(crate) fn hex_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(crate) fn json_quote(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
