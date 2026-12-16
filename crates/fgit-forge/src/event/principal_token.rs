//! Canonical revocable and rotatable principal bearer tokens
//! (`frankengit-root-doctrine-x2mv.4.13`).
//!
//! Only the SHA-256 digest of the secret token (`fg_pat_<64hex>`) is ever stored
//! in canonical state; raw secrets are never committed or logged. Revocation and
//! rotation publish canonical events through `RepositoryAuthorityHead` CAS, taking
//! effect on the very next HTTP, CLI, or MCP request.

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AggregateId, AggregateVersion, ExpectedVersion, PrincipalTokenNumber};

/// Canonical bearer token prefix identifying a repository-backed personal/service token.
pub const PRINCIPAL_TOKEN_PREFIX: &str = "fg_pat_";
/// Total ASCII length of a canonical secret token (`fg_pat_` + 64 lowercase hex digits).
pub const PRINCIPAL_TOKEN_LEN: usize = 7 + 64;
/// Maximum UTF-8 byte length of a human-readable token label.
pub const MAX_TOKEN_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a revocation reason.
pub const MAX_TOKEN_REVOKE_REASON_BYTES: usize = 256;
/// Maximum UTF-8 byte length of a serialized ref-write-scope specifier (`all`, `none`, or rules).
pub const MAX_TOKEN_REF_SCOPE_BYTES: usize = 2048;
/// Maximum number of explicit scope names on one token.
pub const MAX_TOKEN_SCOPES: usize = 36;

/// Closed vocabulary of canonical HTTP/API scope names matching `smart_http/server/credentials.rs`.
pub const KNOWN_TOKEN_SCOPES: &[&str] = &[
    "read",
    "receive",
    "issues-read",
    "issues-write",
    "outcomes-read",
    "pulls-read",
    "pulls-write",
    "reviews-read",
    "reviews-write",
    "merges-write",
    "protection-read",
    "protection-write",
    "lfs-read",
    "lfs-write",
    "artifact-read",
    "queues-read",
    "queues-write",
    "queues-land",
    "notifications-write",
    "discussions-read",
    "discussions-write",
    "source-read",
    "source-history-read",
    "source-candidates",
    "source-publish",
    "source-branch-create",
    "default-branch-write",
    "milestones-read",
    "milestones-write",
    "releases-read",
    "releases-write",
    "attachments-read",
    "attachments-write",
];

/// Validate a raw secret token string (`fg_pat_` + 64 lowercase hex chars).
#[must_use]
pub fn valid_principal_token_secret(raw: &[u8]) -> bool {
    if raw.len() != PRINCIPAL_TOKEN_LEN || !raw.starts_with(PRINCIPAL_TOKEN_PREFIX.as_bytes()) {
        return false;
    }
    raw[PRINCIPAL_TOKEN_PREFIX.len()..]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Lifecycle state of a canonical principal token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrincipalTokenState {
    Active,
    Revoked,
}

/// Canonical mutations on one principal token stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PrincipalTokenAction {
    /// Register a new active token digest bound to one principal and explicit scopes.
    Create {
        principal: PrincipalId,
        token_sha256: [u8; 32],
        /// Sorted, unique scope tokens from [`KNOWN_TOKEN_SCOPES`].
        scopes: Vec<String>,
        /// Optional ref-write ceiling (`""` or `"all"` or `"none"` or exact/prefix rules).
        ref_scope_spec: String,
        /// Optional Unix-second expiry (`None` means no expiry; revocation still applies).
        expires_at: Option<u64>,
        label: String,
    },
    /// Atomically replace the active secret digest so the prior secret stops working
    /// immediately and the new secret works on the next request.
    Rotate {
        new_token_sha256: [u8; 32],
        expires_at: Option<u64>,
    },
    /// Permanently and irreversibly revoke this token.
    Revoke { reason: String },
}

impl PrincipalTokenAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                principal,
                token_sha256,
                scopes,
                ref_scope_spec,
                expires_at,
                label,
            } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("principal_token.principal"));
                }
                if token_sha256 == &[0; 32] {
                    return Err(invalid_native("principal_token.sha256"));
                }
                validate_scopes(scopes)?;
                validate_ref_scope_spec(ref_scope_spec)?;
                if matches!(expires_at, Some(0)) {
                    return Err(invalid_native("principal_token.expires_at"));
                }
                validate_label(label)?;
                Ok(())
            }
            Self::Rotate {
                new_token_sha256,
                expires_at,
            } => {
                if new_token_sha256 == &[0; 32] {
                    return Err(invalid_native("principal_token.new_sha256"));
                }
                if matches!(expires_at, Some(0)) {
                    return Err(invalid_native("principal_token.expires_at"));
                }
                Ok(())
            }
            Self::Revoke { reason } => validate_reason(reason),
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Create {
                principal,
                token_sha256,
                scopes,
                ref_scope_spec,
                expires_at,
                label,
            } => {
                out.write_scalar(1_u32);
                out.write_opaque_id(principal.as_bytes());
                out.write_raw(token_sha256);
                out.write_scalar(
                    u32::try_from(scopes.len())
                        .map_err(|_| invalid_native("principal_token.scopes"))?,
                );
                for scope in scopes {
                    out.write_bytes("principal_token.scope", scope.as_bytes())?;
                }
                out.write_bytes("principal_token.ref_scope", ref_scope_spec.as_bytes())?;
                out.write_bool(expires_at.is_some());
                if let Some(ts) = expires_at {
                    out.write_scalar(*ts);
                }
                out.write_bytes("principal_token.label", label.as_bytes())?;
            }
            Self::Rotate {
                new_token_sha256,
                expires_at,
            } => {
                out.write_scalar(2_u32);
                out.write_raw(new_token_sha256);
                out.write_bool(expires_at.is_some());
                if let Some(ts) = expires_at {
                    out.write_scalar(*ts);
                }
            }
            Self::Revoke { reason } => {
                out.write_scalar(3_u32);
                out.write_bytes("principal_token.revoke_reason", reason.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("principal_token.action")? {
            1 => {
                let principal =
                    PrincipalId::from_bytes(input.read_opaque_id("principal_token.principal")?);
                let mut token_sha256 = [0_u8; 32];
                token_sha256.copy_from_slice(input.take("principal_token.sha256", 32)?);
                let count = input.read_scalar::<u32>("principal_token.scopes.len")? as usize;
                if count == 0 || count > MAX_TOKEN_SCOPES {
                    return Err(invalid_native("principal_token.scopes"));
                }
                let mut scopes = Vec::with_capacity(count);
                for _ in 0..count {
                    scopes.push(read_utf8(input, "principal_token.scope", 64)?);
                }
                let ref_scope_spec = read_utf8(
                    input,
                    "principal_token.ref_scope",
                    MAX_TOKEN_REF_SCOPE_BYTES,
                )?;
                let has_exp = input.read_bool("principal_token.has_expires_at")?;
                let expires_at = if has_exp {
                    Some(input.read_scalar::<u64>("principal_token.expires_at")?)
                } else {
                    None
                };
                let label = read_utf8(input, "principal_token.label", MAX_TOKEN_LABEL_BYTES)?;
                Self::Create {
                    principal,
                    token_sha256,
                    scopes,
                    ref_scope_spec,
                    expires_at,
                    label,
                }
            }
            2 => {
                let mut new_token_sha256 = [0_u8; 32];
                new_token_sha256.copy_from_slice(input.take("principal_token.new_sha256", 32)?);
                let has_exp = input.read_bool("principal_token.has_expires_at")?;
                let expires_at = if has_exp {
                    Some(input.read_scalar::<u64>("principal_token.expires_at")?)
                } else {
                    None
                };
                Self::Rotate {
                    new_token_sha256,
                    expires_at,
                }
            }
            3 => {
                let reason = read_utf8(
                    input,
                    "principal_token.revoke_reason",
                    MAX_TOKEN_REVOKE_REASON_BYTES,
                )?;
                Self::Revoke { reason }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "principal_token.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for a principal token transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePrincipalTokenEvent {
    pub actor: PrincipalId,
    pub action: PrincipalTokenAction,
}

impl NativePrincipalTokenEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("principal_token.actor")?);
        let action = PrincipalTokenAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version command submitted to canonical admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalTokenCommand {
    pub number: PrincipalTokenNumber,
    pub expected_version: ExpectedVersion,
    pub action: PrincipalTokenAction,
}

impl PrincipalTokenCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, PrincipalTokenAction::Create { .. }) => {
                AggregateVersion::FIRST
            }
            (
                ExpectedVersion::Exactly(prev),
                PrincipalTokenAction::Rotate { .. } | PrincipalTokenAction::Revoke { .. },
            ) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::PrincipalToken(self.number),
            version,
            payload: ForgeEventPayload::PrincipalTokenChangedNative(NativePrincipalTokenEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// Materialized canonical state of one principal token at an authenticated head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PrincipalTokenSnapshot {
    pub number: PrincipalTokenNumber,
    pub version: AggregateVersion,
    pub state: PrincipalTokenState,
    pub principal: PrincipalId,
    pub token_sha256: [u8; 32],
    pub scopes: Vec<String>,
    pub ref_scope_spec: String,
    pub expires_at: Option<u64>,
    pub label: String,
    pub rotation_count: u64,
    pub revoke_reason: Option<String>,
    pub created_by: PrincipalId,
    pub last_actor: PrincipalId,
}

impl PrincipalTokenSnapshot {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self.state, PrincipalTokenState::Active)
    }

    #[must_use]
    pub const fn is_expired_at(&self, now_unix_secs: u64) -> bool {
        match self.expires_at {
            Some(exp) => now_unix_secs >= exp,
            None => false,
        }
    }
}

/// Apply one canonical principal-token event to its exact predecessor snapshot.
pub fn apply_event(
    previous: Option<&PrincipalTokenSnapshot>,
    event: &ForgeEvent,
) -> Result<PrincipalTokenSnapshot, RefusalCode> {
    let (AggregateId::PrincipalToken(number), ForgeEventPayload::PrincipalTokenChangedNative(ev)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
    match (previous, &ev.action) {
        (
            None,
            PrincipalTokenAction::Create {
                principal,
                token_sha256,
                scopes,
                ref_scope_spec,
                expires_at,
                label,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(PrincipalTokenSnapshot {
                number,
                version: event.version,
                state: PrincipalTokenState::Active,
                principal: *principal,
                token_sha256: *token_sha256,
                scopes: scopes.clone(),
                ref_scope_spec: ref_scope_spec.clone(),
                expires_at: *expires_at,
                label: label.clone(),
                rotation_count: 0,
                revoke_reason: None,
                created_by: ev.actor,
                last_actor: ev.actor,
            })
        }
        (
            Some(prev),
            PrincipalTokenAction::Rotate {
                new_token_sha256,
                expires_at,
            },
        ) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != PrincipalTokenState::Active
                || prev.token_sha256 == *new_token_sha256
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.token_sha256 = *new_token_sha256;
            next.expires_at = *expires_at;
            next.rotation_count = next.rotation_count.saturating_add(1);
            next.last_actor = ev.actor;
            Ok(next)
        }
        (Some(prev), PrincipalTokenAction::Revoke { reason }) => {
            if prev.number != number
                || !prev.version.is_immediate_predecessor_of(event.version)
                || prev.state != PrincipalTokenState::Active
            {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            next.version = event.version;
            next.state = PrincipalTokenState::Revoked;
            next.revoke_reason = Some(reason.clone());
            next.last_actor = ev.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

pub(super) fn validate_event(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::PrincipalToken(_));
    let is_payload = matches!(
        event.payload,
        ForgeEventPayload::PrincipalTokenChangedNative(_)
    );
    if is_agg != is_payload {
        return Err(invalid_native("principal_token.aggregate_kind"));
    }
    if let ForgeEventPayload::PrincipalTokenChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

fn validate_scopes(scopes: &[String]) -> Result<(), CodecRefusal> {
    if scopes.is_empty() || scopes.len() > MAX_TOKEN_SCOPES {
        return Err(invalid_native("principal_token.scopes"));
    }
    for (idx, scope) in scopes.iter().enumerate() {
        if !KNOWN_TOKEN_SCOPES.contains(&scope.as_str()) {
            return Err(invalid_native("principal_token.scope"));
        }
        if idx > 0 && scopes[idx - 1] >= *scope {
            return Err(invalid_native("principal_token.scopes_order"));
        }
    }
    Ok(())
}

fn validate_ref_scope_spec(spec: &str) -> Result<(), CodecRefusal> {
    if spec.len() > MAX_TOKEN_REF_SCOPE_BYTES || spec.chars().any(char::is_control) {
        return Err(invalid_native("principal_token.ref_scope"));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), CodecRefusal> {
    if label.trim().is_empty()
        || label.len() > MAX_TOKEN_LABEL_BYTES
        || label.chars().any(char::is_control)
    {
        return Err(invalid_native("principal_token.label"));
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<(), CodecRefusal> {
    if reason.len() > MAX_TOKEN_REVOKE_REASON_BYTES || reason.chars().any(char::is_control) {
        return Err(invalid_native("principal_token.revoke_reason"));
    }
    Ok(())
}

fn read_utf8(
    input: &mut Decoder<'_>,
    field: &'static str,
    max_len: usize,
) -> Result<String, CodecRefusal> {
    let raw = input.read_bytes(field)?;
    if raw.len() > max_len {
        return Err(CodecRefusal::ValueUnrepresentable {
            field,
            observed: raw.len() as u64,
            limit: max_len as u64,
        });
    }
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|_| invalid_native(field))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ForgeEventBatch;
    use fgit_codec::{DecodeLimits, decode_body, encode_body};

    fn actor() -> PrincipalId {
        PrincipalId::from_bytes([0x11; 16])
    }

    fn principal() -> PrincipalId {
        PrincipalId::from_bytes([0x22; 16])
    }

    #[test]
    fn principal_token_create_rotate_revoke_and_paired_refusals() {
        let create = PrincipalTokenCommand {
            number: PrincipalTokenNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                principal: principal(),
                token_sha256: [0xAA; 32],
                scopes: vec!["read".into(), "receive".into(), "reviews-write".into()],
                ref_scope_spec: "all".into(),
                expires_at: Some(2_000_000_000),
                label: "ci-bot-token".into(),
            },
        };
        let ev1 = create.proposed_event(actor()).unwrap();
        let bytes = encode_body(&ForgeEventBatch::of_one(ev1.clone())).unwrap();
        let decoded: ForgeEventBatch = decode_body(&bytes, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(decoded.events, vec![ev1.clone()]);

        let snap1 = apply_event(None, &ev1).unwrap();
        assert!(snap1.is_active());
        assert_eq!(snap1.rotation_count, 0);
        assert!(!snap1.is_expired_at(1_999_999_999));
        assert!(snap1.is_expired_at(2_000_000_000));

        // Rotate atomically replaces digest; rotating to same digest fails.
        let bad_rot = PrincipalTokenCommand {
            number: PrincipalTokenNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: PrincipalTokenAction::Rotate {
                new_token_sha256: [0xAA; 32],
                expires_at: None,
            },
        }
        .proposed_event(actor())
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap1), &bad_rot),
            Err(RefusalCode::EvidenceStale)
        );

        let rot = PrincipalTokenCommand {
            number: PrincipalTokenNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: PrincipalTokenAction::Rotate {
                new_token_sha256: [0xBB; 32],
                expires_at: None,
            },
        }
        .proposed_event(actor())
        .unwrap();
        let snap2 = apply_event(Some(&snap1), &rot).unwrap();
        assert!(snap2.is_active());
        assert_eq!(snap2.token_sha256, [0xBB; 32]);
        assert_eq!(snap2.rotation_count, 1);

        // Revoke is permanent: subsequent rotate and second revoke refuse.
        let rev = PrincipalTokenCommand {
            number: PrincipalTokenNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap2.version),
            action: PrincipalTokenAction::Revoke {
                reason: "compromised laptop".into(),
            },
        }
        .proposed_event(actor())
        .unwrap();
        let snap3 = apply_event(Some(&snap2), &rev).unwrap();
        assert!(!snap3.is_active());

        let post_rev_rot = PrincipalTokenCommand {
            number: PrincipalTokenNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap3.version),
            action: PrincipalTokenAction::Rotate {
                new_token_sha256: [0xCC; 32],
                expires_at: None,
            },
        }
        .proposed_event(actor())
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap3), &post_rev_rot),
            Err(RefusalCode::EvidenceStale)
        );

        // Secret validator accepts exact format and refuses wrong prefix/length/uppercase.
        let good = format!("fg_pat_{}", "a1".repeat(32));
        assert!(valid_principal_token_secret(good.as_bytes()));
        assert!(!valid_principal_token_secret(b"fg_pat_short"));
        assert!(!valid_principal_token_secret(
            format!("fg_pat_{}", "A1".repeat(32)).as_bytes()
        ));
    }
}
