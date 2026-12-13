//! Canonical accounts as `fg` principals (`frankengit-epic-zy8q.26`).
//!
//! An account IS an `fg` principal: each account maps 1:1 to a canonical
//! [`PrincipalId`] and holds its immutable primary identity key (external
//! numeric ID with login attribution, verified email, or self-hosted operator
//! handle), short-lived revocable sessions (`fg_ses_<64hex>`, SHA-256 digest
//! only), and Ed25519 account SSH public keys.
//!
//! Account personal access tokens reuse canonical `AggregateId::PrincipalToken`
//! (`fg_pat_<64hex>`) bound to the account's `PrincipalId`; sponsored agent
//! credentials reuse canonical `AggregateId::AgentCredential` (`fgagent_<64hex>`)
//! sponsored by the account's `PrincipalId`; repository ownership lives in
//! canonical `AggregateId::RepositoryOwnership(RepositoryId)`.

use std::collections::BTreeMap;

use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{PrincipalId, RefusalCode};

use super::deploy_key::validate_ed25519_public_key;
use super::{ForgeEvent, ForgeEventPayload, invalid_native};
use crate::aggregate::{AccountNumber, AggregateId, AggregateVersion, ExpectedVersion};

/// Canonical bearer prefix identifying a short-lived account session token.
pub const ACCOUNT_SESSION_TOKEN_PREFIX: &str = "fg_ses_";
/// Total ASCII length of a canonical account session secret (`fg_ses_` + 64 lowercase hex).
pub const ACCOUNT_SESSION_TOKEN_LEN: usize = 7 + 64;
/// Maximum allowed lifetime of one canonical account session (7 days; short-lived).
pub const MAX_ACCOUNT_SESSION_LIFETIME_SECONDS: u64 = 7 * 24 * 60 * 60;
/// Maximum simultaneously active sessions retained per account.
pub const MAX_ACCOUNT_SESSIONS: usize = 128;
/// Maximum simultaneously active SSH keys retained per account.
pub const MAX_ACCOUNT_SSH_KEYS: usize = 128;
/// Maximum UTF-8 byte length of an external identity provider slug (e.g. `github`).
pub const MAX_EXTERNAL_PROVIDER_BYTES: usize = 64;
/// Maximum UTF-8 byte length of an attribution login string.
pub const MAX_ACCOUNT_LOGIN_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a verified email identity key.
pub const MAX_ACCOUNT_EMAIL_BYTES: usize = 254;
/// Maximum UTF-8 byte length of an operator-chosen self-hosted account handle.
pub const MAX_ACCOUNT_HANDLE_BYTES: usize = 64;
/// Maximum UTF-8 byte length of a session or SSH key human-readable label.
pub const MAX_ACCOUNT_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length of an end/removal reason.
pub const MAX_ACCOUNT_REASON_BYTES: usize = 256;

/// Wire tag range matching `fgit_identity::session::AuthenticationStrength::tag`.
pub const MIN_SESSION_STRENGTH_TAG: u32 = 1;
pub const MAX_SESSION_STRENGTH_TAG: u32 = 4;

/// Validate a raw account session bearer token (`fg_ses_` + 64 lowercase hex digits).
#[must_use]
pub fn valid_account_session_token(raw: &[u8]) -> bool {
    if raw.len() != ACCOUNT_SESSION_TOKEN_LEN
        || !raw.starts_with(ACCOUNT_SESSION_TOKEN_PREFIX.as_bytes())
    {
        return false;
    }
    raw[ACCOUNT_SESSION_TOKEN_PREFIX.len()..]
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Whether an account represents a human person or an organization account.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AccountKind {
    Human,
    Organisation,
}

impl AccountKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Organisation => "organisation",
        }
    }

    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "human" | "person" => Some(Self::Human),
            "organisation" | "organization" | "org" => Some(Self::Organisation),
            _ => None,
        }
    }

    #[must_use]
    pub const fn code_point(self) -> u32 {
        match self {
            Self::Human => 1,
            Self::Organisation => 2,
        }
    }

    #[must_use]
    pub const fn from_code_point(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::Human),
            2 => Some(Self::Organisation),
            _ => None,
        }
    }
}

/// Primary immutable identity key of a canonical account.
///
/// For `ExternalNumericId`, `(provider, external_id)` is the immutable identity
/// key and `login` is human-readable attribution only: renaming or re-registering
/// `login` never alters identity, and two accounts with the same `login` and
/// different `external_id`s are distinct accounts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountIdentityKey {
    ExternalNumericId {
        provider: String,
        external_id: u64,
        login: String,
    },
    VerifiedEmail {
        email: String,
    },
    OperatorHandle {
        handle: String,
    },
}

/// Canonical deduplication key derived from [`AccountIdentityKey`].
///
/// Deliberately excludes `login` for `ExternalNumericId` so two accounts with
/// the same login and different external numeric IDs never collide.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum AccountUniquenessKey {
    ExternalNumericId { provider: String, external_id: u64 },
    VerifiedEmail(String),
    OperatorHandle(String),
}

impl AccountIdentityKey {
    /// Returns the canonical uniqueness key enforced across all accounts.
    #[must_use]
    pub fn uniqueness_key(&self) -> AccountUniquenessKey {
        match self {
            Self::ExternalNumericId {
                provider,
                external_id,
                ..
            } => AccountUniquenessKey::ExternalNumericId {
                provider: provider.clone(),
                external_id: *external_id,
            },
            Self::VerifiedEmail { email } => AccountUniquenessKey::VerifiedEmail(email.clone()),
            Self::OperatorHandle { handle } => AccountUniquenessKey::OperatorHandle(handle.clone()),
        }
    }

    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::ExternalNumericId { .. } => "external_numeric_id",
            Self::VerifiedEmail { .. } => "verified_email",
            Self::OperatorHandle { .. } => "operator_handle",
        }
    }

    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::ExternalNumericId {
                provider,
                external_id,
                login,
            } => {
                validate_provider_slug(provider)?;
                if *external_id == 0 {
                    return Err(invalid_native("account.external_id"));
                }
                validate_login(login)?;
                Ok(())
            }
            Self::VerifiedEmail { email } => validate_email(email),
            Self::OperatorHandle { handle } => validate_handle(handle),
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::ExternalNumericId {
                provider,
                external_id,
                login,
            } => {
                out.write_scalar(1_u32);
                out.write_bytes("account.provider", provider.as_bytes())?;
                out.write_scalar(*external_id);
                out.write_bytes("account.login", login.as_bytes())?;
            }
            Self::VerifiedEmail { email } => {
                out.write_scalar(2_u32);
                out.write_bytes("account.email", email.as_bytes())?;
            }
            Self::OperatorHandle { handle } => {
                out.write_scalar(3_u32);
                out.write_bytes("account.handle", handle.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let identity = match input.read_scalar::<u32>("account.identity_kind")? {
            1 => {
                let provider = read_utf8(input, "account.provider", MAX_EXTERNAL_PROVIDER_BYTES)?;
                let external_id = input.read_scalar::<u64>("account.external_id")?;
                let login = read_utf8(input, "account.login", MAX_ACCOUNT_LOGIN_BYTES)?;
                Self::ExternalNumericId {
                    provider,
                    external_id,
                    login,
                }
            }
            2 => {
                let email = read_utf8(input, "account.email", MAX_ACCOUNT_EMAIL_BYTES)?;
                Self::VerifiedEmail { email }
            }
            3 => {
                let handle = read_utf8(input, "account.handle", MAX_ACCOUNT_HANDLE_BYTES)?;
                Self::OperatorHandle { handle }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "account.identity_kind",
                    observed,
                    offset,
                });
            }
        };
        identity.validate()?;
        Ok(identity)
    }
}

/// Canonical mutations on one account aggregate stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountAction {
    /// Create an account bound 1:1 to a canonical `PrincipalId`.
    Create {
        principal: PrincipalId,
        kind: AccountKind,
        identity: AccountIdentityKey,
    },
    /// Update login attribution on an `ExternalNumericId` account without
    /// changing its immutable `(provider, external_id)` or `PrincipalId`.
    UpdateAttribution { login: String },
    /// Establish one short-lived revocable session; only its SHA-256 digest is stored.
    StartSession {
        session_id: u64,
        token_sha256: [u8; 32],
        strength_tag: u32,
        issued_at: u64,
        expires_at: u64,
        label: String,
    },
    /// Permanently end one session on this account.
    EndSession { session_id: u64, reason: String },
    /// Atomically end all active sessions on this account.
    EndAllSessions { reason: String },
    /// Add one validated Ed25519 SSH public key to this account.
    AddSshKey {
        key_id: u64,
        public_key: [u8; 32],
        label: String,
    },
    /// Permanently remove (revoke) one SSH public key from this account.
    RemoveSshKey { key_id: u64, reason: String },
}

impl AccountAction {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        match self {
            Self::Create {
                principal,
                identity,
                ..
            } => {
                if principal.as_bytes() == &[0; 16] {
                    return Err(invalid_native("account.principal"));
                }
                identity.validate()
            }
            Self::UpdateAttribution { login } => validate_login(login),
            Self::StartSession {
                session_id,
                token_sha256,
                strength_tag,
                issued_at,
                expires_at,
                label,
            } => {
                if *session_id == 0 {
                    return Err(invalid_native("account.session_id"));
                }
                if token_sha256 == &[0; 32] {
                    return Err(invalid_native("account.session_sha256"));
                }
                if !(MIN_SESSION_STRENGTH_TAG..=MAX_SESSION_STRENGTH_TAG).contains(strength_tag) {
                    return Err(invalid_native("account.session_strength"));
                }
                if *issued_at == 0
                    || *expires_at <= *issued_at
                    || expires_at.saturating_sub(*issued_at) > MAX_ACCOUNT_SESSION_LIFETIME_SECONDS
                {
                    return Err(invalid_native("account.session_lifetime"));
                }
                validate_optional_label(label)
            }
            Self::EndSession { session_id, reason } => {
                if *session_id == 0 {
                    return Err(invalid_native("account.session_id"));
                }
                validate_reason(reason)
            }
            Self::EndAllSessions { reason } => validate_reason(reason),
            Self::AddSshKey {
                key_id,
                public_key,
                label,
            } => {
                if *key_id == 0 {
                    return Err(invalid_native("account.ssh_key_id"));
                }
                validate_ed25519_public_key(public_key)?;
                validate_required_label(label)
            }
            Self::RemoveSshKey { key_id, reason } => {
                if *key_id == 0 {
                    return Err(invalid_native("account.ssh_key_id"));
                }
                validate_reason(reason)
            }
        }
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        match self {
            Self::Create {
                principal,
                kind,
                identity,
            } => {
                out.write_scalar(1_u32);
                out.write_opaque_id(principal.as_bytes());
                out.write_scalar(kind.code_point());
                identity.write(out)?;
            }
            Self::UpdateAttribution { login } => {
                out.write_scalar(2_u32);
                out.write_bytes("account.login", login.as_bytes())?;
            }
            Self::StartSession {
                session_id,
                token_sha256,
                strength_tag,
                issued_at,
                expires_at,
                label,
            } => {
                out.write_scalar(3_u32);
                out.write_scalar(*session_id);
                out.write_raw(token_sha256);
                out.write_scalar(*strength_tag);
                out.write_scalar(*issued_at);
                out.write_scalar(*expires_at);
                out.write_bytes("account.session_label", label.as_bytes())?;
            }
            Self::EndSession { session_id, reason } => {
                out.write_scalar(4_u32);
                out.write_scalar(*session_id);
                out.write_bytes("account.reason", reason.as_bytes())?;
            }
            Self::EndAllSessions { reason } => {
                out.write_scalar(5_u32);
                out.write_bytes("account.reason", reason.as_bytes())?;
            }
            Self::AddSshKey {
                key_id,
                public_key,
                label,
            } => {
                out.write_scalar(6_u32);
                out.write_scalar(*key_id);
                out.write_raw(public_key);
                out.write_bytes("account.ssh_key_label", label.as_bytes())?;
            }
            Self::RemoveSshKey { key_id, reason } => {
                out.write_scalar(7_u32);
                out.write_scalar(*key_id);
                out.write_bytes("account.reason", reason.as_bytes())?;
            }
        }
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let offset = input.offset();
        let action = match input.read_scalar::<u32>("account.action")? {
            1 => {
                let principal = PrincipalId::from_bytes(input.read_opaque_id("account.principal")?);
                let kind_offset = input.offset();
                let kind_code = input.read_scalar::<u32>("account.kind")?;
                let kind = AccountKind::from_code_point(kind_code).ok_or(
                    CodecRefusal::VariantUnknown {
                        field: "account.kind",
                        observed: kind_code,
                        offset: kind_offset,
                    },
                )?;
                let identity = AccountIdentityKey::read(input)?;
                Self::Create {
                    principal,
                    kind,
                    identity,
                }
            }
            2 => {
                let login = read_utf8(input, "account.login", MAX_ACCOUNT_LOGIN_BYTES)?;
                Self::UpdateAttribution { login }
            }
            3 => {
                let session_id = input.read_scalar::<u64>("account.session_id")?;
                let mut token_sha256 = [0_u8; 32];
                token_sha256.copy_from_slice(input.take("account.session_sha256", 32)?);
                let strength_tag = input.read_scalar::<u32>("account.session_strength")?;
                let issued_at = input.read_scalar::<u64>("account.session_issued_at")?;
                let expires_at = input.read_scalar::<u64>("account.session_expires_at")?;
                let label = read_utf8(input, "account.session_label", MAX_ACCOUNT_LABEL_BYTES)?;
                Self::StartSession {
                    session_id,
                    token_sha256,
                    strength_tag,
                    issued_at,
                    expires_at,
                    label,
                }
            }
            4 => {
                let session_id = input.read_scalar::<u64>("account.session_id")?;
                let reason = read_utf8(input, "account.reason", MAX_ACCOUNT_REASON_BYTES)?;
                Self::EndSession { session_id, reason }
            }
            5 => {
                let reason = read_utf8(input, "account.reason", MAX_ACCOUNT_REASON_BYTES)?;
                Self::EndAllSessions { reason }
            }
            6 => {
                let key_id = input.read_scalar::<u64>("account.ssh_key_id")?;
                let mut public_key = [0_u8; 32];
                public_key.copy_from_slice(input.take("account.ssh_public_key", 32)?);
                let label = read_utf8(input, "account.ssh_key_label", MAX_ACCOUNT_LABEL_BYTES)?;
                Self::AddSshKey {
                    key_id,
                    public_key,
                    label,
                }
            }
            7 => {
                let key_id = input.read_scalar::<u64>("account.ssh_key_id")?;
                let reason = read_utf8(input, "account.reason", MAX_ACCOUNT_REASON_BYTES)?;
                Self::RemoveSshKey { key_id, reason }
            }
            observed => {
                return Err(CodecRefusal::VariantUnknown {
                    field: "account.action",
                    observed,
                    offset,
                });
            }
        };
        action.validate()?;
        Ok(action)
    }
}

/// Canonical forge event payload for an account transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeAccountEvent {
    pub actor: PrincipalId,
    pub action: AccountAction,
}

impl NativeAccountEvent {
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        self.action.validate()
    }

    pub(super) fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_opaque_id(self.actor.as_bytes());
        self.action.write(out)
    }

    pub(super) fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let actor = PrincipalId::from_bytes(input.read_opaque_id("account.actor")?);
        let action = AccountAction::read(input)?;
        Ok(Self { actor, action })
    }
}

/// Exact-version account command submitted to canonical admission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountCommand {
    pub number: AccountNumber,
    pub expected_version: ExpectedVersion,
    pub action: AccountAction,
}

impl AccountCommand {
    pub fn proposed_event(&self, actor: PrincipalId) -> Result<ForgeEvent, RefusalCode> {
        self.action
            .validate()
            .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;
        let version = match (self.expected_version, &self.action) {
            (ExpectedVersion::NewStream, AccountAction::Create { .. }) => AggregateVersion::FIRST,
            (
                ExpectedVersion::Exactly(prev),
                AccountAction::UpdateAttribution { .. }
                | AccountAction::StartSession { .. }
                | AccountAction::EndSession { .. }
                | AccountAction::EndAllSessions { .. }
                | AccountAction::AddSshKey { .. }
                | AccountAction::RemoveSshKey { .. },
            ) => prev
                .next()
                .map_err(|_| RefusalCode::ResourceBudgetExceeded)?,
            _ => return Err(RefusalCode::EvidenceStale),
        };
        Ok(ForgeEvent {
            aggregate: AggregateId::Account(self.number),
            version,
            payload: ForgeEventPayload::AccountChangedNative(NativeAccountEvent {
                actor,
                action: self.action.clone(),
            }),
        })
    }
}

/// One materialized session entry inside [`AccountSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSessionRecord {
    pub session_id: u64,
    pub token_sha256: [u8; 32],
    pub strength_tag: u32,
    pub issued_at: u64,
    pub expires_at: u64,
    pub label: String,
    pub revoked: bool,
    pub revoke_reason: Option<String>,
}

impl AccountSessionRecord {
    /// Returns true iff this session is unrevoked and `now_secs` lies inside
    /// its half-open validity window `[issued_at, expires_at)`.
    #[must_use]
    pub const fn is_active_at(&self, now_secs: u64) -> bool {
        !self.revoked && now_secs >= self.issued_at && now_secs < self.expires_at
    }
}

/// One materialized SSH public key entry inside [`AccountSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSshKeyRecord {
    pub key_id: u64,
    pub public_key: [u8; 32],
    pub label: String,
    pub revoked: bool,
    pub revoke_reason: Option<String>,
}

impl AccountSshKeyRecord {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !self.revoked
    }
}

/// Materialized canonical state of one account aggregate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSnapshot {
    pub number: AccountNumber,
    pub version: AggregateVersion,
    pub principal: PrincipalId,
    pub kind: AccountKind,
    pub identity: AccountIdentityKey,
    pub created_by: PrincipalId,
    pub updated_by: PrincipalId,
    pub sessions: BTreeMap<u64, AccountSessionRecord>,
    pub ssh_keys: BTreeMap<u64, AccountSshKeyRecord>,
}

impl AccountSnapshot {
    /// Returns the next unused session identifier on this account.
    #[must_use]
    pub fn next_session_id(&self) -> Option<u64> {
        self.sessions
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
    }

    /// Returns the next unused SSH key identifier on this account.
    #[must_use]
    pub fn next_ssh_key_id(&self) -> Option<u64> {
        self.ssh_keys
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
    }

    /// Count of currently non-revoked sessions (ignoring clock expiry).
    #[must_use]
    pub fn unrevoked_session_count(&self) -> usize {
        self.sessions.values().filter(|s| !s.revoked).count()
    }

    /// Count of non-revoked sessions that have not yet expired at `at_secs`.
    ///
    /// Expired-but-unended sessions (`expires_at <= at_secs`) do not count
    /// against `MAX_ACCOUNT_SESSIONS`, while unexpired future-dated sessions
    /// still count so backdated `issued_at` cannot bypass the cap.
    #[must_use]
    pub fn unexpired_session_count_at(&self, at_secs: u64) -> usize {
        self.sessions
            .values()
            .filter(|s| !s.revoked && at_secs < s.expires_at)
            .count()
    }

    /// Count of currently active (non-revoked) SSH keys.
    #[must_use]
    pub fn active_ssh_key_count(&self) -> usize {
        self.ssh_keys.values().filter(|k| !k.revoked).count()
    }
}

/// Pure deterministic state transition for one canonical account event.
pub fn apply_event(
    previous: Option<&AccountSnapshot>,
    event: &ForgeEvent,
) -> Result<AccountSnapshot, RefusalCode> {
    let (AggregateId::Account(number), ForgeEventPayload::AccountChangedNative(ev)) =
        (event.aggregate, &event.payload)
    else {
        return Err(RefusalCode::EvidenceInvalid);
    };
    ev.validate()
        .map_err(|_| RefusalCode::CanonicalFramingInvalid)?;

    match (previous, &ev.action) {
        (
            None,
            AccountAction::Create {
                principal,
                kind,
                identity,
            },
        ) => {
            if event.version != AggregateVersion::FIRST {
                return Err(RefusalCode::EvidenceStale);
            }
            Ok(AccountSnapshot {
                number,
                version: event.version,
                principal: *principal,
                kind: *kind,
                identity: identity.clone(),
                created_by: ev.actor,
                updated_by: ev.actor,
                sessions: BTreeMap::new(),
                ssh_keys: BTreeMap::new(),
            })
        }
        (Some(prev), AccountAction::UpdateAttribution { login }) => {
            check_successor(prev, number, event.version)?;
            let mut next = prev.clone();
            match &mut next.identity {
                AccountIdentityKey::ExternalNumericId {
                    login: current_login,
                    ..
                } => {
                    *current_login = login.clone();
                }
                AccountIdentityKey::VerifiedEmail { .. }
                | AccountIdentityKey::OperatorHandle { .. } => {
                    return Err(RefusalCode::EvidenceInvalid);
                }
            }
            next.version = event.version;
            next.updated_by = ev.actor;
            Ok(next)
        }
        (
            Some(prev),
            AccountAction::StartSession {
                session_id,
                token_sha256,
                strength_tag,
                issued_at,
                expires_at,
                label,
            },
        ) => {
            check_successor(prev, number, event.version)?;
            if prev.sessions.contains_key(session_id)
                || prev
                    .sessions
                    .values()
                    .any(|session| session.token_sha256 == *token_sha256)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev.unexpired_session_count_at(*issued_at) >= MAX_ACCOUNT_SESSIONS {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            let mut next = prev.clone();
            next.sessions.insert(
                *session_id,
                AccountSessionRecord {
                    session_id: *session_id,
                    token_sha256: *token_sha256,
                    strength_tag: *strength_tag,
                    issued_at: *issued_at,
                    expires_at: *expires_at,
                    label: label.clone(),
                    revoked: false,
                    revoke_reason: None,
                },
            );
            next.version = event.version;
            next.updated_by = ev.actor;
            Ok(next)
        }
        (Some(prev), AccountAction::EndSession { session_id, reason }) => {
            check_successor(prev, number, event.version)?;
            let Some(existing) = prev.sessions.get(session_id) else {
                return Err(RefusalCode::EvidenceStale);
            };
            if existing.revoked {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            if let Some(session) = next.sessions.get_mut(session_id) {
                session.revoked = true;
                session.revoke_reason = (!reason.is_empty()).then(|| reason.clone());
            }
            next.version = event.version;
            next.updated_by = ev.actor;
            Ok(next)
        }
        (Some(prev), AccountAction::EndAllSessions { reason }) => {
            check_successor(prev, number, event.version)?;
            let mut next = prev.clone();
            let reason_opt = (!reason.is_empty()).then(|| reason.clone());
            for session in next.sessions.values_mut() {
                if !session.revoked {
                    session.revoked = true;
                    session.revoke_reason = reason_opt.clone();
                }
            }
            next.version = event.version;
            next.updated_by = ev.actor;
            Ok(next)
        }
        (
            Some(prev),
            AccountAction::AddSshKey {
                key_id,
                public_key,
                label,
            },
        ) => {
            check_successor(prev, number, event.version)?;
            if prev.ssh_keys.contains_key(key_id)
                || prev
                    .ssh_keys
                    .values()
                    .any(|record| record.public_key == *public_key)
            {
                return Err(RefusalCode::EvidenceStale);
            }
            if prev.active_ssh_key_count() >= MAX_ACCOUNT_SSH_KEYS {
                return Err(RefusalCode::ResourceBudgetExceeded);
            }
            let mut next = prev.clone();
            next.ssh_keys.insert(
                *key_id,
                AccountSshKeyRecord {
                    key_id: *key_id,
                    public_key: *public_key,
                    label: label.clone(),
                    revoked: false,
                    revoke_reason: None,
                },
            );
            next.version = event.version;
            next.updated_by = ev.actor;
            Ok(next)
        }
        (Some(prev), AccountAction::RemoveSshKey { key_id, reason }) => {
            check_successor(prev, number, event.version)?;
            let Some(existing) = prev.ssh_keys.get(key_id) else {
                return Err(RefusalCode::EvidenceStale);
            };
            if existing.revoked {
                return Err(RefusalCode::EvidenceStale);
            }
            let mut next = prev.clone();
            if let Some(key) = next.ssh_keys.get_mut(key_id) {
                key.revoked = true;
                key.revoke_reason = (!reason.is_empty()).then(|| reason.clone());
            }
            next.version = event.version;
            next.updated_by = ev.actor;
            Ok(next)
        }
        _ => Err(RefusalCode::EvidenceStale),
    }
}

fn check_successor(
    prev: &AccountSnapshot,
    number: AccountNumber,
    version: AggregateVersion,
) -> Result<(), RefusalCode> {
    if prev.number != number {
        return Err(RefusalCode::EvidenceInvalid);
    }
    let expected = prev
        .version
        .next()
        .map_err(|_| RefusalCode::ResourceBudgetExceeded)?;
    if version != expected {
        return Err(RefusalCode::EvidenceStale);
    }
    Ok(())
}

pub fn validate_event_shape(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    let is_agg = matches!(event.aggregate, AggregateId::Account(_));
    let is_payload = matches!(event.payload, ForgeEventPayload::AccountChangedNative(_));
    if is_agg != is_payload {
        return Err(invalid_native("account.aggregate"));
    }
    if let ForgeEventPayload::AccountChangedNative(ev) = &event.payload {
        ev.validate()?;
    }
    Ok(())
}

fn validate_provider_slug(provider: &str) -> Result<(), CodecRefusal> {
    if provider.is_empty()
        || provider.len() > MAX_EXTERNAL_PROVIDER_BYTES
        || !provider.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        || !provider
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(invalid_native("account.provider"));
    }
    Ok(())
}

fn validate_login(login: &str) -> Result<(), CodecRefusal> {
    if login.trim().is_empty()
        || login.len() > MAX_ACCOUNT_LOGIN_BYTES
        || login.chars().any(char::is_control)
    {
        return Err(invalid_native("account.login"));
    }
    Ok(())
}

fn validate_email(email: &str) -> Result<(), CodecRefusal> {
    if email.is_empty()
        || email.len() > MAX_ACCOUNT_EMAIL_BYTES
        || email
            .chars()
            .any(|c| c.is_control() || c.is_ascii_whitespace() || c.is_ascii_uppercase())
    {
        return Err(invalid_native("account.email"));
    }
    let mut parts = email.split('@');
    let (Some(local), Some(domain), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(invalid_native("account.email"));
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return Err(invalid_native("account.email"));
    }
    Ok(())
}

fn validate_handle(handle: &str) -> Result<(), CodecRefusal> {
    if handle.is_empty()
        || handle.len() > MAX_ACCOUNT_HANDLE_BYTES
        || handle == "."
        || handle == ".."
        || !handle.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        || !handle
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(invalid_native("account.handle"));
    }
    Ok(())
}

fn validate_required_label(label: &str) -> Result<(), CodecRefusal> {
    if label.trim().is_empty()
        || label.len() > MAX_ACCOUNT_LABEL_BYTES
        || label.chars().any(char::is_control)
    {
        return Err(invalid_native("account.label"));
    }
    Ok(())
}

fn validate_optional_label(label: &str) -> Result<(), CodecRefusal> {
    if label.len() > MAX_ACCOUNT_LABEL_BYTES || label.chars().any(char::is_control) {
        return Err(invalid_native("account.label"));
    }
    Ok(())
}

fn validate_reason(reason: &str) -> Result<(), CodecRefusal> {
    if reason.len() > MAX_ACCOUNT_REASON_BYTES || reason.chars().any(char::is_control) {
        return Err(invalid_native("account.reason"));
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
    use fgit_codec::DecodeLimits;
    use fgit_codec::wire::{decode_body, encode_body};
    use fgit_crypto::DsseEd25519SigningKey;

    fn test_pubkey(seed: u8) -> [u8; 32] {
        *DsseEd25519SigningKey::from_seed([seed; 32])
            .verifying_key()
            .as_bytes()
    }

    #[test]
    fn two_accounts_with_same_login_and_different_external_numeric_ids_are_distinct() {
        let a1 = AccountIdentityKey::ExternalNumericId {
            provider: "github".into(),
            external_id: 1001,
            login: "alice".into(),
        };
        let a2 = AccountIdentityKey::ExternalNumericId {
            provider: "github".into(),
            external_id: 2002,
            login: "alice".into(),
        };
        assert_ne!(a1.uniqueness_key(), a2.uniqueness_key());

        let actor = PrincipalId::from_bytes([1; 16]);
        let ev1 = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal: PrincipalId::from_bytes([0x11; 16]),
                kind: AccountKind::Human,
                identity: a1,
            },
        }
        .proposed_event(actor)
        .unwrap();
        let ev2 = AccountCommand {
            number: AccountNumber::try_new(2).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal: PrincipalId::from_bytes([0x22; 16]),
                kind: AccountKind::Human,
                identity: a2,
            },
        }
        .proposed_event(actor)
        .unwrap();

        let snap1 = apply_event(None, &ev1).unwrap();
        let snap2 = apply_event(None, &ev2).unwrap();
        assert_ne!(snap1.number, snap2.number);
        assert_ne!(snap1.principal, snap2.principal);
        assert_ne!(
            snap1.identity.uniqueness_key(),
            snap2.identity.uniqueness_key()
        );

        // Renaming login attribution preserves the immutable external numeric ID.
        let rename = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap1.version),
            action: AccountAction::UpdateAttribution {
                login: "alice-renamed".into(),
            },
        }
        .proposed_event(actor)
        .unwrap();
        let snap1_renamed = apply_event(Some(&snap1), &rename).unwrap();
        assert_eq!(
            snap1_renamed.identity.uniqueness_key(),
            snap1.identity.uniqueness_key()
        );
        assert_eq!(
            snap1_renamed.identity,
            AccountIdentityKey::ExternalNumericId {
                provider: "github".into(),
                external_id: 1001,
                login: "alice-renamed".into(),
            }
        );
    }

    #[test]
    fn account_lifecycle_sessions_ssh_keys_and_wire_roundtrip() {
        let admin = PrincipalId::from_bytes([1; 16]);
        let alice = PrincipalId::from_bytes([2; 16]);
        let key1 = test_pubkey(7);
        let key2 = test_pubkey(8);

        let create = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal: alice,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::OperatorHandle {
                    handle: "alice".into(),
                },
            },
        }
        .proposed_event(admin)
        .unwrap();
        let encoded = encode_body(&create).unwrap();
        let decoded: ForgeEvent = decode_body(&encoded, DecodeLimits::DEFAULT).unwrap();
        assert_eq!(create, decoded);
        let snap = apply_event(None, &decoded).unwrap();

        // Session lifetime bound: > 7 days refused, == 7 days accepted.
        let too_long = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::StartSession {
                session_id: 1,
                token_sha256: [0xaa; 32],
                strength_tag: 3,
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_000 + MAX_ACCOUNT_SESSION_LIFETIME_SECONDS + 1,
                label: "too-long".into(),
            },
        }
        .proposed_event(admin);
        assert_eq!(too_long, Err(RefusalCode::CanonicalFramingInvalid));

        let s1_ev = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::StartSession {
                session_id: 1,
                token_sha256: [0xaa; 32],
                strength_tag: 3,
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_000 + MAX_ACCOUNT_SESSION_LIFETIME_SECONDS,
                label: "web".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        let s1_decoded: ForgeEvent =
            decode_body(&encode_body(&s1_ev).unwrap(), DecodeLimits::DEFAULT).unwrap();
        let snap = apply_event(Some(&snap), &s1_decoded).unwrap();
        assert!(snap.sessions[&1].is_active_at(1_700_000_000));
        assert!(
            !snap.sessions[&1].is_active_at(1_700_000_000 + MAX_ACCOUNT_SESSION_LIFETIME_SECONDS)
        );

        // Add SSH key #1, refuse duplicate public key, add SSH key #2, remove #1.
        let k1_ev = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::AddSshKey {
                key_id: 1,
                public_key: key1,
                label: "laptop".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        let snap = apply_event(Some(&snap), &k1_ev).unwrap();

        let dup_ev = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::AddSshKey {
                key_id: 2,
                public_key: key1,
                label: "duplicate".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap), &dup_ev),
            Err(RefusalCode::EvidenceStale)
        );

        let k2_ev = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::AddSshKey {
                key_id: 2,
                public_key: key2,
                label: "desktop".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        let snap = apply_event(Some(&snap), &k2_ev).unwrap();
        assert_eq!(snap.active_ssh_key_count(), 2);

        let rm_ev = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::RemoveSshKey {
                key_id: 1,
                reason: "rotated".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        let snap = apply_event(Some(&snap), &rm_ev).unwrap();
        assert!(!snap.ssh_keys[&1].is_active());
        assert!(snap.ssh_keys[&2].is_active());

        // End all sessions revokes all active sessions atomically.
        let end_all = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::EndAllSessions {
                reason: "logout-all".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        let snap = apply_event(Some(&snap), &end_all).unwrap();
        assert!(snap.sessions[&1].revoked);
    }

    #[test]
    fn expired_sessions_do_not_exhaust_cap_while_live_sessions_do() {
        let admin = PrincipalId::from_bytes([1; 16]);
        let alice = PrincipalId::from_bytes([2; 16]);
        let create = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal: alice,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::OperatorHandle {
                    handle: "alice".into(),
                },
            },
        }
        .proposed_event(admin)
        .unwrap();
        let mut snap = apply_event(None, &create).unwrap();

        // Fill all 128 session slots with sessions expiring at t = 1_000_600.
        for idx in 1..=MAX_ACCOUNT_SESSIONS {
            let mut sha = [0_u8; 32];
            sha[..8].copy_from_slice(&(idx as u64).to_be_bytes());
            let ev = AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(snap.version),
                action: AccountAction::StartSession {
                    session_id: idx as u64,
                    token_sha256: sha,
                    strength_tag: 2,
                    issued_at: 1_000_000,
                    expires_at: 1_000_600,
                    label: format!("s-{idx}"),
                },
            }
            .proposed_event(admin)
            .unwrap();
            snap = apply_event(Some(&snap), &ev).unwrap();
        }
        assert_eq!(
            snap.unexpired_session_count_at(1_000_100),
            MAX_ACCOUNT_SESSIONS
        );
        assert!(!snap.sessions[&1].is_active_at(999_999));
        assert!(snap.sessions[&1].is_active_at(1_000_000));
        assert!(!snap.sessions[&1].is_active_at(1_000_600));

        // While all 128 are still unexpired (t = 1_000_100), #129 MUST be refused.
        let overflow_live = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::StartSession {
                session_id: (MAX_ACCOUNT_SESSIONS + 1) as u64,
                token_sha256: [0xee; 32],
                strength_tag: 2,
                issued_at: 1_000_100,
                expires_at: 1_000_700,
                label: "overflow-live".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        assert_eq!(
            apply_event(Some(&snap), &overflow_live),
            Err(RefusalCode::ResourceBudgetExceeded)
        );

        // Once the previous 128 sessions have expired (t = 1_000_600), #129 succeeds
        // even without explicit EndSession events.
        let after_expiry = AccountCommand {
            number: AccountNumber::FIRST,
            expected_version: ExpectedVersion::Exactly(snap.version),
            action: AccountAction::StartSession {
                session_id: (MAX_ACCOUNT_SESSIONS + 1) as u64,
                token_sha256: [0xff; 32],
                strength_tag: 2,
                issued_at: 1_000_600,
                expires_at: 1_001_200,
                label: "after-expiry".into(),
            },
        }
        .proposed_event(admin)
        .unwrap();
        snap = apply_event(Some(&snap), &after_expiry).unwrap();
        assert_eq!(snap.unexpired_session_count_at(1_000_600), 1);
    }
}
