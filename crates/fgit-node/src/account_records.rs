//! Canonical accounts, sessions, account SSH keys, immutable repository
//! ownership, account-bound credentials, and deterministic derived credential
//! file regeneration on `OneNode` (`frankengit-epic-zy8q.26`).
//!
//! Every mutation commits through the single canonical `RepositoryAuthorityHead`
//! CAS loop. Live authentication reads directly from the current authenticated
//! authority head with no cache, so revoking a session, token, SSH key, or
//! sponsored agent credential takes effect on the very next request across
//! every route and transport of the account.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Display, Formatter, Write as _};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use asupersync::util::{EntropySource, OsEntropy};
use fgit_admission::evidence::AdmissionAuthentication;
use fgit_admission::merge::native::{
    accounts, organisations, principal_lifecycle, repository_access, repository_ownership,
};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{
    AsyncAuthorityStore, HeadRead, IdempotencyKey, OutcomeLookup, TerminalOutcome,
    authority_head_identity,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_chronicle::PublicationBasis;
use fgit_crypto::{VerifyingKey, sha256_digest, verify_mac};
use fgit_forge::aggregate::{
    AccountNumber, AggregateVersion, ExpectedVersion, PrincipalTokenNumber,
};
use fgit_forge::event::account::{
    ACCOUNT_SESSION_TOKEN_LEN, ACCOUNT_SESSION_TOKEN_PREFIX, AccountAction, AccountCommand,
    AccountIdentityKey, AccountKind, AccountLifecycleState, AccountSnapshot,
    MAX_ACCOUNT_CLOSE_NOTICE_SECS, valid_account_session_token as valid_session_secret,
};
use fgit_forge::event::agent_credential::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, AgentCredentialId,
    MAX_LIFETIME_SECONDS, SourcePublicationScope, SponsorKind,
};
use fgit_forge::event::deploy_key::{DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE};
use fgit_forge::event::organisation::{OrganisationRole, OrganisationSnapshot};
use fgit_forge::event::principal_lifecycle::PrincipalLifecycleStatus;
use fgit_forge::event::principal_token::{
    PrincipalTokenAction, PrincipalTokenCommand, PrincipalTokenSnapshot,
};
use fgit_forge::event::repository_access::{
    AccessDecision, AccessRequirement, CollaboratorPermission, RepositoryAccessAction,
    RepositoryAccessCommand, RepositoryAccessSnapshot, RepositoryVisibility,
    evaluate_repository_access,
};
use fgit_forge::event::repository_ownership::{
    RepositoryOwnershipAction, RepositoryOwnershipCommand, RepositoryOwnershipSnapshot,
};
use fgit_identity::agent::agent_credential_id;
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyRefusal, DeployKeyScope};
use fgit_identity::revocation::RevocationEvidence;
use fgit_identity::session::{AuthenticationStrength, Session, SessionId, SessionRefusal};
use fgit_identity::token::{TokenGrant, TokenHandle};
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandGrant};
use fgit_types::{
    GitHashAlgorithm, PrincipalId, RefusalCode, RepositoryAuthorityHeadId, RepositoryId,
    RepositoryIncarnationId, TenantId, TxId,
};

use crate::agent_credentials::generate_agent_credential_token;
use crate::identity_records::{
    AuthenticatedCanonicalToken, generate_principal_token, token_operations_for_scopes,
    valid_principal_token,
};
use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{
    AuthenticatedReceiveSession, LoopbackReceiveSession, NodeConfig, NodeReceiveTransportRefusal,
    NodeRequestContext, OneNode,
};

const CANONICAL_TOKEN_AUDIENCE: &[u8] = b"frankengit-http-v1";

/// Exact canonical scope declaration order required by
/// `frankengit-http-credentials-v4`
/// (`crates/fgit-node/src/smart_http/server/credentials.rs::Scope`).
///
/// Covers every entry in `fgit_forge::event::principal_token::KNOWN_TOKEN_SCOPES`
/// so regenerating derived HTTP credential files drops zero canonical scopes.
const CREDENTIAL_FILE_V4_SCOPE_ORDER: &[&str] = &[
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
    "default-branch-write",
    "source-verified-read",
    "pulls-diff-read",
    "pulls-feedback-read",
    "source-branch-create",
    "pulls-check-evidence-read",
    "releases-read",
    "releases-write",
    "attachments-read",
    "attachments-write",
    "milestones-read",
    "milestones-write",
];

/// Explicit operator-configured pointer to the canonical identity/account
/// authority `OneNode` used by single- or multi-repository HTTP/SSH listeners.
///
/// When unset on a repository's [`NodeConfig`], the repository's own `OneNode`
/// serves as its canonical identity authority. When configured across multiple
/// repositories owned by one account, revoking a session, PAT, or SSH key in
/// this canonical store takes effect on the very next request on every route
/// and transport of that account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityAuthorityConfig {
    pub storage_root: PathBuf,
    pub tenant_id: TenantId,
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub expected_incarnation: Option<RepositoryIncarnationId>,
}

impl IdentityAuthorityConfig {
    #[must_use]
    pub const fn new(
        storage_root: PathBuf,
        tenant_id: TenantId,
        repository_id: RepositoryId,
        object_format: GitHashAlgorithm,
    ) -> Self {
        Self {
            storage_root,
            tenant_id,
            repository_id,
            object_format,
            expected_incarnation: None,
        }
    }

    #[must_use]
    pub const fn with_expected_incarnation(mut self, incarnation: RepositoryIncarnationId) -> Self {
        self.expected_incarnation = Some(incarnation);
        self
    }

    /// Capture an existing serving `OneNode` as the canonical identity authority
    /// for multi-repository HTTP/SSH routes.
    #[must_use]
    pub fn for_node(node: &OneNode) -> Self {
        let root = node
            .service_config
            .storage_root
            .canonicalize()
            .unwrap_or_else(|_| node.service_config.storage_root.clone());
        Self {
            storage_root: root,
            tenant_id: node.tenant_id,
            repository_id: node.repository_id,
            object_format: node.object_format,
            expected_incarnation: Some(node.repository_incarnation_id()),
        }
    }

    #[must_use]
    pub fn to_node_config(&self) -> NodeConfig {
        let mut config = NodeConfig::new(
            self.storage_root.clone(),
            self.tenant_id,
            self.repository_id,
        )
        .with_object_format(self.object_format)
        .with_upload_visibility_warmup(false);
        if let Some(incarnation) = self.expected_incarnation {
            config = config.with_expected_repository_incarnation(incarnation);
        }
        config
    }
}

/// Generate a cryptographically random canonical account session secret
/// (`fg_ses_<64 lowercase hex>`). Only its SHA-256 digest enters canonical state.
#[must_use]
pub fn generate_account_session_token() -> String {
    let mut secret = [0_u8; 32];
    OsEntropy.fill_bytes(&mut secret);
    let mut token = String::with_capacity(ACCOUNT_SESSION_TOKEN_LEN);
    token.push_str(ACCOUNT_SESSION_TOKEN_PREFIX);
    for byte in secret {
        let _ = write!(token, "{byte:02x}");
    }
    token
}

/// Checks the exact structural grammar of a canonical account session token.
#[must_use]
pub fn valid_account_session_token(token: &[u8]) -> bool {
    valid_session_secret(token)
}

/// Typed refusals for canonical account, session, credential, and ownership operations.
#[derive(Debug)]
pub enum AccountOperationRefusal {
    UnknownAccount(AccountNumber),
    UnknownAccountPrincipal(PrincipalId),
    SessionExpired {
        expires_at: u64,
        now: u64,
    },
    SessionRevoked,
    SessionUnauthenticated,
    DuplicateSshKey,
    AgentCredentialLifetimeExceeded {
        requested_secs: u64,
        max_secs: u64,
    },
    RepositoryAlreadyOwned(RepositoryId),
    RepositoryNotOwnedByAccount {
        repository_id: RepositoryId,
        account: AccountNumber,
    },
    TokenNotOwnedByAccount {
        token: PrincipalTokenNumber,
        account: AccountNumber,
    },
    CredentialNotOwnedByAccount {
        account: AccountNumber,
    },
    ScopeNotGranted {
        scope: String,
    },
    AccountReadOnly(AccountNumber),
    AccountClosing {
        account: AccountNumber,
        deletion_date: u64,
    },
    AccountDeleted(AccountNumber),
    InvalidLifecycleTransition {
        account: AccountNumber,
        state: String,
        detail: String,
    },
    NoticePeriodTooShort {
        deletion_date: u64,
        earliest_deletion_date: u64,
    },
    CloseCancelWindowExpired {
        deletion_date: u64,
        now_secs: u64,
    },
    DeletionDateNotReached {
        deletion_date: u64,
        now_secs: u64,
    },
    CapacityCapExceeded(Box<crate::capacity_quota::CapacityCapRefusal>),
    Transport(Box<NodeReceiveTransportRefusal>),
}

impl AccountOperationRefusal {
    /// Stable closed machine-readable refusal cause for HTTP APIs and NDJSON logs.
    #[must_use]
    pub const fn refusal_cause(&self) -> &'static str {
        match self {
            Self::UnknownAccount(_) | Self::UnknownAccountPrincipal(_) => "unknown_account",
            Self::SessionExpired { .. } => "session_expired",
            Self::SessionRevoked => "session_revoked",
            Self::SessionUnauthenticated => "unauthenticated",
            Self::DuplicateSshKey => "duplicate_ssh_key",
            Self::AgentCredentialLifetimeExceeded { .. } => "agent_credential_lifetime_exceeded",
            Self::RepositoryAlreadyOwned(_) => "repository_already_owned",
            Self::RepositoryNotOwnedByAccount { .. } => "repository_not_owned_by_account",
            Self::TokenNotOwnedByAccount { .. } => "token_not_owned_by_account",
            Self::CredentialNotOwnedByAccount { .. } => "credential_not_owned_by_account",
            Self::ScopeNotGranted { .. } => "scope_not_granted",
            Self::AccountReadOnly(_) => "account_read_only",
            Self::AccountClosing { .. } => "account_closing",
            Self::AccountDeleted(_) => "account_deleted",
            Self::InvalidLifecycleTransition { .. } => "invalid_lifecycle_transition",
            Self::NoticePeriodTooShort { .. } => "notice_period_too_short",
            Self::CloseCancelWindowExpired { .. } => "close_cancel_window_expired",
            Self::DeletionDateNotReached { .. } => "deletion_date_not_reached",
            Self::CapacityCapExceeded(refusal) => refusal.refusal_cause(),
            Self::Transport(_) => "admission_unavailable",
        }
    }
}

impl Display for AccountOperationRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAccount(n) => write!(f, "unknown account {n}"),
            Self::UnknownAccountPrincipal(p) => write!(f, "unknown account for principal {p}"),
            Self::SessionExpired { expires_at, now } => {
                write!(f, "account session expired at {expires_at} (now {now})")
            }
            Self::SessionRevoked => f.write_str("account session was revoked"),
            Self::SessionUnauthenticated => f.write_str("account session is not authenticated"),
            Self::DuplicateSshKey => f.write_str("SSH public key is already registered"),
            Self::AgentCredentialLifetimeExceeded {
                requested_secs,
                max_secs,
            } => write!(
                f,
                "agent credential lifetime {requested_secs}s exceeds 30-day maximum ({max_secs}s)"
            ),
            Self::RepositoryAlreadyOwned(repo) => {
                write!(
                    f,
                    "repository {repo} already has an immutable canonical owner"
                )
            }
            Self::RepositoryNotOwnedByAccount {
                repository_id,
                account,
            } => write!(
                f,
                "repository {repository_id} is not owned by account {account}"
            ),
            Self::TokenNotOwnedByAccount { token, account } => {
                write!(f, "token {token} is not owned by account {account}")
            }
            Self::CredentialNotOwnedByAccount { account } => {
                write!(f, "agent credential is not sponsored by account {account}")
            }
            Self::ScopeNotGranted { scope } => write!(f, "scope {scope:?} is not granted"),
            Self::AccountReadOnly(account) => {
                write!(f, "account {account} is read-only; writes are refused")
            }
            Self::AccountClosing {
                account,
                deletion_date,
            } => write!(
                f,
                "account {account} is closing (scheduled deletion at {deletion_date}); writes are refused"
            ),
            Self::AccountDeleted(account) => {
                write!(f, "account {account} has been deleted")
            }
            Self::InvalidLifecycleTransition {
                account,
                state,
                detail,
            } => write!(
                f,
                "invalid lifecycle transition for account {account} in state {state}: {detail}"
            ),
            Self::NoticePeriodTooShort {
                deletion_date,
                earliest_deletion_date,
            } => write!(
                f,
                "deletion date {deletion_date} is earlier than configured notice minimum {earliest_deletion_date}"
            ),
            Self::CloseCancelWindowExpired {
                deletion_date,
                now_secs,
            } => write!(
                f,
                "close cannot be cancelled at {now_secs}; deletion date {deletion_date} has been reached"
            ),
            Self::DeletionDateNotReached {
                deletion_date,
                now_secs,
            } => write!(
                f,
                "deletion refused at {now_secs}; scheduled deletion date {deletion_date} has not been reached"
            ),
            Self::CapacityCapExceeded(refusal) => write!(f, "{refusal}"),
            Self::Transport(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for AccountOperationRefusal {}

impl From<NodeReceiveTransportRefusal> for AccountOperationRefusal {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

/// Typed refusals for canonical repository visibility and collaborator access
/// mutations (`frankengit-epic-zy8q.28`).
#[derive(Debug)]
pub enum RepositoryAccessRefusal {
    RepositoryNotOwned(RepositoryId),
    NotRepositoryOwner {
        repository_id: RepositoryId,
        principal: PrincipalId,
    },
    UnknownAccount(AccountNumber),
    CannotGrantOwnerAsCollaborator {
        repository_id: RepositoryId,
        account: AccountNumber,
    },
    CollaboratorNotFound {
        repository_id: RepositoryId,
        account: AccountNumber,
    },
    VersionConflict {
        repository_id: RepositoryId,
    },
    AccountReadOnly(AccountNumber),
    AccountClosing {
        account: AccountNumber,
        deletion_date: u64,
    },
    AccountDeleted(AccountNumber),
    Transport(Box<NodeReceiveTransportRefusal>),
}

impl RepositoryAccessRefusal {
    #[must_use]
    pub const fn refusal_cause(&self) -> &'static str {
        match self {
            Self::RepositoryNotOwned(_) => "repository_not_owned",
            Self::NotRepositoryOwner { .. } => "not_repository_owner",
            Self::UnknownAccount(_) => "unknown_account",
            Self::CannotGrantOwnerAsCollaborator { .. } => "cannot_grant_owner_as_collaborator",
            Self::CollaboratorNotFound { .. } => "collaborator_not_found",
            Self::VersionConflict { .. } => "version_conflict",
            Self::AccountReadOnly(_) => "account_read_only",
            Self::AccountClosing { .. } => "account_closing",
            Self::AccountDeleted(_) => "account_deleted",
            Self::Transport(_) => "admission_unavailable",
        }
    }
}

impl Display for RepositoryAccessRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::RepositoryNotOwned(repo) => {
                write!(f, "repository {repo} has no canonical owner")
            }
            Self::NotRepositoryOwner {
                repository_id,
                principal,
            } => write!(
                f,
                "principal {principal} is not the canonical owner of repository {repository_id}"
            ),
            Self::UnknownAccount(n) => write!(f, "unknown collaborator account {n}"),
            Self::CannotGrantOwnerAsCollaborator {
                repository_id,
                account,
            } => write!(
                f,
                "account {account} already owns repository {repository_id} and cannot be added as a collaborator"
            ),
            Self::CollaboratorNotFound {
                repository_id,
                account,
            } => write!(
                f,
                "account {account} is not an active collaborator on repository {repository_id}"
            ),
            Self::VersionConflict { repository_id } => {
                write!(
                    f,
                    "stale repository access version for repository {repository_id}"
                )
            }
            Self::AccountReadOnly(account) => {
                write!(f, "account {account} is read-only; writes are refused")
            }
            Self::AccountClosing {
                account,
                deletion_date,
            } => write!(
                f,
                "account {account} is closing (scheduled deletion at {deletion_date}); writes are refused"
            ),
            Self::AccountDeleted(account) => {
                write!(f, "account {account} has been deleted")
            }
            Self::Transport(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for RepositoryAccessRefusal {}

impl From<NodeReceiveTransportRefusal> for RepositoryAccessRefusal {
    fn from(value: NodeReceiveTransportRefusal) -> Self {
        Self::Transport(Box::new(value))
    }
}

/// Restricts a personal access token's scope list strictly to read-only scopes
/// (used when a `Read`-only collaborator or an authenticated non-collaborator
/// on a `Public` repository authenticates with a wider PAT).
#[must_use]
pub fn attenuate_scopes_to_read_only(scopes: &[String]) -> Vec<String> {
    scopes
        .iter()
        .filter(|scope| {
            matches!(
                scope.as_str(),
                "read"
                    | "issues-read"
                    | "pulls-read"
                    | "reviews-read"
                    | "protection-read"
                    | "lfs-read"
                    | "artifact-read"
                    | "queues-read"
                    | "discussions-read"
                    | "source-read"
                    | "source-history-read"
                    | "source-verified-read"
                    | "pulls-diff-read"
                    | "pulls-feedback-read"
                    | "pulls-check-evidence-read"
                    | "releases-read"
                    | "attachments-read"
                    | "milestones-read"
            )
        })
        .cloned()
        .collect()
}

/// Filter a canonical token's scope list strictly to read-only scopes safe for
/// a non-collaborator stranger on a canonically `Public` repository. Explicitly
/// excludes `"artifact-read"`, which exposes the complete workflow artifact
/// custody namespace including hidden-ref outputs.
#[must_use]
pub fn attenuate_scopes_to_public_read_only(scopes: &[String]) -> Vec<String> {
    attenuate_scopes_to_read_only(scopes)
        .into_iter()
        .filter(|scope| scope != "artifact-read")
        .collect()
}

/// Live verified account session authenticated via `fgit_identity::session::Session`.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticatedAccountSession {
    pub account_number: AccountNumber,
    pub principal: PrincipalId,
    pub session_id: u64,
    pub strength: AuthenticationStrength,
    pub issued_at: u64,
    pub expires_at: u64,
    pub digest: [u8; 32],
}

impl AuthenticatedAccountSession {
    /// Builds a verified host-side session bound to this account's canonical
    /// principal (recorded as `HttpToken` non-operator provenance).
    #[must_use]
    pub const fn receive_session(&self, idempotency_key: IdempotencyKey) -> LoopbackReceiveSession {
        LoopbackReceiveSession::Authenticated(
            AuthenticatedReceiveSession::new(self.principal, idempotency_key)
                .with_authentication(AdmissionAuthentication::HttpToken),
        )
    }
}

/// Validates that a requested sponsored agent credential lifetime is positive
/// and does not exceed the 30-day maximum (`MAX_LIFETIME_SECONDS`).
pub const fn validate_agent_credential_lifetime(
    issued_at: u64,
    expires_at: u64,
) -> Result<(), AccountOperationRefusal> {
    if issued_at == 0 || expires_at <= issued_at {
        return Err(AccountOperationRefusal::AgentCredentialLifetimeExceeded {
            requested_secs: 0,
            max_secs: MAX_LIFETIME_SECONDS,
        });
    }
    let requested = expires_at.saturating_sub(issued_at);
    if requested > MAX_LIFETIME_SECONDS {
        return Err(AccountOperationRefusal::AgentCredentialLifetimeExceeded {
            requested_secs: requested,
            max_secs: MAX_LIFETIME_SECONDS,
        });
    }
    Ok(())
}

/// Parameters for creating an account-bound personal access token.
pub struct CreateAccountTokenRequest {
    pub account_number: AccountNumber,
    pub explicit_number: Option<PrincipalTokenNumber>,
    pub scopes: Vec<String>,
    pub ref_scope_spec: String,
    pub expires_at: Option<u64>,
    pub label: String,
}

/// Parameters for creating an account-sponsored agent credential.
pub struct CreateAccountAgentCredentialRequest {
    pub account_number: AccountNumber,
    pub agent_principal: PrincipalId,
    pub issued_at: u64,
    pub expires_at: u64,
    pub operations: u32,
    pub source_scope: Option<SourcePublicationScope>,
}

/// Result of creating an account-bound personal access token.
pub struct IssuedAccountToken {
    pub number: PrincipalTokenNumber,
    pub raw_token: String,
    pub token_sha256: [u8; 32],
    pub tx_id: TxId,
    pub outcome: TerminalOutcome,
}

/// Result of creating an account-sponsored agent credential.
pub struct IssuedAccountAgentCredential {
    pub credential_id: AgentCredentialId,
    pub raw_token: String,
    pub tx_id: TxId,
    pub outcome: TerminalOutcome,
}

fn refused(code: RefusalCode) -> NodeReceiveTransportRefusal {
    NodeReceiveTransportRefusal::Admission(Box::new(AdmissionError::AsyncProjectionUnavailable(
        code,
    )))
}

fn checkpoint(request: &NodeRequestContext) -> Result<(), NodeReceiveTransportRefusal> {
    match crate::checkpoint_pack_context(request.authority()) {
        crate::PackContextCheckpoint::Live => Ok(()),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(_),
        } => Err(refused(RefusalCode::ResourceBudgetExceeded)),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: None,
        } => Err(refused(RefusalCode::CancellationInProgress)),
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Atomically writes a private (`0600` on Unix) derived credential file to
/// `path` via sibling temp file + `sync_all` + `rename`, ensuring readers never
/// see a torn or world-readable credential file.
pub fn write_private_derived_file_atomic(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid path"))?;
    let mut nonce = [0_u8; 8];
    OsEntropy.fill_bytes(&mut nonce);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", encode_hex(&nonce)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp_path)?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

impl OneNode {
    /// Admit a canonical account lifecycle command (`Create`, `UpdateAttribution`,
    /// `StartSession`, `EndSession`, `EndAllSessions`, `AddSshKey`, `RemoveSshKey`)
    /// through the single authority CAS loop.
    pub async fn admit_account_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &AccountCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = accounts::proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        if matches!(
            command.action,
            AccountAction::StartSession { .. } | AccountAction::AddSshKey { .. }
        ) && let Some(account) = self.read_account_in(request, command.number).await?
            && self
                .is_any_principal_deprovisioned_in(request, &[account.principal])
                .await?
        {
            return Err(refused(RefusalCode::AgentIdentityRevoked));
        }
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(accounts::admit_account_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Read all canonical accounts at the current head.
    pub async fn read_accounts_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<AccountSnapshot>, NodeReceiveTransportRefusal> {
        self.read_accounts_at_head_in(request, None).await
    }

    /// Read all canonical accounts at a specific historical or current head.
    pub async fn read_accounts_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<AccountSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read one canonical account by `AccountNumber` at the current head.
    pub async fn read_account_in(
        &self,
        request: &NodeRequestContext,
        number: AccountNumber,
    ) -> Result<Option<AccountSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        accounts::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            number,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Look up the canonical account owning `principal` at the current head.
    pub async fn read_account_by_principal_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
    ) -> Result<Option<AccountSnapshot>, NodeReceiveTransportRefusal> {
        Ok(self
            .read_accounts_in(request)
            .await?
            .into_iter()
            .find(|snap| snap.principal == principal))
    }

    /// Authenticate a presented `fg_ses_<64hex>` account session live against the
    /// current authenticated `RepositoryAuthorityHead` using
    /// `fgit_identity::session::Session`.
    ///
    /// When `target_repository` names a repository other than `self.repository_id`
    /// (shared multi-repository identity authority), verifies canonical
    /// `RepositoryOwnership` at the same authenticated head.
    pub async fn authenticate_account_session_in(
        &self,
        request: &NodeRequestContext,
        raw_token: &[u8],
        now_secs: u64,
        target_repository: Option<RepositoryId>,
    ) -> Result<AuthenticatedAccountSession, AccountOperationRefusal> {
        if !valid_account_session_token(raw_token) {
            return Err(AccountOperationRefusal::SessionUnauthenticated);
        }
        let candidate_digest = sha256_digest(raw_token);
        let basis = self.select_head_basis_in(request, None).await?;
        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;

        let mut matched: Option<(
            &AccountSnapshot,
            &fgit_forge::event::account::AccountSessionRecord,
        )> = None;
        let mut match_count: usize = 0;
        for account in &all_accounts {
            for session in account.sessions.values() {
                if verify_mac(&session.token_sha256, &candidate_digest) {
                    match_count = match_count.saturating_add(1);
                    matched = Some((account, session));
                }
            }
        }
        if match_count != 1 {
            return Err(AccountOperationRefusal::SessionUnauthenticated);
        }
        let (account, record) = matched.ok_or(AccountOperationRefusal::SessionUnauthenticated)?;
        if account.lifecycle.is_deleted() {
            return Err(AccountOperationRefusal::AccountDeleted(account.number));
        }
        if self
            .is_any_principal_deprovisioned_at_basis_in(request, &basis, &[account.principal])
            .await?
        {
            return Err(AccountOperationRefusal::SessionRevoked);
        }
        let session_id = SessionId::try_new(record.session_id)
            .ok_or(AccountOperationRefusal::SessionUnauthenticated)?;
        let strength = AuthenticationStrength::from_tag(record.strength_tag)
            .map_err(|_| AccountOperationRefusal::SessionUnauthenticated)?;
        let identity_session = Session::establish(
            session_id,
            account.principal,
            self.repository_id,
            strength,
            record.expires_at,
        );
        let revocation = if record.revoked {
            RevocationEvidence::Revoked
        } else {
            RevocationEvidence::Live
        };
        if now_secs < record.issued_at {
            return Err(AccountOperationRefusal::SessionUnauthenticated);
        }
        identity_session
            .authorize(
                self.repository_id,
                AuthenticationStrength::DeployKey,
                now_secs,
                revocation,
            )
            .map_err(|err| match err {
                SessionRefusal::Revoked => AccountOperationRefusal::SessionRevoked,
                SessionRefusal::Expired { expires_at, now } => {
                    AccountOperationRefusal::SessionExpired { expires_at, now }
                }
                _ => AccountOperationRefusal::SessionUnauthenticated,
            })?;

        if let Some(target_repo) = target_repository
            && target_repo != self.repository_id
        {
            let owner = repository_ownership::read_snapshot_at(
                &self.authority,
                request.authority(),
                &basis,
                target_repo,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
            let owner_account = owner.as_ref().and_then(|own| {
                all_accounts
                    .iter()
                    .find(|acc| acc.number == own.owner_account)
            });
            let all_organisations = if owner_account
                .is_some_and(|acc| acc.kind == AccountKind::Organisation)
            {
                organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
                    checkpoint(request).is_err()
                })
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
            } else {
                Vec::new()
            };
            let owner_organisation = match owner_account {
                Some(acc) => resolve_owner_organisation(acc, &all_organisations)
                    .map_err(|_| AccountOperationRefusal::SessionUnauthenticated)?,
                None => None,
            };
            let authorized = owner.as_ref().is_some_and(|snap| {
                snap.owner_account == account.number
                    || evaluate_repository_access_with_org(
                        Some(snap),
                        None,
                        owner_organisation,
                        Some(account.principal),
                        AccessRequirement::Admin,
                    )
                    .is_allowed()
            });
            if !authorized {
                return Err(AccountOperationRefusal::RepositoryNotOwnedByAccount {
                    repository_id: target_repo,
                    account: account.number,
                });
            }
            if let Some(own_acc) = owner_account
                && own_acc.lifecycle.is_deleted()
            {
                return Err(AccountOperationRefusal::AccountDeleted(own_acc.number));
            }
        }

        Ok(AuthenticatedAccountSession {
            account_number: account.number,
            principal: account.principal,
            session_id: record.session_id,
            strength,
            issued_at: record.issued_at,
            expires_at: record.expires_at,
            digest: candidate_digest,
        })
    }

    /// Authenticate a canonical `fg_pat_<64hex>` personal access token live
    /// against `self` for `target_repository`.
    ///
    /// Checks `TokenGrant`, active/revocation status, and expiry live against
    /// the current authenticated `RepositoryAuthorityHead`. When a canonical
    /// `RepositoryOwnership` exists for `target_repository`, non-owner
    /// principals (other than configured protection administrators on the
    /// primary repository) are refused. When `target_repository !=
    /// self.repository_id` (shared canonical identity authority), an unowned
    /// repository fails closed.
    pub async fn authenticate_principal_token_for_target_in(
        &self,
        request: &NodeRequestContext,
        raw_token: &[u8],
        now_secs: u64,
        target_repository: RepositoryId,
    ) -> Result<AuthenticatedCanonicalToken, NodeReceiveTransportRefusal> {
        if !valid_principal_token(raw_token) {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }
        let candidate_digest = sha256_digest(raw_token);
        let basis = self.select_head_basis_in(request, None).await?;
        let tokens = fgit_admission::merge::native::principal_tokens::read_all_at(
            &self.authority,
            request.authority(),
            &basis,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;

        let mut matched: Option<PrincipalTokenSnapshot> = None;
        let mut match_count: usize = 0;
        for snap in tokens {
            if verify_mac(&snap.token_sha256, &candidate_digest) {
                match_count = match_count.saturating_add(1);
                matched = Some(snap);
            }
        }
        if match_count != 1 {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }
        let snap = matched.ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let handle = TokenHandle::try_new(snap.number.get())
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let ops = token_operations_for_scopes(&snap.scopes);
        let expires_at = snap.expires_at.unwrap_or(u64::MAX);
        let grant = TokenGrant::issue(
            handle,
            snap.principal,
            CANONICAL_TOKEN_AUDIENCE,
            target_repository,
            &ops,
            u64::MAX,
            expires_at,
        )
        .map_err(|_| NodeReceiveTransportRefusal::Unauthenticated)?;
        let revocation = if snap.is_active() {
            RevocationEvidence::Live
        } else {
            RevocationEvidence::Revoked
        };
        for op in &ops {
            grant
                .authorize(
                    CANONICAL_TOKEN_AUDIENCE,
                    target_repository,
                    *op,
                    now_secs,
                    0,
                    revocation,
                )
                .map_err(|_| NodeReceiveTransportRefusal::Unauthenticated)?;
        }
        if !snap.is_active() || snap.expires_at.is_some_and(|exp| now_secs >= exp) {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }
        self.ensure_live_principals_at_in(request, &basis, &[snap.principal])
            .await?;

        let owner = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            target_repository,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            target_repository,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;

        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        if all_accounts
            .iter()
            .any(|acc| acc.principal == snap.principal && acc.lifecycle.is_deleted())
        {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }
        if let Some(ref own) = owner
            && all_accounts
                .iter()
                .any(|acc| acc.number == own.owner_account && acc.lifecycle.is_deleted())
        {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }

        let owner_account = owner.as_ref().and_then(|own| {
            all_accounts
                .iter()
                .find(|acc| acc.number == own.owner_account)
        });
        let all_organisations =
            if owner_account.is_some_and(|acc| acc.kind == AccountKind::Organisation) {
                organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
                    checkpoint(request).is_err()
                })
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
            } else {
                Vec::new()
            };
        let owner_organisation = match owner_account {
            Some(acc) => resolve_owner_organisation(acc, &all_organisations)
                .map_err(|_| NodeReceiveTransportRefusal::Unauthenticated)?,
            None => None,
        };

        let mut effective_scopes = snap.scopes;
        let mut effective_ref_write_scope = if snap.ref_scope_spec.is_empty() {
            None
        } else {
            Some(snap.ref_scope_spec)
        };

        match evaluate_repository_access_with_org(
            owner.as_ref(),
            access.as_ref(),
            owner_organisation,
            Some(snap.principal),
            AccessRequirement::Read,
        ) {
            AccessDecision::AllowOwner
            | AccessDecision::AllowCollaborator(CollaboratorPermission::Write) => {}
            AccessDecision::AllowCollaborator(CollaboratorPermission::Read) => {
                effective_scopes = attenuate_scopes_to_read_only(&effective_scopes);
                effective_ref_write_scope = None;
            }
            AccessDecision::AllowPublicRead => {
                effective_scopes = attenuate_scopes_to_public_read_only(&effective_scopes);
                effective_ref_write_scope = None;
            }
            AccessDecision::DenyPrivate
            | AccessDecision::DenyUnauthenticated
            | AccessDecision::DenyInsufficientPermission => {
                if target_repository == self.repository_id {
                    let is_admin = fgit_admission::merge::native::protection::read_at(
                        &self.authority,
                        request.authority(),
                        &basis,
                        &|| checkpoint(request).is_err(),
                    )
                    .await
                    .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
                    .protection()
                    .is_some_and(|policy| policy.administrators.contains(&snap.principal));
                    if !is_admin {
                        return Err(NodeReceiveTransportRefusal::Unauthenticated);
                    }
                } else {
                    return Err(NodeReceiveTransportRefusal::Unauthenticated);
                }
            }
            AccessDecision::Uncontrolled => {
                if target_repository != self.repository_id {
                    return Err(NodeReceiveTransportRefusal::Unauthenticated);
                }
                // Unowned single-repository node: account-bound PATs fail closed
                // unless the principal is an explicit protection administrator.
                // Standalone operator-issued `PrincipalToken` grants (not bound to
                // any canonical `Account`) retain `x2mv.4.13` semantics.
                let is_account_principal = all_accounts
                    .iter()
                    .any(|acc| acc.principal == snap.principal);
                if is_account_principal {
                    let is_admin = fgit_admission::merge::native::protection::read_at(
                        &self.authority,
                        request.authority(),
                        &basis,
                        &|| checkpoint(request).is_err(),
                    )
                    .await
                    .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
                    .protection()
                    .is_some_and(|policy| policy.administrators.contains(&snap.principal));
                    if !is_admin {
                        return Err(NodeReceiveTransportRefusal::Unauthenticated);
                    }
                }
            }
        }

        // Attenuate PAT scopes to read-only whenever either the caller's own
        // account or the target repository owner's account is in a non-writable
        // lifecycle state (`ReadOnly` or `Closing`), matching SSH and agent auth.
        let caller_write_restricted = all_accounts
            .iter()
            .any(|acc| acc.principal == snap.principal && !acc.lifecycle.permits_writes());
        let owner_write_restricted = owner.as_ref().is_some_and(|own| {
            all_accounts
                .iter()
                .any(|acc| acc.number == own.owner_account && !acc.lifecycle.permits_writes())
        });
        if caller_write_restricted || owner_write_restricted {
            effective_scopes = attenuate_scopes_to_read_only(&effective_scopes);
            effective_ref_write_scope = None;
        }

        Ok(AuthenticatedCanonicalToken {
            number: snap.number,
            version: snap.version,
            principal: snap.principal,
            scopes: effective_scopes,
            ref_write_scope: effective_ref_write_scope,
            digest: candidate_digest,
            expires_at: snap.expires_at,
        })
    }

    /// Authorize an SSH Git command live against canonical account SSH keys at
    /// the current authenticated `RepositoryAuthorityHead` using
    /// `fgit_identity::deploy_key::DeployKeyBinding`.
    ///
    /// A removed account SSH key ALWAYS returns `DeployKeyRefusal::Revoked`
    /// and never falls back to a deploy-key file.
    pub async fn authorize_account_ssh_key_in(
        &self,
        request: &NodeRequestContext,
        public_key: &[u8; 32],
        canonical_repository_id: RepositoryId,
        presented_repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        let basis = self
            .select_head_basis_in(request, None)
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let owner = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            canonical_repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            canonical_repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        // Account SSH keys require explicit canonical repository ownership on
        // BOTH primary and shared-authority repositories. Returning
        // `NoBindingForKey` when unowned lets repository-local canonical deploy
        // keys continue to work without letting unowned repos accept arbitrary
        // account keys.
        let Some(owner) = owner else {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey));
        };

        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let owner_account = all_accounts
            .iter()
            .find(|acc| acc.number == owner.owner_account);
        let all_organisations =
            if owner_account.is_some_and(|acc| acc.kind == AccountKind::Organisation) {
                organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
                    checkpoint(request).is_err()
                })
                .await
                .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?
            } else {
                Vec::new()
            };
        let owner_organisation = match owner_account {
            Some(acc) => resolve_owner_organisation(acc, &all_organisations)?,
            None => None,
        };

        let mut live_account: Option<&AccountSnapshot> = None;
        let mut authorized_account_saw_revoked = false;
        for account in &all_accounts {
            let account_has_repo_relation = account.number == owner.owner_account
                || access
                    .as_ref()
                    .and_then(|acc| acc.collaborator_by_account(account.number))
                    .is_some()
                || owner_organisation
                    .is_some_and(|org| org.members.contains_key(&account.principal));
            for key in account.ssh_keys.values() {
                if key.public_key == *public_key {
                    if !key.is_active() {
                        if account_has_repo_relation {
                            authorized_account_saw_revoked = true;
                        }
                    } else if live_account.replace(account).is_some() {
                        return Err(AuthRefusal::DeployKey(DeployKeyRefusal::AmbiguousBinding {
                            matched: 2,
                        }));
                    }
                }
            }
        }
        let Some(account) = live_account else {
            return Err(AuthRefusal::DeployKey(if authorized_account_saw_revoked {
                DeployKeyRefusal::Revoked
            } else {
                DeployKeyRefusal::NoBindingForKey
            }));
        };

        let requirement = match service {
            SshGitService::UploadPack => AccessRequirement::Read,
            SshGitService::ReceivePack => AccessRequirement::Write,
        };
        let requested_scope = match service {
            SshGitService::UploadPack => DeployKeyScope::Read,
            SshGitService::ReceivePack => DeployKeyScope::Write,
        };
        // Evaluate private-repository access BEFORE account, principal, and
        // owner lifecycle checks so unauthorized callers (including deleted or
        // deprovisioned outsiders) never get a private-repository existence
        // oracle over SSH (`NoBindingForKey` matching an absent repository
        // instead of `Revoked` or `ScopeNotGranted`).
        let decision = evaluate_repository_access(
            Some(&owner),
            access.as_ref(),
            Some(account.principal),
            requirement,
        );
        let org_role =
            owner_organisation.and_then(|org| org.members.get(&account.principal).copied());
        if matches!(decision, AccessDecision::DenyPrivate) && org_role.is_none() {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey));
        }
        if account.lifecycle.is_deleted() {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked));
        }
        let principal_deprovisioned = self
            .is_any_principal_deprovisioned_at_basis_in(request, &basis, &[account.principal])
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        if principal_deprovisioned {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked));
        }
        if owner_account.is_some_and(|acc| acc.lifecycle.is_deleted()) {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked));
        }
        let write_restricted = !account.lifecycle.permits_writes()
            || owner_account.is_some_and(|acc| !acc.lifecycle.permits_writes());
        let granted_scopes = resolve_ssh_account_scopes(
            decision,
            org_role,
            requirement,
            requested_scope,
            write_restricted,
        )?;

        let verifying_key = VerifyingKey::from_bytes(*public_key);
        let binding = DeployKeyBinding::register(
            presented_repository_id,
            account.principal,
            verifying_key,
            granted_scopes,
        )?;
        let principal = binding.authorize(
            &verifying_key,
            presented_repository_id,
            requested_scope,
            RevocationEvidence::Live,
        )?;
        Ok(SshCommandGrant::new(principal, None))
    }

    /// Enforces the owning account's canonical lifecycle for SSH repository
    /// deploy keys (canonical or file-based) against canonical ownership and
    /// account state on this authority node (`frankengit-epic-zy8q.40`).
    ///
    /// - Unowned standalone repositories (`read_repository_ownership_in == None`)
    ///   are permitted unchanged.
    /// - Owned repositories whose owning account is missing or `Deleted` fail
    ///   closed with `DeployKeyRefusal::Revoked` on every SSH service.
    /// - Owned repositories whose owning account is `ReadOnly` or `Closing`
    ///   (`!permits_writes()`) refuse `SshGitService::ReceivePack` with
    ///   `DeployKeyRefusal::ScopeNotGranted { requested: DeployKeyScope::Write }`
    ///   while permitting `SshGitService::UploadPack` (clone/fetch).
    pub async fn enforce_repository_owner_ssh_lifecycle_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<(), AuthRefusal> {
        let Some(owner) = self
            .read_repository_ownership_in(request, repository_id)
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?
        else {
            return Ok(());
        };
        let owner_account = self
            .read_account_in(request, owner.owner_account)
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        enforce_owner_account_ssh_lifecycle(owner_account.as_ref(), service)
    }

    /// Enforces a deploy-key principal's own canonical `AccountLifecycleState`
    /// (`frankengit-epic-zy8q.40`).
    ///
    /// - Principals without a canonical `Account` record (such as standalone
    ///   bot/CI deploy keys) are permitted unchanged.
    /// - Principals whose canonical `Account` is `Deleted` fail closed with
    ///   `DeployKeyRefusal::Revoked` on every SSH service.
    /// - Principals whose canonical `Account` is `ReadOnly` or `Closing`
    ///   refuse `SshGitService::ReceivePack` with
    ///   `DeployKeyRefusal::ScopeNotGranted { requested: DeployKeyScope::Write }`
    ///   while permitting `SshGitService::UploadPack`.
    pub(crate) async fn enforce_principal_account_ssh_lifecycle_in(
        &self,
        request: &NodeRequestContext,
        principal: PrincipalId,
        service: SshGitService,
    ) -> Result<(), AuthRefusal> {
        let Some(account) = self
            .read_account_by_principal_in(request, principal)
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?
        else {
            return Ok(());
        };
        enforce_owner_account_ssh_lifecycle(Some(&account), service)
    }

    /// Enforces the owning account's canonical SSH lifecycle against this node's
    /// configured external `IdentityAuthorityConfig` store, if any, in addition
    /// to any local ownership record (`frankengit-epic-zy8q.40`).
    pub(crate) async fn enforce_configured_identity_owner_ssh_lifecycle_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<(), AuthRefusal> {
        let Some(id_cfg) = self.service_config.identity_authority() else {
            return Ok(());
        };
        if id_cfg.tenant_id != self.tenant_id {
            return Err(AuthRefusal::AuthorizationSourceUnavailable);
        }
        let id_node_cfg = id_cfg.to_node_config();
        let id_db_path = crate::authority_database_path(&id_cfg.storage_root)
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let id_head_key = crate::head_key(id_cfg.repository_id)
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let mut id_store = FsqliteAuthorityStore::open(
            request.authority(),
            id_db_path,
            id_node_cfg.store_instance,
            id_node_cfg.authority_limits,
        )
        .await
        .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let outcome = async {
            let HeadRead::Present(receipt) =
                AsyncAuthorityStore::read_head(&id_store, request.authority(), &id_head_key)
                    .await
                    .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?
            else {
                return Err(AuthRefusal::AuthorizationSourceUnavailable);
            };
            let current = AsyncAuthorityStore::authenticate_head_receipt(
                &id_store,
                request.authority(),
                &receipt,
            )
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
            let current_body = current
                .body()
                .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
            let current_head_id = authority_head_identity(&current_body)
                .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
            let basis = PublicationBasis::new(current_head_id, current_body);
            let Some(owner) = repository_ownership::read_snapshot_at(
                &id_store,
                request.authority(),
                &basis,
                repository_id,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?
            else {
                return Ok(());
            };
            let owner_account = accounts::read_snapshot_at(
                &id_store,
                request.authority(),
                &basis,
                owner.owner_account,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
            enforce_owner_account_ssh_lifecycle(owner_account.as_ref(), service)
        }
        .await;
        let _ = id_store.close(request.authority()).await;
        outcome
    }

    /// Admit an immutable canonical repository-ownership assignment once.
    /// Any second assignment for the same `RepositoryId` is refused.
    pub async fn admit_repository_ownership_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &RepositoryOwnershipCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = repository_ownership::proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(repository_ownership::admit_repository_ownership_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Assign an immutable owner account for `repository_id`, verifying that the
    /// account exists and that the repository has not already been assigned.
    pub async fn assign_repository_owner_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        repository_id: RepositoryId,
        owner_account: AccountNumber,
        route: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, owner_account).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(owner_account));
        };
        check_account_writable_for_account_op(&account)?;
        if self
            .read_repository_ownership_in(request, repository_id)
            .await?
            .is_some()
        {
            return Err(AccountOperationRefusal::RepositoryAlreadyOwned(
                repository_id,
            ));
        }
        let command = RepositoryOwnershipCommand {
            repository_id,
            expected_version: ExpectedVersion::NewStream,
            action: RepositoryOwnershipAction::Assign {
                owner_account,
                owner_principal: account.principal,
                route,
            },
        };
        Ok(self
            .admit_repository_ownership_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Read canonical ownership of one repository at the current head.
    pub async fn read_repository_ownership_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
    ) -> Result<Option<RepositoryOwnershipSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read all canonical repository ownership records at the current head.
    pub async fn read_all_repository_ownerships_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<RepositoryOwnershipSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        repository_ownership::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// List all repositories owned by `account` directly from canonical state
    /// (sorted deterministically by `RepositoryId`).
    pub async fn list_account_repositories_in(
        &self,
        request: &NodeRequestContext,
        account: AccountNumber,
    ) -> Result<Vec<RepositoryOwnershipSnapshot>, AccountOperationRefusal> {
        if self.read_account_in(request, account).await?.is_none() {
            return Err(AccountOperationRefusal::UnknownAccount(account));
        }
        let all = self.read_all_repository_ownerships_in(request).await?;
        Ok(all
            .into_iter()
            .filter(|snap| snap.owner_account == account)
            .collect())
    }

    /// Admit one canonical repository visibility or collaborator access command
    /// through conditional replacement of `RepositoryAuthorityHead`.
    pub async fn admit_repository_access_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &RepositoryAccessCommand,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
        let authenticated = session
            .authenticated_session()
            .ok_or(NodeReceiveTransportRefusal::Unauthenticated)?;
        let context = AdmissionContext {
            head_key: self.head_key.clone(),
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            principal_id: authenticated.principal_id(),
            idempotency_key: authenticated.client_idempotency_key().clone(),
            object_format: self.object_format,
        };
        let (_, attempt) = repository_access::proposal(&context, command)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let tx = attempt
            .derive()
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
            .0;
        checkpoint(request)?;
        if let OutcomeLookup::Decided(outcome) = self
            .resolve_outcome_checkpointed_in(request, tx)
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        {
            fgit_authority::seal_request_async(&self.authority, request.authority(), &attempt)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?;
            return Ok((tx, outcome));
        }
        self.receive_publication_admitted()?;
        self.push_quota.evaluate(&context.principal_id)?;
        let projection = NodeNativeMergeProjection::metadata(self, &context, authenticated)
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let terminal = Box::pin(repository_access::admit_repository_access_async(
            &self.authority,
            request.authority(),
            &context,
            command,
            limits,
            &projection,
        ))
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((tx, terminal))
    }

    /// Verify that `actor` holds canonical repository `Admin` authority
    /// (direct canonical owner OR uniquely resolved `OrganisationRole::Owner`
    /// of the owning `AccountKind::Organisation`) AND that both the owning
    /// account and `actor`'s own account (if any) currently permit writes.
    async fn ensure_repository_admin_writable_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
        actor: PrincipalId,
    ) -> Result<
        (
            RepositoryOwnershipSnapshot,
            Option<RepositoryAccessSnapshot>,
        ),
        RepositoryAccessRefusal,
    > {
        let ctx = self
            .read_repository_access_org_context_in(request, repository_id)
            .await?;
        let Some(ownership) = ctx.ownership else {
            return Err(RepositoryAccessRefusal::RepositoryNotOwned(repository_id));
        };
        if !evaluate_repository_access_with_org(
            Some(&ownership),
            ctx.access.as_ref(),
            ctx.owner_organisation.as_ref(),
            Some(actor),
            AccessRequirement::Admin,
        )
        .is_allowed()
        {
            return Err(RepositoryAccessRefusal::NotRepositoryOwner {
                repository_id,
                principal: actor,
            });
        }
        if let Some(ref owner_account) = ctx.owner_account {
            check_account_writable_for_repo_access(owner_account)?;
        }
        if ctx.deleted_principals.contains(&actor) || ctx.write_blocked_principals.contains(&actor)
        {
            if let Some(caller_account) = self.read_account_by_principal_in(request, actor).await? {
                check_account_writable_for_repo_access(&caller_account)?;
            } else {
                return Err(RepositoryAccessRefusal::NotRepositoryOwner {
                    repository_id,
                    principal: actor,
                });
            }
        }
        Ok((ownership, ctx.access))
    }

    /// Set a repository's canonical visibility (`private` or `public`).
    /// Strictly owner-only (or active `OrganisationRole::Owner` of the owning
    /// organisation); checked both here and inside canonical admission.
    pub async fn set_repository_visibility_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        repository_id: RepositoryId,
        visibility: RepositoryVisibility,
        expected_version: Option<AggregateVersion>,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), RepositoryAccessRefusal> {
        let authenticated =
            session
                .authenticated_session()
                .ok_or(RepositoryAccessRefusal::Transport(Box::new(
                    NodeReceiveTransportRefusal::Unauthenticated,
                )))?;
        let (_ownership, current) = self
            .ensure_repository_admin_writable_in(
                request,
                repository_id,
                authenticated.principal_id(),
            )
            .await?;
        let expected = resolve_expected_access_version(
            repository_id,
            current.as_ref().map(|snap| snap.version),
            expected_version,
        )?;
        let command = RepositoryAccessCommand {
            repository_id,
            expected_version: expected,
            action: RepositoryAccessAction::SetVisibility { visibility },
        };
        Ok(self
            .admit_repository_access_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Grant or update a named collaborator account's canonical access on a
    /// repository. Strictly owner-only (or active `OrganisationRole::Owner` of
    /// the owning organisation).
    pub async fn grant_repository_collaborator_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        repository_id: RepositoryId,
        collaborator_account: AccountNumber,
        permission: CollaboratorPermission,
        expected_version: Option<AggregateVersion>,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), RepositoryAccessRefusal> {
        let authenticated =
            session
                .authenticated_session()
                .ok_or(RepositoryAccessRefusal::Transport(Box::new(
                    NodeReceiveTransportRefusal::Unauthenticated,
                )))?;
        let (ownership, current) = self
            .ensure_repository_admin_writable_in(
                request,
                repository_id,
                authenticated.principal_id(),
            )
            .await?;
        if collaborator_account == ownership.owner_account {
            return Err(RepositoryAccessRefusal::CannotGrantOwnerAsCollaborator {
                repository_id,
                account: collaborator_account,
            });
        }
        let Some(account) = self.read_account_in(request, collaborator_account).await? else {
            return Err(RepositoryAccessRefusal::UnknownAccount(
                collaborator_account,
            ));
        };
        let expected = resolve_expected_access_version(
            repository_id,
            current.as_ref().map(|snap| snap.version),
            expected_version,
        )?;
        let command = RepositoryAccessCommand {
            repository_id,
            expected_version: expected,
            action: RepositoryAccessAction::GrantCollaborator {
                account: collaborator_account,
                principal: account.principal,
                permission,
            },
        };
        Ok(self
            .admit_repository_access_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Revoke an active collaborator account's canonical access on a repository.
    /// Strictly owner-only (or active `OrganisationRole::Owner` of the owning
    /// organisation); takes effect on the very next request across every
    /// surface (Git HTTP/SSH, UI, search, native APIs, events, and sponsored
    /// agent credentials).
    pub async fn revoke_repository_collaborator_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        repository_id: RepositoryId,
        collaborator_account: AccountNumber,
        expected_version: Option<AggregateVersion>,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), RepositoryAccessRefusal> {
        let authenticated =
            session
                .authenticated_session()
                .ok_or(RepositoryAccessRefusal::Transport(Box::new(
                    NodeReceiveTransportRefusal::Unauthenticated,
                )))?;
        let (_ownership, current) = self
            .ensure_repository_admin_writable_in(
                request,
                repository_id,
                authenticated.principal_id(),
            )
            .await?;
        let Some(current) = current else {
            return Err(RepositoryAccessRefusal::CollaboratorNotFound {
                repository_id,
                account: collaborator_account,
            });
        };
        if current
            .collaborator_by_account(collaborator_account)
            .is_none()
        {
            return Err(RepositoryAccessRefusal::CollaboratorNotFound {
                repository_id,
                account: collaborator_account,
            });
        }
        let expected = resolve_expected_access_version(
            repository_id,
            Some(current.version),
            expected_version,
        )?;
        let command = RepositoryAccessCommand {
            repository_id,
            expected_version: expected,
            action: RepositoryAccessAction::RevokeCollaborator {
                account: collaborator_account,
            },
        };
        Ok(self
            .admit_repository_access_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Read canonical visibility and collaborator grants for one repository at
    /// the current authenticated `RepositoryAuthorityHead`.
    pub async fn read_repository_access_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
    ) -> Result<Option<RepositoryAccessSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read all canonical repository access records at the current head.
    pub async fn read_all_repository_access_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<RepositoryAccessSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        repository_access::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read canonical ownership AND access snapshots for `repository_id` at the
    /// exact same authenticated `PublicationBasis`.
    pub async fn read_repository_access_context_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
    ) -> Result<
        (
            Option<RepositoryOwnershipSnapshot>,
            Option<RepositoryAccessSnapshot>,
        ),
        NodeReceiveTransportRefusal,
    > {
        let basis = self.select_head_basis_in(request, None).await?;
        let ownership = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        Ok((ownership, access))
    }

    /// Read canonical ownership, repository access, AND the owning account's
    /// lifecycle snapshot at ONE authenticated `PublicationBasis`.
    pub async fn read_repository_access_and_owner_context_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
    ) -> Result<
        (
            Option<RepositoryOwnershipSnapshot>,
            Option<RepositoryAccessSnapshot>,
            Option<AccountSnapshot>,
        ),
        NodeReceiveTransportRefusal,
    > {
        let basis = self.select_head_basis_in(request, None).await?;
        let ownership = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let owner_account = if let Some(ref own) = ownership {
            accounts::read_snapshot_at(
                &self.authority,
                request.authority(),
                &basis,
                own.owner_account,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
        } else {
            None
        };
        Ok((ownership, access, owner_account))
    }

    /// Read canonical repository ownership, access, owning account, owning
    /// organisation (when `owner_account.kind == AccountKind::Organisation`),
    /// and caller lifecycle sets (`Deleted`, `!permits_writes()`) at ONE
    /// authenticated `PublicationBasis`.
    pub(crate) async fn read_repository_access_org_context_in(
        &self,
        request: &NodeRequestContext,
        repository_id: RepositoryId,
    ) -> Result<RepositoryAccessOrgContext, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        let ownership = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            repository_id,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let mut deleted_principals = BTreeSet::new();
        let mut write_blocked_principals = BTreeSet::new();
        for acc in &all_accounts {
            if acc.lifecycle.is_deleted() {
                deleted_principals.insert(acc.principal);
            }
            if !acc.lifecycle.permits_writes() {
                write_blocked_principals.insert(acc.principal);
            }
        }
        let owner_account = ownership.as_ref().and_then(|own| {
            all_accounts
                .iter()
                .find(|acc| acc.number == own.owner_account)
                .cloned()
        });
        let owner_organisation = if let Some(ref owner_acc) = owner_account
            && owner_acc.kind == AccountKind::Organisation
        {
            let all_organisations =
                organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
                    checkpoint(request).is_err()
                })
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
            resolve_owner_organisation(owner_acc, &all_organisations)
                .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?
                .cloned()
        } else {
            None
        };
        Ok(RepositoryAccessOrgContext {
            ownership,
            access,
            owner_account,
            owner_organisation,
            deleted_principals,
            write_blocked_principals,
        })
    }

    /// Transition an active account into persistent read-only mode
    /// (`frankengit-epic-zy8q.40`).
    pub async fn set_account_read_only_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        changed_at: u64,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        if !account.lifecycle.is_active() {
            return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                account: account_number,
                state: account.lifecycle.as_str().to_owned(),
                detail: "only an active account can be placed in read-only mode".to_owned(),
            });
        }
        let command = AccountCommand {
            number: account_number,
            expected_version: ExpectedVersion::Exactly(account.version),
            action: AccountAction::SetReadOnly { changed_at, reason },
        };
        Ok(self
            .admit_account_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Restore a read-only account back to active (`frankengit-epic-zy8q.40`).
    pub async fn restore_account_active_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        changed_at: u64,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        if !account.lifecycle.is_read_only() {
            return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                account: account_number,
                state: account.lifecycle.as_str().to_owned(),
                detail: "only a read-only account can be restored directly to active".to_owned(),
            });
        }
        let command = AccountCommand {
            number: account_number,
            expected_version: ExpectedVersion::Exactly(account.version),
            action: AccountAction::RestoreActive { changed_at, reason },
        };
        Ok(self
            .admit_account_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Record a canonical account close request and notice (`Active | ReadOnly -> Closing`).
    /// Opens no outbound connection and sends no email (`frankengit-epic-zy8q.40`).
    pub async fn request_account_close_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        requested_at: u64,
        deletion_date: u64,
        notice_period_secs: u64,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        match account.lifecycle {
            AccountLifecycleState::Active | AccountLifecycleState::ReadOnly { .. } => {}
            AccountLifecycleState::Closing { .. } | AccountLifecycleState::Deleted { .. } => {
                return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                    account: account_number,
                    state: account.lifecycle.as_str().to_owned(),
                    detail: "account is already closing or deleted".to_owned(),
                });
            }
        }
        if notice_period_secs == 0 || notice_period_secs > MAX_ACCOUNT_CLOSE_NOTICE_SECS {
            return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                account: account_number,
                state: account.lifecycle.as_str().to_owned(),
                detail: format!(
                    "notice_period_secs must be within 1..={MAX_ACCOUNT_CLOSE_NOTICE_SECS}"
                ),
            });
        }
        let earliest = requested_at.saturating_add(notice_period_secs);
        if deletion_date < earliest {
            return Err(AccountOperationRefusal::NoticePeriodTooShort {
                deletion_date,
                earliest_deletion_date: earliest,
            });
        }
        let command = AccountCommand {
            number: account_number,
            expected_version: ExpectedVersion::Exactly(account.version),
            action: AccountAction::RequestClose {
                requested_at,
                deletion_date,
                notice_period_secs,
                reason,
            },
        };
        Ok(self
            .admit_account_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Cancel a pending account close strictly before `deletion_date`.
    pub async fn cancel_account_close_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        cancelled_at: u64,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        let AccountLifecycleState::Closing { deletion_date, .. } = account.lifecycle else {
            return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                account: account_number,
                state: account.lifecycle.as_str().to_owned(),
                detail: "only a closing account can cancel close".to_owned(),
            });
        };
        if cancelled_at >= deletion_date {
            return Err(AccountOperationRefusal::CloseCancelWindowExpired {
                deletion_date,
                now_secs: cancelled_at,
            });
        }
        let command = AccountCommand {
            number: account_number,
            expected_version: ExpectedVersion::Exactly(account.version),
            action: AccountAction::CancelClose {
                cancelled_at,
                reason,
            },
        };
        Ok(self
            .admit_account_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Commit the separate authenticated retention deletion decision (`Closing -> Deleted`)
    /// strictly at or after `deletion_date` (`frankengit-epic-zy8q.40`).
    pub async fn commit_account_deletion_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        decided_at: u64,
        retention_root_sha256: [u8; 32],
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        let AccountLifecycleState::Closing { deletion_date, .. } = account.lifecycle else {
            return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                account: account_number,
                state: account.lifecycle.as_str().to_owned(),
                detail: "account must be in closing state before authenticated deletion".to_owned(),
            });
        };
        if decided_at < deletion_date {
            return Err(AccountOperationRefusal::DeletionDateNotReached {
                deletion_date,
                now_secs: decided_at,
            });
        }
        let command = AccountCommand {
            number: account_number,
            expected_version: ExpectedVersion::Exactly(account.version),
            action: AccountAction::CommitDeletion {
                decided_at,
                retention_root_sha256,
                reason,
            },
        };
        Ok(self
            .admit_account_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Create a canonical personal access token bound to `account`'s principal.
    pub async fn create_account_token_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        params: CreateAccountTokenRequest,
        limits: AdmissionLimits,
    ) -> Result<IssuedAccountToken, AccountOperationRefusal> {
        let CreateAccountTokenRequest {
            account_number,
            explicit_number,
            mut scopes,
            ref_scope_spec,
            expires_at,
            label,
        } = params;
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        check_account_writable_for_account_op(&account)?;
        self.ensure_principal_not_deprovisioned_for_account_op_in(
            request,
            account.number,
            account.principal,
        )
        .await?;
        let existing = self.read_principal_tokens_in(request).await?;
        let number = match explicit_number {
            Some(n) => n,
            None => existing
                .iter()
                .map(|snap| snap.number.get())
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .and_then(PrincipalTokenNumber::try_new)
                .ok_or_else(|| refused(RefusalCode::ResourceBudgetExceeded))?,
        };
        scopes.sort();
        scopes.dedup();
        let raw_token = generate_principal_token();
        let token_sha256 = sha256_digest(raw_token.as_bytes());
        let command = PrincipalTokenCommand {
            number,
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                principal: account.principal,
                token_sha256,
                scopes,
                ref_scope_spec,
                expires_at,
                label,
            },
        };
        let (tx_id, outcome) = self
            .admit_principal_token_durable_in(request, session, &command, limits)
            .await?;
        Ok(IssuedAccountToken {
            number,
            raw_token,
            token_sha256,
            tx_id,
            outcome,
        })
    }

    /// List all personal access tokens belonging to `account_number`.
    pub async fn list_account_tokens_in(
        &self,
        request: &NodeRequestContext,
        account_number: AccountNumber,
    ) -> Result<Vec<PrincipalTokenSnapshot>, AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        let all = self.read_principal_tokens_in(request).await?;
        Ok(all
            .into_iter()
            .filter(|snap| snap.principal == account.principal)
            .collect())
    }

    /// Revoke one personal access token belonging to `account_number`.
    pub async fn revoke_account_token_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        token_number: PrincipalTokenNumber,
        expected_version: Option<AggregateVersion>,
        reason: String,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        let all = self.read_principal_tokens_in(request).await?;
        let Some(snap) = all.into_iter().find(|t| t.number == token_number) else {
            return Err(AccountOperationRefusal::TokenNotOwnedByAccount {
                token: token_number,
                account: account_number,
            });
        };
        if snap.principal != account.principal {
            return Err(AccountOperationRefusal::TokenNotOwnedByAccount {
                token: token_number,
                account: account_number,
            });
        }
        let version = expected_version.unwrap_or(snap.version);
        let command = PrincipalTokenCommand {
            number: token_number,
            expected_version: ExpectedVersion::Exactly(version),
            action: PrincipalTokenAction::Revoke { reason },
        };
        Ok(self
            .admit_principal_token_durable_in(request, session, &command, limits)
            .await?)
    }

    /// Create a canonical sponsored agent credential bound to `account_number`
    /// as sponsor, enforcing the 30-day maximum lifetime before admission.
    pub async fn create_account_agent_credential_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        params: CreateAccountAgentCredentialRequest,
        limits: AdmissionLimits,
    ) -> Result<IssuedAccountAgentCredential, AccountOperationRefusal> {
        let CreateAccountAgentCredentialRequest {
            account_number,
            agent_principal,
            issued_at,
            expires_at,
            operations,
            source_scope,
        } = params;
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        check_account_writable_for_account_op(&account)?;
        self.ensure_principal_not_deprovisioned_for_account_op_in(
            request,
            account.number,
            account.principal,
        )
        .await?;
        if agent_principal != account.principal {
            self.ensure_principal_not_deprovisioned_for_account_op_in(
                request,
                account.number,
                agent_principal,
            )
            .await?;
        }
        let authenticated = session
            .authenticated_session()
            .ok_or(AccountOperationRefusal::SessionUnauthenticated)?;
        if authenticated.principal_id() != account.principal {
            return Err(AccountOperationRefusal::CredentialNotOwnedByAccount {
                account: account_number,
            });
        }
        validate_agent_credential_lifetime(issued_at, expires_at)?;
        // Enforce active sponsored agent credential cap BEFORE admission
        // (`frankengit-epic-zy8q.38`).
        let capacity_store = self
            .open_capacity_quota_store()
            .map_err(|e| AccountOperationRefusal::Transport(Box::new(e)))?;
        let agent_cred_reservation = if let Some(ref store) = capacity_store {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(issued_at, |d| d.as_secs())
                .max(issued_at);
            let all = self.read_agent_credentials_in(request).await?;
            let active = all
                .iter()
                .filter(|c| {
                    c.grant.sponsor == account.principal
                        && !c.revoked
                        && c.grant.expires_at > now_secs
                })
                .count();
            let active_u64 = u64::try_from(active).unwrap_or(u64::MAX);
            let guard = store
                .reserve_agent_credential_slot(account.principal, active_u64)
                .map_err(|err| match err {
                    crate::capacity_quota::CapacityQuotaError::Refused(r) => {
                        AccountOperationRefusal::CapacityCapExceeded(r)
                    }
                    crate::capacity_quota::CapacityQuotaError::Io(_) => {
                        AccountOperationRefusal::Transport(Box::new(refused(
                            RefusalCode::DurabilityProfileUnavailable,
                        )))
                    }
                })?;
            Some((guard, active_u64, now_secs))
        } else {
            None
        };
        let sponsor_kind = match account.kind {
            fgit_forge::event::account::AccountKind::Human => SponsorKind::Human,
            fgit_forge::event::account::AccountKind::Organisation => SponsorKind::Service,
        };
        let raw_token = generate_agent_credential_token();
        let credential_id = agent_credential_id(raw_token.as_bytes())
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        let grant = AgentCredentialGrant {
            agent: agent_principal,
            sponsor: account.principal,
            sponsor_kind,
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            issued_at,
            expires_at,
            operations,
        };
        let command = AgentCredentialCommand {
            id: credential_id,
            expected_version: ExpectedVersion::NewStream,
            action: AgentCredentialAction::issuance(grant, source_scope),
        };
        let (tx_id, outcome) = self
            .admit_agent_credential_durable_with_reservation_in(
                request,
                session,
                &command,
                limits,
                agent_cred_reservation
                    .as_ref()
                    .map(|(guard, _, _)| guard.reservation_id()),
            )
            .await?;
        if matches!(
            outcome.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        ) && let Some((guard, before, now_secs)) = agent_cred_reservation
        {
            let live_active = match self.read_agent_credentials_in(request).await {
                Ok(all) => {
                    let active = all
                        .iter()
                        .filter(|c| {
                            c.grant.sponsor == account.principal
                                && !c.revoked
                                && c.grant.expires_at > now_secs
                        })
                        .count();
                    u64::try_from(active).unwrap_or(u64::MAX)
                }
                Err(_) => before.saturating_add(1),
            };
            let _ = guard.commit(live_active);
        }
        Ok(IssuedAccountAgentCredential {
            credential_id,
            raw_token,
            tx_id,
            outcome,
        })
    }

    /// List all sponsored agent credentials sponsored by `account_number`.
    pub async fn list_account_agent_credentials_in(
        &self,
        request: &NodeRequestContext,
        account_number: AccountNumber,
    ) -> Result<
        Vec<fgit_admission::merge::native::agent_credentials::AgentCredentialState>,
        AccountOperationRefusal,
    > {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        let all = self.read_agent_credentials_in(request).await?;
        Ok(all
            .into_iter()
            .filter(|state| state.grant.sponsor == account.principal)
            .collect())
    }

    /// Revoke one sponsored agent credential belonging to `account_number`.
    pub async fn revoke_account_agent_credential_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        account_number: AccountNumber,
        credential_id: AgentCredentialId,
        limits: AdmissionLimits,
    ) -> Result<(TxId, TerminalOutcome), AccountOperationRefusal> {
        let Some(account) = self.read_account_in(request, account_number).await? else {
            return Err(AccountOperationRefusal::UnknownAccount(account_number));
        };
        let Some(state) = self
            .read_agent_credential_in(request, credential_id)
            .await?
        else {
            return Err(AccountOperationRefusal::CredentialNotOwnedByAccount {
                account: account_number,
            });
        };
        if state.grant.sponsor != account.principal {
            return Err(AccountOperationRefusal::CredentialNotOwnedByAccount {
                account: account_number,
            });
        }
        let command = AgentCredentialCommand {
            id: credential_id,
            expected_version: ExpectedVersion::Exactly(state.version),
            action: AgentCredentialAction::revocation(state.grant, state.source_scope),
        };
        let (tx_id, outcome) = self
            .admit_agent_credential_durable_in(request, session, &command, limits)
            .await?;
        if matches!(
            outcome.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        ) && let Ok(Some(store)) = self.open_capacity_quota_store()
        {
            let now_secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            if let Ok(all) = self.read_agent_credentials_in(request).await {
                let active = all
                    .iter()
                    .filter(|c| {
                        c.grant.sponsor == account.principal
                            && !c.revoked
                            && c.grant.expires_at > now_secs
                    })
                    .count();
                let _ = store.record_active_agent_credentials(
                    account.principal,
                    u64::try_from(active).unwrap_or(u64::MAX),
                );
            }
        }
        Ok((tx_id, outcome))
    }

    /// Deterministically render a `frankengit-http-credentials-v4` file from
    /// canonical principal token state for `(target_tenant, target_repository,
    /// target_incarnation)` at `now_secs`.
    ///
    /// Preserves all canonical token scopes (including `source-*` and
    /// `milestones-*`) and exact per-token `expires_at` (`never` or
    /// `expires:<unix_secs>`), enforcing the exact same ownership,
    /// organisation-membership, collaborator, account-lifecycle, and
    /// administrator authorization rules as live canonical authentication.
    /// Regenerating from the same canonical head produces byte-identical grants.
    pub async fn render_http_credentials_v4_in(
        &self,
        request: &NodeRequestContext,
        target_tenant: TenantId,
        target_repository: RepositoryId,
        target_incarnation: RepositoryIncarnationId,
        now_secs: u64,
    ) -> Result<String, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        let tokens = fgit_admission::merge::native::principal_tokens::read_all_at(
            &self.authority,
            request.authority(),
            &basis,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;

        let ownership = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            target_repository,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            target_repository,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let admins: BTreeSet<PrincipalId> = if target_repository == self.repository_id {
            fgit_admission::merge::native::protection::read_at(
                &self.authority,
                request.authority(),
                &basis,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
            .protection()
            .map(|policy| policy.administrators.iter().copied().collect())
            .unwrap_or_default()
        } else {
            BTreeSet::new()
        };
        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let deleted_principals: BTreeSet<PrincipalId> = all_accounts
            .iter()
            .filter(|acc| acc.lifecycle.is_deleted())
            .map(|acc| acc.principal)
            .collect();
        let write_blocked_principals: BTreeSet<PrincipalId> = all_accounts
            .iter()
            .filter(|acc| !acc.lifecycle.permits_writes())
            .map(|acc| acc.principal)
            .collect();
        let owner_account = ownership.as_ref().and_then(|own| {
            all_accounts
                .iter()
                .find(|acc| acc.number == own.owner_account)
        });
        let all_organisations =
            if owner_account.is_some_and(|acc| acc.kind == AccountKind::Organisation) {
                organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
                    checkpoint(request).is_err()
                })
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
            } else {
                Vec::new()
            };
        let owner_organisation = match owner_account {
            Some(acc) => resolve_owner_organisation(acc, &all_organisations)
                .map_err(|_| NodeReceiveTransportRefusal::Unauthenticated)?,
            None => None,
        };
        let owner_is_deleted = owner_account.is_some_and(|acc| acc.lifecycle.is_deleted());
        let owner_read_only = owner_account.is_some_and(|acc| !acc.lifecycle.permits_writes());
        let account_principals: BTreeSet<PrincipalId> =
            if target_repository == self.repository_id && ownership.is_none() {
                all_accounts.iter().map(|acc| acc.principal).collect()
            } else {
                BTreeSet::new()
            };

        let mut rows = BTreeMap::<[u8; 32], String>::new();
        for token in tokens {
            if !token.is_active() || token.expires_at.is_some_and(|exp| now_secs >= exp) {
                continue;
            }
            if deleted_principals.contains(&token.principal) || owner_is_deleted {
                continue;
            }
            if self
                .is_any_principal_deprovisioned_at_basis_in(request, &basis, &[token.principal])
                .await?
            {
                continue;
            }
            let grant_read_only = match evaluate_repository_access_with_org(
                ownership.as_ref(),
                access.as_ref(),
                owner_organisation,
                Some(token.principal),
                AccessRequirement::Read,
            ) {
                AccessDecision::AllowOwner
                | AccessDecision::AllowCollaborator(CollaboratorPermission::Write) => false,
                AccessDecision::AllowCollaborator(CollaboratorPermission::Read) => true,
                AccessDecision::AllowPublicRead
                | AccessDecision::DenyPrivate
                | AccessDecision::DenyUnauthenticated
                | AccessDecision::DenyInsufficientPermission => {
                    if target_repository == self.repository_id && admins.contains(&token.principal)
                    {
                        false
                    } else {
                        continue;
                    }
                }
                AccessDecision::Uncontrolled => {
                    if target_repository != self.repository_id {
                        continue;
                    }
                    if account_principals.contains(&token.principal)
                        && !admins.contains(&token.principal)
                    {
                        continue;
                    }
                    false
                }
            };
            let effective_read_only = grant_read_only
                || owner_read_only
                || write_blocked_principals.contains(&token.principal);
            let effective_token_scopes = if effective_read_only {
                attenuate_scopes_to_read_only(&token.scopes)
            } else {
                token.scopes.clone()
            };
            let scope_set: BTreeSet<&str> =
                effective_token_scopes.iter().map(String::as_str).collect();
            let ordered_scopes: Vec<&str> = CREDENTIAL_FILE_V4_SCOPE_ORDER
                .iter()
                .copied()
                .filter(|scope| scope_set.contains(*scope))
                .collect();
            if ordered_scopes.is_empty() {
                continue;
            }
            let ref_scope = if effective_read_only {
                "none"
            } else if token.ref_scope_spec.is_empty() {
                "all"
            } else {
                token.ref_scope_spec.as_str()
            };
            let expiry_col = match token.expires_at {
                Some(ts) => format!("expires:{ts}"),
                None => "never".to_owned(),
            };
            let row = format!(
                "{} {} {} {} token {}\n",
                encode_hex(&token.token_sha256),
                token.principal,
                ordered_scopes.join(","),
                ref_scope,
                expiry_col
            );
            rows.insert(token.token_sha256, row);
        }

        let mut out = format!(
            "frankengit-http-credentials-v4 {target_tenant} {target_repository} {target_incarnation}\n"
        );
        for row in rows.into_values() {
            out.push_str(&row);
        }
        Ok(out)
    }

    /// Deterministically render a `frankengit-ssh-deploy-keys-v2` file from
    /// canonical account SSH keys (for the repository's canonical owner,
    /// owning organisation members, and explicit collaborators) and canonical
    /// repository deploy keys (when `target_repository == self.repository_id`).
    ///
    /// Enforces owner and principal account lifecycle (`ReadOnly`/`Closing` ->
    /// `read`, `Deleted` -> omitted), deprovisioning, and revoked-key
    /// non-shadowing. Regenerating from the same canonical head produces
    /// byte-identical grants.
    pub async fn render_ssh_deploy_keys_v2_in(
        &self,
        request: &NodeRequestContext,
        target_repository: RepositoryId,
    ) -> Result<String, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        let all_accounts =
            accounts::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;

        let ownership = repository_ownership::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            target_repository,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let access = repository_access::read_snapshot_at(
            &self.authority,
            request.authority(),
            &basis,
            target_repository,
            &|| checkpoint(request).is_err(),
        )
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
        let deleted_principals: BTreeSet<PrincipalId> = all_accounts
            .iter()
            .filter(|acc| acc.lifecycle.is_deleted())
            .map(|acc| acc.principal)
            .collect();
        let write_blocked_principals: BTreeSet<PrincipalId> = all_accounts
            .iter()
            .filter(|acc| !acc.lifecycle.permits_writes())
            .map(|acc| acc.principal)
            .collect();
        let owner_account = ownership.as_ref().and_then(|own| {
            all_accounts
                .iter()
                .find(|acc| acc.number == own.owner_account)
        });
        let all_organisations =
            if owner_account.is_some_and(|acc| acc.kind == AccountKind::Organisation) {
                organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
                    checkpoint(request).is_err()
                })
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
            } else {
                Vec::new()
            };
        let owner_organisation = match owner_account {
            Some(acc) => resolve_owner_organisation(acc, &all_organisations)
                .map_err(|_| NodeReceiveTransportRefusal::Unauthenticated)?,
            None => None,
        };
        let owner_deleted = owner_account.is_some_and(|acc| acc.lifecycle.is_deleted());
        let owner_read_only = owner_account.is_some_and(|acc| !acc.lifecycle.permits_writes());

        let mut rows = BTreeMap::<[u8; 32], String>::new();
        let mut blocked_keys = BTreeSet::<[u8; 32]>::new();
        for account in &all_accounts {
            let grant_write = match evaluate_repository_access_with_org(
                ownership.as_ref(),
                access.as_ref(),
                owner_organisation,
                Some(account.principal),
                AccessRequirement::Read,
            ) {
                AccessDecision::AllowOwner
                | AccessDecision::AllowCollaborator(CollaboratorPermission::Write) => true,
                AccessDecision::AllowCollaborator(CollaboratorPermission::Read) => false,
                AccessDecision::AllowPublicRead
                | AccessDecision::DenyPrivate
                | AccessDecision::DenyUnauthenticated
                | AccessDecision::DenyInsufficientPermission
                | AccessDecision::Uncontrolled => continue,
            };
            if owner_deleted
                || account.lifecycle.is_deleted()
                || self
                    .is_any_principal_deprovisioned_at_basis_in(
                        request,
                        &basis,
                        &[account.principal],
                    )
                    .await?
            {
                for key in account.ssh_keys.values() {
                    blocked_keys.insert(key.public_key);
                    rows.remove(&key.public_key);
                }
                continue;
            }
            let ssh_scopes =
                if grant_write && !owner_read_only && account.lifecycle.permits_writes() {
                    "read,write"
                } else {
                    "read"
                };
            for key in account.ssh_keys.values() {
                if !key.is_active() {
                    blocked_keys.insert(key.public_key);
                    rows.remove(&key.public_key);
                    continue;
                }
                if blocked_keys.contains(&key.public_key) {
                    continue;
                }
                if rows.contains_key(&key.public_key) {
                    // Fail closed on duplicate active key across eligible accounts.
                    rows.remove(&key.public_key);
                    blocked_keys.insert(key.public_key);
                    continue;
                }
                rows.insert(
                    key.public_key,
                    format!(
                        "{} {} {ssh_scopes} all\n",
                        encode_hex(&key.public_key),
                        account.principal
                    ),
                );
            }
        }

        if target_repository == self.repository_id && !owner_deleted {
            let deploy_keys = fgit_admission::merge::native::deploy_keys::read_all_at(
                &self.authority,
                request.authority(),
                &basis,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?;
            for dk in deploy_keys {
                if !dk.is_active()
                    || rows.contains_key(&dk.public_key)
                    || blocked_keys.contains(&dk.public_key)
                    || deleted_principals.contains(&dk.principal)
                {
                    continue;
                }
                if self
                    .is_any_principal_deprovisioned_at_basis_in(request, &basis, &[dk.principal])
                    .await?
                {
                    continue;
                }
                let write_blocked =
                    owner_read_only || write_blocked_principals.contains(&dk.principal);
                let mut scopes = Vec::with_capacity(2);
                if (dk.scope_bits & DEPLOY_KEY_SCOPE_READ) != 0 {
                    scopes.push("read");
                }
                if !write_blocked && (dk.scope_bits & DEPLOY_KEY_SCOPE_WRITE) != 0 {
                    scopes.push("write");
                }
                if scopes.is_empty() {
                    continue;
                }
                let ref_scope = if dk.ref_scope_spec.is_empty() {
                    "all"
                } else {
                    dk.ref_scope_spec.as_str()
                };
                rows.insert(
                    dk.public_key,
                    format!(
                        "{} {} {} {}\n",
                        encode_hex(&dk.public_key),
                        dk.principal,
                        scopes.join(","),
                        ref_scope
                    ),
                );
            }
        }

        let mut out = String::from("frankengit-ssh-deploy-keys-v2\n");
        for row in rows.into_values() {
            out.push_str(&row);
        }
        Ok(out)
    }

    pub(crate) async fn is_any_principal_deprovisioned_at_basis_in(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        principals: &[PrincipalId],
    ) -> Result<bool, NodeReceiveTransportRefusal> {
        for &principal in principals {
            let deprovisioned = principal_lifecycle::read_snapshot_at(
                &self.authority,
                request.authority(),
                basis,
                principal,
                &|| checkpoint(request).is_err(),
            )
            .await
            .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))?
            .is_some_and(|snap| snap.status == PrincipalLifecycleStatus::Deprovisioned);
            if deprovisioned {
                return Ok(true);
            }
        }
        if self.service_config.identity_authority().is_some() {
            return Box::pin(
                self.is_any_principal_deprovisioned_in_configured_identity_in(request, principals),
            )
            .await;
        }
        Ok(false)
    }

    pub(crate) async fn is_any_principal_deprovisioned_in(
        &self,
        request: &NodeRequestContext,
        principals: &[PrincipalId],
    ) -> Result<bool, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, None).await?;
        self.is_any_principal_deprovisioned_at_basis_in(request, &basis, principals)
            .await
    }

    pub(crate) async fn is_any_principal_deprovisioned_in_configured_identity_in(
        &self,
        request: &NodeRequestContext,
        principals: &[PrincipalId],
    ) -> Result<bool, NodeReceiveTransportRefusal> {
        let Some(id_cfg) = self.service_config.identity_authority() else {
            return Ok(false);
        };
        if id_cfg.tenant_id != self.tenant_id {
            return Err(refused(RefusalCode::DurabilityProfileUnavailable));
        }
        let id_node_cfg = id_cfg.to_node_config();
        let id_db_path = crate::authority_database_path(&id_cfg.storage_root)
            .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?;
        let id_head_key = crate::head_key(id_cfg.repository_id)
            .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?;
        let mut id_store = FsqliteAuthorityStore::open(
            request.authority(),
            id_db_path,
            id_node_cfg.store_instance,
            id_node_cfg.authority_limits,
        )
        .await
        .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?;
        let outcome = async {
            let HeadRead::Present(receipt) =
                AsyncAuthorityStore::read_head(&id_store, request.authority(), &id_head_key)
                    .await
                    .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?
            else {
                return Err(refused(RefusalCode::DurabilityProfileUnavailable));
            };
            let current = AsyncAuthorityStore::authenticate_head_receipt(
                &id_store,
                request.authority(),
                &receipt,
            )
            .await
            .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?;
            let body = current
                .body()
                .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?;
            let head_id = authority_head_identity(&body)
                .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?;
            let basis = PublicationBasis::new(head_id, body);
            for &principal in principals {
                let deprovisioned = principal_lifecycle::read_snapshot_at(
                    &id_store,
                    request.authority(),
                    &basis,
                    principal,
                    &|| checkpoint(request).is_err(),
                )
                .await
                .map_err(|_| refused(RefusalCode::DurabilityProfileUnavailable))?
                .is_some_and(|snap| snap.status == PrincipalLifecycleStatus::Deprovisioned);
                if deprovisioned {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        .await;
        let _ = id_store.close(request.authority()).await;
        outcome
    }

    async fn ensure_principal_not_deprovisioned_for_account_op_in(
        &self,
        request: &NodeRequestContext,
        account: AccountNumber,
        principal: PrincipalId,
    ) -> Result<(), AccountOperationRefusal> {
        if self
            .is_any_principal_deprovisioned_in(request, &[principal])
            .await?
        {
            return Err(AccountOperationRefusal::InvalidLifecycleTransition {
                account,
                state: "deprovisioned".to_owned(),
                detail: "principal is deprovisioned; reactivate before issuing credentials"
                    .to_owned(),
            });
        }
        Ok(())
    }
}

const fn check_account_writable_for_account_op(
    account: &AccountSnapshot,
) -> Result<(), AccountOperationRefusal> {
    match &account.lifecycle {
        AccountLifecycleState::Active => Ok(()),
        AccountLifecycleState::ReadOnly { .. } => {
            Err(AccountOperationRefusal::AccountReadOnly(account.number))
        }
        AccountLifecycleState::Closing { deletion_date, .. } => {
            Err(AccountOperationRefusal::AccountClosing {
                account: account.number,
                deletion_date: *deletion_date,
            })
        }
        AccountLifecycleState::Deleted { .. } => {
            Err(AccountOperationRefusal::AccountDeleted(account.number))
        }
    }
}

const fn check_account_writable_for_repo_access(
    account: &AccountSnapshot,
) -> Result<(), RepositoryAccessRefusal> {
    match &account.lifecycle {
        AccountLifecycleState::Active => Ok(()),
        AccountLifecycleState::ReadOnly { .. } => {
            Err(RepositoryAccessRefusal::AccountReadOnly(account.number))
        }
        AccountLifecycleState::Closing { deletion_date, .. } => {
            Err(RepositoryAccessRefusal::AccountClosing {
                account: account.number,
                deletion_date: *deletion_date,
            })
        }
        AccountLifecycleState::Deleted { .. } => {
            Err(RepositoryAccessRefusal::AccountDeleted(account.number))
        }
    }
}

/// Consolidated repository access, owning organisation, and caller account
/// lifecycle context read at one authenticated `PublicationBasis`.
#[derive(Clone, Debug, Default)]
pub(crate) struct RepositoryAccessOrgContext {
    pub ownership: Option<RepositoryOwnershipSnapshot>,
    pub access: Option<RepositoryAccessSnapshot>,
    pub owner_account: Option<AccountSnapshot>,
    pub owner_organisation: Option<OrganisationSnapshot>,
    pub deleted_principals: BTreeSet<PrincipalId>,
    pub write_blocked_principals: BTreeSet<PrincipalId>,
}

/// Evaluate canonical repository access including live membership in an
/// owning [`AccountKind::Organisation`] (`Owner` -> `AllowOwner`,
/// `Maintainer` -> `Read`/`Write`, `Member` -> `Read`-only), while preserving
/// byte-identical `DenyPrivate` for non-members on private repositories.
///
/// Organisation roles take precedence over `AllowPublicRead` (and weaker
/// direct collaborator grants) so an org `Owner` or `Maintainer` is NEVER
/// downgraded to read-only `AllowPublicRead` on a `Public` org-owned repo.
#[must_use]
pub(crate) fn evaluate_repository_access_with_org(
    ownership: Option<&RepositoryOwnershipSnapshot>,
    access: Option<&RepositoryAccessSnapshot>,
    owner_organisation: Option<&OrganisationSnapshot>,
    actor: Option<PrincipalId>,
    requirement: AccessRequirement,
) -> AccessDecision {
    let base = evaluate_repository_access(ownership, access, actor, requirement);
    if matches!(
        base,
        AccessDecision::Uncontrolled | AccessDecision::AllowOwner
    ) {
        return base;
    }
    let Some(principal) = actor else {
        return base;
    };
    let Some(role) = owner_organisation.and_then(|org| org.members.get(&principal).copied()) else {
        return base;
    };
    match requirement {
        AccessRequirement::Read => match role {
            OrganisationRole::Owner => AccessDecision::AllowOwner,
            OrganisationRole::Maintainer => {
                AccessDecision::AllowCollaborator(CollaboratorPermission::Write)
            }
            OrganisationRole::Member => match base {
                AccessDecision::AllowCollaborator(CollaboratorPermission::Write) => base,
                _ => AccessDecision::AllowCollaborator(CollaboratorPermission::Read),
            },
        },
        AccessRequirement::Write => match role {
            OrganisationRole::Owner => AccessDecision::AllowOwner,
            OrganisationRole::Maintainer => {
                AccessDecision::AllowCollaborator(CollaboratorPermission::Write)
            }
            OrganisationRole::Member => {
                if base.is_allowed() {
                    base
                } else {
                    AccessDecision::DenyInsufficientPermission
                }
            }
        },
        AccessRequirement::Admin => match role {
            OrganisationRole::Owner => AccessDecision::AllowOwner,
            OrganisationRole::Maintainer | OrganisationRole::Member => {
                AccessDecision::DenyInsufficientPermission
            }
        },
    }
}

pub(crate) fn resolve_owner_organisation<'a>(
    owner_account: &AccountSnapshot,
    all_organisations: &'a [OrganisationSnapshot],
) -> Result<Option<&'a OrganisationSnapshot>, AuthRefusal> {
    if owner_account.kind != AccountKind::Organisation {
        return Ok(None);
    }
    if let AccountIdentityKey::OperatorHandle { handle } = &owner_account.identity {
        let slug_matches: Vec<&OrganisationSnapshot> = all_organisations
            .iter()
            .filter(|org| org.slug == *handle)
            .collect();
        match slug_matches.as_slice() {
            [org] => return Ok(Some(org)),
            [] => {}
            many => {
                return Err(AuthRefusal::DeployKey(DeployKeyRefusal::AmbiguousBinding {
                    matched: many.len(),
                }));
            }
        }
    }
    let principal_matches: Vec<&OrganisationSnapshot> = all_organisations
        .iter()
        .filter(|org| org.members.get(&owner_account.principal) == Some(&OrganisationRole::Owner))
        .collect();
    match principal_matches.as_slice() {
        [org] => Ok(Some(org)),
        [] => Ok(None),
        many => Err(AuthRefusal::DeployKey(DeployKeyRefusal::AmbiguousBinding {
            matched: many.len(),
        })),
    }
}

fn resolve_ssh_account_scopes(
    decision: AccessDecision,
    org_role: Option<OrganisationRole>,
    requirement: AccessRequirement,
    requested_scope: DeployKeyScope,
    owner_read_only: bool,
) -> Result<&'static [DeployKeyScope], AuthRefusal> {
    let grants_write = matches!(
        decision,
        AccessDecision::AllowOwner
            | AccessDecision::AllowCollaborator(CollaboratorPermission::Write)
    ) || matches!(
        org_role,
        Some(OrganisationRole::Owner | OrganisationRole::Maintainer)
    );
    if grants_write {
        if owner_read_only {
            if requirement == AccessRequirement::Write {
                return Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                    requested: DeployKeyScope::Write,
                }));
            }
            return Ok(&[DeployKeyScope::Read]);
        }
        return Ok(&[DeployKeyScope::Read, DeployKeyScope::Write]);
    }
    let grants_read = matches!(
        decision,
        AccessDecision::AllowCollaborator(CollaboratorPermission::Read)
            | AccessDecision::AllowPublicRead
    ) || matches!(org_role, Some(OrganisationRole::Member));
    if grants_read {
        if requirement == AccessRequirement::Write {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                requested: requested_scope,
            }));
        }
        return Ok(&[DeployKeyScope::Read]);
    }
    match decision {
        AccessDecision::DenyInsufficientPermission => {
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                requested: requested_scope,
            }))
        }
        AccessDecision::DenyPrivate
        | AccessDecision::DenyUnauthenticated
        | AccessDecision::Uncontrolled
        | AccessDecision::AllowOwner
        | AccessDecision::AllowCollaborator(_)
        | AccessDecision::AllowPublicRead => {
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
        }
    }
}

fn enforce_owner_account_ssh_lifecycle(
    owner_account: Option<&AccountSnapshot>,
    service: SshGitService,
) -> Result<(), AuthRefusal> {
    let Some(account) = owner_account else {
        return Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked));
    };
    if account.lifecycle.is_deleted() {
        return Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked));
    }
    if service == SshGitService::ReceivePack && !account.lifecycle.permits_writes() {
        return Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }));
    }
    Ok(())
}

fn resolve_expected_access_version(
    repository_id: RepositoryId,
    current: Option<AggregateVersion>,
    explicit: Option<AggregateVersion>,
) -> Result<ExpectedVersion, RepositoryAccessRefusal> {
    match (current, explicit) {
        (None, None) => Ok(ExpectedVersion::NewStream),
        (None, Some(_)) => Err(RepositoryAccessRefusal::VersionConflict { repository_id }),
        (Some(cur), None) => Ok(ExpectedVersion::Exactly(cur)),
        (Some(cur), Some(req)) if cur == req => Ok(ExpectedVersion::Exactly(cur)),
        (Some(_), Some(_)) => Err(RepositoryAccessRefusal::VersionConflict { repository_id }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_credential_lifetime_bound_refuses_over_30_days_and_accepts_30_days() {
        let issued = 1_700_000_000_u64;
        // Exactly 30 days (2,592,000s) is accepted.
        assert!(validate_agent_credential_lifetime(issued, issued + MAX_LIFETIME_SECONDS).is_ok());
        // 30 days + 1 second is refused with typed cause.
        let refused = validate_agent_credential_lifetime(issued, issued + MAX_LIFETIME_SECONDS + 1);
        assert!(matches!(
            refused,
            Err(AccountOperationRefusal::AgentCredentialLifetimeExceeded {
                requested_secs,
                max_secs: MAX_LIFETIME_SECONDS,
            }) if requested_secs == MAX_LIFETIME_SECONDS + 1
        ));
        assert_eq!(
            refused.unwrap_err().refusal_cause(),
            "agent_credential_lifetime_exceeded"
        );
    }

    #[test]
    fn generated_session_token_matches_strict_grammar() {
        let token = generate_account_session_token();
        assert!(valid_account_session_token(token.as_bytes()));
        assert!(!valid_account_session_token(b"fg_pat_0123"));
        assert!(!valid_account_session_token(b"fg_ses_short"));
        assert!(!valid_account_session_token(
            format!("{ACCOUNT_SESSION_TOKEN_PREFIX}{}", "A".repeat(64)).as_bytes()
        ));
    }

    #[test]
    fn v4_scope_order_covers_every_known_canonical_token_scope() {
        for &scope in fgit_forge::event::principal_token::KNOWN_TOKEN_SCOPES {
            assert!(
                CREDENTIAL_FILE_V4_SCOPE_ORDER.contains(&scope),
                "CREDENTIAL_FILE_V4_SCOPE_ORDER must include {scope:?}"
            );
        }
    }

    #[test]
    fn evaluate_repository_access_with_org_never_downgrades_org_roles_on_public_repos() {
        let org_p = PrincipalId::from_bytes([0x10; 16]);
        let owner_p = PrincipalId::from_bytes([0x11; 16]);
        let maint_p = PrincipalId::from_bytes([0x12; 16]);
        let member_p = PrincipalId::from_bytes([0x13; 16]);
        let outsider_p = PrincipalId::from_bytes([0x14; 16]);
        let repo_id = RepositoryId::from_bytes([0x20; 16]);
        let ownership = RepositoryOwnershipSnapshot {
            repository_id: repo_id,
            version: AggregateVersion::FIRST,
            owner_account: AccountNumber::FIRST,
            owner_principal: org_p,
            route: "/acme/public".into(),
            assigned_by: org_p,
        };
        let public_access = RepositoryAccessSnapshot {
            repository_id: repo_id,
            version: AggregateVersion::FIRST,
            visibility: RepositoryVisibility::Public,
            collaborators: BTreeMap::new(),
            last_updated_by: owner_p,
        };
        let mut members = BTreeMap::new();
        members.insert(owner_p, OrganisationRole::Owner);
        members.insert(maint_p, OrganisationRole::Maintainer);
        members.insert(member_p, OrganisationRole::Member);
        let org = OrganisationSnapshot {
            number: fgit_forge::OrganisationNumber::FIRST,
            version: AggregateVersion::FIRST,
            slug: "acme".into(),
            display_name: "Acme".into(),
            members,
            created_by: owner_p,
            last_actor: owner_p,
        };

        assert_eq!(
            evaluate_repository_access_with_org(
                Some(&ownership),
                Some(&public_access),
                Some(&org),
                Some(owner_p),
                AccessRequirement::Read,
            ),
            AccessDecision::AllowOwner
        );
        assert_eq!(
            evaluate_repository_access_with_org(
                Some(&ownership),
                Some(&public_access),
                Some(&org),
                Some(maint_p),
                AccessRequirement::Read,
            ),
            AccessDecision::AllowCollaborator(CollaboratorPermission::Write)
        );
        assert_eq!(
            evaluate_repository_access_with_org(
                Some(&ownership),
                Some(&public_access),
                Some(&org),
                Some(member_p),
                AccessRequirement::Read,
            ),
            AccessDecision::AllowCollaborator(CollaboratorPermission::Read)
        );
        assert_eq!(
            evaluate_repository_access_with_org(
                Some(&ownership),
                Some(&public_access),
                Some(&org),
                Some(outsider_p),
                AccessRequirement::Read,
            ),
            AccessDecision::AllowPublicRead
        );
    }
}
