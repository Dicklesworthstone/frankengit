//! Canonical principal identity records on `OneNode`: personal access tokens,
//! SSH deploy keys, organisations, teams, and per-head RCR principal/auth
//! evidence inspection.
//!
//! Every mutation commits through the single canonical `RepositoryAuthorityHead`
//! CAS loop via `fgit_admission::merge::native::{principal_tokens, deploy_keys,
//! organisations, teams}` and records explicit `AdmissionAuthentication` in the
//! resulting RCR. Live HTTP and SSH authentication reads directly from the
//! current authenticated authority head with no cache, so revocation takes
//! effect on the very next request.

use asupersync::util::{EntropySource, OsEntropy};
use fgit_admission::evidence::{
    AdmissionAuthentication, PolicyDecisionRecord, PrincipalSnapshotRecord, RefusalEvidence,
};
use fgit_admission::merge::native::{
    deploy_keys, organisations, principal_lifecycle, principal_tokens, teams,
};
use fgit_admission::{AdmissionContext, AdmissionError, AdmissionLimits};
use fgit_authority::{
    AsyncAuthorityStore, IdempotencyKey, ImmutableRead, OutcomeLookup, TerminalOutcome,
};
use fgit_chronicle::PublicationBasis;
use fgit_codec::{
    CryptoBodyIdentity, DecodeLimits, RefusalRecordBody, RepositoryDecisionBatchBody, body_id,
    decode_body,
};
use fgit_crypto::{VerifyingKey, sha256_digest, verify_mac};
use fgit_forge::aggregate::{AggregateVersion, PrincipalTokenNumber};
use fgit_forge::event::deploy_key::{
    DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE, DeployKeyCommand, DeployKeySnapshot,
};
use fgit_forge::event::organisation::{OrganisationCommand, OrganisationSnapshot};
use fgit_forge::event::principal_lifecycle::PrincipalLifecycleStatus;
use fgit_forge::event::principal_token::{
    PRINCIPAL_TOKEN_LEN, PRINCIPAL_TOKEN_PREFIX, PrincipalTokenCommand, PrincipalTokenSnapshot,
};
use fgit_forge::event::team::{TeamCommand, TeamSnapshot};
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyRefusal, DeployKeyScope};
use fgit_identity::revocation::RevocationEvidence;
use fgit_identity::token::{TokenGrant, TokenHandle, TokenOperation};
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandGrant};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::ref_write_scope::RefWriteScope;
use fgit_types::{
    DecisionOutcome, Digest, PrincipalId, RefusalCode, RepositoryAuthorityHeadId, RepositoryId,
    TxId,
};

use crate::treefs_workspace::native_merge::NodeNativeMergeProjection;
use crate::{
    AuthenticatedReceiveSession, LoopbackReceiveSession, NodeReceiveTransportRefusal,
    NodeRequestContext, OneNode,
};

const CANONICAL_TOKEN_AUDIENCE: &[u8] = b"frankengit-http-v1";
const MAX_EVIDENCE_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Generate a cryptographically random canonical personal access token
/// (`fg_pat_<64 lowercase hex>`). The caller prints this secret once; only its
/// SHA-256 digest is ever committed to canonical repository state.
#[must_use]
pub fn generate_principal_token() -> String {
    use std::fmt::Write as _;
    let mut secret = [0_u8; 32];
    OsEntropy.fill_bytes(&mut secret);
    let mut token = String::with_capacity(PRINCIPAL_TOKEN_LEN);
    token.push_str(PRINCIPAL_TOKEN_PREFIX);
    for byte in secret {
        let _ = write!(token, "{byte:02x}");
    }
    token
}

/// Checks the exact structural grammar of a canonical personal access token.
#[must_use]
pub fn valid_principal_token(token: &[u8]) -> bool {
    token.len() == PRINCIPAL_TOKEN_LEN
        && token.starts_with(PRINCIPAL_TOKEN_PREFIX.as_bytes())
        && token[PRINCIPAL_TOKEN_PREFIX.len()..]
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
}

/// Live canonical token grant verified against the current authenticated
/// `RepositoryAuthorityHead` for one request.
#[derive(Clone, Eq, PartialEq)]
pub struct AuthenticatedCanonicalToken {
    pub number: PrincipalTokenNumber,
    pub version: AggregateVersion,
    pub principal: PrincipalId,
    pub scopes: Vec<String>,
    pub ref_write_scope: Option<String>,
    pub digest: [u8; 32],
    pub expires_at: Option<u64>,
}

impl AuthenticatedCanonicalToken {
    /// Constructs a host-verified `HttpToken` receive session bound strictly to
    /// the principal authenticated by this canonical token. Only verified
    /// canonical tokens can obtain non-operator provenance outside `fgit-node`.
    #[must_use]
    pub const fn receive_session(&self, idempotency_key: IdempotencyKey) -> LoopbackReceiveSession {
        LoopbackReceiveSession::Authenticated(
            AuthenticatedReceiveSession::new(self.principal, idempotency_key)
                .with_authentication(AdmissionAuthentication::HttpToken),
        )
    }
}

/// Authenticated principal and policy provenance observed for one decision in a
/// canonical `RepositoryDecisionBatchBody` at a specific head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeadDecisionEvidenceEntry {
    pub tx_id: TxId,
    pub decision_sequence: u64,
    pub outcome: &'static str,
    pub refusal_code: Option<RefusalCode>,
    pub principal_id: PrincipalId,
    pub authentication: Option<AdmissionAuthentication>,
    pub policy_profile: Option<&'static str>,
    pub actor_teams: Option<Vec<String>>,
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

pub fn token_operations_for_scopes(scopes: &[String]) -> Vec<TokenOperation> {
    let mut ops = Vec::with_capacity(3);
    for scope in scopes {
        let op = match scope.as_str() {
            "protection-write" | "default-branch-write" => TokenOperation::Administer,
            "receive"
            | "issues-write"
            | "pulls-write"
            | "reviews-write"
            | "merges-write"
            | "lfs-write"
            | "queues-write"
            | "queues-land"
            | "notifications-write"
            | "discussions-write"
            | "source-publish"
            | "source-branch-create"
            | "releases-write"
            | "attachments-write" => TokenOperation::Write,
            _ => TokenOperation::Read,
        };
        if !ops.contains(&op) {
            ops.push(op);
        }
    }
    if ops.is_empty() {
        ops.push(TokenOperation::Read);
    }
    ops
}

impl OneNode {
    /// Require live canonical principals at the exact authority basis that
    /// authenticated their credential. Absence of a lifecycle stream preserves
    /// existing principals; canonical reactivation clears a deprovisioned state.
    /// Credential revocation and scope checks remain independent of this guard.
    /// Historical record reads and immutable outcome replay do not call it.
    pub(crate) async fn ensure_live_principals_at_in(
        &self,
        request: &NodeRequestContext,
        basis: &PublicationBasis,
        principals: &[PrincipalId],
    ) -> Result<(), NodeReceiveTransportRefusal> {
        for (index, principal) in principals.iter().enumerate() {
            checkpoint(request)?;
            if principals[..index].contains(principal) {
                continue;
            }
            let snapshot = principal_lifecycle::read_snapshot_at(
                &self.authority,
                request.authority(),
                basis,
                *principal,
                &|| checkpoint(request).is_err(),
            )
            .await;
            checkpoint(request)?;
            if snapshot
                .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?
                .is_some_and(|state| state.status == PrincipalLifecycleStatus::Deprovisioned)
            {
                return Err(NodeReceiveTransportRefusal::Unauthenticated);
            }
        }
        checkpoint(request)?;
        if self.service_config.identity_authority().is_some()
            && Box::pin(
                self.is_any_principal_deprovisioned_in_configured_identity_in(request, principals),
            )
            .await?
        {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }
        checkpoint(request)
    }

    pub(crate) async fn select_head_basis_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<PublicationBasis, NodeReceiveTransportRefusal> {
        Box::pin(async move {
            checkpoint(request)?;
            admits_read(self.cell_state(), ReadMode::Current)
                .map_err(NodeReceiveTransportRefusal::CellState)?;
            let current = self
                .authenticate_authority_head_in(request)
                .await
                .map_err(|_| refused(RefusalCode::AuthorityReceiptStale))?;
            let current_body = current
                .body()
                .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
            let current_head_id = fgit_authority::authority_head_identity(&current_body)
                .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
            let current_basis = PublicationBasis::new(current_head_id, current_body);
            let Some(wanted) = expected_head else {
                return Ok(current_basis);
            };
            if current_basis.id() == wanted {
                return Ok(current_basis);
            }
            let mut successor = current_basis.body().clone();
            let mut walked = 0_usize;
            loop {
                checkpoint(request)?;
                let predecessor = match crate::capsule_history::predecessor_in(
                    &self.authority,
                    request.authority(),
                    &successor,
                    &mut walked,
                    &|| checkpoint(request).is_err(),
                )
                .await
                {
                    Ok(crate::capsule_history::HistoryStep::Genesis) => {
                        return Err(refused(RefusalCode::AuthorityReceiptStale));
                    }
                    Ok(
                        crate::capsule_history::HistoryStep::Checkpoint { predecessor, .. }
                        | crate::capsule_history::HistoryStep::Decision { predecessor, .. },
                    ) => predecessor,
                    Err(_) => return Err(refused(RefusalCode::AuthorityReceiptStale)),
                };
                if predecessor.id() == wanted {
                    return Ok(predecessor);
                }
                successor = predecessor.body().clone();
            }
        })
        .await
    }

    /// Admit a canonical principal token lifecycle transition (`Create`,
    /// `Rotate`, or `Revoke`) through the single authority CAS loop.
    pub async fn admit_principal_token_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &PrincipalTokenCommand,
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
        let (_, attempt) = principal_tokens::proposal(&context, command)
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
        let terminal = Box::pin(principal_tokens::admit_principal_token_async(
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

    /// Read all canonical principal token records at the current head.
    pub async fn read_principal_tokens_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<PrincipalTokenSnapshot>, NodeReceiveTransportRefusal> {
        self.read_principal_tokens_at_head_in(request, None).await
    }

    /// Read all canonical principal token records at a specific historical or
    /// current head.
    pub async fn read_principal_tokens_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<PrincipalTokenSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        principal_tokens::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Authenticate a presented personal access token live against the current
    /// authenticated `RepositoryAuthorityHead` using `fgit_identity::token::TokenGrant`.
    /// Revoked, rotated-out, or expired tokens are refused immediately.
    pub async fn authenticate_principal_token_in(
        &self,
        request: &NodeRequestContext,
        raw_token: &[u8],
        now_secs: u64,
    ) -> Result<AuthenticatedCanonicalToken, NodeReceiveTransportRefusal> {
        if !valid_principal_token(raw_token) {
            return Err(NodeReceiveTransportRefusal::Unauthenticated);
        }
        let candidate_digest = sha256_digest(raw_token);
        let basis = self.select_head_basis_in(request, None).await?;
        let tokens =
            principal_tokens::read_all_at(&self.authority, request.authority(), &basis, &|| {
                checkpoint(request).is_err()
            })
            .await
            .map_err(|error| NodeReceiveTransportRefusal::Admission(Box::new(error)))?;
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
            self.repository_id,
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
                    self.repository_id,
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
        let ref_write_scope = if snap.ref_scope_spec.is_empty() {
            None
        } else {
            Some(snap.ref_scope_spec)
        };
        Ok(AuthenticatedCanonicalToken {
            number: snap.number,
            version: snap.version,
            principal: snap.principal,
            scopes: snap.scopes,
            ref_write_scope,
            digest: candidate_digest,
            expires_at: snap.expires_at,
        })
    }

    /// Admit a canonical deploy-key lifecycle transition (`Create`, `Rotate`,
    /// or `Revoke`) through the single authority CAS loop.
    pub async fn admit_deploy_key_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &DeployKeyCommand,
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
        let (_, attempt) = deploy_keys::proposal(&context, command)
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
        let terminal = Box::pin(deploy_keys::admit_deploy_key_async(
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

    /// Read all canonical deploy keys at the current head.
    pub async fn read_deploy_keys_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<DeployKeySnapshot>, NodeReceiveTransportRefusal> {
        self.read_deploy_keys_at_head_in(request, None).await
    }

    /// Read all canonical deploy keys at a specific historical or current head.
    pub async fn read_deploy_keys_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<DeployKeySnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        deploy_keys::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Authorize an SSH Git command live against canonical deploy keys at the
    /// current authenticated `RepositoryAuthorityHead` using
    /// `fgit_identity::deploy_key::DeployKeyBinding`, enforcing the owning
    /// account's canonical `ReadOnly`/`Closing`/`Deleted` lifecycle both locally
    /// and against any configured shared `IdentityAuthorityConfig`.
    pub async fn authorize_canonical_deploy_key_in(
        &self,
        request: &NodeRequestContext,
        public_key: &[u8; 32],
        repository_id: RepositoryId,
        route_repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        let grant = self
            .authorize_canonical_deploy_key_local_in(
                request,
                public_key,
                repository_id,
                route_repository_id,
                service,
            )
            .await?;
        self.enforce_configured_identity_owner_ssh_lifecycle_in(
            request,
            self.repository_id,
            service,
        )
        .await?;
        Ok(grant)
    }

    /// Authorize an SSH Git command against repository-local canonical deploy
    /// keys plus any local repository-ownership lifecycle record, leaving
    /// separate pooled `identity_lanes` enforcement to
    /// `CanonicalDeployKeyAuthorizer`.
    pub(crate) async fn authorize_canonical_deploy_key_local_in(
        &self,
        request: &NodeRequestContext,
        public_key: &[u8; 32],
        repository_id: RepositoryId,
        route_repository_id: RepositoryId,
        service: SshGitService,
    ) -> Result<SshCommandGrant, AuthRefusal> {
        if repository_id != self.repository_id && repository_id != route_repository_id {
            return Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey));
        }
        let basis = self
            .select_head_basis_in(request, None)
            .await
            .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let keys = deploy_keys::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?;
        let verifying_key = VerifyingKey::from_bytes(*public_key);
        let requested_scope = match service {
            SshGitService::UploadPack => DeployKeyScope::Read,
            SshGitService::ReceivePack => DeployKeyScope::Write,
        };
        let mut live_match: Option<&DeployKeySnapshot> = None;
        let mut saw_revoked = false;
        for snap in &keys {
            if snap.public_key == *public_key {
                if !snap.is_active() {
                    saw_revoked = true;
                } else if live_match.replace(snap).is_some() {
                    return Err(AuthRefusal::DeployKey(DeployKeyRefusal::AmbiguousBinding {
                        matched: 2,
                    }));
                }
            }
        }
        let Some(snap) = live_match else {
            return Err(AuthRefusal::DeployKey(if saw_revoked {
                DeployKeyRefusal::Revoked
            } else {
                DeployKeyRefusal::NoBindingForKey
            }));
        };
        let mut scopes = Vec::with_capacity(2);
        if (snap.scope_bits & DEPLOY_KEY_SCOPE_READ) != 0 {
            scopes.push(DeployKeyScope::Read);
        }
        if (snap.scope_bits & DEPLOY_KEY_SCOPE_WRITE) != 0 {
            scopes.push(DeployKeyScope::Write);
        }
        let binding =
            DeployKeyBinding::register(repository_id, snap.principal, verifying_key, &scopes)?;
        let principal = binding.authorize(
            &verifying_key,
            repository_id,
            requested_scope,
            RevocationEvidence::Live,
        )?;
        // Enforce owning account lifecycle, deploy-key principal account
        // lifecycle, and principal deprovisioning AFTER key verification so
        // unknown or revoked keys never gain an existence oracle on private
        // repositories.
        self.ensure_live_principals_at_in(request, &basis, &[principal])
            .await
            .map_err(|error| match error {
                NodeReceiveTransportRefusal::Unauthenticated => {
                    AuthRefusal::DeployKey(DeployKeyRefusal::Revoked)
                }
                _ => AuthRefusal::AuthorizationSourceUnavailable,
            })?;
        self.enforce_repository_owner_ssh_lifecycle_in(request, self.repository_id, service)
            .await?;
        self.enforce_principal_account_ssh_lifecycle_in(request, snap.principal, service)
            .await?;
        let ref_write_scope = if snap.ref_scope_spec.is_empty() {
            None
        } else {
            RefWriteScope::parse(&snap.ref_scope_spec)
                .map_err(|_| AuthRefusal::AuthorizationSourceUnavailable)?
        };
        Ok(SshCommandGrant::new(principal, ref_write_scope))
    }

    /// Admit a canonical organisation transition through the single authority CAS.
    pub async fn admit_organisation_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &OrganisationCommand,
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
        let (_, attempt) = organisations::proposal(&context, command)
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
        let terminal = Box::pin(organisations::admit_organisation_async(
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

    /// Read all canonical organisations at the current head.
    pub async fn read_organisations_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<OrganisationSnapshot>, NodeReceiveTransportRefusal> {
        self.read_organisations_at_head_in(request, None).await
    }

    /// Read all canonical organisations at a specific historical or current head.
    pub async fn read_organisations_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<OrganisationSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        organisations::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Admit a canonical team transition through the single authority CAS.
    pub async fn admit_team_durable_in(
        &self,
        request: &NodeRequestContext,
        session: &LoopbackReceiveSession,
        command: &TeamCommand,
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
        let (_, attempt) = teams::proposal(&context, command)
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
        let terminal = Box::pin(teams::admit_team_async(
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

    /// Read all canonical teams at the current head.
    pub async fn read_teams_in(
        &self,
        request: &NodeRequestContext,
    ) -> Result<Vec<TeamSnapshot>, NodeReceiveTransportRefusal> {
        self.read_teams_at_head_in(request, None).await
    }

    /// Read all canonical teams at a specific historical or current head.
    pub async fn read_teams_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<TeamSnapshot>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        teams::read_all_at(&self.authority, request.authority(), &basis, &|| {
            checkpoint(request).is_err()
        })
        .await
        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e)))
    }

    /// Read the principal and authentication evidence recorded by every RCR
    /// (committed or refused) in the decision batch that produced `expected_head`
    /// (or the current authority head when `None`).
    pub async fn read_decision_evidence_at_head_in(
        &self,
        request: &NodeRequestContext,
        expected_head: Option<RepositoryAuthorityHeadId>,
    ) -> Result<Vec<HeadDecisionEvidenceEntry>, NodeReceiveTransportRefusal> {
        let basis = self.select_head_basis_in(request, expected_head).await?;
        let Some(tail_id) = basis.body().decision_tail_id else {
            return Ok(Vec::new());
        };
        let batch_key = fgit_authority::body_key_for_id(tail_id.as_internal_object_id())
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        let ImmutableRead::Present(batch_bytes) =
            AsyncAuthorityStore::read_immutable(&self.authority, request.authority(), &batch_key)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        else {
            return Err(refused(RefusalCode::EvidenceMissing));
        };
        if batch_bytes.len() > MAX_EVIDENCE_FRAME_BYTES {
            return Err(refused(RefusalCode::ResourceBudgetExceeded));
        }
        let batch: RepositoryDecisionBatchBody =
            decode_body(&batch_bytes, DecodeLimits::DEFAULT)
                .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        if body_id(&CryptoBodyIdentity, &batch)
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?
            != *tail_id.as_internal_object_id()
        {
            return Err(refused(RefusalCode::EvidenceInvalid));
        }

        let mut entries = Vec::with_capacity(batch.decisions.len());
        for decision in &batch.decisions {
            checkpoint(request)?;
            match decision.outcome {
                DecisionOutcome::Committed { .. } => {
                    let record = batch
                        .committed_rcrs
                        .iter()
                        .find(|rcr| rcr.tx_id == decision.tx_id)
                        .ok_or_else(|| refused(RefusalCode::EvidenceInvalid))?;
                    let principal_record = self
                        .read_verified_principal_snapshot_in(request, record.principal_snapshot_id)
                        .await?;
                    let policy_record = self
                        .read_verified_policy_decision_in(request, record.policy_decision_root)
                        .await?;
                    entries.push(HeadDecisionEvidenceEntry {
                        tx_id: decision.tx_id,
                        decision_sequence: decision.decision_sequence.get(),
                        outcome: "committed",
                        refusal_code: None,
                        principal_id: principal_record.principal_id(),
                        authentication: principal_record.authentication(),
                        policy_profile: Some(policy_record.profile_name()),
                        actor_teams: policy_record.actor_teams().map(|teams| {
                            teams
                                .iter()
                                .map(|label| label.as_str().to_owned())
                                .collect()
                        }),
                    });
                }
                DecisionOutcome::Refused {
                    code,
                    refusal_record_id,
                } => {
                    let refusal_key =
                        fgit_authority::body_key_for_id(refusal_record_id.as_internal_object_id())
                            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
                    let ImmutableRead::Present(refusal_bytes) =
                        AsyncAuthorityStore::read_immutable(
                            &self.authority,
                            request.authority(),
                            &refusal_key,
                        )
                        .await
                        .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
                    else {
                        return Err(refused(RefusalCode::EvidenceMissing));
                    };
                    if refusal_bytes.len() > MAX_EVIDENCE_FRAME_BYTES {
                        return Err(refused(RefusalCode::ResourceBudgetExceeded));
                    }
                    let refusal_body: RefusalRecordBody =
                        decode_body(&refusal_bytes, DecodeLimits::DEFAULT)
                            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
                    if body_id(&CryptoBodyIdentity, &refusal_body)
                        .map_err(|_| refused(RefusalCode::EvidenceInvalid))?
                        != *refusal_record_id.as_internal_object_id()
                        || refusal_body.tx_id != decision.tx_id
                        || refusal_body.code != code
                    {
                        return Err(refused(RefusalCode::EvidenceInvalid));
                    }
                    let ev_key = crate::admission_immutable_key(
                        crate::ADMISSION_REFUSAL_EVIDENCE_KEY_PREFIX,
                        self.repository_id,
                        refusal_body.evidence_root,
                    )
                    .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
                    let ImmutableRead::Present(ev_bytes) = AsyncAuthorityStore::read_immutable(
                        &self.authority,
                        request.authority(),
                        &ev_key,
                    )
                    .await
                    .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
                    else {
                        return Err(refused(RefusalCode::EvidenceMissing));
                    };
                    if ev_bytes.len() > MAX_EVIDENCE_FRAME_BYTES {
                        return Err(refused(RefusalCode::ResourceBudgetExceeded));
                    }
                    let ev: RefusalEvidence = decode_body(&ev_bytes, DecodeLimits::DEFAULT)
                        .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
                    if fgit_admission::evidence::evidence_root(&ev)
                        .map_err(|_| refused(RefusalCode::EvidenceInvalid))?
                        != refusal_body.evidence_root
                        || ev.tx_id() != decision.tx_id
                        || ev.code() != code
                    {
                        return Err(refused(RefusalCode::EvidenceInvalid));
                    }
                    let principal_record = self
                        .read_verified_principal_snapshot_in(request, ev.principal_snapshot_id())
                        .await?;
                    entries.push(HeadDecisionEvidenceEntry {
                        tx_id: decision.tx_id,
                        decision_sequence: decision.decision_sequence.get(),
                        outcome: "refused",
                        refusal_code: Some(code),
                        principal_id: principal_record.principal_id(),
                        authentication: principal_record.authentication(),
                        policy_profile: None,
                        actor_teams: None,
                    });
                }
            }
        }
        Ok(entries)
    }

    async fn read_verified_principal_snapshot_in(
        &self,
        request: &NodeRequestContext,
        snapshot_id: fgit_types::PrincipalSnapshotId,
    ) -> Result<PrincipalSnapshotRecord, NodeReceiveTransportRefusal> {
        let id = snapshot_id.as_internal_object_id();
        let root = Digest::new(id.algorithm(), *id.digest());
        let key = crate::admission_immutable_key(
            crate::ADMISSION_PRINCIPAL_SNAPSHOT_KEY_PREFIX,
            self.repository_id,
            root,
        )
        .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        let ImmutableRead::Present(bytes) =
            AsyncAuthorityStore::read_immutable(&self.authority, request.authority(), &key)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        else {
            return Err(refused(RefusalCode::EvidenceMissing));
        };
        if bytes.len() > MAX_EVIDENCE_FRAME_BYTES {
            return Err(refused(RefusalCode::ResourceBudgetExceeded));
        }
        let record = PrincipalSnapshotRecord::decode(&bytes, DecodeLimits::DEFAULT)
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        if record
            .id()
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?
            != snapshot_id
        {
            return Err(refused(RefusalCode::EvidenceInvalid));
        }
        Ok(record)
    }

    async fn read_verified_policy_decision_in(
        &self,
        request: &NodeRequestContext,
        policy_root: Digest,
    ) -> Result<PolicyDecisionRecord, NodeReceiveTransportRefusal> {
        let key = crate::admission_immutable_key(
            crate::ADMISSION_POLICY_DECISION_KEY_PREFIX,
            self.repository_id,
            policy_root,
        )
        .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        let ImmutableRead::Present(bytes) =
            AsyncAuthorityStore::read_immutable(&self.authority, request.authority(), &key)
                .await
                .map_err(|e| NodeReceiveTransportRefusal::Admission(Box::new(e.into())))?
        else {
            return Err(refused(RefusalCode::EvidenceMissing));
        };
        if bytes.len() > MAX_EVIDENCE_FRAME_BYTES {
            return Err(refused(RefusalCode::ResourceBudgetExceeded));
        }
        let record = PolicyDecisionRecord::decode(&bytes, DecodeLimits::DEFAULT)
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?;
        if record
            .root()
            .map_err(|_| refused(RefusalCode::EvidenceInvalid))?
            != policy_root
        {
            return Err(refused(RefusalCode::EvidenceInvalid));
        }
        Ok(record)
    }
}
