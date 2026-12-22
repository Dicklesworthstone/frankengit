#![forbid(unsafe_code)]
//! Real canonical lifecycle transitions independent of the credential sweep.

use super::*;
use crate::AccountOperationRefusal;
use fgit_crypto::DsseEd25519SigningKey;
use fgit_forge::event::account::{AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{
    AgentCredentialGrant, ISSUES_READ, ISSUES_WRITE, SponsorKind,
};
use fgit_forge::event::deploy_key::DEPLOY_KEY_SCOPE_READ;
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::{AccountNumber, DeployKeyNumber, PrincipalTokenNumber};
use fgit_identity::agent::agent_credential_id;
use fgit_identity::deploy_key::{DeployKeyRefusal, DeployKeyScope};
use fgit_identity::session::AuthenticationStrength;
use fgit_ssh::AuthRefusal;
use fgit_ssh::command::SshGitService;

const TENANT: TenantId = TenantId::from_bytes([0x81; 16]);
const REPOSITORY: RepositoryId = RepositoryId::from_bytes([0x82; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x83; 16]);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "fg-principal-live-auth-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn config(&self, format: GitHashAlgorithm) -> NodeConfig {
        NodeConfig::new(self.0.join("node"), TENANT, REPOSITORY)
            .with_object_format(format)
            .with_worker_threads(2)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn operator(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn committed(value: (TxId, TerminalOutcome)) -> (TxId, TerminalOutcome) {
    assert!(
        matches!(value.1.outcome, DecisionOutcome::Committed { .. }),
        "{value:?}"
    );
    value
}

struct Credentials {
    account: AccountNumber,
    principal: PrincipalId,
    agent: PrincipalId,
    session: String,
    token: String,
    token_command: PrincipalTokenCommand,
    token_retry: String,
    token_outcome: (TxId, TerminalOutcome),
    account_key: [u8; 32],
    deploy_key: [u8; 32],
    agent_token: String,
}

async fn account_change(node: &OneNode, account: AccountNumber, action: AccountAction, key: &str) {
    let request = node.request_context();
    let expected_version = node
        .read_account_in(&request, account)
        .await
        .unwrap()
        .map_or(ExpectedVersion::NewStream, |state| {
            ExpectedVersion::Exactly(state.version)
        });
    committed(
        node.admit_account_durable_in(
            &request,
            &operator(ADMIN, key),
            &AccountCommand {
                number: account,
                expected_version,
                action,
            },
            AdmissionLimits::default(),
        )
        .await
        .unwrap(),
    );
}

async fn issue_agent(node: &OneNode, credentials: &Credentials, key: &str) {
    let now = now_unix_secs();
    committed(
        node.admit_agent_credential_durable_in(
            &node.request_context(),
            &operator(credentials.principal, key),
            &AgentCredentialCommand {
                id: agent_credential_id(credentials.agent_token.as_bytes()).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: AgentCredentialAction::Issue(AgentCredentialGrant {
                    agent: credentials.agent,
                    sponsor: credentials.principal,
                    sponsor_kind: SponsorKind::Human,
                    tenant: TENANT,
                    repository: REPOSITORY,
                    incarnation: node.repository_incarnation_id(),
                    issued_at: now - 1,
                    expires_at: now + 3600,
                    operations: ISSUES_READ,
                }),
            },
            AdmissionLimits::default(),
        )
        .await
        .unwrap(),
    );
}

async fn setup(node: &OneNode) -> Vec<Credentials> {
    let admin_account = AccountNumber::try_new(1).unwrap();
    account_change(
        node,
        admin_account,
        AccountAction::Create {
            principal: ADMIN,
            kind: AccountKind::Human,
            identity: AccountIdentityKey::OperatorHandle {
                handle: "administrator".to_owned(),
            },
        },
        "create-administrator",
    )
    .await;
    let request = node.request_context();
    node.assign_repository_owner_in(
        &request,
        &operator(ADMIN, "assign-owner"),
        REPOSITORY,
        admin_account,
        "/test/repository.git".to_owned(),
        AdmissionLimits::default(),
    )
    .await
    .unwrap();
    node.set_repository_visibility_in(
        &request,
        &operator(ADMIN, "private-repository"),
        REPOSITORY,
        RepositoryVisibility::Private,
        None,
        AdmissionLimits::default(),
    )
    .await
    .unwrap();
    let mut result = Vec::new();
    for seed in [2_u8, 3] {
        let account = AccountNumber::try_new(u64::from(seed)).unwrap();
        let principal = PrincipalId::from_bytes([seed; 16]);
        account_change(
            node,
            account,
            AccountAction::Create {
                principal,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::OperatorHandle {
                    handle: format!("principal-{seed}"),
                },
            },
            &format!("create-account-{seed}"),
        )
        .await;
        node.grant_repository_collaborator_in(
            &request,
            &operator(ADMIN, &format!("collaborator-{seed}")),
            REPOSITORY,
            account,
            CollaboratorPermission::Read,
            None,
            AdmissionLimits::default(),
        )
        .await
        .unwrap();
        let session = format!("fg_ses_{seed:064x}");
        let now = now_unix_secs();
        account_change(
            node,
            account,
            AccountAction::StartSession {
                session_id: 1,
                token_sha256: sha256_digest(session.as_bytes()),
                strength_tag: AuthenticationStrength::SingleFactor.tag(),
                issued_at: now - 1,
                expires_at: now + 3600,
                label: "browser".to_owned(),
            },
            &format!("session-{seed}"),
        )
        .await;
        let account_key = *DsseEd25519SigningKey::from_seed([seed; 32])
            .verifying_key()
            .as_bytes();
        account_change(
            node,
            account,
            AccountAction::AddSshKey {
                key_id: 1,
                public_key: account_key,
                label: "account-key".to_owned(),
            },
            &format!("account-key-{seed}"),
        )
        .await;
        let token = format!("fg_pat_{seed:064x}");
        let token_retry = format!("token-{seed}");
        let token_command = PrincipalTokenCommand {
            number: PrincipalTokenNumber::try_new(u64::from(seed)).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: PrincipalTokenAction::Create {
                principal,
                token_sha256: sha256_digest(token.as_bytes()),
                scopes: vec!["read".to_owned(), "receive".to_owned()],
                ref_scope_spec: "all".to_owned(),
                expires_at: None,
                label: "account-pat".to_owned(),
            },
        };
        let token_outcome = committed(
            node.admit_principal_token_durable_in(
                &request,
                &operator(ADMIN, &token_retry),
                &token_command,
                AdmissionLimits::default(),
            )
            .await
            .unwrap(),
        );
        let deploy_key = *DsseEd25519SigningKey::from_seed([seed + 16; 32])
            .verifying_key()
            .as_bytes();
        committed(
            node.admit_deploy_key_durable_in(
                &request,
                &operator(ADMIN, &format!("deploy-key-{seed}")),
                &DeployKeyCommand {
                    number: DeployKeyNumber::try_new(u64::from(seed)).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: DeployKeyAction::Create {
                        principal,
                        public_key: deploy_key,
                        scope_bits: DEPLOY_KEY_SCOPE_READ,
                        ref_scope_spec: "all".to_owned(),
                        label: "read-only-deploy-key".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            )
            .await
            .unwrap(),
        );
        let credentials = Credentials {
            account,
            principal,
            agent: PrincipalId::from_bytes([seed + 32; 16]),
            session,
            token,
            token_command,
            token_retry,
            token_outcome,
            account_key,
            deploy_key,
            agent_token: format!("fgagent_{seed:064x}"),
        };
        issue_agent(node, &credentials, &format!("agent-{seed}")).await;
        result.push(credentials);
    }
    result
}

async fn assert_human_authentication(node: &OneNode, credentials: &Credentials, live: bool) {
    let request = node.request_context();
    let now = now_unix_secs();
    let session = node
        .authenticate_account_session_in(&request, credentials.session.as_bytes(), now, None)
        .await;
    if live {
        let session = session.unwrap();
        assert_eq!(session.principal, credentials.principal);
        assert_eq!(session.account_number, credentials.account);
        assert_eq!(session.strength, AuthenticationStrength::SingleFactor);
    } else {
        assert!(matches!(
            session,
            Err(AccountOperationRefusal::SessionRevoked)
        ));
    }
    for (token, target_scoped) in [
        (
            node.authenticate_principal_token_in(&request, credentials.token.as_bytes(), now)
                .await,
            false,
        ),
        (
            node.authenticate_principal_token_for_target_in(
                &request,
                credentials.token.as_bytes(),
                now,
                REPOSITORY,
            )
            .await,
            true,
        ),
    ] {
        if live {
            let token = token.unwrap();
            assert_eq!(token.principal, credentials.principal);
            if target_scoped {
                assert_eq!(token.scopes, ["read"]);
                assert_eq!(token.ref_write_scope, None);
            } else {
                assert_eq!(token.scopes, ["read", "receive"]);
                assert_eq!(token.ref_write_scope.as_deref(), Some("all"));
            }
        } else {
            assert!(matches!(
                token,
                Err(NodeReceiveTransportRefusal::Unauthenticated)
            ));
        }
    }
    for service in [SshGitService::UploadPack, SshGitService::ReceivePack] {
        for grant in [
            node.authorize_canonical_deploy_key_in(
                &request,
                &credentials.deploy_key,
                REPOSITORY,
                REPOSITORY,
                service,
            )
            .await,
            node.authorize_account_ssh_key_in(
                &request,
                &credentials.account_key,
                REPOSITORY,
                REPOSITORY,
                service,
            )
            .await,
        ] {
            if service == SshGitService::ReceivePack {
                if live {
                    assert!(matches!(
                        grant,
                        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                            requested: DeployKeyScope::Write
                        }))
                    ));
                } else {
                    assert!(grant.is_err());
                }
            } else if live {
                assert_eq!(grant.unwrap().principal(), credentials.principal);
            } else {
                assert!(matches!(
                    grant,
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
                ));
            }
        }
    }
}

async fn assert_agent_authentication(node: &OneNode, credentials: &Credentials, live: bool) {
    let request = node.request_context();
    let sponsor = node
        .inspect_agent_sponsor_in(&request, credentials.agent_token.as_bytes())
        .await;
    let run = node
        .authenticate_agent_request_in(
            &request,
            credentials.agent_token.as_bytes(),
            &IdempotencyKey::new(b"read-metadata".to_vec()).unwrap(),
            ISSUES_READ,
            [7; 32],
            1024,
            1024,
        )
        .await;
    if live {
        assert_eq!(sponsor.unwrap(), credentials.principal);
        assert!(run.is_ok());
        // Being active never grants an operation absent from the credential.
        assert!(
            node.authenticate_agent_request_in(
                &request,
                credentials.agent_token.as_bytes(),
                &IdempotencyKey::new(b"forbidden-write".to_vec()).unwrap(),
                ISSUES_WRITE,
                [8; 32],
                1024,
                1024,
            )
            .await
            .is_err()
        );
    } else {
        assert!(matches!(
            sponsor,
            Err(NodeReceiveTransportRefusal::Unauthenticated)
        ));
        assert!(matches!(
            run,
            Err(NodeReceiveTransportRefusal::Unauthenticated)
        ));
    }
}

async fn record_deprovision_only(node: &OneNode, principal: PrincipalId, key: &str) {
    let request = node.request_context();
    let expected_version = node
        .read_principal_lifecycle_in(&request, principal)
        .await
        .unwrap()
        .map_or(ExpectedVersion::NewStream, |state| {
            ExpectedVersion::Exactly(state.version)
        });
    committed(
        node.admit_principal_lifecycle_durable_in(
            &request,
            &operator(ADMIN, key),
            &PrincipalLifecycleCommand {
                principal,
                expected_version,
                action: PrincipalLifecycleAction::RecordDeprovision(CanonicalDeprovisionReceipt {
                    idempotency_key: key.to_owned(),
                    receipt_id: format!("receipt-{key}"),
                    recorded_at: now_unix_secs(),
                    reason: "Exercise principal state independently of credential revocation"
                        .to_owned(),
                    revoked_credentials: Vec::new(),
                    removed_organisations: Vec::new(),
                    removed_teams: Vec::new(),
                    containment_failures: Vec::new(),
                }),
            },
            AdmissionLimits::default(),
        )
        .await
        .unwrap(),
    );
}

async fn reactivate(node: &OneNode, principal: PrincipalId, key: &str) {
    node.reactivate_principal_in(
        &node.request_context(),
        &operator(ADMIN, key),
        principal,
        "Membership-only reactivation".to_owned(),
        AdmissionLimits::default(),
    )
    .await
    .unwrap();
}

fn lifecycle_authentication_scenario(format: GitHashAlgorithm) {
    let scratch = Scratch::new();
    let config = scratch.config(format);
    let (mut node, _) = OneNode::init(config.clone()).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let mut credentials = node.runtime().block_on(setup(&node));
    let mut stopped = credentials.remove(0);
    let control = &credentials[0];
    node.runtime().block_on(async {
        for credentials in [&stopped, control] {
            assert_human_authentication(&node, credentials, true).await;
            assert_agent_authentication(&node, credentials, true).await;
        }
        let request = node.request_context();
        let prior = node.select_head_basis_in(&request, None).await.unwrap();
        let tokens = node.read_principal_tokens_in(&request).await.unwrap();
        let accounts = node.read_accounts_in(&request).await.unwrap();
        let keys = node.read_deploy_keys_in(&request).await.unwrap();
        record_deprovision_only(&node, stopped.principal, "deprovision-sponsor").await;

        // Credential records remain unchanged and live: only the independently
        // committed principal lifecycle can cause these authentication refusals.
        assert_eq!(node.read_principal_tokens_in(&request).await.unwrap(), tokens);
        assert_eq!(node.read_accounts_in(&request).await.unwrap(), accounts);
        assert_eq!(node.read_deploy_keys_in(&request).await.unwrap(), keys);
        assert!(node.read_agent_credentials_in(&request).await.unwrap().iter().all(|state| !state.revoked));
        assert_human_authentication(&node, &stopped, false).await;
        assert_agent_authentication(&node, &stopped, false).await;
        assert_human_authentication(&node, control, true).await;
        assert_agent_authentication(&node, control, true).await;

        // Historical inspection and immutable retry outcomes retain their basis;
        // fresh authentication selects the current deprovisioned authority head.
        node.ensure_live_principals_at_in(&request, &prior, &[stopped.principal]).await.unwrap();
        assert_eq!(node.read_principal_tokens_at_head_in(&request, Some(prior.id())).await.unwrap(), tokens);
        assert_eq!(node.admit_principal_token_durable_in(
            &request, &operator(ADMIN, &stopped.token_retry), &stopped.token_command,
            AdmissionLimits::default(),
        ).await.unwrap(), stopped.token_outcome);
        let current = node.select_head_basis_in(&request, None).await.unwrap();
        assert!(matches!(node.ensure_live_principals_at_in(&request, &current, &[stopped.principal]).await,
            Err(NodeReceiveTransportRefusal::Unauthenticated)));

        reactivate(&node, stopped.principal, "reactivate-sponsor").await;
        assert_human_authentication(&node, &stopped, true).await;
        assert_agent_authentication(&node, &stopped, true).await;
        record_deprovision_only(&node, stopped.agent, "deprovision-agent").await;
        assert_human_authentication(&node, &stopped, true).await;
        assert_agent_authentication(&node, &stopped, false).await;
        assert_agent_authentication(&node, control, true).await;

        // Revocation is permitted while deprovisioned. Reactivation never
        // restores an independently revoked credential, while fresh issuance works.
        let state = node.read_agent_credential_in(
            &request, agent_credential_id(stopped.agent_token.as_bytes()).unwrap(),
        ).await.unwrap().unwrap();
        committed(node.admit_agent_credential_durable_in(
            &request, &operator(stopped.principal, "revoke-stopped-agent"),
            &AgentCredentialCommand {
                id: state.id, expected_version: ExpectedVersion::Exactly(state.version),
                action: AgentCredentialAction::revocation(state.grant, state.source_scope),
            }, AdmissionLimits::default(),
        ).await.unwrap());
        reactivate(&node, stopped.agent, "reactivate-agent").await;
        assert_agent_authentication(&node, &stopped, false).await;
        stopped.agent_token = format!("fgagent_{:064x}", 9);
        issue_agent(&node, &stopped, "fresh-reactivated-agent").await;
        assert_agent_authentication(&node, &stopped, true).await;

        let cancelled = node.request_context();
        cancelled.cancel();
        assert!(matches!(node.ensure_live_principals_at_in(&cancelled, &current, &[control.principal]).await,
            Err(NodeReceiveTransportRefusal::Admission(error))
                if matches!(*error, AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress))));
    });
    node.shutdown().unwrap();
    let mut reopened = OneNode::open_existing(config).unwrap();
    reopened.bring_into_service_at_current_head().unwrap();
    reopened.runtime().block_on(async {
        assert_human_authentication(&reopened, &stopped, true).await;
        assert_agent_authentication(&reopened, &stopped, true).await;
        assert_human_authentication(&reopened, control, true).await;
        assert_agent_authentication(&reopened, control, true).await;
    });
    reopened.shutdown().unwrap();
}

#[test]
fn canonical_principal_lifecycle_authentication_sha1() {
    lifecycle_authentication_scenario(GitHashAlgorithm::Sha1);
}

#[test]
fn canonical_principal_lifecycle_authentication_sha256() {
    lifecycle_authentication_scenario(GitHashAlgorithm::Sha256);
}
