#![forbid(unsafe_code)]
//! Integration tests for canonical external-subject linking, single-operation
//! principal deprovisioning fan-out, typed containment failure, idempotent
//! receipt replay, and membership-only reactivation (`frankengit-epic-zy8q.69`).

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{ISSUES_READ, ISSUES_WRITE, SOURCE_READ};
use fgit_forge::event::deploy_key::{DEPLOY_KEY_SCOPE_ALL, DeployKeyAction, DeployKeyCommand};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand, OrganisationRole};
use fgit_forge::event::principal_lifecycle::DeprovisionedCredentialKind;
use fgit_forge::event::principal_token::{
    PRINCIPAL_TOKEN_PREFIX, PrincipalTokenAction, PrincipalTokenCommand,
};
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::event::team::{TeamAction, TeamCommand};
use fgit_forge::{
    AccountNumber, DeployKeyNumber, ExpectedVersion, OrganisationNumber, PrincipalTokenNumber,
    TeamNumber,
};
use fgit_identity::session::AuthenticationStrength;
use fgit_node::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use fgit_node::{
    CanonicalDeployKeyAuthorizer, CreateAccountAgentCredentialRequest, CreateAccountTokenRequest,
    DeprovisionPrincipalRequest, ExternalSubjectLinkRefusal, FileDeployKeyAuthorizer,
    IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig, OneNode,
    PrincipalDeprovisionRefusal, generate_account_session_token, write_private_derived_file_atomic,
};
use fgit_ssh::SshCommandAuthorizer;
use fgit_ssh::command::SshGitService;
use fgit_types::{DecisionOutcome, GitHashAlgorithm, PrincipalId, RepositoryId, TenantId};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-principal-deprov-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
struct DirPermGuard {
    path: PathBuf,
    restore_mode: u32,
}

#[cfg(unix)]
impl Drop for DirPermGuard {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.restore_mode));
    }
}

const TENANT: TenantId = TenantId::from_bytes([0x19; 16]);
const REPO_ID: RepositoryId = RepositoryId::from_bytes([0x29; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x31; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const CAROL: PrincipalId = PrincipalId::from_bytes([0x43; 16]);
const AGENT_ALICE: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const AGENT_BOB: PrincipalId = PrincipalId::from_bytes([0x52; 16]);
const ROUTE_PATH: &str = "/acme/repo.git";

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn test_pubkey(seed: u8) -> [u8; 32] {
    *DsseEd25519SigningKey::from_seed([seed; 32])
        .verifying_key()
        .as_bytes()
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn init_serving_node(root: &Path, repo: RepositoryId, fmt: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(root.to_path_buf(), TENANT, repo).with_object_format(fmt);
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn open_serving_node(root: &Path, repo: RepositoryId, fmt: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(root.to_path_buf(), TENANT, repo).with_object_format(fmt);
    let mut node = OneNode::open_existing(config).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let payload = body.unwrap_or("");
    let auth_line = match bearer {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let content_line = if body.is_some() {
        format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        )
    } else {
        "Content-Length: 0\r\n".to_owned()
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_line}{content_line}Connection: close\r\n\r\n{payload}",
        addr.port()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body_out = text
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, b)| b.to_owned());
    (status, body_out)
}

#[test]
fn external_subject_link_table_enforces_exact_one_to_one_mapping_and_unlink() {
    let dir = TempDir::new("ext-links").unwrap();
    let node = init_serving_node(dir.path(), REPO_ID, GitHashAlgorithm::Sha1);
    let req = node.request_context();
    let limits = AdmissionLimits::default();
    let issuer = "https://idp.example.test/realms/acme";

    node.runtime().block_on(async {
        // 1. Fresh link succeeds.
        let (_, out) = node
            .link_external_subject_in(
                &req,
                &op_session(ADMIN, "link-alice-1"),
                ALICE,
                issuer.to_owned(),
                "sub-alice-001".to_owned(),
                limits,
            )
            .await
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

        // Exact lookup works both directions.
        let resolved = node
            .resolve_external_subject_in(&req, issuer, "sub-alice-001")
            .await
            .unwrap()
            .expect("linked subject must resolve");
        assert_eq!(resolved.principal, ALICE);
        let binding = resolved.active.as_ref().expect("active binding");
        assert_eq!(binding.issuer, issuer);
        assert_eq!(binding.subject, "sub-alice-001");

        // 2. Second subject claiming an already-linked principal is REFUSED.
        let err_principal = node
            .link_external_subject_in(
                &req,
                &op_session(ADMIN, "link-alice-dup-principal"),
                ALICE,
                issuer.to_owned(),
                "sub-alice-002".to_owned(),
                limits,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_principal, ExternalSubjectLinkRefusal::PrincipalAlreadyLinked { principal } if principal == ALICE),
            "expected PrincipalAlreadyLinked, got {err_principal:?}"
        );

        // 3. Already-linked (issuer, subject) claiming another principal is REFUSED.
        let err_subject = node
            .link_external_subject_in(
                &req,
                &op_session(ADMIN, "link-bob-steal-alice-sub"),
                BOB,
                issuer.to_owned(),
                "sub-alice-001".to_owned(),
                limits,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err_subject, ExternalSubjectLinkRefusal::SubjectAlreadyLinked { existing_principal, .. } if existing_principal == ALICE),
            "expected SubjectAlreadyLinked(ALICE), got {err_subject:?}"
        );

        // 4. Permitted twin: distinct subject links to BOB cleanly.
        let (_, bob_out) = node
            .link_external_subject_in(
                &req,
                &op_session(ADMIN, "link-bob-1"),
                BOB,
                issuer.to_owned(),
                "sub-bob-001".to_owned(),
                limits,
            )
            .await
            .unwrap();
        assert!(matches!(bob_out.outcome, DecisionOutcome::Committed { .. }));
        assert_eq!(
            node.resolve_external_subject_in(&req, issuer, "sub-bob-001")
                .await
                .unwrap()
                .unwrap()
                .principal,
            BOB
        );

        // 5. Explicit unlink frees both principal and subject; fresh re-link succeeds.
        let (_, unlink_out) = node
            .unlink_external_subject_in(
                &req,
                &op_session(ADMIN, "unlink-alice-1"),
                ALICE,
                "directory rotation".to_owned(),
                limits,
            )
            .await
            .unwrap();
        assert!(matches!(unlink_out.outcome, DecisionOutcome::Committed { .. }));
        assert!(
            node.resolve_external_subject_in(&req, issuer, "sub-alice-001")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            node.read_external_subject_link_in(&req, ALICE)
                .await
                .unwrap()
                .is_some_and(|s| !s.is_active())
        );

        // Now sub-alice-001 can link to CAROL, and ALICE can link to a fresh subject.
        node.link_external_subject_in(
            &req,
            &op_session(ADMIN, "link-carol-reclaim"),
            CAROL,
            issuer.to_owned(),
            "sub-alice-001".to_owned(),
            limits,
        )
        .await
        .unwrap();
        node.link_external_subject_in(
            &req,
            &op_session(ADMIN, "link-alice-fresh"),
            ALICE,
            "https://idp2.example.test".to_owned(),
            "sub-alice-v2".to_owned(),
            limits,
        )
        .await
        .unwrap();
        assert_eq!(
            node.resolve_external_subject_in(&req, issuer, "sub-alice-001")
                .await
                .unwrap()
                .unwrap()
                .principal,
            CAROL
        );
        assert_eq!(
            node.resolve_external_subject_in(&req, "https://idp2.example.test", "sub-alice-v2")
                .await
                .unwrap()
                .unwrap()
                .principal,
            ALICE
        );
    });

    drop(req);
    node.shutdown().unwrap();
}

fn run_full_deprovision_scenario(fmt: GitHashAlgorithm) {
    let dir = TempDir::new(if fmt == GitHashAlgorithm::Sha256 {
        "full-sha256"
    } else {
        "full-sha1"
    })
    .unwrap();
    let repo_root = dir.path().join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let http_creds_path = dir.path().join("http.creds");
    let ssh_keys_path = dir.path().join("ssh.keys");

    let node = init_serving_node(&repo_root, REPO_ID, fmt);
    let req = node.request_context();
    let limits = AdmissionLimits::default();
    let now = now_secs();

    let admin_acct = AccountNumber::try_new(1).unwrap();
    let alice_acct = AccountNumber::try_new(2).unwrap();
    let bob_acct = AccountNumber::try_new(3).unwrap();
    let org_num = OrganisationNumber::try_new(1).unwrap();
    let team_num = TeamNumber::try_new(1).unwrap();

    let alice_acct_ssh_pk = test_pubkey(0xA1);
    let alice_orphan_dk_pk = test_pubkey(0xA2);
    let alice_file_ssh_pk = test_pubkey(0xA3);
    let bob_acct_ssh_pk = test_pubkey(0xB1);
    let bob_orphan_dk_pk = test_pubkey(0xB2);
    let bob_file_ssh_pk = test_pubkey(0xB3);

    let alice_orphan_pat_raw = format!("{PRINCIPAL_TOKEN_PREFIX}{}", "a1".repeat(32));
    let bob_orphan_pat_raw = format!("{PRINCIPAL_TOKEN_PREFIX}{}", "b1".repeat(32));
    let alice_file_http_tok = "a5".repeat(32);
    let bob_file_http_tok = "b5".repeat(32);

    let (
        alice_session_tok,
        bob_session_tok,
        alice_acct_pat,
        bob_acct_pat,
        alice_agent_tok,
        bob_agent_tok,
        alice_agent_id,
    ) = node.runtime().block_on(async {
        // 1. Create ADMIN, ALICE, BOB accounts + assign repo to ADMIN + Private visibility + collaborator Write grants for ALICE & BOB.
        for (num, principal, handle, key) in [
            (admin_acct, ADMIN, "admin", "acct-admin"),
            (alice_acct, ALICE, "alice", "acct-alice"),
            (bob_acct, BOB, "bob", "acct-bob"),
        ] {
            let (_, out) = node
                .admit_account_durable_in(
                    &req,
                    &op_session(ADMIN, key),
                    &AccountCommand {
                        number: num,
                        expected_version: ExpectedVersion::NewStream,
                        action: AccountAction::Create {
                            principal,
                            kind: AccountKind::Human,
                            identity: AccountIdentityKey::OperatorHandle {
                                handle: handle.to_owned(),
                            },
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }

        node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "assign-owner"),
            REPO_ID,
            admin_acct,
            ROUTE_PATH.to_owned(),
            limits,
        )
        .await
        .unwrap();
        node.set_repository_visibility_in(
            &req,
            &op_session(ADMIN, "set-private"),
            REPO_ID,
            RepositoryVisibility::Private,
            None,
            limits,
        )
        .await
        .unwrap();
        node.grant_repository_collaborator_in(
            &req,
            &op_session(ADMIN, "collab-alice"),
            REPO_ID,
            alice_acct,
            CollaboratorPermission::Write,
            None,
            limits,
        )
        .await
        .unwrap();
        node.grant_repository_collaborator_in(
            &req,
            &op_session(ADMIN, "collab-bob"),
            REPO_ID,
            bob_acct,
            CollaboratorPermission::Write,
            None,
            limits,
        )
        .await
        .unwrap();

        // 2. Create Org #1 (owned by ADMIN, members ALICE & BOB) and Team #1 (members ALICE & BOB).
        let (_, org_out) = node
            .admit_organisation_durable_in(
                &req,
                &op_session(ADMIN, "org-1-create"),
                &OrganisationCommand {
                    number: org_num,
                    expected_version: ExpectedVersion::NewStream,
                    action: OrganisationAction::Create {
                        slug: "acme".to_owned(),
                        display_name: "Acme Corp".to_owned(),
                        initial_owners: vec![ADMIN],
                    },
                },
                limits,
            )
            .await
            .unwrap();
        assert!(matches!(org_out.outcome, DecisionOutcome::Committed { .. }));
        node.admit_organisation_durable_in(
            &req,
            &op_session(ADMIN, "org-1-add-alice"),
            &OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::Exactly(
                    fgit_forge::AggregateVersion::try_new(1).unwrap(),
                ),
                action: OrganisationAction::AddMember {
                    principal: ALICE,
                    role: OrganisationRole::Member,
                },
            },
            limits,
        )
        .await
        .unwrap();
        node.admit_organisation_durable_in(
            &req,
            &op_session(ADMIN, "org-1-add-bob"),
            &OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::Exactly(
                    fgit_forge::AggregateVersion::try_new(2).unwrap(),
                ),
                action: OrganisationAction::AddMember {
                    principal: BOB,
                    role: OrganisationRole::Member,
                },
            },
            limits,
        )
        .await
        .unwrap();

        let (_, team_out) = node
            .admit_team_durable_in(
                &req,
                &op_session(ADMIN, "team-1-create"),
                &TeamCommand {
                    number: team_num,
                    expected_version: ExpectedVersion::NewStream,
                    action: TeamAction::Create {
                        organisation: org_num,
                        slug: "core".to_owned(),
                        display_name: "Core Engineers".to_owned(),
                        initial_members: vec![ALICE, BOB],
                    },
                },
                limits,
            )
            .await
            .unwrap();
        assert!(matches!(team_out.outcome, DecisionOutcome::Committed { .. }));

        // 3. Issue Account sessions for ALICE & BOB.
        let alice_ses = generate_account_session_token();
        let bob_ses = generate_account_session_token();
        for (acct, tok, key) in [
            (alice_acct, &alice_ses, "ses-alice"),
            (bob_acct, &bob_ses, "ses-bob"),
        ] {
            let snap = node.read_account_in(&req, acct).await.unwrap().unwrap();
            let (_, out) = node
                .admit_account_durable_in(
                    &req,
                    &op_session(ADMIN, key),
                    &AccountCommand {
                        number: acct,
                        expected_version: ExpectedVersion::Exactly(snap.version),
                        action: AccountAction::StartSession {
                            session_id: 1,
                            token_sha256: sha256_digest(tok.as_bytes()),
                            strength_tag: AuthenticationStrength::SingleFactor.tag(),
                            issued_at: now.saturating_sub(10),
                            expires_at: now + 3600,
                            label: "browser".to_owned(),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }

        // 4. Add Account SSH keys for ALICE & BOB.
        for (acct, pk, key) in [
            (alice_acct, alice_acct_ssh_pk, "ssh-alice"),
            (bob_acct, bob_acct_ssh_pk, "ssh-bob"),
        ] {
            let snap = node.read_account_in(&req, acct).await.unwrap().unwrap();
            let (_, out) = node
                .admit_account_durable_in(
                    &req,
                    &op_session(ADMIN, key),
                    &AccountCommand {
                        number: acct,
                        expected_version: ExpectedVersion::Exactly(snap.version),
                        action: AccountAction::AddSshKey {
                            key_id: 1,
                            public_key: pk,
                            label: "laptop".to_owned(),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }

        // 5. Issue Account PATs for ALICE & BOB.
        let alice_pat = node
            .create_account_token_in(
                &req,
                &op_session(ADMIN, "pat-alice"),
                CreateAccountTokenRequest {
                    account_number: alice_acct,
                    explicit_number: Some(PrincipalTokenNumber::try_new(1).unwrap()),
                    scopes: vec![
                        "issues-read".to_owned(),
                        "read".to_owned(),
                        "receive".to_owned(),
                    ],
                    ref_scope_spec: "all".to_owned(),
                    expires_at: None,
                    label: "alice-pat".to_owned(),
                },
                limits,
            )
            .await
            .unwrap();
        let bob_pat = node
            .create_account_token_in(
                &req,
                &op_session(ADMIN, "pat-bob"),
                CreateAccountTokenRequest {
                    account_number: bob_acct,
                    explicit_number: Some(PrincipalTokenNumber::try_new(2).unwrap()),
                    scopes: vec![
                        "issues-read".to_owned(),
                        "read".to_owned(),
                        "receive".to_owned(),
                    ],
                    ref_scope_spec: "all".to_owned(),
                    expires_at: None,
                    label: "bob-pat".to_owned(),
                },
                limits,
            )
            .await
            .unwrap();

        // 6. Plant STANDALONE / ORPHAN canonical PrincipalTokens directly (numbers 50 & 51).
        for (num, principal, raw, key) in [
            (50_u64, ALICE, &alice_orphan_pat_raw, "orphan-pat-alice"),
            (51_u64, BOB, &bob_orphan_pat_raw, "orphan-pat-bob"),
        ] {
            let (_, out) = node
                .admit_principal_token_durable_in(
                    &req,
                    &op_session(ADMIN, key),
                    &PrincipalTokenCommand {
                        number: PrincipalTokenNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: PrincipalTokenAction::Create {
                            principal,
                            token_sha256: sha256_digest(raw.as_bytes()),
                            scopes: vec!["read".to_owned()],
                            ref_scope_spec: "all".to_owned(),
                            expires_at: None,
                            label: "orphan-pat".to_owned(),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }

        // 7. Plant STANDALONE / ORPHAN canonical DeployKeys (numbers 60 & 61).
        for (num, principal, pk, key) in [
            (60_u64, ALICE, alice_orphan_dk_pk, "orphan-dk-alice"),
            (61_u64, BOB, bob_orphan_dk_pk, "orphan-dk-bob"),
        ] {
            let (_, out) = node
                .admit_deploy_key_durable_in(
                    &req,
                    &op_session(ADMIN, key),
                    &DeployKeyCommand {
                        number: DeployKeyNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: DeployKeyAction::Create {
                            principal,
                            public_key: pk,
                            scope_bits: DEPLOY_KEY_SCOPE_ALL,
                            ref_scope_spec: "all".to_owned(),
                            label: "orphan-deploy-key".to_owned(),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }

        // 8. Issue Sponsored Agent Credentials for ALICE & BOB (signed by sponsor principal).
        let alice_agent = node
            .create_account_agent_credential_in(
                &req,
                &op_session(ALICE, "agent-alice"),
                CreateAccountAgentCredentialRequest {
                    account_number: alice_acct,
                    agent_principal: AGENT_ALICE,
                    operations: ISSUES_READ | ISSUES_WRITE | SOURCE_READ,
                    issued_at: now.saturating_sub(10),
                    expires_at: now + 3600,
                    source_scope: None,
                },
                limits,
            )
            .await
            .unwrap();
        let bob_agent = node
            .create_account_agent_credential_in(
                &req,
                &op_session(BOB, "agent-bob"),
                CreateAccountAgentCredentialRequest {
                    account_number: bob_acct,
                    agent_principal: AGENT_BOB,
                    operations: ISSUES_READ | ISSUES_WRITE | SOURCE_READ,
                    issued_at: now.saturating_sub(10),
                    expires_at: now + 3600,
                    source_scope: None,
                },
                limits,
            )
            .await
            .unwrap();

        // 9. Write derived HTTP credentials file & SSH deploy-keys file containing
        //    planted orphan file-only credentials for BOTH ALICE and BOB.
        let http_content = format!(
            "frankengit-http-credentials-v4 {} {} {}\n{} {} read all token never\n{} {} read all token never\n",
            TENANT,
            REPO_ID,
            node.repository_incarnation_id(),
            hex_bytes(&sha256_digest(alice_file_http_tok.as_bytes())),
            ALICE,
            hex_bytes(&sha256_digest(bob_file_http_tok.as_bytes())),
            BOB,
        );
        write_private_derived_file_atomic(&http_creds_path, http_content.as_bytes()).unwrap();

        let ssh_content = format!(
            "frankengit-ssh-deploy-keys-v2\n{} {} read,write all\n{} {} read,write all\n",
            hex_bytes(&alice_file_ssh_pk),
            ALICE,
            hex_bytes(&bob_file_ssh_pk),
            BOB,
        );
        write_private_derived_file_atomic(&ssh_keys_path, ssh_content.as_bytes()).unwrap();

        (
            alice_ses,
            bob_ses,
            alice_pat.raw_token,
            bob_pat.raw_token,
            alice_agent.raw_token,
            bob_agent.raw_token,
            alice_agent.credential_id,
        )
    });

    drop(req);
    node.shutdown().unwrap();

    // Start a REAL multi-route HTTP server serving `/acme/repo.git` with BOTH
    // derived file credentials (`http_creds_path`) AND live canonical identity authority.
    let srv_node = open_serving_node(&repo_root, REPO_ID, fmt);
    let services = HttpRepositoryServices::ALL;
    let identity_cfg = IdentityAuthorityConfig {
        storage_root: repo_root.clone(),
        tenant_id: TENANT,
        repository_id: REPO_ID,
        object_format: fmt,
        expected_incarnation: None,
    };
    let route =
        HttpRepositoryRoute::try_new(ROUTE_PATH.into(), &srv_node, &http_creds_path, services)
            .unwrap()
            .with_identity_authority(identity_cfg.clone());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_flag_srv = Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res =
            srv_node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
                Ok(stop_flag_srv.load(Ordering::Acquire))
            });
        let _ = srv_node.shutdown();
        res
    });

    // Helper: live canonical SSH + file SSH authorizer checks.
    let check_ssh_canonical_account = |pk: &[u8; 32]| -> Result<PrincipalId, String> {
        let cfg = NodeConfig::new(repo_root.clone(), TENANT, REPO_ID).with_object_format(fmt);
        let auth = CanonicalDeployKeyAuthorizer::new(cfg, REPO_ID, REPO_ID, None)
            .with_identity_authority(identity_cfg.clone());
        auth.authorize_command(pk, REPO_ID, SshGitService::UploadPack)
            .map_err(|e| format!("{e:?}"))
    };
    let check_ssh_file = |pk: &[u8; 32]| -> Result<PrincipalId, String> {
        let auth = FileDeployKeyAuthorizer::try_new(ssh_keys_path.clone(), REPO_ID, REPO_ID)
            .map_err(|e| e.to_string())?;
        auth.authorize_command(pk, REPO_ID, SshGitService::UploadPack)
            .map_err(|e| format!("{e:?}"))
    };

    // === BEFORE DEPROVISION: prove EVERY Alice & Bob credential WORKS LIVE ===
    let (st, body) = http_call(
        addr,
        "GET",
        &format!("{ROUTE_PATH}/api/v1/account/tokens"),
        Some(&alice_session_tok),
        None,
    );
    assert_eq!(
        st, 200,
        "Alice session must work before deprovision: {body}"
    );
    let (st, body) = http_call(
        addr,
        "GET",
        &format!("{ROUTE_PATH}/api/v1/account/tokens"),
        Some(&bob_session_tok),
        None,
    );
    assert_eq!(st, 200, "Bob session must work before deprovision: {body}");

    for (label, tok) in [
        ("Alice account PAT", alice_acct_pat.as_str()),
        ("Bob account PAT", bob_acct_pat.as_str()),
        ("Alice orphan PAT", alice_orphan_pat_raw.as_str()),
        ("Bob orphan PAT", bob_orphan_pat_raw.as_str()),
        (
            "Alice planted file HTTP token",
            alice_file_http_tok.as_str(),
        ),
        ("Bob planted file HTTP token", bob_file_http_tok.as_str()),
    ] {
        let (st, body) = http_call(
            addr,
            "GET",
            &format!("{ROUTE_PATH}/info/refs?service=git-upload-pack"),
            Some(tok),
            None,
        );
        assert_eq!(st, 200, "{label} must work before deprovision: {body}");
    }
    for (label, tok) in [
        ("Alice agent cred", alice_agent_tok.as_str()),
        ("Bob agent cred", bob_agent_tok.as_str()),
    ] {
        let (st, body) = http_call(
            addr,
            "GET",
            &format!("{ROUTE_PATH}/api/v1/issues"),
            Some(tok),
            None,
        );
        assert_eq!(st, 200, "{label} must work before deprovision: {body}");
    }
    assert_eq!(
        check_ssh_canonical_account(&alice_acct_ssh_pk).unwrap(),
        ALICE
    );
    assert_eq!(check_ssh_canonical_account(&bob_acct_ssh_pk).unwrap(), BOB);
    assert_eq!(
        check_ssh_canonical_account(&alice_orphan_dk_pk).unwrap(),
        ALICE
    );
    assert_eq!(check_ssh_canonical_account(&bob_orphan_dk_pk).unwrap(), BOB);
    assert_eq!(check_ssh_file(&alice_file_ssh_pk).unwrap(), ALICE);
    assert_eq!(check_ssh_file(&bob_file_ssh_pk).unwrap(), BOB);

    // === SINGLE-OPERATION DEPROVISION OF ALICE ===
    let op_node = open_serving_node(&repo_root, REPO_ID, fmt);
    let op_req = op_node.request_context();
    let deprov_params = DeprovisionPrincipalRequest {
        target_principal: ALICE,
        reason: "employee departed".to_owned(),
        http_credentials_files: vec![http_creds_path],
        ssh_deploy_keys_files: vec![ssh_keys_path.clone()],
        target_repositories: Vec::new(),
    };
    let receipt = op_node
        .runtime()
        .block_on(op_node.deprovision_principal_in(
            &op_req,
            &op_session(ADMIN, "deprov-alice-001"),
            &deprov_params,
            limits,
        ))
        .expect("full deprovision of Alice must succeed completely");
    assert!(!receipt.idempotent_replay);
    assert!(receipt.receipt.is_complete());
    assert!(receipt.receipt.containment_failures.is_empty());

    // Verify receipt explicitly accounts for EVERY revoked credential & membership kind.
    for required_kind in [
        DeprovisionedCredentialKind::AccountSession,
        DeprovisionedCredentialKind::AccountSshKey,
        DeprovisionedCredentialKind::PersonalAccessToken,
        DeprovisionedCredentialKind::CanonicalDeployKey,
        DeprovisionedCredentialKind::AgentCredential,
        DeprovisionedCredentialKind::RepositoryCollaborator,
        DeprovisionedCredentialKind::TeamMembership,
        DeprovisionedCredentialKind::OrganisationMembership,
        DeprovisionedCredentialKind::HttpFileToken,
        DeprovisionedCredentialKind::SshFileDeployKey,
    ] {
        assert!(
            receipt
                .receipt
                .revoked_credentials
                .iter()
                .any(|e| e.kind == required_kind),
            "receipt must record revoked {required_kind:?}, got: {:?}",
            receipt.receipt.revoked_credentials
        );
    }
    assert!(
        receipt
            .receipt
            .revoked_credentials
            .iter()
            .any(|e| e.kind == DeprovisionedCredentialKind::AgentCredential
                && e.id_digest == alice_agent_id.to_string()),
        "receipt must record Alice's agent credential ID digest"
    );

    // === IMMEDIATELY ON THE VERY NEXT REQUEST: EVERY ALICE CREDENTIAL REFUSED, EVERY BOB CREDENTIAL PERMITTED ===
    let (st, _) = http_call(
        addr,
        "GET",
        &format!("{ROUTE_PATH}/api/v1/account/tokens"),
        Some(&alice_session_tok),
        None,
    );
    assert_eq!(st, 401, "Alice session must be refused immediately");
    let (st, body) = http_call(
        addr,
        "GET",
        &format!("{ROUTE_PATH}/api/v1/account/tokens"),
        Some(&bob_session_tok),
        None,
    );
    assert_eq!(st, 200, "Bob session must STILL work: {body}");

    for (label, tok) in [
        ("Alice account PAT", alice_acct_pat.as_str()),
        ("Alice orphan PAT", alice_orphan_pat_raw.as_str()),
        (
            "Alice planted file HTTP token",
            alice_file_http_tok.as_str(),
        ),
    ] {
        let (st, _) = http_call(
            addr,
            "GET",
            &format!("{ROUTE_PATH}/info/refs?service=git-upload-pack"),
            Some(tok),
            None,
        );
        assert_eq!(st, 401, "{label} must be refused immediately");
    }
    for (label, tok) in [
        ("Bob account PAT", bob_acct_pat.as_str()),
        ("Bob orphan PAT", bob_orphan_pat_raw.as_str()),
        ("Bob planted file HTTP token", bob_file_http_tok.as_str()),
    ] {
        let (st, body) = http_call(
            addr,
            "GET",
            &format!("{ROUTE_PATH}/info/refs?service=git-upload-pack"),
            Some(tok),
            None,
        );
        assert_eq!(st, 200, "{label} must STILL work: {body}");
    }

    let (st, _) = http_call(
        addr,
        "GET",
        &format!("{ROUTE_PATH}/api/v1/issues"),
        Some(&alice_agent_tok),
        None,
    );
    assert_eq!(st, 401, "Alice agent cred must be refused immediately");
    let (st, body) = http_call(
        addr,
        "GET",
        &format!("{ROUTE_PATH}/api/v1/issues"),
        Some(&bob_agent_tok),
        None,
    );
    assert_eq!(st, 200, "Bob agent cred must STILL work: {body}");

    assert!(
        check_ssh_canonical_account(&alice_acct_ssh_pk).is_err(),
        "Alice account SSH key must be refused immediately"
    );
    assert!(
        check_ssh_canonical_account(&alice_orphan_dk_pk).is_err(),
        "Alice orphan deploy key must be refused immediately"
    );
    assert!(
        check_ssh_file(&alice_file_ssh_pk).is_err(),
        "Alice planted file SSH key must be refused immediately"
    );
    assert_eq!(check_ssh_canonical_account(&bob_acct_ssh_pk).unwrap(), BOB);
    assert_eq!(check_ssh_canonical_account(&bob_orphan_dk_pk).unwrap(), BOB);
    assert_eq!(check_ssh_file(&bob_file_ssh_pk).unwrap(), BOB);

    // Canonical org & team membership removed for Alice, preserved for Bob.
    op_node.runtime().block_on(async {
        let orgs = op_node.read_organisations_in(&op_req).await.unwrap();
        let org = orgs.iter().find(|o| o.number == org_num).unwrap();
        assert!(!org.members.contains_key(&ALICE));
        assert_eq!(org.members.get(&BOB), Some(&OrganisationRole::Member));

        let teams = op_node.read_teams_in(&op_req).await.unwrap();
        let team = teams.iter().find(|t| t.number == team_num).unwrap();
        assert!(!team.members.contains(&ALICE));
        assert!(team.members.contains(&BOB));
    });

    // A durable deprovisioned state requires explicit reactivation before any
    // fresh credential can be issued, including through the trusted operator API.
    let fresh_pat = || CreateAccountTokenRequest {
        account_number: alice_acct,
        explicit_number: Some(PrincipalTokenNumber::try_new(99).unwrap()),
        scopes: vec!["read".to_owned()],
        ref_scope_spec: "all".to_owned(),
        expires_at: None,
        label: "reactivated-pat".to_owned(),
    };
    assert!(
        op_node
            .runtime()
            .block_on(op_node.create_account_token_in(
                &op_req,
                &op_session(ADMIN, "post-deprov-fresh-pat"),
                fresh_pat(),
                limits,
            ))
            .is_err(),
        "deprovisioned principals must not receive fresh credentials"
    );
    assert!(
        op_node
            .runtime()
            .block_on(op_node.read_principal_tokens_in(&op_req))
            .unwrap()
            .iter()
            .all(|token| token.number.get() != 99),
        "refused issuance must publish no credential"
    );

    let replay = op_node
        .runtime()
        .block_on(op_node.deprovision_principal_in(
            &op_req,
            &op_session(ADMIN, "deprov-alice-001"),
            &deprov_params,
            limits,
        ))
        .expect("idempotent rerun must return original receipt verbatim");
    assert!(replay.idempotent_replay);
    assert_eq!(replay.receipt, receipt.receipt);

    // === MEMBERSHIP-ONLY REACTIVATION: restores Org & Team ONLY, NEVER any revoked credential ===
    let react = op_node
        .runtime()
        .block_on(op_node.reactivate_principal_in(
            &op_req,
            &op_session(ADMIN, "react-alice-001"),
            ALICE,
            "rehired".to_owned(),
            limits,
        ))
        .expect("reactivation of deprovisioned Alice must succeed");
    assert!(!react.idempotent_replay);
    assert_eq!(react.record.restored_organisations.len(), 1);
    assert_eq!(react.record.restored_organisations[0].organisation, org_num);
    assert_eq!(
        react.record.restored_organisations[0].role,
        OrganisationRole::Member
    );
    assert_eq!(react.record.restored_teams, vec![team_num]);

    // Idempotent reactivation replay returns verbatim.
    let react_replay = op_node
        .runtime()
        .block_on(op_node.reactivate_principal_in(
            &op_req,
            &op_session(ADMIN, "react-alice-001"),
            ALICE,
            "rehired".to_owned(),
            limits,
        ))
        .unwrap();
    assert!(react_replay.idempotent_replay);
    assert_eq!(react_replay.record, react.record);

    // Reactivation admits a fresh issuance. Replaying the earlier deprovision
    // receipt must still return the original result and leave this new PAT alone.
    let post_reactivation_pat = op_node
        .runtime()
        .block_on(op_node.create_account_token_in(
            &op_req,
            &op_session(ADMIN, "post-reactivation-fresh-pat"),
            fresh_pat(),
            limits,
        ))
        .expect("explicit reactivation must allow fresh credentials");
    let replay_after_reactivation = op_node
        .runtime()
        .block_on(op_node.deprovision_principal_in(
            &op_req,
            &op_session(ADMIN, "deprov-alice-001"),
            &deprov_params,
            limits,
        ))
        .unwrap();
    assert!(replay_after_reactivation.idempotent_replay);
    assert_eq!(replay_after_reactivation.receipt, receipt.receipt);
    assert!(
        op_node
            .runtime()
            .block_on(op_node.read_principal_tokens_in(&op_req))
            .unwrap()
            .iter()
            .find(|token| token.number == post_reactivation_pat.number)
            .unwrap()
            .is_active(),
        "receipt replay must leave credentials issued after reactivation intact"
    );

    // Org & team restored for Alice...
    op_node.runtime().block_on(async {
        let orgs = op_node.read_organisations_in(&op_req).await.unwrap();
        let org = orgs.iter().find(|o| o.number == org_num).unwrap();
        assert_eq!(org.members.get(&ALICE), Some(&OrganisationRole::Member));
        let teams = op_node.read_teams_in(&op_req).await.unwrap();
        let team = teams.iter().find(|t| t.number == team_num).unwrap();
        assert!(team.members.contains(&ALICE));
    });
    // ...while EVERY previously revoked credential STILL refuses!
    for (label, path, tok) in [
        (
            "Alice revoked session",
            format!("{ROUTE_PATH}/api/v1/account/tokens"),
            alice_session_tok.as_str(),
        ),
        (
            "Alice revoked account PAT",
            format!("{ROUTE_PATH}/info/refs?service=git-upload-pack"),
            alice_acct_pat.as_str(),
        ),
        (
            "Alice revoked orphan PAT",
            format!("{ROUTE_PATH}/info/refs?service=git-upload-pack"),
            alice_orphan_pat_raw.as_str(),
        ),
        (
            "Alice revoked file HTTP token",
            format!("{ROUTE_PATH}/info/refs?service=git-upload-pack"),
            alice_file_http_tok.as_str(),
        ),
        (
            "Alice revoked agent cred",
            format!("{ROUTE_PATH}/api/v1/issues"),
            alice_agent_tok.as_str(),
        ),
    ] {
        let (st, _) = http_call(addr, "GET", &path, Some(tok), None);
        assert_eq!(
            st, 401,
            "{label} must remain refused even after membership-only reactivation"
        );
    }
    assert!(check_ssh_canonical_account(&alice_acct_ssh_pk).is_err());
    assert!(check_ssh_canonical_account(&alice_orphan_dk_pk).is_err());
    assert!(check_ssh_file(&alice_file_ssh_pk).is_err());

    drop(op_req);
    op_node.shutdown().unwrap();
    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    server_handle.join().unwrap().unwrap();
}

#[test]
fn principal_deprovision_full_fanout_sha1() {
    run_full_deprovision_scenario(GitHashAlgorithm::Sha1);
}

#[test]
fn principal_deprovision_full_fanout_sha256() {
    run_full_deprovision_scenario(GitHashAlgorithm::Sha256);
}

#[test]
fn deprovision_incomplete_revocation_returns_typed_containment_failure() {
    let dir = TempDir::new("containment").unwrap();
    let repo_root = dir.path().join("repo");
    fs::create_dir_all(&repo_root).unwrap();
    let locked_dir = dir.path().join("locked");
    fs::create_dir_all(&locked_dir).unwrap();
    let http_creds_path = locked_dir.join("http.creds");

    let node = init_serving_node(&repo_root, REPO_ID, GitHashAlgorithm::Sha1);
    let req = node.request_context();
    let limits = AdmissionLimits::default();

    let planted_tok = "c7".repeat(32);
    let planted_digest = hex_bytes(&sha256_digest(planted_tok.as_bytes()));
    let http_content = format!(
        "frankengit-http-credentials-v4 {} {} {}\n{} {} read all token never\n",
        TENANT,
        REPO_ID,
        node.repository_incarnation_id(),
        planted_digest,
        ALICE,
    );
    write_private_derived_file_atomic(&http_creds_path, http_content.as_bytes()).unwrap();

    // Mode B setup: CAROL is the SOLE owner of Org #2 (cannot be removed until ownership transfers).
    let org2 = OrganisationNumber::try_new(2).unwrap();
    node.runtime().block_on(async {
        node.admit_organisation_durable_in(
            &req,
            &op_session(CAROL, "org-2-create-sole-owner"),
            &OrganisationCommand {
                number: org2,
                expected_version: ExpectedVersion::NewStream,
                action: OrganisationAction::Create {
                    slug: "solo-org".to_owned(),
                    display_name: "Solo Owner Org".to_owned(),
                    initial_owners: vec![CAROL],
                },
            },
            limits,
        )
        .await
        .unwrap();
    });

    // Mode A1 (root-proof): a symlinked derived credential file is refused fail-closed
    // regardless of whether tests execute as an unprivileged user or root (CAP_DAC_OVERRIDE).
    #[cfg(unix)]
    {
        let symlink_creds = dir.path().join("http.symlink.creds");
        std::os::unix::fs::symlink(&http_creds_path, &symlink_creds).unwrap();
        let params_sym = DeprovisionPrincipalRequest {
            target_principal: ALICE,
            reason: "containment symlink test".to_owned(),
            http_credentials_files: vec![symlink_creds.clone()],
            ssh_deploy_keys_files: Vec::new(),
            target_repositories: Vec::new(),
        };
        let err_sym = node
            .runtime()
            .block_on(node.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "deprov-alice-symlink-1"),
                &params_sym,
                limits,
            ))
            .unwrap_err();
        let PrincipalDeprovisionRefusal::ContainmentFailure(rcpt_sym) = err_sym else {
            panic!("expected ContainmentFailure for symlinked credential file, got {err_sym:?}");
        };
        assert!(!rcpt_sym.receipt.is_complete());
        let expected_sym_loc = format!("file:{}", symlink_creds.display());
        assert!(
            rcpt_sym
                .receipt
                .containment_failures
                .iter()
                .any(|f| f.kind == DeprovisionedCredentialKind::HttpFileToken
                    && f.location == expected_sym_loc),
            "containment failure must name the symlinked credential file: {:?}",
            rcpt_sym.receipt.containment_failures
        );

        // Idempotent replay of the failed key must still report ContainmentFailure verbatim.
        let err_sym_replay = node
            .runtime()
            .block_on(node.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "deprov-alice-symlink-1"),
                &params_sym,
                limits,
            ))
            .unwrap_err();
        let PrincipalDeprovisionRefusal::ContainmentFailure(rcpt_sym_replay) = err_sym_replay
        else {
            panic!("expected ContainmentFailure replay, got {err_sym_replay:?}");
        };
        assert!(rcpt_sym_replay.idempotent_replay);
        assert_eq!(rcpt_sym_replay.receipt, rcpt_sym.receipt);

        // Mode A2 (when DAC permissions are enforced, i.e. non-root): make `locked_dir`
        // read-only (0o500) so atomic credential file rewrite fails and names `planted_digest`.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let _perm_guard = DirPermGuard {
            path: locked_dir.clone(),
            restore_mode: 0o700,
        };
        let probe_path = locked_dir.join(".dac-probe");
        let dac_enforced = match fs::write(&probe_path, b"probe") {
            Ok(()) => {
                let _ = fs::remove_file(&probe_path);
                false
            }
            Err(_) => true,
        };
        let params_a = DeprovisionPrincipalRequest {
            target_principal: ALICE,
            reason: "containment test".to_owned(),
            http_credentials_files: vec![http_creds_path.clone()],
            ssh_deploy_keys_files: Vec::new(),
            target_repositories: Vec::new(),
        };
        if dac_enforced {
            let err_a = node
                .runtime()
                .block_on(node.deprovision_principal_in(
                    &req,
                    &op_session(ADMIN, "deprov-alice-locked-1"),
                    &params_a,
                    limits,
                ))
                .unwrap_err();
            let PrincipalDeprovisionRefusal::ContainmentFailure(rcpt_a) = err_a else {
                panic!("expected ContainmentFailure for unwritable file, got {err_a:?}");
            };
            assert!(!rcpt_a.receipt.is_complete());
            assert!(
                rcpt_a
                    .receipt
                    .containment_failures
                    .iter()
                    .any(|f| f.kind == DeprovisionedCredentialKind::HttpFileToken
                        && f.id_digest == planted_digest),
                "containment failure must name the still-live planted file token digest: {:?}",
                rcpt_a.receipt.containment_failures
            );

            let err_replay = node
                .runtime()
                .block_on(node.deprovision_principal_in(
                    &req,
                    &op_session(ADMIN, "deprov-alice-locked-1"),
                    &params_a,
                    limits,
                ))
                .unwrap_err();
            let PrincipalDeprovisionRefusal::ContainmentFailure(rcpt_replay) = err_replay else {
                panic!("expected ContainmentFailure replay, got {err_replay:?}");
            };
            assert!(rcpt_replay.idempotent_replay);
            assert_eq!(rcpt_replay.receipt, rcpt_a.receipt);
        }

        // Restore write permission and retry against the regular file with a fresh
        // idempotency key -> succeeds completely and strips `planted_digest`!
        fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let ok_retry = node
            .runtime()
            .block_on(node.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "deprov-alice-unlocked-2"),
                &params_a,
                limits,
            ))
            .expect("retry against writable regular credential file must succeed");
        assert!(ok_retry.receipt.is_complete());
        assert!(
            ok_retry
                .receipt
                .revoked_credentials
                .iter()
                .any(|r| r.kind == DeprovisionedCredentialKind::HttpFileToken
                    && r.id_digest == planted_digest)
        );
    }

    // Mode B: CAROL is sole owner of Org #2 -> typed ContainmentFailure naming canonical:org/2!
    let params_b = DeprovisionPrincipalRequest {
        target_principal: CAROL,
        reason: "sole owner deprovision test".to_owned(),
        http_credentials_files: Vec::new(),
        ssh_deploy_keys_files: Vec::new(),
        target_repositories: Vec::new(),
    };
    let err_b = node
        .runtime()
        .block_on(node.deprovision_principal_in(
            &req,
            &op_session(CAROL, "deprov-carol-sole-owner"),
            &params_b,
            limits,
        ))
        .unwrap_err();
    let PrincipalDeprovisionRefusal::ContainmentFailure(rcpt_b) = err_b else {
        panic!("expected ContainmentFailure for sole org owner, got {err_b:?}");
    };
    assert!(
        rcpt_b.receipt.containment_failures.iter().any(|f| f.kind
            == DeprovisionedCredentialKind::OrganisationMembership
            && f.location == "canonical:org/2"),
        "containment failure must explicitly name still-live canonical:org/2: {:?}",
        rcpt_b.receipt.containment_failures
    );

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn deprovision_revokes_multi_repo_collaborators_syncs_capacity_quota_and_validates_reactivation_inputs()
 {
    let dir = TempDir::new("deprov-multi-repo-and-quota").unwrap();
    let repo_root = dir.path().join("repo");
    let extra_root = dir.path().join("extra-repo");
    fs::create_dir_all(&repo_root).unwrap();
    fs::create_dir_all(&extra_root).unwrap();
    let cap_dir = dir.path().join("capacity-state");
    let cfg = NodeConfig::new(repo_root, TENANT, REPO_ID)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_capacity_quota(
            fgit_node::CapacityQuotaConfig::new(cap_dir.clone()).with_fallback_account(ALICE),
        );
    let (mut node, _) = OneNode::init(cfg).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let req = node.request_context();
    let limits = AdmissionLimits::default();

    // Initialize a second independent repository where ALICE is also a collaborator.
    let extra_repo_id = RepositoryId::from_bytes([0x62; 16]);
    let extra_cfg = NodeConfig::new(extra_root.clone(), TENANT, extra_repo_id)
        .with_object_format(GitHashAlgorithm::Sha1);
    let (mut extra_node, _) = OneNode::init(extra_cfg).unwrap();
    extra_node.bring_into_service_at_current_head().unwrap();
    let extra_req = extra_node.request_context();

    // Verify boxed debug future sizes stay well under 8 KiB for default 2 MiB stacks.
    let deprov_probe = DeprovisionPrincipalRequest {
        target_principal: ALICE,
        reason: "size check".to_owned(),
        http_credentials_files: Vec::new(),
        ssh_deploy_keys_files: Vec::new(),
        target_repositories: Vec::new(),
    };
    let probe_sess = op_session(ADMIN, "size-probe");
    assert!(
        std::mem::size_of_val(&node.deprovision_principal_in(
            &req,
            &probe_sess,
            &deprov_probe,
            limits
        )) <= 8 * 1024,
        "deprovision_principal_in future must stay boxed <= 8 KiB"
    );
    assert!(
        std::mem::size_of_val(&node.reactivate_principal_in(
            &req,
            &probe_sess,
            ALICE,
            "size check".to_owned(),
            limits,
        )) <= 8 * 1024,
        "reactivate_principal_in future must stay boxed <= 8 KiB"
    );

    // Create owner ADMIN (account 1) and target ALICE (account 10) in both primary and extra repos.
    for (num, principal, login) in [(1_u64, ADMIN, "admin"), (10_u64, ALICE, "alice")] {
        for (target_node, target_req, tag) in
            [(&node, &req, "primary"), (&extra_node, &extra_req, "extra")]
        {
            let (_, out) = target_node
                .runtime()
                .block_on(target_node.admit_account_durable_in(
                    target_req,
                    &op_session(ADMIN, &format!("acct-{tag}-{num}")),
                    &AccountCommand {
                        number: AccountNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: AccountAction::Create {
                            kind: AccountKind::Human,
                            principal,
                            identity: AccountIdentityKey::ExternalNumericId {
                                provider: "github".to_owned(),
                                external_id: 5000 + num,
                                login: login.to_owned(),
                            },
                        },
                    },
                    limits,
                ))
                .unwrap();
            assert!(
                matches!(out.outcome, DecisionOutcome::Committed { .. }),
                "account {num} creation on {tag} failed: {:?}",
                out.outcome
            );
        }
    }

    // Assign ownership to ADMIN and grant ALICE collaborator access on BOTH primary and extra repos.
    for (target_node, target_req, repo_id, route, tag) in [
        (&node, &req, REPO_ID, "admin/primary-collab.git", "primary"),
        (
            &extra_node,
            &extra_req,
            extra_repo_id,
            "admin/extra-collab.git",
            "extra",
        ),
    ] {
        let (_, own_out) = target_node
            .runtime()
            .block_on(target_node.assign_repository_owner_in(
                target_req,
                &op_session(ADMIN, &format!("own-repo-{tag}")),
                repo_id,
                AccountNumber::try_new(1).unwrap(),
                route.to_owned(),
                limits,
            ))
            .unwrap();
        assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));
        let (_, g_out) = target_node
            .runtime()
            .block_on(target_node.grant_repository_collaborator_in(
                target_req,
                &op_session(ADMIN, &format!("grant-alice-{tag}")),
                repo_id,
                AccountNumber::try_new(10).unwrap(),
                CollaboratorPermission::Write,
                None,
                limits,
            ))
            .unwrap();
        assert!(matches!(g_out.outcome, DecisionOutcome::Committed { .. }));
    }
    drop(extra_req);
    extra_node.shutdown().unwrap();

    // Configure capacity quota with active_agent_credentials_cap = 1 and issue 1 agent cred for ALICE.
    let store = fgit_node::CapacityQuotaStore::open(cap_dir).unwrap();
    store
        .set_account_caps(
            ALICE,
            fgit_node::AccountCapacityCaps {
                active_agent_credentials_cap: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
    let now = now_secs();
    let _cred = node
        .runtime()
        .block_on(node.create_account_agent_credential_in(
            &req,
            &op_session(ALICE, "alice-agent-sync"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(10).unwrap(),
                agent_principal: AGENT_ALICE,
                issued_at: now,
                expires_at: now + 3600,
                operations: ISSUES_READ,
                source_scope: None,
            },
            limits,
        ))
        .expect("issue agent credential for Alice");
    assert_eq!(
        store
            .read_account_usage(ALICE)
            .unwrap()
            .active_agent_credentials,
        1
    );

    // Single deprovision of ALICE must revoke collaborator grants across BOTH primary and extra repos AND sync capacity quota to 0!
    let receipt = node
        .runtime()
        .block_on(node.deprovision_principal_in(
            &req,
            &op_session(ADMIN, "deprov-alice-multi"),
            &DeprovisionPrincipalRequest {
                target_principal: ALICE,
                reason: "multi-repo offboarding".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: vec![fgit_node::DeprovisionTargetRepository {
                    storage_root: extra_root,
                    tenant_id: TENANT,
                    repository_id: extra_repo_id,
                    object_format: GitHashAlgorithm::Sha1,
                }],
            },
            limits,
        ))
        .expect("deprovision of Alice across primary + extra repos must succeed");
    assert!(receipt.receipt.is_complete());
    let collab_revocations = receipt
        .receipt
        .revoked_credentials
        .iter()
        .filter(|e| e.kind == DeprovisionedCredentialKind::RepositoryCollaborator)
        .count();
    assert_eq!(
        collab_revocations, 2,
        "collaborator grants on both primary and extra repos must be revoked: {:?}",
        receipt.receipt.revoked_credentials
    );
    assert_eq!(
        store
            .read_account_usage(ALICE)
            .unwrap()
            .active_agent_credentials,
        0,
        "deprovisioning must sync capacity-quota active_agent_credentials count to 0"
    );

    // Reactivation must reject control characters in idempotency key and sanitize overlong/control reasons.
    let bad_key_err = node
        .runtime()
        .block_on(node.reactivate_principal_in(
            &req,
            &op_session(ADMIN, "bad\nkey"),
            ALICE,
            "return".to_owned(),
            limits,
        ))
        .unwrap_err();
    assert!(
        matches!(bad_key_err, PrincipalDeprovisionRefusal::InvalidInput(_)),
        "control char in reactivation idempotency key must fail InvalidInput, got {bad_key_err:?}"
    );

    let overlong_reason = format!("rehire\r\n{}", "x".repeat(400));
    let react = node
        .runtime()
        .block_on(node.reactivate_principal_in(
            &req,
            &op_session(ADMIN, "react-alice-sanitized"),
            ALICE,
            overlong_reason,
            limits,
        ))
        .expect("reactivation with sanitized overlong/control reason must succeed");
    assert!(!react.record.reason.chars().any(char::is_control));
    assert!(react.record.reason.len() <= fgit_forge::event::principal_lifecycle::MAX_REASON_BYTES);

    // After reactivation, ALICE can issue a fresh agent credential within cap = 1 (proving quota freed).
    let _cred_after = node
        .runtime()
        .block_on(node.create_account_agent_credential_in(
            &req,
            &op_session(ALICE, "alice-agent-after-react"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(10).unwrap(),
                agent_principal: AGENT_ALICE,
                issued_at: now + 10,
                expires_at: now + 3600,
                operations: ISSUES_READ,
                source_scope: None,
            },
            limits,
        ))
        .expect(
            "re-issuing agent credential after deprovision+reactivation must succeed within cap=1",
        );
    assert_eq!(
        store
            .read_account_usage(ALICE)
            .unwrap()
            .active_agent_credentials,
        1
    );

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn deprovisioned_principal_lifecycle_fails_closed_across_all_live_auth_and_issuance_paths() {
    use fgit_forge::event::agent_credential::{
        AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, SponsorKind,
    };
    use fgit_identity::agent::agent_credential_id;
    use fgit_identity::deploy_key::DeployKeyRefusal;
    use fgit_node::{AccountOperationRefusal, NodeReceiveTransportRefusal};
    use fgit_ssh::AuthRefusal;
    use fgit_types::RefusalCode;

    let tmp = TempDir::new("deprov-defense-in-depth").unwrap();
    let id_dir = tmp.path().join("identity");
    let repo_b_dir = tmp.path().join("repo-b");
    let repo_b_id = RepositoryId::from_bytes([0x2B; 16]);
    let limits = AdmissionLimits::default();
    let now = now_secs();

    let id_node = init_serving_node(&id_dir, REPO_ID, GitHashAlgorithm::Sha1);
    let id_cfg = IdentityAuthorityConfig::new(id_dir, TENANT, REPO_ID, GitHashAlgorithm::Sha1);
    let (mut repo_b, _) = OneNode::init(
        NodeConfig::new(repo_b_dir, TENANT, repo_b_id)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_identity_authority(id_cfg),
    )
    .expect("init repo B");
    repo_b.bring_into_service_at_current_head().unwrap();

    let id_req = id_node.request_context();
    let b_req = repo_b.request_context();

    // Create accounts for ALICE (#1) and BOB (#2) on identity_node.
    for (num, principal, login, key) in [
        (1_u64, ALICE, "alice", "acct-alice"),
        (2_u64, BOB, "bob", "acct-bob"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &op_session(ADMIN, key),
                &AccountCommand {
                    number: AccountNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::ExternalNumericId {
                            provider: "github".to_owned(),
                            external_id: 9000 + num,
                            login: login.to_owned(),
                        },
                    },
                },
                limits,
            ))
            .expect("create account");
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Assign REPO_ID ownership to ALICE (#1) and grant BOB (#2) Write collaborator
    // access so PAT authentication checks our Deprovisioned gate (not unowned-repo refusal!).
    let (_, own_out) = id_node
        .runtime()
        .block_on(id_node.assign_repository_owner_in(
            &id_req,
            &op_session(ADMIN, "own-repo-id"),
            REPO_ID,
            AccountNumber::try_new(1).unwrap(),
            "acme/id-repo".to_owned(),
            limits,
        ))
        .expect("assign REPO_ID to ALICE");
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));
    let (_, collab_out) = id_node
        .runtime()
        .block_on(id_node.grant_repository_collaborator_in(
            &id_req,
            &op_session(ALICE, "grant-bob-collab"),
            REPO_ID,
            AccountNumber::try_new(2).unwrap(),
            CollaboratorPermission::Write,
            None,
            limits,
        ))
        .expect("grant BOB collaborator on REPO_ID");
    assert!(matches!(
        collab_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Mint a permitted-twin PAT for BOB on identity_node.
    let bob_pat = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(BOB, "bob-pat-1"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(1).unwrap()),
                scopes: vec!["read".to_owned(), "receive".to_owned()],
                label: "bob-pat".to_owned(),
                ref_scope_spec: String::new(),
                expires_at: None,
            },
            limits,
        ))
        .expect("mint bob PAT");

    // On separate repo_b (NOT passed in target_repositories during deprovision!):
    // 1. Canonical SSH deploy keys for ALICE and BOB.
    let key_alice = test_pubkey(0xA1);
    let key_bob = test_pubkey(0xB2);
    for (num, principal, pk, label, idem) in [
        (1_u64, ALICE, key_alice, "alice-dk", "dk-alice"),
        (2_u64, BOB, key_bob, "bob-dk", "dk-bob"),
    ] {
        let (_, out) = repo_b
            .runtime()
            .block_on(repo_b.admit_deploy_key_durable_in(
                &b_req,
                &op_session(ADMIN, idem),
                &DeployKeyCommand {
                    number: DeployKeyNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: DeployKeyAction::Create {
                        principal,
                        public_key: pk,
                        scope_bits: DEPLOY_KEY_SCOPE_ALL,
                        ref_scope_spec: String::new(),
                        label: label.to_owned(),
                    },
                },
                limits,
            ))
            .expect("create deploy key on repo_b");
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // 2. Sponsored agent credentials on repo_b:
    //    (a) sponsor = ALICE, agent = AGENT_ALICE (sponsor deprovisioned)
    //    (b) sponsor = BOB,   agent = AGENT_DEPROV (agent principal deprovisioned;
    //        distinct from human sponsors per sponsor/agent disjointness)
    //    (c) sponsor = BOB,   agent = AGENT_BOB (permitted twin)
    let agent_deprov = PrincipalId::from_bytes([0x53; 16]);
    let mint_repo_b_agent = |sponsor: PrincipalId, agent: PrincipalId, idem: &str| -> String {
        let raw_token = format!("fgagent_{}", hex_bytes(&sha256_digest(idem.as_bytes())));
        let cred_id = agent_credential_id(raw_token.as_bytes()).unwrap();
        let grant = AgentCredentialGrant {
            agent,
            sponsor,
            sponsor_kind: SponsorKind::Human,
            tenant: TENANT,
            repository: repo_b_id,
            incarnation: repo_b.repository_incarnation_id(),
            issued_at: now.saturating_sub(5),
            expires_at: now + 3600,
            operations: ISSUES_READ,
        };
        let cmd = AgentCredentialCommand {
            id: cred_id,
            expected_version: ExpectedVersion::NewStream,
            action: AgentCredentialAction::issuance(grant, None),
        };
        let (_, out) = repo_b
            .runtime()
            .block_on(repo_b.admit_agent_credential_durable_in(
                &b_req,
                &op_session(sponsor, idem),
                &cmd,
                limits,
            ))
            .expect("mint repo_b agent credential");
        assert!(
            matches!(out.outcome, DecisionOutcome::Committed { .. }),
            "expected Committed for {idem}, got {:?}",
            out.outcome
        );
        raw_token
    };
    let tok_sponsor_alice = mint_repo_b_agent(ALICE, AGENT_ALICE, "ag-sponsor-alice");
    let tok_agent_deprov = mint_repo_b_agent(BOB, agent_deprov, "ag-agent-deprov");
    let tok_bob_control = mint_repo_b_agent(BOB, AGENT_BOB, "ag-bob-control");

    // Pre-mint an unrevoked standalone PAT for ALICE on repo_b (deliberately
    // omitted from target_repositories) so it survives fan-out and tests
    // live-auth fail-closed enforcement through identity_authority.
    let surviving_pat = format!("{PRINCIPAL_TOKEN_PREFIX}{}", "ab".repeat(32));
    let (_, pat_pre_out) = repo_b
        .runtime()
        .block_on(repo_b.admit_principal_token_durable_in(
            &b_req,
            &op_session(ADMIN, "surviving-pat-alice-pre"),
            &PrincipalTokenCommand {
                number: PrincipalTokenNumber::try_new(99).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PrincipalTokenAction::Create {
                    principal: ALICE,
                    token_sha256: sha256_digest(surviving_pat.as_bytes()),
                    scopes: vec!["read".to_owned()],
                    ref_scope_spec: String::new(),
                    expires_at: None,
                    label: "surviving-pat".to_owned(),
                },
            },
            limits,
        ))
        .expect("admit standalone PAT fixture on repo_b");
    assert!(matches!(pat_pre_out.outcome, DecisionOutcome::Committed { .. }));
    repo_b
        .runtime()
        .block_on(repo_b.authenticate_principal_token_in(&b_req, surviving_pat.as_bytes(), now))
        .expect("ALICE standalone PAT on repo_b must authenticate before deprovision");

    // Pre-deprovision baseline: ALL keys and agent credentials on repo_b succeed!
    let dk_auth = CanonicalDeployKeyAuthorizer::for_node(&repo_b, None);
    assert!(
        dk_auth
            .authorize_command_grant(&key_alice, repo_b_id, SshGitService::ReceivePack)
            .is_ok(),
        "ALICE deploy key must work before deprovision"
    );
    assert!(
        dk_auth
            .authorize_command_grant(&key_bob, repo_b_id, SshGitService::ReceivePack)
            .is_ok(),
        "BOB deploy key must work before deprovision"
    );
    for (label, tok) in [
        ("sponsor=ALICE", &tok_sponsor_alice),
        ("agent=AGENT_DEPROV", &tok_agent_deprov),
        ("control=BOB", &tok_bob_control),
    ] {
        let key = IdempotencyKey::new(format!("pre-{label}").into_bytes()).unwrap();
        repo_b
            .runtime()
            .block_on(repo_b.authenticate_agent_request_in(
                &b_req,
                tok.as_bytes(),
                &key,
                ISSUES_READ,
                [0x11; 32],
                1024,
                1024,
            ))
            .unwrap_or_else(|e| panic!("{label} must authenticate before deprovision: {e:?}"));
    }

    // Deprovision ALICE and AGENT_DEPROV on identity_node ONLY (deliberately
    // omitting repo_b from target_repositories!).
    for (target, idem, reason) in [
        (ALICE, "deprov-alice-only-id", "offboard alice"),
        (agent_deprov, "deprov-agent-only-id", "offboard agent"),
    ] {
        let receipt = id_node
            .runtime()
            .block_on(id_node.deprovision_principal_in(
                &id_req,
                &op_session(ADMIN, idem),
                &DeprovisionPrincipalRequest {
                    target_principal: target,
                    reason: reason.to_owned(),
                    http_credentials_files: vec![],
                    ssh_deploy_keys_files: vec![],
                    target_repositories: vec![],
                },
                limits,
            ))
            .expect("deprovision target on identity_node");
        assert!(receipt.receipt.containment_failures.is_empty());
    }

    // 1. Cross-repo unrevoked deploy key for ALICE MUST fail closed via identity_authority!
    let dk_err = dk_auth
        .authorize_command_grant(&key_alice, repo_b_id, SshGitService::ReceivePack)
        .unwrap_err();
    assert!(
        matches!(dk_err, AuthRefusal::DeployKey(DeployKeyRefusal::Revoked)),
        "deprovisioned ALICE deploy key on un-fanned repo_b must fail Revoked, got {dk_err:?}"
    );
    // Permitted twin: BOB deploy key still works!
    assert!(
        dk_auth
            .authorize_command_grant(&key_bob, repo_b_id, SshGitService::ReceivePack)
            .is_ok(),
        "BOB deploy key must keep working after ALICE deprovision"
    );

    // 2. Cross-repo unrevoked agent credentials where sponsor OR agent is deprovisioned MUST fail closed!
    for (label, tok) in [
        ("sponsor=ALICE", &tok_sponsor_alice),
        ("agent=AGENT_DEPROV", &tok_agent_deprov),
    ] {
        let key = IdempotencyKey::new(format!("post-{label}").into_bytes()).unwrap();
        let err = repo_b
            .runtime()
            .block_on(repo_b.authenticate_agent_request_in(
                &b_req,
                tok.as_bytes(),
                &key,
                ISSUES_READ,
                [0x22; 32],
                1024,
                1024,
            ))
            .err()
            .expect("deprovisioned agent cred must be refused");
        assert!(
            matches!(err, NodeReceiveTransportRefusal::Unauthenticated),
            "deprovisioned {label} agent cred on un-fanned repo_b must fail Unauthenticated, got {err:?}"
        );
    }
    // Permitted twin: BOB's agent credential still works!
    repo_b
        .runtime()
        .block_on(repo_b.authenticate_agent_request_in(
            &b_req,
            tok_bob_control.as_bytes(),
            &IdempotencyKey::new(b"post-control-bob".to_vec()).unwrap(),
            ISSUES_READ,
            [0x22; 32],
            1024,
            1024,
        ))
        .expect("BOB control agent cred must keep working");

    // 3. Surviving unrevoked standalone PAT for deprovisioned ALICE MUST fail closed on live auth,
    //    AND minting a new standalone PAT for deprovisioned ALICE MUST be refused at admission!
    let pat_err = repo_b
        .runtime()
        .block_on(repo_b.authenticate_principal_token_in(
            &b_req,
            surviving_pat.as_bytes(),
            now,
        ))
        .err()
        .expect("surviving PAT on un-fanned repo_b must be refused");
    assert!(
        matches!(pat_err, NodeReceiveTransportRefusal::Unauthenticated),
        "surviving PAT for deprovisioned ALICE must fail Unauthenticated, got {pat_err:?}"
    );
    let post_deprov_pat = format!("{PRINCIPAL_TOKEN_PREFIX}{}", "ac".repeat(32));
    let (_, pat_out) = id_node
        .runtime()
        .block_on(id_node.admit_principal_token_durable_in(
            &id_req,
            &op_session(ADMIN, "surviving-pat-alice"),
            &PrincipalTokenCommand {
                number: PrincipalTokenNumber::try_new(99).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PrincipalTokenAction::Create {
                    principal: ALICE,
                    token_sha256: sha256_digest(post_deprov_pat.as_bytes()),
                    scopes: vec!["read".to_owned()],
                    ref_scope_spec: String::new(),
                    expires_at: None,
                    label: "blocked-pat-after-deprov".to_owned(),
                },
            },
            limits,
        ))
        .expect("admit standalone PAT refusal check");
    assert!(
        matches!(
            pat_out.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ),
        "minting a standalone PAT for deprovisioned ALICE must refuse at admission, got {:?}",
        pat_out.outcome
    );
    // Permitted twin: BOB's PAT still authenticates!
    id_node
        .runtime()
        .block_on(id_node.authenticate_principal_token_for_target_in(
            &id_req,
            bob_pat.raw_token.as_bytes(),
            now,
            REPO_ID,
        ))
        .expect("BOB PAT must still authenticate");

    // 4. Credential minting while ALICE is Deprovisioned MUST be refused across all account APIs!
    let mint_pat_err = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ALICE, "mint-pat-while-deprov"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(100).unwrap()),
                scopes: vec!["read".to_owned()],
                label: "blocked".to_owned(),
                ref_scope_spec: String::new(),
                expires_at: None,
            },
            limits,
        ))
        .err()
        .expect("deprovisioned PAT mint must be refused");
    assert!(
        matches!(
            mint_pat_err,
            AccountOperationRefusal::InvalidLifecycleTransition { ref state, .. }
                if state == "deprovisioned"
        ),
        "deprovisioned ALICE must not mint PAT, got {mint_pat_err:?}"
    );

    let mint_agent_sponsor_err = id_node
        .runtime()
        .block_on(id_node.create_account_agent_credential_in(
            &id_req,
            &op_session(ALICE, "mint-ag-sponsor-deprov"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                agent_principal: AGENT_ALICE,
                issued_at: now,
                expires_at: now + 3600,
                operations: ISSUES_READ,
                source_scope: None,
            },
            limits,
        ))
        .err()
        .expect("deprovisioned sponsor agent mint must be refused");
    assert!(
        matches!(
            mint_agent_sponsor_err,
            AccountOperationRefusal::InvalidLifecycleTransition { ref state, .. }
                if state == "deprovisioned"
        ),
        "deprovisioned sponsor ALICE must not mint agent cred, got {mint_agent_sponsor_err:?}"
    );

    let mint_agent_target_err = id_node
        .runtime()
        .block_on(id_node.create_account_agent_credential_in(
            &id_req,
            &op_session(BOB, "mint-ag-target-deprov"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                agent_principal: ALICE,
                issued_at: now,
                expires_at: now + 3600,
                operations: ISSUES_READ,
                source_scope: None,
            },
            limits,
        ))
        .err()
        .expect("deprovisioned agent target mint must be refused");
    assert!(
        matches!(
            mint_agent_target_err,
            AccountOperationRefusal::InvalidLifecycleTransition { ref state, .. }
                if state == "deprovisioned"
        ),
        "BOB must not mint agent cred for deprovisioned agent ALICE, got {mint_agent_target_err:?}"
    );

    let ses_tok = generate_account_session_token();
    let start_ses_err = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "start-ses-while-deprov"),
            &AccountCommand {
                number: AccountNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(
                    fgit_forge::AggregateVersion::try_new(1).unwrap(),
                ),
                action: AccountAction::StartSession {
                    session_id: 1,
                    token_sha256: sha256_digest(ses_tok.as_bytes()),
                    strength_tag: AuthenticationStrength::SingleFactor.tag(),
                    issued_at: now,
                    expires_at: now + 3600,
                    label: "blocked-ses".to_owned(),
                },
            },
            limits,
        ))
        .unwrap_err();
    assert!(
        matches!(
            start_ses_err,
            NodeReceiveTransportRefusal::Admission(ref e)
                if matches!(
                    e.as_ref(),
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::AgentIdentityRevoked
                    )
                )
        ),
        "StartSession for deprovisioned ALICE must refuse with AgentIdentityRevoked, got {start_ses_err:?}"
    );

    let add_ssh_err = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "add-ssh-while-deprov"),
            &AccountCommand {
                number: AccountNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(
                    fgit_forge::AggregateVersion::try_new(1).unwrap(),
                ),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: test_pubkey(0xCC),
                    label: "blocked-ssh".to_owned(),
                },
            },
            limits,
        ))
        .unwrap_err();
    assert!(
        matches!(
            add_ssh_err,
            NodeReceiveTransportRefusal::Admission(ref e)
                if matches!(
                    e.as_ref(),
                    fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                        RefusalCode::AgentIdentityRevoked
                    )
                )
        ),
        "AddSshKey for deprovisioned ALICE must refuse with AgentIdentityRevoked, got {add_ssh_err:?}"
    );

    // 5. Permitted twin: reactivate ALICE -> fresh PAT and agent credential minting succeed!
    id_node
        .runtime()
        .block_on(id_node.reactivate_principal_in(
            &id_req,
            &op_session(ADMIN, "reactivate-alice-did"),
            ALICE,
            "rehire".to_owned(),
            limits,
        ))
        .expect("reactivate ALICE");

    let fresh_pat = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ALICE, "mint-pat-after-react"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(101).unwrap()),
                scopes: vec!["read".to_owned()],
                label: "fresh-pat".to_owned(),
                ref_scope_spec: String::new(),
                expires_at: None,
            },
            limits,
        ))
        .expect("reactivated ALICE can mint fresh PAT");
    id_node
        .runtime()
        .block_on(id_node.authenticate_principal_token_for_target_in(
            &id_req,
            fresh_pat.raw_token.as_bytes(),
            now,
            REPO_ID,
        ))
        .expect("fresh PAT after reactivation must authenticate");

    drop(dk_auth);
    drop(b_req);
    drop(id_req);
    repo_b.shutdown().unwrap();
    id_node.shutdown().unwrap();
}

#[test]
fn deprovisioned_principal_cannot_be_resurrected_via_stale_fallback_files_split_deploy_keys_or_ssh_export()
 {
    use fgit_identity::deploy_key::DeployKeyRefusal;
    use fgit_ssh::AuthRefusal;

    const ID_REPO: RepositoryId = RepositoryId::from_bytes([0x60; 16]);
    const PRIV_REPO: RepositoryId = RepositoryId::from_bytes([0x61; 16]);
    const PUB_REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
    const UNCONTROLLED_REPO: RepositoryId = RepositoryId::from_bytes([0x63; 16]);
    const PRIV_ROUTE: &str = "/acme/priv-fallback.git";
    const PUB_ROUTE: &str = "/acme/pub-fallback.git";
    const UNCONTROLLED_ROUTE: &str = "/acme/uncontrolled-fallback.git";
    const ABSENT_ROUTE: &str = "/acme/absent-fallback.git";

    let raw_http = |addr: SocketAddr, path: &str, bearer: Option<&str>| -> (u16, Vec<u8>, String) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let auth_line = match bearer {
            Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_line}Content-Length: 0\r\nConnection: close\r\n\r\n",
            addr.port()
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.to_owned());
        (status, raw, body)
    };

    let dir = TempDir::new("fallback-resurrection").unwrap();
    let fmt = GitHashAlgorithm::Sha1;
    let limits = AdmissionLimits::default();

    let id_root = dir.path().join("id");
    let priv_root = dir.path().join("priv");
    let pub_root = dir.path().join("pub");
    let unc_root = dir.path().join("uncontrolled");

    let id_node = init_serving_node(&id_root, ID_REPO, fmt);
    let priv_node = init_serving_node(&priv_root, PRIV_REPO, fmt);
    let pub_node = init_serving_node(&pub_root, PUB_REPO, fmt);
    let unc_node = init_serving_node(&unc_root, UNCONTROLLED_REPO, fmt);

    let alice_acct_ssh = test_pubkey(0xA1);
    let bob_acct_ssh = test_pubkey(0xB1);
    let alice_dk_pk = test_pubkey(0xA2);
    let bob_dk_pk = test_pubkey(0xB2);
    let alice_fb_pk = test_pubkey(0xA3);
    let bob_fb_pk = test_pubkey(0xB3);

    // 1. Provision Alice (owner) & Bob (Write collaborator) in shared identity authority.
    let id_req = id_node.request_context();
    id_node.runtime().block_on(async {
        for (num, principal, handle, ssh_pk) in [
            (1_u64, ALICE, "alice", alice_acct_ssh),
            (2_u64, BOB, "bob", bob_acct_ssh),
        ] {
            let (_, out) = id_node
                .admit_account_durable_in(
                    &id_req,
                    &op_session(ADMIN, &format!("create-acct-{num}")),
                    &AccountCommand {
                        number: AccountNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: AccountAction::Create {
                            principal,
                            kind: AccountKind::Human,
                            identity: AccountIdentityKey::OperatorHandle {
                                handle: handle.to_owned(),
                            },
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
            let (_, out) = id_node
                .admit_account_durable_in(
                    &id_req,
                    &op_session(ADMIN, &format!("add-ssh-{num}")),
                    &AccountCommand {
                        number: AccountNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::Exactly(
                            fgit_forge::AggregateVersion::FIRST,
                        ),
                        action: AccountAction::AddSshKey {
                            key_id: 1,
                            public_key: ssh_pk,
                            label: format!("{handle}-ssh"),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }
        // Assign PRIV_REPO (Private) & PUB_REPO (Public) to Alice, grant Bob Write on both.
        // Intentionally leave UNCONTROLLED_REPO unassigned (no ownership/access record).
        for (repo, route, key) in [
            (PRIV_REPO, PRIV_ROUTE, "own-priv"),
            (PUB_REPO, PUB_ROUTE, "own-pub"),
        ] {
            let (_, out) = id_node
                .assign_repository_owner_in(
                    &id_req,
                    &op_session(ADMIN, key),
                    repo,
                    AccountNumber::FIRST,
                    route.into(),
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
            let (_, out) = id_node
                .grant_repository_collaborator_in(
                    &id_req,
                    &op_session(ALICE, &format!("grant-bob-{key}")),
                    repo,
                    AccountNumber::try_new(2).unwrap(),
                    CollaboratorPermission::Write,
                    None,
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }
        let (_, out) = id_node
            .set_repository_visibility_in(
                &id_req,
                &op_session(ALICE, "pub-vis"),
                PUB_REPO,
                RepositoryVisibility::Public,
                None,
                limits,
            )
            .await
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    });
    drop(id_req);

    // 2. Plant repo-local canonical deploy keys on priv_node for Alice and Bob.
    let priv_req = priv_node.request_context();
    priv_node.runtime().block_on(async {
        for (num, principal, pk, label) in [
            (1_u64, ALICE, alice_dk_pk, "alice-dk"),
            (2_u64, BOB, bob_dk_pk, "bob-dk"),
        ] {
            let (_, out) = priv_node
                .admit_deploy_key_durable_in(
                    &priv_req,
                    &op_session(ADMIN, label),
                    &DeployKeyCommand {
                        number: DeployKeyNumber::try_new(num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: DeployKeyAction::Create {
                            principal,
                            public_key: pk,
                            scope_bits: DEPLOY_KEY_SCOPE_ALL,
                            ref_scope_spec: "all".to_owned(),
                            label: label.to_owned(),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        }
    });
    drop(priv_req);

    // 3. Write stale/restored fallback SSH deploy-keys file and HTTP credentials files
    //    containing BOTH Alice and Bob (intentionally NOT passed to deprovision!).
    let ssh_fallback_path = dir.path().join("stale_ssh_deploy_keys");
    let ssh_fallback_body = format!(
        "frankengit-ssh-deploy-keys-v2\n{} {} read,write all\n{} {} read,write all\n",
        hex_bytes(&alice_fb_pk),
        ALICE,
        hex_bytes(&bob_fb_pk),
        BOB,
    );
    write_private_derived_file_atomic(&ssh_fallback_path, ssh_fallback_body.as_bytes()).unwrap();

    let alice_http_tok = "a".repeat(64);
    let bob_http_tok = "b".repeat(64);
    let write_http_creds = |name: &str, node: &OneNode| -> PathBuf {
        let p = dir.path().join(name);
        let body = format!(
            "frankengit-http-credentials-v1 {} {} {}\n{} {} read\n{} {} read\n",
            TENANT,
            node.repository_id(),
            node.repository_incarnation_id(),
            hex_bytes(&sha256_digest(alice_http_tok.as_bytes())),
            ALICE,
            hex_bytes(&sha256_digest(bob_http_tok.as_bytes())),
            BOB,
        );
        write_private_derived_file_atomic(&p, body.as_bytes()).unwrap();
        p
    };
    let priv_creds = write_http_creds("priv.creds", &priv_node);
    let pub_creds = write_http_creds("pub.creds", &pub_node);
    let unc_creds = write_http_creds("unc.creds", &unc_node);

    let id_cfg = IdentityAuthorityConfig {
        storage_root: id_root,
        tenant_id: TENANT,
        repository_id: ID_REPO,
        object_format: fmt,
        expected_incarnation: None,
    };

    // Build SSH CanonicalDeployKeyAuthorizer with fallback file AND `.with_identity_authority`.
    let fallback_auth = Arc::new(
        FileDeployKeyAuthorizer::try_new(ssh_fallback_path, PRIV_REPO, PRIV_REPO).unwrap(),
    );
    let ssh_auth = CanonicalDeployKeyAuthorizer::new(
        NodeConfig::new(priv_root.clone(), TENANT, PRIV_REPO).with_object_format(fmt),
        PRIV_REPO,
        PRIV_REPO,
        Some(fallback_auth),
    )
    .with_identity_authority(id_cfg.clone());

    // Start live multi-repo Smart HTTP server mounting all three repos.
    let services = HttpRepositoryServices::ALL;
    let route_priv =
        HttpRepositoryRoute::try_new(PRIV_ROUTE.into(), &priv_node, &priv_creds, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_pub = HttpRepositoryRoute::try_new(PUB_ROUTE.into(), &pub_node, &pub_creds, services)
        .unwrap()
        .with_identity_authority(id_cfg.clone());
    let route_unc =
        HttpRepositoryRoute::try_new(UNCONTROLLED_ROUTE.into(), &unc_node, &unc_creds, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res = priv_node.serve_http_repositories_until_stopped(
            &listener,
            4,
            vec![route_priv, route_pub, route_unc],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
        );
        let _ = priv_node.shutdown();
        let _ = pub_node.shutdown();
        let _ = unc_node.shutdown();
        res
    });

    // === BEFORE DEPROVISION: prove BOTH Alice & Bob work across every surface ===
    assert_eq!(
        ssh_auth
            .authorize_command(&alice_dk_pk, PRIV_REPO, SshGitService::UploadPack)
            .unwrap(),
        ALICE
    );
    assert_eq!(
        ssh_auth
            .authorize_command(&alice_fb_pk, PRIV_REPO, SshGitService::UploadPack)
            .unwrap(),
        ALICE
    );
    assert_eq!(
        ssh_auth
            .authorize_command(&bob_dk_pk, PRIV_REPO, SshGitService::UploadPack)
            .unwrap(),
        BOB
    );
    assert_eq!(
        ssh_auth
            .authorize_command(&bob_fb_pk, PRIV_REPO, SshGitService::UploadPack)
            .unwrap(),
        BOB
    );
    for route in [PRIV_ROUTE, PUB_ROUTE, UNCONTROLLED_ROUTE] {
        let path = format!("{route}/info/refs?service=git-upload-pack");
        assert_eq!(raw_http(addr, &path, Some(&alice_http_tok)).0, 200);
        assert_eq!(raw_http(addr, &path, Some(&bob_http_tok)).0, 200);
    }
    let (disc_alice_before, _, disc_alice_body) =
        raw_http(addr, "/api/v1/repositories", Some(&alice_http_tok));
    assert_eq!(disc_alice_before, 200);
    assert!(disc_alice_body.contains(PRIV_ROUTE));
    assert!(disc_alice_body.contains(PUB_ROUTE));
    assert!(disc_alice_body.contains(UNCONTROLLED_ROUTE));

    // === DEPROVISION ALICE in shared identity authority ONLY (leaving stale files & priv_node untouched) ===
    let id_req = id_node.request_context();
    let deprov = id_node
        .runtime()
        .block_on(id_node.deprovision_principal_in(
            &id_req,
            &op_session(ADMIN, "deprov-alice-fallback-test"),
            &DeprovisionPrincipalRequest {
                target_principal: ALICE,
                reason: "fallback resurrection test".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            limits,
        ))
        .unwrap();
    assert!(deprov.receipt.is_complete());

    // === IMMEDIATELY AFTER DEPROVISION: ZERO RESURRECTION FOR ALICE, ALL BOB TWINS PERMITTED ===
    // 1. SSH: split-authority repo-local deploy key AND stale fallback file deploy key BOTH fail closed with Revoked!
    assert_eq!(
        ssh_auth.authorize_command(&alice_dk_pk, PRIV_REPO, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked)),
        "split-authority repo-local canonical deploy key for deprovisioned Alice must fail closed"
    );
    assert_eq!(
        ssh_auth.authorize_command(&alice_fb_pk, PRIV_REPO, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked)),
        "stale fallback file SSH deploy key for deprovisioned Alice must fail closed"
    );
    assert_eq!(
        ssh_auth
            .authorize_command(&bob_dk_pk, PRIV_REPO, SshGitService::UploadPack)
            .unwrap(),
        BOB,
        "active Bob canonical deploy key permitted twin"
    );
    assert_eq!(
        ssh_auth
            .authorize_command(&bob_fb_pk, PRIV_REPO, SshGitService::UploadPack)
            .unwrap(),
        BOB,
        "active Bob fallback file SSH deploy key permitted twin"
    );

    // 2. HTTP: stale file HTTP token for Alice refused 401 on Private (byte-identical to absent!),
    //    Public (no silent fallback to anonymous read!), Uncontrolled, AND /api/v1/repositories!
    let (priv_st, priv_raw, _) = raw_http(
        addr,
        &format!("{PRIV_ROUTE}/info/refs?service=git-upload-pack"),
        Some(&alice_http_tok),
    );
    let (absent_st, absent_raw, _) = raw_http(
        addr,
        &format!("{ABSENT_ROUTE}/info/refs?service=git-upload-pack"),
        Some(&alice_http_tok),
    );
    assert_eq!(priv_st, 401);
    assert_eq!(absent_st, 401);
    assert_eq!(
        priv_raw, absent_raw,
        "deprovisioned Alice file token on private repo must match absent route byte-for-byte"
    );
    assert_eq!(
        raw_http(
            addr,
            &format!("{PUB_ROUTE}/info/refs?service=git-upload-pack"),
            Some(&alice_http_tok),
        )
        .0,
        401,
        "deprovisioned Alice file token on public repo must refuse 401, not fall back to anonymous"
    );
    assert_eq!(
        raw_http(
            addr,
            &format!("{PUB_ROUTE}/info/refs?service=git-upload-pack"),
            None,
        )
        .0,
        200,
        "anonymous read permitted twin on public repo must remain 200"
    );
    assert_eq!(
        raw_http(
            addr,
            &format!("{UNCONTROLLED_ROUTE}/info/refs?service=git-upload-pack"),
            Some(&alice_http_tok),
        )
        .0,
        401,
        "deprovisioned Alice file token on uncontrolled repo must refuse 401"
    );
    let (disc_alice_after, _, disc_alice_after_body) =
        raw_http(addr, "/api/v1/repositories", Some(&alice_http_tok));
    assert_eq!(
        disc_alice_after, 401,
        "deprovisioned Alice file token on /api/v1/repositories must refuse 401: {disc_alice_after_body}"
    );

    // Permitted twins for Bob across every HTTP surface & discovery!
    for route in [PRIV_ROUTE, PUB_ROUTE, UNCONTROLLED_ROUTE] {
        let path = format!("{route}/info/refs?service=git-upload-pack");
        let (st, _, body) = raw_http(addr, &path, Some(&bob_http_tok));
        assert_eq!(st, 200, "active Bob file token on {route}: {body}");
    }
    let (disc_bob_after, _, disc_bob_body) =
        raw_http(addr, "/api/v1/repositories", Some(&bob_http_tok));
    assert_eq!(disc_bob_after, 200);
    assert!(disc_bob_body.contains(PRIV_ROUTE));
    assert!(disc_bob_body.contains(PUB_ROUTE));
    assert!(disc_bob_body.contains(UNCONTROLLED_ROUTE));

    // 3. SSH derived-file export (`render_ssh_deploy_keys_v2_in`) excludes deprovisioned Alice
    //    for BOTH account SSH keys and repo-local deploy keys while retaining active Bob!
    let exported_id_ssh = id_node
        .runtime()
        .block_on(id_node.render_ssh_deploy_keys_v2_in(&id_req, PRIV_REPO))
        .unwrap();
    assert!(
        !exported_id_ssh.contains(&hex_bytes(&alice_acct_ssh)),
        "deprovisioned owner Alice's account SSH key must be omitted from SSH export: {exported_id_ssh}"
    );
    let mut priv_export_node = OneNode::open_existing(
        NodeConfig::new(priv_root, TENANT, PRIV_REPO)
            .with_object_format(fmt)
            .with_identity_authority(id_cfg),
    )
    .unwrap();
    priv_export_node
        .bring_into_service_at_current_head()
        .unwrap();
    let priv_export_req = priv_export_node.request_context();
    let exported_dk_ssh = priv_export_node
        .runtime()
        .block_on(priv_export_node.render_ssh_deploy_keys_v2_in(&priv_export_req, PRIV_REPO))
        .unwrap();
    assert!(
        !exported_dk_ssh.contains(&hex_bytes(&alice_dk_pk)),
        "deprovisioned Alice's deploy key must be omitted from SSH export: {exported_dk_ssh}"
    );
    assert!(
        exported_dk_ssh.contains(&hex_bytes(&bob_dk_pk)),
        "active Bob's deploy key permitted twin must remain in SSH export: {exported_dk_ssh}"
    );

    drop(priv_export_req);
    priv_export_node.shutdown().unwrap();
    drop(id_req);
    drop(ssh_auth);
    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server_handle.join().unwrap();
    id_node.shutdown().unwrap();
}

mod secondary_repositories {
    use super::*;
    use fgit_forge::event::principal_lifecycle::{
        MAX_CONTAINMENT_FAILURES_PER_RECEIPT, PrincipalLifecycleStatus,
    };
    use fgit_node::{DeprovisionTargetRepository, NodeReceiveTransportRefusal};
    use fgit_types::RefusalCode;

    struct Credentials {
        principal: PrincipalId,
        account: AccountNumber,
        session: String,
        pat: String,
        account_key: [u8; 32],
        deploy_key: [u8; 32],
        agent: String,
    }

    fn assert_decision(outcome: DecisionOutcome, permitted: bool) {
        if permitted {
            assert!(
                matches!(outcome, DecisionOutcome::Committed { .. }),
                "{outcome:?}"
            );
        } else {
            assert!(
                matches!(
                    outcome,
                    DecisionOutcome::Refused {
                        code: RefusalCode::ProtectedRefTransitionDenied,
                        ..
                    }
                ),
                "{outcome:?}"
            );
        }
    }

    async fn try_account_action(
        node: &OneNode,
        number: AccountNumber,
        action: AccountAction,
        key: &str,
    ) -> Result<DecisionOutcome, NodeReceiveTransportRefusal> {
        let req = node.command_request_context(None);
        let expected_version = node
            .read_account_in(&req, number)
            .await
            .unwrap()
            .map_or(ExpectedVersion::NewStream, |account| {
                ExpectedVersion::Exactly(account.version)
            });
        node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, key),
            &AccountCommand {
                number,
                expected_version,
                action,
            },
            AdmissionLimits::default(),
        )
        .await
        .map(|(_, terminal)| terminal.outcome)
    }

    async fn account_action(
        node: &OneNode,
        number: AccountNumber,
        action: AccountAction,
        key: &str,
    ) -> DecisionOutcome {
        try_account_action(node, number, action, key).await.unwrap()
    }

    async fn create_pat(
        node: &OneNode,
        principal: PrincipalId,
        number: u64,
        raw: &str,
        key: &str,
    ) -> DecisionOutcome {
        let req = node.command_request_context(None);
        node.admit_principal_token_durable_in(
            &req,
            &op_session(ADMIN, key),
            &PrincipalTokenCommand {
                number: PrincipalTokenNumber::try_new(number).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PrincipalTokenAction::Create {
                    principal,
                    token_sha256: sha256_digest(raw.as_bytes()),
                    scopes: vec!["read".to_owned()],
                    ref_scope_spec: "all".to_owned(),
                    expires_at: None,
                    label: "cross-repository token".to_owned(),
                },
            },
            AdmissionLimits::default(),
        )
        .await
        .unwrap()
        .1
        .outcome
    }

    fn seed_principals(node: &OneNode, repository: RepositoryId) -> Vec<Credentials> {
        let req = node.command_request_context(None);
        let limits = AdmissionLimits::default();
        let now = now_secs();
        node.runtime().block_on(async {
            for (number, principal, handle) in
                [(1, ADMIN, "admin"), (2, ALICE, "alice"), (3, BOB, "bob")]
            {
                assert_decision(
                    account_action(
                        node,
                        AccountNumber::try_new(number).unwrap(),
                        AccountAction::Create {
                            principal,
                            kind: AccountKind::Human,
                            identity: AccountIdentityKey::OperatorHandle {
                                handle: handle.to_owned(),
                            },
                        },
                        &format!("cross-account-{number}"),
                    )
                    .await,
                    true,
                );
            }
            node.assign_repository_owner_in(
                &req,
                &op_session(ADMIN, "cross-owner"),
                repository,
                AccountNumber::try_new(1).unwrap(),
                format!("/{repository}.git"),
                limits,
            )
            .await
            .unwrap();
            let organisation = OrganisationNumber::try_new(1).unwrap();
            let (_, outcome) = node
                .admit_organisation_durable_in(
                    &req,
                    &op_session(ADMIN, "cross-org"),
                    &OrganisationCommand {
                        number: organisation,
                        expected_version: ExpectedVersion::NewStream,
                        action: OrganisationAction::Create {
                            slug: "acme".to_owned(),
                            display_name: "Acme".to_owned(),
                            initial_owners: vec![ADMIN],
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert_decision(outcome.outcome, true);
            let mut credentials = Vec::new();
            for (number, principal, agent_principal, seed) in [
                (2, ALICE, AGENT_ALICE, 0xA0_u8),
                (3, BOB, AGENT_BOB, 0xB0_u8),
            ] {
                let account = AccountNumber::try_new(number).unwrap();
                let session = generate_account_session_token();
                let pat = format!("{PRINCIPAL_TOKEN_PREFIX}{}", hex_bytes(&[seed; 32]));
                let account_key = test_pubkey(seed + 1);
                let deploy_key = test_pubkey(seed + 2);
                node.grant_repository_collaborator_in(
                    &req,
                    &op_session(ADMIN, &format!("cross-collaborator-{number}")),
                    repository,
                    account,
                    CollaboratorPermission::Write,
                    None,
                    limits,
                )
                .await
                .unwrap();
                let (_, outcome) = node
                    .admit_organisation_durable_in(
                        &req,
                        &op_session(ADMIN, &format!("cross-member-{number}")),
                        &OrganisationCommand {
                            number: organisation,
                            expected_version: ExpectedVersion::Exactly(
                                fgit_forge::AggregateVersion::try_new(number - 1).unwrap(),
                            ),
                            action: OrganisationAction::AddMember {
                                principal,
                                role: OrganisationRole::Member,
                            },
                        },
                        limits,
                    )
                    .await
                    .unwrap();
                assert_decision(outcome.outcome, true);
                for (kind, action) in [
                    (
                        "session",
                        AccountAction::StartSession {
                            session_id: 1,
                            token_sha256: sha256_digest(session.as_bytes()),
                            strength_tag: AuthenticationStrength::SingleFactor.tag(),
                            issued_at: now.saturating_sub(1),
                            expires_at: now + 3600,
                            label: "browser".to_owned(),
                        },
                    ),
                    (
                        "ssh",
                        AccountAction::AddSshKey {
                            key_id: 1,
                            public_key: account_key,
                            label: "laptop".to_owned(),
                        },
                    ),
                ] {
                    assert_decision(
                        account_action(node, account, action, &format!("cross-{kind}-{number}"))
                            .await,
                        true,
                    );
                }
                assert_decision(
                    create_pat(
                        node,
                        principal,
                        number,
                        &pat,
                        &format!("cross-pat-{number}"),
                    )
                    .await,
                    true,
                );
                let (_, outcome) = node
                    .admit_deploy_key_durable_in(
                        &req,
                        &op_session(ADMIN, &format!("cross-deploy-{number}")),
                        &DeployKeyCommand {
                            number: DeployKeyNumber::try_new(number).unwrap(),
                            expected_version: ExpectedVersion::NewStream,
                            action: DeployKeyAction::Create {
                                principal,
                                public_key: deploy_key,
                                scope_bits: DEPLOY_KEY_SCOPE_ALL,
                                ref_scope_spec: "all".to_owned(),
                                label: "orphan key".to_owned(),
                            },
                        },
                        limits,
                    )
                    .await
                    .unwrap();
                assert_decision(outcome.outcome, true);
                let agent = node
                    .create_account_agent_credential_in(
                        &req,
                        &op_session(principal, &format!("cross-agent-{number}")),
                        CreateAccountAgentCredentialRequest {
                            account_number: account,
                            agent_principal,
                            operations: ISSUES_READ,
                            issued_at: now.saturating_sub(1),
                            expires_at: now + 3600,
                            source_scope: None,
                        },
                        limits,
                    )
                    .await
                    .unwrap();
                assert_decision(agent.outcome.outcome, true);
                credentials.push(Credentials {
                    principal,
                    account,
                    session,
                    pat,
                    account_key,
                    deploy_key,
                    agent: agent.raw_token,
                });
            }
            let (_, outcome) = node
                .admit_team_durable_in(
                    &req,
                    &op_session(ADMIN, "cross-team"),
                    &TeamCommand {
                        number: TeamNumber::try_new(1).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: TeamAction::Create {
                            organisation,
                            slug: "team".to_owned(),
                            display_name: "Team".to_owned(),
                            initial_members: vec![ALICE, BOB],
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert_decision(outcome.outcome, true);
            credentials
        })
    }

    fn assert_credentials(
        node: &OneNode,
        repository: RepositoryId,
        credentials: &Credentials,
        permitted: bool,
    ) {
        let req = node.command_request_context(None);
        node.runtime().block_on(async {
            assert_eq!(
                node.authenticate_account_session_in(
                    &req,
                    credentials.session.as_bytes(),
                    now_secs(),
                    None,
                )
                .await
                .is_ok(),
                permitted,
                "account session"
            );
            assert_eq!(
                node.authenticate_principal_token_in(&req, credentials.pat.as_bytes(), now_secs(),)
                    .await
                    .is_ok(),
                permitted,
                "canonical PAT"
            );
            assert_eq!(
                node.authorize_account_ssh_key_in(
                    &req,
                    &credentials.account_key,
                    repository,
                    repository,
                    SshGitService::UploadPack,
                )
                .await
                .is_ok(),
                permitted,
                "account SSH key"
            );
            assert_eq!(
                node.authorize_canonical_deploy_key_in(
                    &req,
                    &credentials.deploy_key,
                    repository,
                    repository,
                    SshGitService::UploadPack,
                )
                .await
                .is_ok(),
                permitted,
                "canonical deploy key"
            );
            assert_eq!(
                node.authenticate_agent_request_in(
                    &req,
                    credentials.agent.as_bytes(),
                    &IdempotencyKey::new(b"cross-probe".to_vec()).unwrap(),
                    ISSUES_READ,
                    [0; 32],
                    0,
                    1024,
                )
                .await
                .is_ok(),
                permitted,
                "sponsored agent credential"
            );
            let account = node
                .read_account_in(&req, credentials.account)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(account.sessions.get(&1).unwrap().revoked, !permitted);
            assert_eq!(account.ssh_keys.get(&1).unwrap().is_active(), permitted);
        });
    }

    fn assert_issuance(
        node: &OneNode,
        credentials: &Credentials,
        permitted: bool,
        key_prefix: &str,
    ) {
        let req = node.command_request_context(None);
        let limits = AdmissionLimits::default();
        let now = now_secs();
        let number = credentials.account.get();
        let seed = 0xC0 + u8::try_from(number).unwrap();
        node.runtime().block_on(async {
            for (kind, action) in [
                (
                    "session",
                    AccountAction::StartSession {
                        session_id: 2,
                        token_sha256: [seed; 32],
                        strength_tag: AuthenticationStrength::SingleFactor.tag(),
                        issued_at: now.saturating_sub(1),
                        expires_at: now + 3600,
                        label: "new session".to_owned(),
                    },
                ),
                (
                    "ssh",
                    AccountAction::AddSshKey {
                        key_id: 2,
                        public_key: test_pubkey(seed),
                        label: "new SSH key".to_owned(),
                    },
                ),
            ] {
                let result = try_account_action(
                    node,
                    credentials.account,
                    action,
                    &format!("{key_prefix}-{kind}"),
                )
                .await;
                if permitted {
                    assert_decision(result.unwrap(), true);
                } else {
                    match result {
                        Ok(outcome) => assert_decision(outcome, false),
                        Err(NodeReceiveTransportRefusal::Admission(ref error))
                            if matches!(
                                error.as_ref(),
                                fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                                    RefusalCode::AgentIdentityRevoked
                                )
                            ) => {}
                        Err(other) => {
                            panic!("expected refusal for {kind} on deprovisioned principal, got {other:?}");
                        }
                    }
                }
            }
            assert_decision(
                create_pat(
                    node,
                    credentials.principal,
                    number + 100,
                    &format!("{PRINCIPAL_TOKEN_PREFIX}{}", hex_bytes(&[seed; 32])),
                    &format!("{key_prefix}-pat"),
                )
                .await,
                permitted,
            );
            let (_, outcome) = node
                .admit_deploy_key_durable_in(
                    &req,
                    &op_session(ADMIN, &format!("{key_prefix}-deploy")),
                    &DeployKeyCommand {
                        number: DeployKeyNumber::try_new(number + 100).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: DeployKeyAction::Create {
                            principal: credentials.principal,
                            public_key: test_pubkey(seed + 16),
                            scope_bits: DEPLOY_KEY_SCOPE_ALL,
                            ref_scope_spec: "all".to_owned(),
                            label: "new deploy key".to_owned(),
                        },
                    },
                    limits,
                )
                .await
                .unwrap();
            assert_decision(outcome.outcome, permitted);
            let issued = node
                .create_account_agent_credential_in(
                    &req,
                    &op_session(credentials.principal, &format!("{key_prefix}-agent")),
                    CreateAccountAgentCredentialRequest {
                        account_number: credentials.account,
                        agent_principal: PrincipalId::from_bytes([seed; 16]),
                        operations: ISSUES_READ,
                        issued_at: now.saturating_sub(1),
                        expires_at: now + 3600,
                        source_scope: None,
                    },
                    limits,
                )
                .await;
            if permitted {
                assert_decision(issued.unwrap().outcome.outcome, true);
            } else {
                match issued {
                    Ok(issued) => assert_decision(issued.outcome.outcome, false),
                    Err(fgit_node::AccountOperationRefusal::InvalidLifecycleTransition {
                        ref state,
                        ..
                    }) if state == "deprovisioned" => {}
                    Err(other) => {
                        panic!(
                            "expected deprovisioned refusal for agent credential issuance, got {other:?}"
                        );
                    }
                }
            }
        });
    }

    fn selected_repository(
        root: &Path,
        repository: RepositoryId,
        format: GitHashAlgorithm,
    ) -> DeprovisionTargetRepository {
        DeprovisionTargetRepository {
            storage_root: root.to_path_buf(),
            tenant_id: TENANT,
            repository_id: repository,
            object_format: format,
        }
    }

    fn run_all_kinds(format: GitHashAlgorithm) {
        let dir = TempDir::new("cross-repository").unwrap();
        let primary_root = dir.path().join("primary");
        let target_root = dir.path().join("target");
        let untouched_root = dir.path().join("untouched");
        let target_repository = RepositoryId::from_bytes([0x61; 16]);
        let untouched_repository = RepositoryId::from_bytes([0x62; 16]);
        for root in [&primary_root, &target_root, &untouched_root] {
            fs::create_dir_all(root).unwrap();
        }
        let primary = init_serving_node(&primary_root, REPO_ID, format);
        let primary_credentials = seed_principals(&primary, REPO_ID);
        let target = init_serving_node(&target_root, target_repository, format);
        let target_credentials = seed_principals(&target, target_repository);
        assert_credentials(&target, target_repository, &target_credentials[0], true);
        target.shutdown().unwrap();
        let untouched = init_serving_node(&untouched_root, untouched_repository, format);
        let untouched_credentials = seed_principals(&untouched, untouched_repository);
        untouched.shutdown().unwrap();

        let req = primary.command_request_context(None);
        let mut params = DeprovisionPrincipalRequest {
            target_principal: ALICE,
            reason: "cross-repository departure".to_owned(),
            http_credentials_files: Vec::new(),
            ssh_deploy_keys_files: Vec::new(),
            target_repositories: vec![
                selected_repository(&target_root, target_repository, format),
                selected_repository(&primary_root.join("."), REPO_ID, format),
                selected_repository(&target_root.join("."), target_repository, format),
            ],
        };
        let receipt = primary
            .runtime()
            .block_on(primary.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "cross-deprovision"),
                &params,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(receipt.receipt.is_complete());
        assert_eq!(
            receipt.receipt.revoked_credentials.len(),
            16,
            "one entry per kind per selected authority"
        );
        assert_eq!(
            receipt.receipt.removed_organisations.len(),
            1,
            "child membership numbers must stay local"
        );
        assert_eq!(
            receipt.receipt.removed_teams,
            vec![TeamNumber::try_new(1).unwrap()]
        );
        let target_prefix = format!("repository:{TENANT}:{target_repository}:");
        for kind in [
            DeprovisionedCredentialKind::AccountSession,
            DeprovisionedCredentialKind::AccountSshKey,
            DeprovisionedCredentialKind::PersonalAccessToken,
            DeprovisionedCredentialKind::CanonicalDeployKey,
            DeprovisionedCredentialKind::AgentCredential,
            DeprovisionedCredentialKind::RepositoryCollaborator,
            DeprovisionedCredentialKind::OrganisationMembership,
            DeprovisionedCredentialKind::TeamMembership,
        ] {
            assert_eq!(
                receipt
                    .receipt
                    .revoked_credentials
                    .iter()
                    .filter(|entry| {
                        entry.kind == kind && entry.location.starts_with(&target_prefix)
                    })
                    .count(),
                1,
                "secondary receipt must contain {kind:?} exactly once"
            );
        }
        assert_credentials(&primary, REPO_ID, &primary_credentials[0], false);
        assert_credentials(&primary, REPO_ID, &primary_credentials[1], true);
        let target = open_serving_node(&target_root, target_repository, format);
        let target_req = target.command_request_context(None);
        let lifecycle = target
            .runtime()
            .block_on(target.read_principal_lifecycle_in(&target_req, ALICE))
            .unwrap()
            .unwrap();
        assert_eq!(lifecycle.status, PrincipalLifecycleStatus::Deprovisioned);
        assert_eq!(
            lifecycle.deprovision_receipts.len(),
            1,
            "duplicate aliases must not repeat the operation"
        );
        assert_eq!(
            lifecycle
                .latest_receipt()
                .unwrap()
                .revoked_credentials
                .len(),
            8
        );
        assert_eq!(lifecycle.restorable_organisations.len(), 1);
        assert_eq!(
            lifecycle.restorable_teams,
            vec![TeamNumber::try_new(1).unwrap()]
        );
        assert_credentials(&target, target_repository, &target_credentials[0], false);
        assert_credentials(&target, target_repository, &target_credentials[1], true);
        assert_issuance(&target, &target_credentials[0], false, "denied-alice");
        assert_issuance(&target, &target_credentials[1], true, "permitted-bob");

        let untouched = open_serving_node(&untouched_root, untouched_repository, format);
        assert_credentials(
            &untouched,
            untouched_repository,
            &untouched_credentials[0],
            true,
        );
        let untouched_req = untouched.command_request_context(None);
        assert!(
            untouched
                .runtime()
                .block_on(untouched.read_principal_lifecycle_in(&untouched_req, ALICE),)
                .unwrap()
                .is_none()
        );
        drop(untouched_req);
        untouched.shutdown().unwrap();

        let reactivated = target
            .runtime()
            .block_on(target.reactivate_principal_in(
                &target_req,
                &op_session(ADMIN, "cross-reactivate-target"),
                ALICE,
                "rehired in this repository".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert_eq!(reactivated.record.restored_organisations.len(), 1);
        assert_eq!(
            reactivated.record.restored_teams,
            vec![TeamNumber::try_new(1).unwrap()]
        );
        assert_issuance(&target, &target_credentials[0], true, "reactivated-alice");
        assert_credentials(&target, target_repository, &target_credentials[0], false);
        assert_eq!(
            primary
                .runtime()
                .block_on(primary.read_principal_lifecycle_in(&req, ALICE),)
                .unwrap()
                .unwrap()
                .status,
            PrincipalLifecycleStatus::Deprovisioned,
            "target reactivation must not reactivate the primary"
        );

        params.target_repositories.reverse();
        let replay = primary
            .runtime()
            .block_on(primary.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "cross-deprovision"),
                &params,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(replay.idempotent_replay);
        assert_eq!(
            replay.receipt, receipt.receipt,
            "published parent replay stays immutable after child reactivation"
        );
        assert!(
            target
                .runtime()
                .block_on(target.read_principal_tokens_in(&target_req))
                .unwrap()
                .iter()
                .any(|token| token.number.get() == 102 && token.is_active())
        );
        drop(target_req);
        target.shutdown().unwrap();
        drop(req);
        primary.shutdown().unwrap();
    }

    #[test]
    fn all_canonical_kinds_sha1() {
        run_all_kinds(GitHashAlgorithm::Sha1);
    }

    #[test]
    fn all_canonical_kinds_sha256() {
        run_all_kinds(GitHashAlgorithm::Sha256);
    }

    #[test]
    fn receipt_survives_unpublished_parent_and_reordered_retry() {
        let dir = TempDir::new("cross-retry").unwrap();
        let primary_root = dir.path().join("primary");
        let target_root = dir.path().join("target");
        let empty_root = dir.path().join("empty");
        for root in [&primary_root, &target_root, &empty_root] {
            fs::create_dir_all(root).unwrap();
        }
        let format = GitHashAlgorithm::Sha1;
        let target_repository = RepositoryId::from_bytes([0x63; 16]);
        let empty_repository = RepositoryId::from_bytes([0x64; 16]);
        let primary = init_serving_node(&primary_root, REPO_ID, format);
        let target = init_serving_node(&target_root, target_repository, format);
        let credentials = seed_principals(&target, target_repository);
        target.shutdown().unwrap();
        init_serving_node(&empty_root, empty_repository, format)
            .shutdown()
            .unwrap();
        let req = primary.command_request_context(None);
        let mut params = DeprovisionPrincipalRequest {
            target_principal: ALICE,
            reason: "retry deprovision".to_owned(),
            http_credentials_files: Vec::new(),
            ssh_deploy_keys_files: Vec::new(),
            target_repositories: vec![
                selected_repository(&target_root, target_repository, format),
                selected_repository(&empty_root, empty_repository, format),
            ],
        };
        // A complete child receipt is durable before the parent's bounded receipt
        // can be encoded. No timing hook or rollback of canonical state is needed.
        for index in 0..=MAX_CONTAINMENT_FAILURES_PER_RECEIPT {
            let unresolved_alias = dir
                .path()
                .join(format!("missing-{index}"))
                .join("..")
                .join("empty");
            params.target_repositories.push(selected_repository(
                &unresolved_alias,
                empty_repository,
                format,
            ));
        }
        let error = primary
            .runtime()
            .block_on(primary.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "cross-retry"),
                &params,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        assert!(
            matches!(error, PrincipalDeprovisionRefusal::Transport(_)),
            "{error:?}"
        );
        assert!(
            primary
                .runtime()
                .block_on(primary.read_principal_lifecycle_in(&req, ALICE),)
                .unwrap()
                .is_none(),
            "an overbound receipt must not be truncated or published"
        );

        let target = open_serving_node(&target_root, target_repository, format);
        let target_req = target.command_request_context(None);
        let original = target
            .runtime()
            .block_on(target.read_principal_lifecycle_in(&target_req, ALICE))
            .unwrap()
            .unwrap();
        assert_eq!(original.deprovision_receipts.len(), 1);
        target
            .runtime()
            .block_on(target.reactivate_principal_in(
                &target_req,
                &op_session(ADMIN, "cross-retry-reactivate"),
                ALICE,
                "explicit later reactivation".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        let fresh_pat = format!("{PRINCIPAL_TOKEN_PREFIX}{}", "de".repeat(32));
        assert_decision(
            target.runtime().block_on(create_pat(
                &target,
                ALICE,
                99,
                &fresh_pat,
                "cross-retry-fresh-token",
            )),
            true,
        );
        drop(target_req);
        target.shutdown().unwrap();

        // Resolve every original target without dropping an obligation from
        // the request. All aliases now identify the same empty authority.
        for index in 0..=MAX_CONTAINMENT_FAILURES_PER_RECEIPT {
            fs::create_dir_all(dir.path().join(format!("missing-{index}"))).unwrap();
        }
        params.target_repositories.reverse();
        let error = primary
            .runtime()
            .block_on(primary.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "cross-retry"),
                &params,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        let PrincipalDeprovisionRefusal::ContainmentFailure(receipt) = error else {
            panic!("reactivated target must prevent a new complete parent receipt: {error:?}");
        };
        assert_eq!(
            receipt.receipt.revoked_credentials.len(),
            8,
            "original child inventory must survive retry exactly once"
        );
        assert_eq!(receipt.receipt.containment_failures.len(), 1);
        assert!(
            receipt.receipt.containment_failures[0]
                .location
                .starts_with(&format!("repository:{TENANT}:{target_repository}:"))
        );
        assert!(
            receipt.receipt.containment_failures[0]
                .reason
                .contains("no longer canonically deprovisioned")
        );
        let target = open_serving_node(&target_root, target_repository, format);
        let target_req = target.command_request_context(None);
        let after = target
            .runtime()
            .block_on(target.read_principal_lifecycle_in(&target_req, ALICE))
            .unwrap()
            .unwrap();
        assert_eq!(
            after.deprovision_receipts, original.deprovision_receipts,
            "target order, path alias and head movement must not change the child retry key"
        );
        assert_eq!(after.status, PrincipalLifecycleStatus::Active);
        assert!(
            target
                .runtime()
                .block_on(target.authenticate_principal_token_in(
                    &target_req,
                    fresh_pat.as_bytes(),
                    now_secs(),
                ))
                .is_ok(),
            "replaying the child must not revoke credentials issued after reactivation"
        );
        assert_credentials(&target, target_repository, &credentials[0], false);
        let replay_error = primary
            .runtime()
            .block_on(primary.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "cross-retry"),
                &params,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        let PrincipalDeprovisionRefusal::ContainmentFailure(replay) = replay_error else {
            panic!("expected containment replay");
        };
        assert!(replay.idempotent_replay);
        assert_eq!(replay.receipt, receipt.receipt);
        drop(target_req);
        target.shutdown().unwrap();
        drop(req);
        primary.shutdown().unwrap();
    }

    #[test]
    fn containment_preserves_credential_kinds_and_repository_identity() {
        let dir = TempDir::new("cross-containment").unwrap();
        let primary_root = dir.path().join("primary");
        let target_root = dir.path().join("target");
        for root in [&primary_root, &target_root] {
            fs::create_dir_all(root).unwrap();
        }
        let format = GitHashAlgorithm::Sha1;
        let target_repository = RepositoryId::from_bytes([0x65; 16]);
        let primary = init_serving_node(&primary_root, REPO_ID, format);
        let target = init_serving_node(&target_root, target_repository, format);
        let target_req = target.command_request_context(None);
        let (_, outcome) = target
            .runtime()
            .block_on(target.admit_organisation_durable_in(
                &target_req,
                &op_session(CAROL, "cross-sole-owner"),
                &OrganisationCommand {
                    number: OrganisationNumber::try_new(1).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: OrganisationAction::Create {
                        slug: "solo".to_owned(),
                        display_name: "Sole owner".to_owned(),
                        initial_owners: vec![CAROL],
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert_decision(outcome.outcome, true);
        drop(target_req);
        target.shutdown().unwrap();
        let req = primary.command_request_context(None);
        let wrong_identity = DeprovisionTargetRepository {
            tenant_id: TenantId::from_bytes([0x99; 16]),
            ..selected_repository(&primary_root, REPO_ID, format)
        };
        let params = DeprovisionPrincipalRequest {
            target_principal: CAROL,
            reason: "cross-containment".to_owned(),
            http_credentials_files: Vec::new(),
            ssh_deploy_keys_files: Vec::new(),
            target_repositories: vec![
                selected_repository(&target_root, target_repository, format),
                wrong_identity,
            ],
        };
        let error = primary
            .runtime()
            .block_on(primary.deprovision_principal_in(
                &req,
                &op_session(CAROL, "cross-containment"),
                &params,
                AdmissionLimits::default(),
            ))
            .unwrap_err();
        let PrincipalDeprovisionRefusal::ContainmentFailure(receipt) = error else {
            panic!("expected containment, got {error:?}");
        };
        assert!(
            receipt.receipt.containment_failures.iter().any(|entry| {
                entry.kind == DeprovisionedCredentialKind::OrganisationMembership
                    && entry
                        .location
                        .starts_with(&format!("repository:{TENANT}:{target_repository}:"))
                    && entry.location.ends_with("canonical:org/1")
            }),
            "a child containment receipt must preserve its specific failure kind and location"
        );
        assert!(
            receipt.receipt.containment_failures.iter().any(|entry| {
                entry.location.starts_with(&format!(
                    "repository:{}:{REPO_ID}:",
                    TenantId::from_bytes([0x99; 16]),
                )) && entry.reason.contains("unable to open target repository")
            }),
            "the current root must not suppress a mismatched configured tenant"
        );
        let target = open_serving_node(&target_root, target_repository, format);
        let target_req = target.command_request_context(None);
        let lifecycle = target
            .runtime()
            .block_on(target.read_principal_lifecycle_in(&target_req, CAROL))
            .unwrap()
            .unwrap();
        assert_eq!(lifecycle.status, PrincipalLifecycleStatus::Deprovisioned);
        assert!(!lifecycle.latest_receipt().unwrap().is_complete());
        drop(target_req);
        target.shutdown().unwrap();
        drop(req);
        primary.shutdown().unwrap();
    }
}
