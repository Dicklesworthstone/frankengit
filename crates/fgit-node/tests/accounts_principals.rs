#![forbid(unsafe_code)]
//! Integration tests for canonical accounts as `fg` principals
//! (`frankengit-epic-zy8q.26`):
//! 1. Account creation with external numeric IDs (two accounts with same login
//!    and different external numeric IDs are distinct; login rename preserves
//!    immutable external numeric ID), verified email, and operator handle.
//! 2. Canonical immutable repository ownership: first assignment accepted,
//!    second assignment refused, and listing an account's repositories returns
//!    exact owned repositories.
//! 3. Two-repository account over real HTTP (`HttpRepositoryRoute`) and SSH
//!    (`CanonicalDeployKeyAuthorizer`) backed by a shared canonical identity
//!    authority: HTTP self-management of tokens & SSH keys, duplicate SSH key
//!    refusal, expired/ended session refusal, revoked token refusal, and
//!    removed SSH key refusal on every route of both repositories, each paired
//!    with a current credential permitted.
//! 4. Sponsored agent credentials: >30-day refused vs ==30-day accepted, real
//!    use, immediate refusal after revocation paired with a second unrevoked
//!    agent credential still permitted.
//! 5. Deterministic derived credential file regeneration (`v4` HTTP and `v2`
//!    SSH): byte-identical reproduction, exact grant parity with live canonical
//!    state (all 33 canonical scopes + expiry), and non-vacuous elimination of
//!    file-only rogue entries on both HTTP and SSH.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_admission::evidence::AdmissionAuthentication;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{DsseEd25519SigningKey, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{ISSUES_READ, ISSUES_WRITE, MAX_LIFETIME_SECONDS};
use fgit_forge::event::deploy_key::{DEPLOY_KEY_SCOPE_ALL, DeployKeyAction, DeployKeyCommand};
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::{
    AccountNumber, AggregateVersion, DeployKeyNumber, ExpectedVersion, PrincipalTokenNumber,
};
use fgit_identity::deploy_key::DeployKeyRefusal;
use fgit_identity::session::AuthenticationStrength;
use fgit_node::smart_http::server::{
    HttpRepositoryRoute, HttpRepositoryServices, LoadedHttpCredentialGrant,
};
use fgit_node::{
    AccountOperationRefusal, CanonicalDeployKeyAuthorizer, CreateAccountAgentCredentialRequest,
    CreateAccountTokenRequest, FileDeployKeyAuthorizer, IdentityAuthorityConfig,
    LoopbackReceiveSession, NodeConfig, OneNode, generate_account_session_token,
    write_private_derived_file_atomic,
};
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandAuthorizer};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, PrincipalId, RefusalCode, RepositoryId, TenantId,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fgit-accounts-{tag}-{}-{seq}", std::process::id()));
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

const TENANT: TenantId = TenantId::from_bytes([0x11; 16]);
const IDENTITY_REPO: RepositoryId = RepositoryId::from_bytes([0x20; 16]);
const REPO_A: RepositoryId = RepositoryId::from_bytes([0x21; 16]);
const REPO_B: RepositoryId = RepositoryId::from_bytes([0x22; 16]);
const REPO_C: RepositoryId = RepositoryId::from_bytes([0x23; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x31; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const AGENT_1: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
const AGENT_2: PrincipalId = PrincipalId::from_bytes([0x52; 16]);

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

fn hex_32(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn init_serving_node(root: &Path, repo: RepositoryId) -> OneNode {
    let config = NodeConfig::new(root.to_path_buf(), TENANT, repo)
        .with_object_format(GitHashAlgorithm::Sha1);
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn http_call(
    addr: std::net::SocketAddr,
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
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body_text = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body_text)
}

fn extract_json_string(body: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = body
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in {body}"))
        + needle.len();
    let end = body[start..].find('"').unwrap() + start;
    body[start..end].to_owned()
}

fn extract_json_u64(body: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\":");
    let start = body
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in {body}"))
        + needle.len();
    let digits: String = body[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().unwrap()
}

#[test]
fn accounts_external_numeric_ids_and_immutable_repository_ownership() {
    let dir = TempDir::new("ids-ownership").unwrap();
    let node = init_serving_node(dir.path(), IDENTITY_REPO);
    let req = node.request_context();

    // Two accounts with the SAME login ("alice") and DIFFERENT external numeric IDs
    // are distinct canonical accounts.
    let create_a1 = AccountCommand {
        number: AccountNumber::FIRST,
        expected_version: ExpectedVersion::NewStream,
        action: AccountAction::Create {
            principal: ALICE,
            kind: AccountKind::Human,
            identity: AccountIdentityKey::ExternalNumericId {
                provider: "github".into(),
                external_id: 1001,
                login: "alice".into(),
            },
        },
    };
    let (_, out1) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "create-a1"),
            &create_a1,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out1.outcome, DecisionOutcome::Committed { .. }));

    let create_a2 = AccountCommand {
        number: AccountNumber::try_new(2).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: AccountAction::Create {
            principal: BOB,
            kind: AccountKind::Organisation,
            identity: AccountIdentityKey::ExternalNumericId {
                provider: "github".into(),
                external_id: 2002,
                login: "alice".into(),
            },
        },
    };
    let (_, out2) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "create-a2"),
            &create_a2,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out2.outcome, DecisionOutcome::Committed { .. }));

    // Duplicate (provider, external_id) is refused even with a different login & principal.
    let dup_external = AccountCommand {
        number: AccountNumber::try_new(3).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: AccountAction::Create {
            principal: PrincipalId::from_bytes([0x43; 16]),
            kind: AccountKind::Human,
            identity: AccountIdentityKey::ExternalNumericId {
                provider: "github".into(),
                external_id: 1001,
                login: "alice-clone".into(),
            },
        },
    };
    let (_, dup_out) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "create-dup-ext"),
            &dup_external,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        dup_out.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::EvidenceStale,
            ..
        }
    ));

    // Renaming login attribution preserves external_id = 1001 and principal.
    let a1_snap = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let rename = AccountCommand {
        number: AccountNumber::FIRST,
        expected_version: ExpectedVersion::Exactly(a1_snap.version),
        action: AccountAction::UpdateAttribution {
            login: "alice-renamed".into(),
        },
    };
    let (_, rename_out) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "rename-a1"),
            &rename,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        rename_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let a1_after = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    assert_eq!(a1_after.principal, ALICE);
    assert_eq!(
        a1_after.identity,
        AccountIdentityKey::ExternalNumericId {
            provider: "github".into(),
            external_id: 1001,
            login: "alice-renamed".into(),
        }
    );

    // Repository ownership: first assignment accepted, second assignment refused,
    // unknown account refused, and listing returns exact owned repositories.
    let (_, assign_a) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "own-a"),
            REPO_A,
            AccountNumber::FIRST,
            "/acme/repo-a.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        assign_a.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let (_, assign_b) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "own-b"),
            REPO_B,
            AccountNumber::FIRST,
            "/acme/repo-b.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        assign_b.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let (_, assign_c) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "own-c"),
            REPO_C,
            AccountNumber::try_new(2).unwrap(),
            "/acme/repo-c.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        assign_c.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Second owner assignment for REPO_A MUST be refused.
    let second_assign = node.runtime().block_on(node.assign_repository_owner_in(
        &req,
        &op_session(ADMIN, "own-a-second"),
        REPO_A,
        AccountNumber::try_new(2).unwrap(),
        "/acme/repo-a-hijack.git".into(),
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        second_assign,
        Err(AccountOperationRefusal::RepositoryAlreadyOwned(r)) if r == REPO_A
    ));

    // Unknown account refused.
    let unknown_assign = node.runtime().block_on(node.assign_repository_owner_in(
        &req,
        &op_session(ADMIN, "own-unknown"),
        RepositoryId::from_bytes([0x99; 16]),
        AccountNumber::try_new(99).unwrap(),
        String::new(),
        AdmissionLimits::default(),
    ));
    assert!(matches!(
        unknown_assign,
        Err(AccountOperationRefusal::UnknownAccount(n)) if n.get() == 99
    ));

    // Exact listing per account.
    let alice_repos: Vec<RepositoryId> = node
        .runtime()
        .block_on(node.list_account_repositories_in(&req, AccountNumber::FIRST))
        .unwrap()
        .into_iter()
        .map(|s| s.repository_id)
        .collect();
    assert_eq!(alice_repos, vec![REPO_A, REPO_B]);

    let bob_repos: Vec<RepositoryId> = node
        .runtime()
        .block_on(node.list_account_repositories_in(&req, AccountNumber::try_new(2).unwrap()))
        .unwrap()
        .into_iter()
        .map(|s| s.repository_id)
        .collect();
    assert_eq!(bob_repos, vec![REPO_C]);

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn two_repository_account_revocation_across_every_route_and_transport() {
    let dir = TempDir::new("two-repo").unwrap();
    let id_dir = dir.path().join("identity");
    let repo_a_dir = dir.path().join("repo-a");
    let repo_b_dir = dir.path().join("repo-b");
    fs::create_dir_all(&id_dir).unwrap();
    fs::create_dir_all(&repo_a_dir).unwrap();
    fs::create_dir_all(&repo_b_dir).unwrap();

    let id_node = init_serving_node(&id_dir, IDENTITY_REPO);
    let repo_a_node = init_serving_node(&repo_a_dir, REPO_A);
    let repo_b_node = init_serving_node(&repo_b_dir, REPO_B);
    let id_cfg = IdentityAuthorityConfig::for_node(&id_node);

    // Seed Alice (owns REPO_A + REPO_B) and Bob (owns neither).
    let req = id_node.request_context();
    for (num, principal, handle, key) in [
        (1_u64, ALICE, "alice", "create-alice"),
        (2_u64, BOB, "bob", "create-bob"),
    ] {
        let cmd = AccountCommand {
            number: AccountNumber::try_new(num).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::OperatorHandle {
                    handle: handle.into(),
                },
            },
        };
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, key),
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    for (repo, route, key) in [
        (REPO_A, "/acme/repo-a.git", "assign-a"),
        (REPO_B, "/acme/repo-b.git", "assign-b"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.assign_repository_owner_in(
                &req,
                &op_session(ADMIN, key),
                repo,
                AccountNumber::FIRST,
                route.into(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Start one active session (#1) and one ALREADY-EXPIRED session (#2) for Alice.
    let now = now_secs();
    let ses_active = generate_account_session_token();
    let ses_expired = generate_account_session_token();
    let alice = id_node
        .runtime()
        .block_on(id_node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "ses-1"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(alice.version),
                action: AccountAction::StartSession {
                    session_id: 1,
                    token_sha256: sha256_digest(ses_active.as_bytes()),
                    strength_tag: AuthenticationStrength::SingleFactor.tag(),
                    issued_at: now.saturating_sub(10),
                    expires_at: now + 3600,
                    label: "active-session".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let alice = id_node
        .runtime()
        .block_on(id_node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "ses-2-expired"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(alice.version),
                action: AccountAction::StartSession {
                    session_id: 2,
                    token_sha256: sha256_digest(ses_expired.as_bytes()),
                    strength_tag: AuthenticationStrength::SingleFactor.tag(),
                    issued_at: now.saturating_sub(7200),
                    expires_at: now.saturating_sub(60),
                    label: "expired-session".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Add Bob's SSH key to verify Bob cannot access Alice's repositories.
    let bob_key = test_pubkey(0xbb);
    let bob = id_node
        .runtime()
        .block_on(id_node.read_account_in(&req, AccountNumber::try_new(2).unwrap()))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "bob-ssh-key"),
            &AccountCommand {
                number: AccountNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(bob.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: bob_key,
                    label: "bob-laptop".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(req);

    // Start live multi-repository HTTP server serving BOTH /acme/repo-a.git and /acme/repo-b.git.
    let services = HttpRepositoryServices::ALL;
    let route_a =
        HttpRepositoryRoute::try_new_canonical("/acme/repo-a.git".into(), &repo_a_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_b =
        HttpRepositoryRoute::try_new_canonical("/acme/repo-b.git".into(), &repo_b_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag_srv = std::sync::Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res = repo_a_node.serve_http_repositories_until_stopped(
            &listener,
            4,
            vec![route_a, route_b],
            &|| Ok(stop_flag_srv.load(Ordering::Acquire)),
        );
        let _ = stop_tx.send(());
        let _ = repo_a_node.shutdown();
        let _ = repo_b_node.shutdown();
        res
    });

    // 0. Malformed revoke/remove paths must NEVER panic or crash the server:
    //    - Unauthenticated probes against owned private `repo-a` must return 401
    //      without disclosing route existence (`frankengit-epic-zy8q.28`).
    //    - Authenticated owner requests reach endpoint parsing and return exact 404/400.
    for (bad_path, expected_authorized_status) in [
        ("/acme/repo-a.git/api/v1/account/tokens/revoke", 404_u16),
        ("/acme/repo-a.git/api/v1/account/tokens//revoke", 400_u16),
        ("/acme/repo-a.git/api/v1/account/ssh-keys/remove", 404_u16),
        ("/acme/repo-a.git/api/v1/account/ssh-keys//remove", 400_u16),
    ] {
        let (st_unauth, body_unauth) = http_call(addr, "POST", bad_path, None, None);
        assert_eq!(
            st_unauth, 401,
            "unauthenticated malformed path {bad_path} on private repo-a must return 401 without panicking: {body_unauth}"
        );
        let (st_auth, body_auth) = http_call(addr, "POST", bad_path, Some(&ses_active), None);
        assert_eq!(
            st_auth, expected_authorized_status,
            "authenticated malformed path {bad_path} must return {expected_authorized_status} without panicking: {body_auth}"
        );
    }

    // 1. Expired session refused on EVERY account route of BOTH repositories, paired with active session permitted!
    for repo_route in ["/acme/repo-a.git", "/acme/repo-b.git"] {
        for sub_route in [
            "/api/v1/account",
            "/api/v1/account/tokens",
            "/api/v1/account/ssh-keys",
        ] {
            let (st_exp, body_exp) = http_call(
                addr,
                "GET",
                &format!("{repo_route}{sub_route}"),
                Some(&ses_expired),
                None,
            );
            assert_eq!(
                st_exp, 401,
                "expired session must fail on private {repo_route}{sub_route}: {body_exp}"
            );
            assert!(
                !body_exp.contains("session_expired"),
                "private repo must not disclose existence via session_expired JSON: {body_exp}"
            );

            let (st_ok, body_ok) = http_call(
                addr,
                "GET",
                &format!("{repo_route}{sub_route}"),
                Some(&ses_active),
                None,
            );
            assert_eq!(
                st_ok, 200,
                "active session must succeed on {repo_route}{sub_route}: {body_ok}"
            );
            if sub_route == "/api/v1/account" {
                assert!(body_ok.contains(&REPO_A.to_string()));
                assert!(body_ok.contains(&REPO_B.to_string()));
            }
        }

        // Sessions (`fg_ses_`) are strictly for account self-management, never Git transport
        // (both active and expired sessions fail closed with 401 on Git routes).
        for ses in [&ses_expired, &ses_active] {
            let (st_git, _) = http_call(
                addr,
                "GET",
                &format!("{repo_route}/info/refs?service=git-upload-pack"),
                Some(ses),
                None,
            );
            assert_eq!(st_git, 401);
        }
    }

    // Client input validation errors must return 400 Bad Request, never 503 Unavailable.
    let long_label = "x".repeat(200);
    let (st_bad_tok, body_bad_tok) = http_call(
        addr,
        "POST",
        "/acme/repo-a.git/api/v1/account/tokens",
        Some(&ses_active),
        Some(&format!(r#"{{"scopes":["read"],"label":"{long_label}"}}"#)),
    );
    assert_eq!(
        st_bad_tok, 400,
        "overlong token label must return 400, not 503: {body_bad_tok}"
    );
    let (st_bad_ssh, body_bad_ssh) = http_call(
        addr,
        "POST",
        "/acme/repo-a.git/api/v1/account/ssh-keys",
        Some(&ses_active),
        Some(&format!(
            r#"{{"public_key":"{}","label":"{long_label}"}}"#,
            hex_32(&test_pubkey(0x77))
        )),
    );
    assert_eq!(
        st_bad_ssh, 400,
        "overlong SSH key label must return 400, not 503: {body_bad_ssh}"
    );

    // 2. Self-service HTTP token creation & listing via active session (two PATs).
    let (st_t1, body_t1) = http_call(
        addr,
        "POST",
        "/acme/repo-a.git/api/v1/account/tokens",
        Some(&ses_active),
        Some(r#"{"scopes":["read","receive","issues-read","issues-write"],"label":"pat-1"}"#),
    );
    assert_eq!(st_t1, 201, "{body_t1}");
    let pat1 = extract_json_string(&body_t1, "token");
    let pat1_num = extract_json_u64(&body_t1, "number");

    let (st_t2, body_t2) = http_call(
        addr,
        "POST",
        "/acme/repo-b.git/api/v1/account/tokens",
        Some(&ses_active),
        Some(r#"{"scopes":["read","receive","issues-read","issues-write"],"label":"pat-2"}"#),
    );
    assert_eq!(st_t2, 201, "{body_t2}");
    let pat2 = extract_json_string(&body_t2, "token");

    // Self-service escalation to protection-write is refused with scope_not_granted.
    let (st_esc, body_esc) = http_call(
        addr,
        "POST",
        "/acme/repo-a.git/api/v1/account/tokens",
        Some(&ses_active),
        Some(r#"{"scopes":["protection-write"],"label":"escalate"}"#),
    );
    assert_eq!(st_esc, 403, "{body_esc}");
    assert!(body_esc.contains("scope_not_granted"), "{body_esc}");

    // Token listing on repo-b shows both PATs without leaking secrets.
    let (st_list, body_list) = http_call(
        addr,
        "GET",
        "/acme/repo-b.git/api/v1/account/tokens",
        Some(&ses_active),
        None,
    );
    assert_eq!(st_list, 200, "{body_list}");
    assert!(!body_list.contains(&pat1));
    assert!(!body_list.contains(&pat2));
    assert!(body_list.contains("\"pat-1\"") && body_list.contains("\"pat-2\""));

    // Both PATs work across EVERY route of BOTH repositories BEFORE revocation.
    // Authenticated `/info/refs?service=git-receive-pack` responds 307 Temporary
    // Redirect to an attempt-scoped receive URL (frankengit-g8fo), while
    // unauthenticated / revoked tokens respond 401 before minting any nonce.
    for repo_route in ["/acme/repo-a.git", "/acme/repo-b.git"] {
        for (suffix, expected_status) in [
            ("/info/refs?service=git-upload-pack", 200_u16),
            ("/info/refs?service=git-receive-pack", 307_u16),
            ("/api/v1/issues", 200_u16),
        ] {
            let (st1, b1) = http_call(
                addr,
                "GET",
                &format!("{repo_route}{suffix}"),
                Some(&pat1),
                None,
            );
            assert_eq!(
                st1, expected_status,
                "pat1 before revoke on {repo_route}{suffix}: {b1}"
            );
            let (st2, b2) = http_call(
                addr,
                "GET",
                &format!("{repo_route}{suffix}"),
                Some(&pat2),
                None,
            );
            assert_eq!(
                st2, expected_status,
                "pat2 before revoke on {repo_route}{suffix}: {b2}"
            );
        }
    }

    // Revoke PAT #1 via HTTP self-management route on repo-a.
    let (st_rev, body_rev) = http_call(
        addr,
        "DELETE",
        &format!("/acme/repo-a.git/api/v1/account/tokens/{pat1_num}"),
        Some(&ses_active),
        None,
    );
    assert_eq!(st_rev, 200, "{body_rev}");

    // Immediately on the VERY NEXT REQUEST across EVERY route of BOTH repositories:
    // PAT #1 is REFUSED (401), paired with PAT #2 PERMITTED!
    for repo_route in ["/acme/repo-a.git", "/acme/repo-b.git"] {
        for (suffix, expected_status) in [
            ("/info/refs?service=git-upload-pack", 200_u16),
            ("/info/refs?service=git-receive-pack", 307_u16),
            ("/api/v1/issues", 200_u16),
        ] {
            let (st1, _) = http_call(
                addr,
                "GET",
                &format!("{repo_route}{suffix}"),
                Some(&pat1),
                None,
            );
            assert_eq!(
                st1, 401,
                "revoked pat1 must be refused on {repo_route}{suffix}"
            );
            let (st2, b2) = http_call(
                addr,
                "GET",
                &format!("{repo_route}{suffix}"),
                Some(&pat2),
                None,
            );
            assert_eq!(
                st2, expected_status,
                "active pat2 twin must succeed on {repo_route}{suffix}: {b2}"
            );
        }
    }

    // 3. Self-service HTTP SSH key management + duplicate refusal + live SSH revocation on BOTH repos!
    let key1 = test_pubkey(0x11);
    let key2 = test_pubkey(0x22);
    let (st_k1, body_k1) = http_call(
        addr,
        "POST",
        "/acme/repo-a.git/api/v1/account/ssh-keys",
        Some(&ses_active),
        Some(&format!(
            "{{\"public_key\":\"{}\",\"label\":\"alice-key-1\"}}",
            hex_32(&key1)
        )),
    );
    assert_eq!(st_k1, 201, "{body_k1}");
    let key1_id = extract_json_u64(&body_k1, "key_id");

    // Duplicate SSH key is refused with 409 Conflict / duplicate_ssh_key.
    let (st_dup, body_dup) = http_call(
        addr,
        "POST",
        "/acme/repo-b.git/api/v1/account/ssh-keys",
        Some(&ses_active),
        Some(&format!(
            "{{\"public_key\":\"{}\",\"label\":\"dup\"}}",
            hex_32(&key1)
        )),
    );
    assert_eq!(st_dup, 409, "{body_dup}");
    assert!(body_dup.contains("duplicate_ssh_key"), "{body_dup}");

    let (st_k2, body_k2) = http_call(
        addr,
        "POST",
        "/acme/repo-b.git/api/v1/account/ssh-keys",
        Some(&ses_active),
        Some(&format!(
            "{{\"public_key\":\"{}\",\"label\":\"alice-key-2\"}}",
            hex_32(&key2)
        )),
    );
    assert_eq!(st_k2, 201, "{body_k2}");

    let ssh_auth_a = CanonicalDeployKeyAuthorizer::new(
        NodeConfig::new(repo_a_dir, TENANT, REPO_A),
        REPO_A,
        REPO_A,
        None,
    )
    .with_identity_authority(id_cfg.clone());
    let ssh_auth_b = CanonicalDeployKeyAuthorizer::new(
        NodeConfig::new(repo_b_dir, TENANT, REPO_B),
        REPO_B,
        REPO_B,
        None,
    )
    .with_identity_authority(id_cfg);

    // Both SSH keys authorized on BOTH repositories; Bob's key refused on both!
    for (auth, repo) in [(&ssh_auth_a, REPO_A), (&ssh_auth_b, REPO_B)] {
        for svc in [SshGitService::UploadPack, SshGitService::ReceivePack] {
            assert_eq!(auth.authorize_command(&key1, repo, svc).unwrap(), ALICE);
            assert_eq!(auth.authorize_command(&key2, repo, svc).unwrap(), ALICE);
            assert_eq!(
                auth.authorize_command(&bob_key, repo, svc),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
            );
        }
    }

    // Remove SSH key #1 via HTTP self-management route.
    let (st_rm, body_rm) = http_call(
        addr,
        "DELETE",
        &format!("/acme/repo-a.git/api/v1/account/ssh-keys/{key1_id}"),
        Some(&ses_active),
        None,
    );
    assert_eq!(st_rm, 200, "{body_rm}");

    // On the VERY NEXT SSH command on BOTH repo_a and repo_b:
    // removed key #1 is REFUSED (`Revoked`), paired with key #2 PERMITTED!
    for (auth, repo) in [(&ssh_auth_a, REPO_A), (&ssh_auth_b, REPO_B)] {
        for svc in [SshGitService::UploadPack, SshGitService::ReceivePack] {
            assert_eq!(
                auth.authorize_command(&key1, repo, svc),
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
            );
            assert_eq!(auth.authorize_command(&key2, repo, svc).unwrap(), ALICE);
        }
    }

    // 4. End active session via HTTP -> immediately refused on BOTH repos!
    let (st_end, body_end) = http_call(
        addr,
        "POST",
        "/acme/repo-a.git/api/v1/account/sessions/end",
        Some(&ses_active),
        None,
    );
    assert_eq!(st_end, 200, "{body_end}");
    for repo_route in ["/acme/repo-a.git", "/acme/repo-b.git"] {
        let (st_after, body_after) = http_call(
            addr,
            "GET",
            &format!("{repo_route}/api/v1/account/tokens"),
            Some(&ses_active),
            None,
        );
        assert_eq!(st_after, 401, "{body_after}");
        assert!(
            !body_after.contains("session_revoked"),
            "private repo must not disclose existence via session_revoked JSON: {body_after}"
        );
    }

    // 5. Flip `repo-b` to Public live (no restart) to confirm public account routes
    //    return exact 404/400 malformed-path parse errors and typed JSON `session_expired`
    //    / `session_revoked` diagnostics while `repo-a` stays Private non-disclosing.
    let req_vis = id_node.request_context();
    let (_, vis_out) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &req_vis,
            &op_session(ALICE, "repo-b-public-for-account-diagnostics"),
            REPO_B,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(vis_out.outcome, DecisionOutcome::Committed { .. }));
    drop(req_vis);

    for (bad_path, expected_status) in [
        ("/acme/repo-b.git/api/v1/account/tokens/revoke", 404_u16),
        ("/acme/repo-b.git/api/v1/account/tokens//revoke", 400_u16),
        ("/acme/repo-b.git/api/v1/account/ssh-keys/remove", 404_u16),
        ("/acme/repo-b.git/api/v1/account/ssh-keys//remove", 400_u16),
    ] {
        let (st_pub_bad, body_pub_bad) = http_call(addr, "POST", bad_path, None, None);
        assert_eq!(
            st_pub_bad, expected_status,
            "public malformed path {bad_path} must return {expected_status} without panicking: {body_pub_bad}"
        );
    }
    let (st_pub_exp, body_pub_exp) = http_call(
        addr,
        "GET",
        "/acme/repo-b.git/api/v1/account",
        Some(&ses_expired),
        None,
    );
    assert_eq!(st_pub_exp, 401, "{body_pub_exp}");
    assert!(
        body_pub_exp.contains("session_expired"),
        "public repo must emit typed session_expired diagnostic: {body_pub_exp}"
    );
    let (st_pub_rev, body_pub_rev) = http_call(
        addr,
        "GET",
        "/acme/repo-b.git/api/v1/account/tokens",
        Some(&ses_active),
        None,
    );
    assert_eq!(st_pub_rev, 401, "{body_pub_rev}");
    assert!(
        body_pub_rev.contains("session_revoked"),
        "public repo must emit typed session_revoked diagnostic: {body_pub_rev}"
    );

    // Cleanly stop server & shut down.
    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = stop_rx.recv_timeout(Duration::from_secs(5));
    server_handle.join().unwrap().unwrap();
    drop(ssh_auth_a);
    drop(ssh_auth_b);
    id_node.shutdown().unwrap();
}

#[test]
fn sponsored_agent_credentials_30d_bound_use_and_revocation_with_active_twin() {
    let dir = TempDir::new("agent-creds").unwrap();
    let node = init_serving_node(dir.path(), REPO_A);
    let req = node.request_context();

    let (_, out) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "create-alice"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::VerifiedEmail {
                        email: "alice@example.invalid".into(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let now = now_secs();
    // > 30 days refused with typed AgentCredentialLifetimeExceeded.
    let over_30d = node
        .runtime()
        .block_on(node.create_account_agent_credential_in(
            &req,
            &op_session(ALICE, "agent-over-30d"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::FIRST,
                agent_principal: AGENT_1,
                issued_at: now,
                expires_at: now + MAX_LIFETIME_SECONDS + 1,
                operations: ISSUES_READ | ISSUES_WRITE,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ));
    assert!(matches!(
        over_30d,
        Err(AccountOperationRefusal::AgentCredentialLifetimeExceeded { .. })
    ));

    // Exactly 30 days accepted for BOTH cred1 and cred2 (sponsored by ALICE).
    let cred1 = node
        .runtime()
        .block_on(node.create_account_agent_credential_in(
            &req,
            &op_session(ALICE, "agent-cred-1"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::FIRST,
                agent_principal: AGENT_1,
                issued_at: now.saturating_sub(5),
                expires_at: now.saturating_sub(5) + MAX_LIFETIME_SECONDS,
                operations: ISSUES_READ | ISSUES_WRITE,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        cred1.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let cred2 = node
        .runtime()
        .block_on(node.create_account_agent_credential_in(
            &req,
            &op_session(ALICE, "agent-cred-2"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::FIRST,
                agent_principal: AGENT_2,
                issued_at: now.saturating_sub(5),
                expires_at: now.saturating_sub(5) + MAX_LIFETIME_SECONDS,
                operations: ISSUES_READ | ISSUES_WRITE,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        cred2.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Both sponsored agent credentials authenticate live before revocation.
    let k1 = IdempotencyKey::new(b"use-agent-1-before".to_vec()).unwrap();
    let k2 = IdempotencyKey::new(b"use-agent-2-before".to_vec()).unwrap();
    let r1 = node
        .runtime()
        .block_on(node.authenticate_agent_request_in(
            &req,
            cred1.raw_token.as_bytes(),
            &k1,
            ISSUES_READ,
            [1; 32],
            1024,
            1024,
        ))
        .unwrap();
    r1.check_operation(&node, ISSUES_READ).unwrap();
    let s1 = r1.authenticated_session();
    let auth1 = s1.authenticated_session().unwrap();
    assert_eq!(auth1.principal_id(), AGENT_1);
    assert!(matches!(
        auth1.authentication(),
        AdmissionAuthentication::AgentCredential(witness) if witness.sponsor() == ALICE
    ));

    let r2 = node
        .runtime()
        .block_on(node.authenticate_agent_request_in(
            &req,
            cred2.raw_token.as_bytes(),
            &k2,
            ISSUES_READ,
            [2; 32],
            1024,
            1024,
        ))
        .unwrap();
    r2.check_operation(&node, ISSUES_READ).unwrap();
    let s2 = r2.authenticated_session();
    let auth2 = s2.authenticated_session().unwrap();
    assert_eq!(auth2.principal_id(), AGENT_2);
    assert!(matches!(
        auth2.authentication(),
        AdmissionAuthentication::AgentCredential(witness) if witness.sponsor() == ALICE
    ));

    // Revoke cred1; immediately refused on next request, while cred2 remains permitted!
    let (_, rev_out) = node
        .runtime()
        .block_on(node.revoke_account_agent_credential_in(
            &req,
            &op_session(ADMIN, "revoke-agent-1"),
            AccountNumber::FIRST,
            cred1.credential_id,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(rev_out.outcome, DecisionOutcome::Committed { .. }));

    let k1_after = IdempotencyKey::new(b"use-agent-1-after".to_vec()).unwrap();
    let k2_after = IdempotencyKey::new(b"use-agent-2-after".to_vec()).unwrap();
    let refused = node.runtime().block_on(node.authenticate_agent_request_in(
        &req,
        cred1.raw_token.as_bytes(),
        &k1_after,
        ISSUES_READ,
        [3; 32],
        1024,
        1024,
    ));
    assert!(refused.is_err(), "revoked agent credential must be refused");

    let permitted = node
        .runtime()
        .block_on(node.authenticate_agent_request_in(
            &req,
            cred2.raw_token.as_bytes(),
            &k2_after,
            ISSUES_READ,
            [4; 32],
            1024,
            1024,
        ))
        .unwrap();
    permitted.check_operation(&node, ISSUES_READ).unwrap();
    assert_eq!(
        permitted
            .authenticated_session()
            .authenticated_session()
            .unwrap()
            .principal_id(),
        AGENT_2
    );

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn derived_credential_file_regeneration_matches_canonical_grants_exactly() {
    let dir = TempDir::new("derived-regen").unwrap();
    let node = init_serving_node(dir.path(), REPO_A);
    let req = node.request_context();
    let now = now_secs();

    let (_, out) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "create-alice"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "alice".into(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Assign canonical ownership of REPO_A to Account #1 (Alice).
    let (_, own_out) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "assign-alice-a"),
            REPO_A,
            AccountNumber::FIRST,
            "/acme/repo-a.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));

    // Issue 4 tokens:
    // #1 active with ALL 7 previously-v3-dropped scopes (`source-*`, `milestones-*`)
    //    plus `read`/`receive`/`issues-read`, a non-trivial `ref_scope_spec`, and explicit `expires_at`,
    // #2 active never-expiring with ONLY `source-read,milestones-read` (no `read`), unrestricted ref scope,
    // #3 revoked,
    // #4 already expired.
    let active_exp_ts = now + 3600;
    let feature_prefix_hex = fgit_crypto::lowercase_hex(b"refs/heads/feature/");
    let active_ref_scope_spec = format!("prefix:{feature_prefix_hex}");
    let active_tok = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "tok-active"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::FIRST),
                scopes: vec![
                    "issues-read".into(),
                    "milestones-read".into(),
                    "milestones-write".into(),
                    "read".into(),
                    "receive".into(),
                    "source-branch-create".into(),
                    "source-candidates".into(),
                    "source-history-read".into(),
                    "source-publish".into(),
                    "source-read".into(),
                ],
                ref_scope_spec: active_ref_scope_spec.clone(),
                expires_at: Some(active_exp_ts),
                label: "active-full".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let never_source_tok = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "tok-never-source"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::try_new(2).unwrap()),
                scopes: vec!["milestones-read".into(), "source-read".into()],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "never-source-only".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let revoked_tok = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "tok-revoked"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::try_new(3).unwrap()),
                scopes: vec!["read".into()],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "to-revoke".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let expired_tok = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "tok-expired"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::try_new(4).unwrap()),
                scopes: vec!["read".into()],
                ref_scope_spec: String::new(),
                expires_at: Some(now.saturating_sub(10)),
                label: "expired".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let (_, rev_out) = node
        .runtime()
        .block_on(node.revoke_account_token_in(
            &req,
            &op_session(ADMIN, "tok-revoke-3"),
            AccountNumber::FIRST,
            revoked_tok.number,
            None,
            "done".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(rev_out.outcome, DecisionOutcome::Committed { .. }));

    // Add 2 SSH keys: active (#1) and removed (#2).
    let ssh_active = test_pubkey(0x31);
    let ssh_removed = test_pubkey(0x32);
    let acc = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "ssh-1"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(acc.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: ssh_active,
                    label: "active-key".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let acc = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "ssh-2"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(acc.version),
                action: AccountAction::AddSshKey {
                    key_id: 2,
                    public_key: ssh_removed,
                    label: "removed-key".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let acc = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "ssh-2-rm"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(acc.version),
                action: AccountAction::RemoveSshKey {
                    key_id: 2,
                    reason: "removed".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();

    // Render twice and assert byte-for-byte determinism, v4 header, all scopes, and expiry preservation.
    let http_1 = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now,
        ))
        .unwrap();
    let http_2 = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now,
        ))
        .unwrap();
    assert_eq!(http_1, http_2);
    assert!(http_1.starts_with("frankengit-http-credentials-v4 "));
    assert!(http_1.contains(&hex_32(&active_tok.token_sha256)));
    assert!(http_1.contains(&hex_32(&never_source_tok.token_sha256)));
    assert!(!http_1.contains(&hex_32(&revoked_tok.token_sha256)));
    assert!(!http_1.contains(&hex_32(&expired_tok.token_sha256)));
    assert_eq!(http_1.lines().count(), 3); // header + 2 active grants
    for required_scope in [
        "source-read",
        "source-history-read",
        "source-candidates",
        "source-publish",
        "source-branch-create",
        "milestones-read",
        "milestones-write",
    ] {
        assert!(
            http_1.contains(required_scope),
            "derived v4 file must preserve canonical scope {required_scope}: {http_1}"
        );
    }
    assert!(
        http_1.contains(&format!("expires:{active_exp_ts}")),
        "derived v4 file must preserve exact token expiry: {http_1}"
    );
    assert!(
        http_1.contains(" never\n"),
        "derived v4 file must preserve non-expiring tokens: {http_1}"
    );

    let ssh_1 = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    let ssh_2 = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    assert_eq!(ssh_1, ssh_2);
    assert!(ssh_1.contains(&hex_32(&ssh_active)));
    assert!(!ssh_1.contains(&hex_32(&ssh_removed)));
    assert_eq!(ssh_1.lines().count(), 2); // header + 1 active key

    // Build the exact canonical expected-grant map from live canonical token state
    // BEFORE moving `node` into the HTTP server thread, then verify the regenerated
    // v4 file through the REAL production `CredentialSource::File` loader and pure
    // file authenticator (bypassing canonical_tokens interception completely!).
    let canonical_tokens = node
        .runtime()
        .block_on(node.list_account_tokens_in(&req, AccountNumber::FIRST))
        .unwrap();
    let expected_canonical_grants: BTreeMap<[u8; 32], LoadedHttpCredentialGrant> = canonical_tokens
        .into_iter()
        .filter(|tok| tok.is_active() && tok.expires_at.is_none_or(|exp| now < exp))
        .map(|tok| {
            let ref_field = if tok.ref_scope_spec.is_empty() {
                "all"
            } else {
                tok.ref_scope_spec.as_str()
            };
            let parsed_ref_scope =
                fgit_types::ref_write_scope::RefWriteScope::parse(ref_field).unwrap();
            (
                tok.token_sha256,
                LoadedHttpCredentialGrant {
                    token_sha256: tok.token_sha256,
                    principal: tok.principal,
                    scopes: tok.scopes.into_iter().collect::<BTreeSet<String>>(),
                    ref_write_scope: parsed_ref_scope,
                    expires_at: tok.expires_at,
                },
            )
        })
        .collect();
    assert_eq!(expected_canonical_grants.len(), 2);
    drop(req);

    // Helper: parse a candidate derived file through the REAL production
    // `CredentialSource::File` loader + pure file authenticator (never touching
    // canonical state) and compare every loaded grant verbatim against canonical state.
    let verify_file_matches_canonical = |candidate_path: &Path,
                                         active_raw: &[(&str, [u8; 32])],
                                         refused_raw: &[&str]|
     -> Result<(), String> {
        let loaded = node
            .load_smart_http_credentials_file_grants(candidate_path)
            .map_err(|e| format!("file loader rejected table: {e}"))?;
        let loaded_map: BTreeMap<[u8; 32], LoadedHttpCredentialGrant> = loaded
            .into_iter()
            .map(|grant| (grant.token_sha256, grant))
            .collect();
        if loaded_map.len() != expected_canonical_grants.len() {
            return Err(format!(
                "loaded grant count {} != canonical count {}",
                loaded_map.len(),
                expected_canonical_grants.len()
            ));
        }
        for (digest, expected) in &expected_canonical_grants {
            let actual = loaded_map
                .get(digest)
                .ok_or_else(|| format!("missing canonical token {}", hex_32(digest)))?;
            if actual != expected {
                return Err(format!(
                    "grant mismatch for {}: actual={actual:?} expected={expected:?}",
                    hex_32(digest)
                ));
            }
        }
        for &(raw_secret, digest) in active_raw {
            let expected = expected_canonical_grants
                .get(&digest)
                .ok_or_else(|| format!("test bug: missing expected {}", hex_32(&digest)))?;
            let auth_header = format!("Bearer {raw_secret}");
            let authed = node
                .authenticate_smart_http_credentials_file_at(
                    candidate_path,
                    Some(&auth_header),
                    now,
                )
                .map_err(|e| format!("file auth refused active token {}: {e}", hex_32(&digest)))?;
            if &authed != expected {
                return Err(format!(
                    "authenticated grant mismatch for {}: actual={authed:?} expected={expected:?}",
                    hex_32(&digest)
                ));
            }
            match expected.expires_at {
                Some(exp) => {
                    if node
                        .authenticate_smart_http_credentials_file_at(
                            candidate_path,
                            Some(&auth_header),
                            exp,
                        )
                        .is_ok()
                    {
                        return Err(format!(
                            "file auth failed to enforce expiry at now=={exp} for {}",
                            hex_32(&digest)
                        ));
                    }
                }
                None => {
                    node.authenticate_smart_http_credentials_file_at(
                        candidate_path,
                        Some(&auth_header),
                        now + 10_000_000,
                    )
                    .map_err(|e| format!("never-expiring token refused in future: {e}"))?;
                }
            }
        }
        for &raw_secret in refused_raw {
            let auth_header = format!("Bearer {raw_secret}");
            if node
                .authenticate_smart_http_credentials_file_at(
                    candidate_path,
                    Some(&auth_header),
                    now,
                )
                .is_ok()
            {
                return Err("file auth accepted a refused/revoked/expired/rogue token".into());
            }
        }
        Ok(())
    };

    // Plant a rogue file-only HTTP token (64-hex file token, since `fg_pat_`
    // tokens are always intercepted and verified live against canonical state)
    // and a rogue SSH key, PROVE BOTH ARE ACCEPTED BEFORE REGENERATION
    // (non-vacuous negative control!), THEN regenerate atomically from canonical
    // state and verify BOTH the real `CredentialSource::File` loader/authenticator
    // AND the live file-backed HTTP server / FileDeployKeyAuthorizer!
    let http_file = dir.path().join("http.creds");
    let ssh_file = dir.path().join("ssh.keys");
    let rogue_http_token = "9999999999999999999999999999999999999999999999999999999999999999";
    let rogue_http_hash = sha256_digest(rogue_http_token.as_bytes());
    let rogue_stranger_http_token =
        "8888888888888888888888888888888888888888888888888888888888888888";
    let rogue_stranger_http_hash = sha256_digest(rogue_stranger_http_token.as_bytes());
    let rogue_key = test_pubkey(0x99);
    let active_raw_pairs = [
        (active_tok.raw_token.as_str(), active_tok.token_sha256),
        (
            never_source_tok.raw_token.as_str(),
            never_source_tok.token_sha256,
        ),
    ];
    let refused_raw_list = [
        rogue_http_token,
        revoked_tok.raw_token.as_str(),
        expired_tok.raw_token.as_str(),
    ];

    // 1. Permitted twin: clean regenerated v4 file parses through the real
    //    `CredentialSource::File` loader and matches EVERY canonical grant verbatim
    //    (principal, exact scope set, non-trivial RefWriteScope, and expiry).
    write_private_derived_file_atomic(&http_file, http_1.as_bytes()).unwrap();
    node.validate_smart_http_credentials_file(&http_file)
        .unwrap();
    verify_file_matches_canonical(&http_file, &active_raw_pairs, &refused_raw_list).expect(
        "regenerated v4 file must reproduce exact canonical grants via CredentialSource::File",
    );

    // 2. Negative twins (catching M1 zero-grant, M2 per-token scope drift, M3 ref-scope
    //    drift, and M4 expiry drift through the exact same real loader comparison!):
    let mutated_file = dir.path().join("http.mutated.creds");
    let header_only = format!("{}\n", http_1.lines().next().unwrap());
    write_private_derived_file_atomic(&mutated_file, header_only.as_bytes()).unwrap();
    assert!(
        verify_file_matches_canonical(&mutated_file, &active_raw_pairs, &refused_raw_list).is_err(),
        "M1 negative twin: header-only zero-grant v4 file must fail canonical grant comparison"
    );

    let m2_scope_drift = http_1.replace("source-read,milestones-read", "read");
    assert_ne!(
        m2_scope_drift, http_1,
        "M2 fixture must mutate token #2 scope"
    );
    write_private_derived_file_atomic(&mutated_file, m2_scope_drift.as_bytes()).unwrap();
    assert!(
        verify_file_matches_canonical(&mutated_file, &active_raw_pairs, &refused_raw_list).is_err(),
        "M2 negative twin: per-token scope drift (source-read,milestones-read -> read) must be caught"
    );

    let m3_ref_scope_drift = http_1.replace(&active_ref_scope_spec, "all");
    assert_ne!(
        m3_ref_scope_drift, http_1,
        "M3 fixture must mutate token #1 ref scope"
    );
    write_private_derived_file_atomic(&mutated_file, m3_ref_scope_drift.as_bytes()).unwrap();
    assert!(
        verify_file_matches_canonical(&mutated_file, &active_raw_pairs, &refused_raw_list).is_err(),
        "M3 negative twin: ref-scope drift on token #1 must be caught"
    );

    let m4_expiry_drift = http_1.replace(&format!("expires:{active_exp_ts}"), "never");
    assert_ne!(
        m4_expiry_drift, http_1,
        "M4 fixture must mutate token #1 expiry"
    );
    write_private_derived_file_atomic(&mutated_file, m4_expiry_drift.as_bytes()).unwrap();
    assert!(
        verify_file_matches_canonical(&mutated_file, &active_raw_pairs, &refused_raw_list).is_err(),
        "M4 negative twin: expiry drift (expires:<ts> -> never) must be caught"
    );

    write_private_derived_file_atomic(
        &http_file,
        format!(
            "{http_1}{} {} read all token never\n{} {} read all token never\n",
            hex_32(&rogue_http_hash),
            ALICE,
            hex_32(&rogue_stranger_http_hash),
            BOB,
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(
        verify_file_matches_canonical(&http_file, &active_raw_pairs, &refused_raw_list).is_err(),
        "rogue-tainted derived file must fail canonical grant comparison before regeneration"
    );
    write_private_derived_file_atomic(
        &ssh_file,
        format!("{ssh_1}{} {} read,write all\n", hex_32(&rogue_key), BOB).as_bytes(),
    )
    .unwrap();

    // Non-vacuous check BEFORE regeneration: rogue SSH key is accepted by FileDeployKeyAuthorizer.
    let file_ssh = FileDeployKeyAuthorizer::try_new(ssh_file.clone(), REPO_A, REPO_A).unwrap();
    assert_eq!(
        file_ssh
            .authorize_command(&rogue_key, REPO_A, SshGitService::UploadPack)
            .unwrap(),
        BOB,
        "planted rogue SSH entry must be accepted before regeneration"
    );

    // Start a real file-backed HTTP server pointed at `http_file`.
    let services = HttpRepositoryServices::ALL;
    let route =
        HttpRepositoryRoute::try_new("/acme/repo-a.git".into(), &node, &http_file, services)
            .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag_srv = std::sync::Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res = node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_flag_srv.load(Ordering::Acquire))
        });
        let _ = node.shutdown();
        res
    });

    // Non-vacuous check BEFORE regeneration: planted rogue HTTP token bound to
    // the repository's canonical owner (`ALICE`) is accepted (200 OK), while a
    // planted rogue token bound to non-owner/non-collaborator `BOB` is ALREADY
    // refused (401) by canonical Private repository privacy (`zy8q.28`).
    let (st_rogue_before, body_rogue_before) = http_call(
        addr,
        "GET",
        "/acme/repo-a.git/info/refs?service=git-upload-pack",
        Some(rogue_http_token),
        None,
    );
    assert_eq!(
        st_rogue_before, 200,
        "planted owner-bound rogue HTTP token must be accepted before regeneration: {body_rogue_before}"
    );
    let (st_stranger_before, body_stranger_before) = http_call(
        addr,
        "GET",
        "/acme/repo-a.git/info/refs?service=git-upload-pack",
        Some(rogue_stranger_http_token),
        None,
    );
    assert_eq!(
        st_stranger_before, 401,
        "planted non-collaborator file token must be blocked by canonical privacy even before regeneration: {body_stranger_before}"
    );

    // Atomically regenerate BOTH derived files from canonical state!
    write_private_derived_file_atomic(&http_file, http_1.as_bytes()).unwrap();
    write_private_derived_file_atomic(&ssh_file, ssh_1.as_bytes()).unwrap();

    // AFTER regeneration:
    // - Rogue, revoked, and expired HTTP tokens are REFUSED (401).
    for (label, tok) in [
        ("rogue", rogue_http_token),
        ("revoked", revoked_tok.raw_token.as_str()),
        ("expired", expired_tok.raw_token.as_str()),
    ] {
        let (st, body) = http_call(
            addr,
            "GET",
            "/acme/repo-a.git/info/refs?service=git-upload-pack",
            Some(tok),
            None,
        );
        assert_eq!(
            st, 401,
            "{label} HTTP token must be refused after regeneration: {body}"
        );
    }
    // - Active token #1 succeeds on BOTH Git upload-pack AND source-read route.
    let (st_git, body_git) = http_call(
        addr,
        "GET",
        "/acme/repo-a.git/info/refs?service=git-upload-pack",
        Some(&active_tok.raw_token),
        None,
    );
    assert_eq!(st_git, 200, "{body_git}");
    let (st_src1, body_src1) = http_call(
        addr,
        "GET",
        "/acme/repo-a.git/api/v1/default-branch",
        Some(&active_tok.raw_token),
        None,
    );
    assert_eq!(st_src1, 200, "{body_src1}");
    // - Active token #2 (ONLY `source-read,milestones-read`, NO `read`!):
    //   Live HTTP requests authenticate `fg_pat_` tokens against canonical state
    //   (403 on Git upload-pack, 200 on `/api/v1/default-branch`); exact derived v4
    //   file grant parity is independently verified above via `CredentialSource::File`.
    let (st_src2_git, body_src2_git) = http_call(
        addr,
        "GET",
        "/acme/repo-a.git/info/refs?service=git-upload-pack",
        Some(&never_source_tok.raw_token),
        None,
    );
    assert_eq!(
        st_src2_git, 403,
        "source-only canonical token must not gain Git read: {body_src2_git}"
    );
    let (st_src2_api, body_src2_api) = http_call(
        addr,
        "GET",
        "/acme/repo-a.git/api/v1/default-branch",
        Some(&never_source_tok.raw_token),
        None,
    );
    assert_eq!(
        st_src2_api, 200,
        "live HTTP route must accept canonical source-read token: {body_src2_api}"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    server_handle.join().unwrap().unwrap();

    // Real SSH FileDeployKeyAuthorizer accepts active key and refuses removed + rogue keys!
    assert_eq!(
        file_ssh
            .authorize_command(&ssh_active, REPO_A, SshGitService::ReceivePack)
            .unwrap(),
        ALICE
    );
    assert!(
        file_ssh
            .authorize_command(&ssh_removed, REPO_A, SshGitService::UploadPack)
            .is_err()
    );
    assert!(
        file_ssh
            .authorize_command(&rogue_key, REPO_A, SshGitService::UploadPack)
            .is_err()
    );
}

#[test]
fn single_repo_owned_by_account_one_refuses_account_two_pat_ssh_and_derived_files() {
    let dir = TempDir::new("single-repo-cross-account").unwrap();
    let node = init_serving_node(dir.path(), REPO_A);
    let req = node.request_context();
    let now = now_secs();

    // Create Account #1 (Alice) and Account #2 (Bob) on the SAME primary node.
    for (num, principal, handle, key) in [
        (AccountNumber::FIRST, ALICE, "alice", "iso-create-1"),
        (
            AccountNumber::try_new(2).unwrap(),
            BOB,
            "bob",
            "iso-create-2",
        ),
    ] {
        let (_, out) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, key),
                &AccountCommand {
                    number: num,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.into(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Assign REPO_A exclusively to Account #1 (Alice).
    let (_, own_out) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "iso-own-a"),
            REPO_A,
            AccountNumber::FIRST,
            "/acme/repo-a.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));

    // Issue a PAT and an SSH key for BOTH Alice (#1) and Bob (#2).
    let alice_pat = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "iso-pat-alice"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::try_new(1).unwrap()),
                scopes: vec!["read".into(), "receive".into()],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "alice-pat".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let bob_pat = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "iso-pat-bob"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(2).unwrap()),
                scopes: vec!["read".into(), "receive".into()],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "bob-pat".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();

    let alice_key = test_pubkey(0x51);
    let bob_key = test_pubkey(0x52);
    for (num, pubkey, idem) in [
        (AccountNumber::FIRST, alice_key, "iso-ssh-alice"),
        (AccountNumber::try_new(2).unwrap(), bob_key, "iso-ssh-bob"),
    ] {
        let acc = node
            .runtime()
            .block_on(node.read_account_in(&req, num))
            .unwrap()
            .unwrap();
        let (_, out) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, idem),
                &AccountCommand {
                    number: num,
                    expected_version: ExpectedVersion::Exactly(acc.version),
                    action: AccountAction::AddSshKey {
                        key_id: 1,
                        public_key: pubkey,
                        label: "key".into(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Live PAT check on REPO_A (same as node.repository_id!):
    // Alice's PAT is PERMITTED, Bob's PAT is REFUSED!
    let ok_pat = node
        .runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &req,
            alice_pat.raw_token.as_bytes(),
            now,
            REPO_A,
        ))
        .unwrap();
    assert_eq!(ok_pat.principal, ALICE);
    let denied_pat = node
        .runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &req,
            bob_pat.raw_token.as_bytes(),
            now,
            REPO_A,
        ));
    assert!(matches!(
        denied_pat,
        Err(fgit_node::NodeReceiveTransportRefusal::Unauthenticated)
    ));

    // Live SSH check on REPO_A: Alice's key PERMITTED, Bob's key REFUSED!
    let ok_ssh = node
        .runtime()
        .block_on(node.authorize_account_ssh_key_in(
            &req,
            &alice_key,
            REPO_A,
            REPO_A,
            SshGitService::ReceivePack,
        ))
        .unwrap();
    assert_eq!(ok_ssh.principal(), ALICE);
    let denied_ssh = node.runtime().block_on(node.authorize_account_ssh_key_in(
        &req,
        &bob_key,
        REPO_A,
        REPO_A,
        SshGitService::UploadPack,
    ));
    assert_eq!(
        denied_ssh,
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );

    // Derived credential files rendered for REPO_A include ONLY Alice, NEVER Bob!
    let rendered_http = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now,
        ))
        .unwrap();
    assert!(rendered_http.contains(&hex_32(&alice_pat.token_sha256)));
    assert!(!rendered_http.contains(&hex_32(&bob_pat.token_sha256)));

    let rendered_ssh = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    assert!(rendered_ssh.contains(&hex_32(&alice_key)));
    assert!(!rendered_ssh.contains(&hex_32(&bob_key)));

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn unowned_single_repo_refuses_non_admin_account_pat_and_ssh_and_future_session() {
    let dir = TempDir::new("unowned-single-repo").unwrap();
    let node = init_serving_node(dir.path(), REPO_A);
    let req = node.request_context();
    let now = now_secs();

    // Create Account #1 (Alice) WITHOUT assigning any repository owner for REPO_A.
    let (_, out) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "unowned-create-alice"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "alice".into(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Issue a PAT, an SSH key, a future-dated session (not-before violation), and a current session.
    let alice_pat = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ADMIN, "unowned-pat"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::FIRST),
                scopes: vec!["read".into(), "receive".into()],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "alice-pat".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let alice_key = test_pubkey(0x61);
    let ses_future = generate_account_session_token();
    let ses_current = generate_account_session_token();
    for (action, idem) in [
        (
            AccountAction::AddSshKey {
                key_id: 1,
                public_key: alice_key,
                label: "alice-key".into(),
            },
            "unowned-ssh",
        ),
        (
            AccountAction::StartSession {
                session_id: 1,
                token_sha256: sha256_digest(ses_future.as_bytes()),
                strength_tag: AuthenticationStrength::SingleFactor.tag(),
                issued_at: now + 120,
                expires_at: now + 3600,
                label: "future-session".into(),
            },
            "unowned-ses-future",
        ),
        (
            AccountAction::StartSession {
                session_id: 2,
                token_sha256: sha256_digest(ses_current.as_bytes()),
                strength_tag: AuthenticationStrength::SingleFactor.tag(),
                issued_at: now.saturating_sub(10),
                expires_at: now + 3600,
                label: "current-session".into(),
            },
            "unowned-ses-current",
        ),
    ] {
        let acc = node
            .runtime()
            .block_on(node.read_account_in(&req, AccountNumber::FIRST))
            .unwrap()
            .unwrap();
        let (_, out) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, idem),
                &AccountCommand {
                    number: AccountNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(acc.version),
                    action,
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // 1. Unowned single-repo MUST fail closed for non-admin account PAT and SSH key.
    assert!(matches!(
        node.runtime()
            .block_on(node.authenticate_principal_token_for_target_in(
                &req,
                alice_pat.raw_token.as_bytes(),
                now,
                REPO_A,
            )),
        Err(fgit_node::NodeReceiveTransportRefusal::Unauthenticated)
    ));
    assert_eq!(
        node.runtime().block_on(node.authorize_account_ssh_key_in(
            &req,
            &alice_key,
            REPO_A,
            REPO_A,
            SshGitService::ReceivePack,
        )),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
    );
    // Derived files must equally omit unowned non-admin account credentials.
    let rendered_http = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now,
        ))
        .unwrap();
    assert!(!rendered_http.contains(&hex_32(&alice_pat.token_sha256)));
    let rendered_ssh = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    assert!(!rendered_ssh.contains(&hex_32(&alice_key)));

    // 2. Future-dated session (`now < issued_at`) is refused; current session is permitted!
    assert!(matches!(
        node.runtime()
            .block_on(
                node.authenticate_account_session_in(&req, ses_future.as_bytes(), now, None,)
            ),
        Err(AccountOperationRefusal::SessionUnauthenticated)
    ));
    let ok_ses = node
        .runtime()
        .block_on(node.authenticate_account_session_in(&req, ses_current.as_bytes(), now, None))
        .unwrap();
    assert_eq!(ok_ses.account_number, AccountNumber::FIRST);

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn unrelated_account_removed_ssh_key_never_shadows_repo_deploy_key() {
    let dir = TempDir::new("deploy-key-no-shadow").unwrap();
    let node = init_serving_node(dir.path(), REPO_A);
    let req = node.request_context();

    // Create Account #1 (Alice, repo owner) and Account #2 (Bob, non-owner).
    for (num, principal, handle, idem) in [
        (AccountNumber::FIRST, ALICE, "alice", "sh-create-1"),
        (
            AccountNumber::try_new(2).unwrap(),
            BOB,
            "bob",
            "sh-create-2",
        ),
    ] {
        let (_, out) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, idem),
                &AccountCommand {
                    number: num,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.into(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    let (_, own_out) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "sh-own-a"),
            REPO_A,
            AccountNumber::FIRST,
            "/acme/repo-a.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));

    // Register a canonical repository-local deploy key `deploy_key` on REPO_A for ALICE.
    let deploy_key = test_pubkey(0x71);
    let (_, dk_out) = node
        .runtime()
        .block_on(node.admit_deploy_key_durable_in(
            &req,
            &op_session(ADMIN, "sh-dk-create"),
            &DeployKeyCommand {
                number: DeployKeyNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: DeployKeyAction::Create {
                    principal: ALICE,
                    public_key: deploy_key,
                    scope_bits: DEPLOY_KEY_SCOPE_ALL,
                    ref_scope_spec: String::new(),
                    label: "ci-deploy".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(dk_out.outcome, DecisionOutcome::Committed { .. }));

    // Unrelated Account #2 (Bob) adds and then removes `deploy_key` on Bob's account.
    let bob = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::try_new(2).unwrap()))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(BOB, "sh-bob-add"),
            &AccountCommand {
                number: AccountNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(bob.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: deploy_key,
                    label: "bob-shadow-attempt".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let bob = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::try_new(2).unwrap()))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(BOB, "sh-bob-rm"),
            &AccountCommand {
                number: AccountNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(bob.version),
                action: AccountAction::RemoveSshKey {
                    key_id: 1,
                    reason: "attempt-shadow".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();

    // Paired twin: Alice (the actual owner) adds and removes her own account key `alice_removed_key`.
    let alice_removed_key = test_pubkey(0x72);
    let alice = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ALICE, "sh-alice-add"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(alice.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: alice_removed_key,
                    label: "alice-old".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    let alice = node
        .runtime()
        .block_on(node.read_account_in(&req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, _) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ALICE, "sh-alice-rm"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(alice.version),
                action: AccountAction::RemoveSshKey {
                    key_id: 1,
                    reason: "rotated".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    drop(req);

    // CanonicalDeployKeyAuthorizer MUST STILL authorize REPO_A's deploy key despite Bob's removal,
    // while Alice's own removed account key still fails closed with `Revoked`!
    let auth = CanonicalDeployKeyAuthorizer::for_node(&node, None);
    let grant = auth
        .authorize_command_grant(&deploy_key, REPO_A, SshGitService::ReceivePack)
        .expect("unrelated account removing a key must never shadow repo deploy key");
    assert_eq!(grant.principal(), ALICE);
    assert_eq!(
        auth.authorize_command_grant(&alice_removed_key, REPO_A, SshGitService::UploadPack),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked))
    );

    drop(auth);
    node.shutdown().unwrap();
}

#[test]
fn read_only_collaborator_pat_is_attenuated_to_read_only_while_active_owner_retains_writes() {
    use fgit_forge::event::repository_access::{
        CollaboratorPermission, RepositoryAccessAction, RepositoryAccessCommand,
    };
    use fgit_forge::event::repository_ownership::{
        RepositoryOwnershipAction, RepositoryOwnershipCommand,
    };

    let temp = TempDir::new("pat-ro-collab").unwrap();
    let node = init_serving_node(temp.path(), REPO_A);
    let req = node.request_context();
    let limits = AdmissionLimits::default();
    let now = 1_700_000_000_u64;

    for (num, principal, handle) in [(1_u64, ALICE, "alice"), (2, BOB, "bob")] {
        let (_, out) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, &format!("ro-pat-acct-{num}")),
                &AccountCommand {
                    number: AccountNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.into(),
                        },
                    },
                },
                limits,
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    let (_, own_out) = node
        .runtime()
        .block_on(node.admit_repository_ownership_durable_in(
            &req,
            &op_session(ADMIN, "ro-pat-own"),
            &RepositoryOwnershipCommand {
                repository_id: REPO_A,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryOwnershipAction::Assign {
                    owner_account: AccountNumber::FIRST,
                    owner_principal: ALICE,
                    route: "alice/repo-a.git".to_owned(),
                },
            },
            limits,
        ))
        .unwrap();
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));

    let (_, grant_out) = node
        .runtime()
        .block_on(node.admit_repository_access_durable_in(
            &req,
            &op_session(ALICE, "ro-pat-grant-bob"),
            &RepositoryAccessCommand {
                repository_id: REPO_A,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                    principal: BOB,
                    permission: CollaboratorPermission::Write,
                },
            },
            limits,
        ))
        .unwrap();
    assert!(matches!(
        grant_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let alice_pat = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(ALICE, "ro-pat-mint-alice"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: Some(PrincipalTokenNumber::try_new(1).unwrap()),
                scopes: vec!["read".to_owned(), "receive".to_owned()],
                label: "alice-rw".to_owned(),
                ref_scope_spec: "all".to_owned(),
                expires_at: None,
            },
            limits,
        ))
        .unwrap();
    let bob_ref_scope = "prefix:726566732f68656164732f6465762f"; // hex("refs/heads/dev/")
    let bob_pat = node
        .runtime()
        .block_on(node.create_account_token_in(
            &req,
            &op_session(BOB, "ro-pat-mint-bob"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(2).unwrap()),
                scopes: vec!["read".to_owned(), "receive".to_owned()],
                label: "bob-rw".to_owned(),
                ref_scope_spec: bob_ref_scope.to_owned(),
                expires_at: None,
            },
            limits,
        ))
        .unwrap();

    // Baseline: active write collaborator Bob retains receive scope and ref_write_scope.
    let bob_before = node
        .runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &req,
            bob_pat.raw_token.as_bytes(),
            now,
            REPO_A,
        ))
        .expect("bob active pat");
    assert!(bob_before.scopes.iter().any(|s| s == "receive"));
    assert_eq!(bob_before.ref_write_scope.as_deref(), Some(bob_ref_scope));

    // Transition Bob's own account to ReadOnly while owner Alice stays Active:
    // Bob's PAT must lose write scopes & ref_write_scope while keeping read!
    let (_, bob_ro_out) = node
        .runtime()
        .block_on(node.set_account_read_only_in(
            &req,
            &op_session(ADMIN, "ro-pat-set-bob-ro"),
            AccountNumber::try_new(2).unwrap(),
            now,
            "collaborator read-only".to_owned(),
            limits,
        ))
        .unwrap();
    assert!(matches!(
        bob_ro_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let bob_ro = node
        .runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &req,
            bob_pat.raw_token.as_bytes(),
            now + 1,
            REPO_A,
        ))
        .expect("read-only collaborator pat still authenticates for read");
    assert!(bob_ro.scopes.iter().any(|s| s == "read"));
    assert!(
        !bob_ro.scopes.iter().any(|s| s == "receive"),
        "read-only collaborator PAT must not retain receive scope: {:?}",
        bob_ro.scopes
    );
    assert!(
        bob_ro.ref_write_scope.is_none(),
        "read-only collaborator PAT must clear ref_write_scope"
    );

    // Permitted twin: active owner Alice still retains receive scope and ref_write_scope!
    let alice_ok = node
        .runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &req,
            alice_pat.raw_token.as_bytes(),
            now + 1,
            REPO_A,
        ))
        .expect("active owner pat");
    assert!(alice_ok.scopes.iter().any(|s| s == "receive"));
    assert_eq!(alice_ok.ref_write_scope.as_deref(), Some("all"));

    // Restoring Bob to Active restores write scopes cleanly.
    let (_, bob_act_out) = node
        .runtime()
        .block_on(node.restore_account_active_in(
            &req,
            &op_session(ADMIN, "ro-pat-restore-bob"),
            AccountNumber::try_new(2).unwrap(),
            now + 2,
            "restored".to_owned(),
            limits,
        ))
        .unwrap();
    assert!(matches!(
        bob_act_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let bob_restored = node
        .runtime()
        .block_on(node.authenticate_principal_token_for_target_in(
            &req,
            bob_pat.raw_token.as_bytes(),
            now + 3,
            REPO_A,
        ))
        .expect("restored collaborator pat");
    assert!(bob_restored.scopes.iter().any(|s| s == "receive"));
    assert_eq!(bob_restored.ref_write_scope.as_deref(), Some(bob_ref_scope));

    node.shutdown().unwrap();
}

#[test]
fn derived_credential_files_honor_org_roles_collaborators_and_caller_lifecycle() {
    use fgit_forge::OrganisationNumber;
    use fgit_forge::event::organisation::{
        OrganisationAction, OrganisationCommand, OrganisationRole,
    };

    const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0x60; 16]);
    const CAROL: PrincipalId = PrincipalId::from_bytes([0xC3; 16]);
    const DAVE: PrincipalId = PrincipalId::from_bytes([0xD4; 16]);
    const EVE: PrincipalId = PrincipalId::from_bytes([0xE5; 16]);
    const BOT: PrincipalId = PrincipalId::from_bytes([0xB0; 16]);

    let dir = TempDir::new("derived-org-collab-lifecycle").unwrap();
    let node = init_serving_node(dir.path(), REPO_A);
    let req = node.request_context();
    let limits = AdmissionLimits::default();
    let now = now_secs();

    // 1. Create Organisation account #1 (ORG_ACME) plus human accounts:
    //    #2 ALICE (Org Owner), #3 BOB (Org Maintainer + canonical DK),
    //    #4 CAROL (Org Member), #5 DAVE (direct Read collaborator),
    //    #6 EVE (unrelated stranger).
    for (num, principal, kind, handle, key_seed) in [
        (1_u64, ORG_ACME, AccountKind::Organisation, "acme", 0x71_u8),
        (2, ALICE, AccountKind::Human, "alice", 0x72),
        (3, BOB, AccountKind::Human, "bob", 0x73),
        (4, CAROL, AccountKind::Human, "carol", 0x74),
        (5, DAVE, AccountKind::Human, "dave", 0x75),
        (6, EVE, AccountKind::Human, "eve", 0x76),
    ] {
        let acct = AccountNumber::try_new(num).unwrap();
        let (_, out) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, &format!("dc-acct-{num}")),
                &AccountCommand {
                    number: acct,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.into(),
                        },
                    },
                },
                limits,
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        let (_, kout) = node
            .runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &op_session(ADMIN, &format!("dc-key-{num}")),
                &AccountCommand {
                    number: acct,
                    expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    action: AccountAction::AddSshKey {
                        key_id: 1,
                        public_key: test_pubkey(key_seed),
                        label: format!("{handle}-key"),
                    },
                },
                limits,
            ))
            .unwrap();
        assert!(matches!(kout.outcome, DecisionOutcome::Committed { .. }));
    }

    let k_alice = test_pubkey(0x72);
    let k_bob = test_pubkey(0x73);
    let k_carol = test_pubkey(0x74);
    let k_dave = test_pubkey(0x75);
    let k_eve = test_pubkey(0x76);
    let k_bob_dk = test_pubkey(0x83);
    let k_bot_dk = test_pubkey(0x84);

    let org_num = OrganisationNumber::try_new(1).unwrap();
    for (actor, cmd, idem) in [
        (
            ADMIN,
            OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::NewStream,
                action: OrganisationAction::Create {
                    slug: "acme".into(),
                    display_name: "Acme".into(),
                    initial_owners: vec![ADMIN, ALICE],
                },
            },
            "dc-org-create",
        ),
        (
            ALICE,
            OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: OrganisationAction::AddMember {
                    principal: BOB,
                    role: OrganisationRole::Maintainer,
                },
            },
            "dc-org-add-bob",
        ),
        (
            ALICE,
            OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: OrganisationAction::AddMember {
                    principal: CAROL,
                    role: OrganisationRole::Member,
                },
            },
            "dc-org-add-carol",
        ),
    ] {
        let (_, out) = node
            .runtime()
            .block_on(node.admit_organisation_durable_in(
                &req,
                &op_session(actor, idem),
                &cmd,
                limits,
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Assign REPO_A to ORG_ACME (account #1) and grant DAVE direct Read collaborator.
    let (_, own_out) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "dc-own-a"),
            REPO_A,
            AccountNumber::FIRST,
            "/acme/core.git".into(),
            limits,
        ))
        .unwrap();
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));
    let (_, collab_out) = node
        .runtime()
        .block_on(node.grant_repository_collaborator_in(
            &req,
            &op_session(ORG_ACME, "dc-grant-dave"),
            REPO_A,
            AccountNumber::try_new(5).unwrap(),
            CollaboratorPermission::Read,
            None,
            limits,
        ))
        .unwrap();
    assert!(matches!(
        collab_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Mint full read+receive PATs for Alice, Bob, Carol, Dave, and Eve.
    let mint_pat = |num: u64, tag: &str| {
        let issued = node
            .runtime()
            .block_on(node.create_account_token_in(
                &req,
                &op_session(ADMIN, tag),
                CreateAccountTokenRequest {
                    account_number: AccountNumber::try_new(num).unwrap(),
                    explicit_number: None,
                    scopes: vec![
                        "read".into(),
                        "receive".into(),
                        "issues-read".into(),
                        "issues-write".into(),
                    ],
                    ref_scope_spec: "all".into(),
                    expires_at: None,
                    label: tag.into(),
                },
                limits,
            ))
            .unwrap();
        assert!(matches!(
            issued.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        issued
    };
    let alice_pat = mint_pat(2, "dc-pat-alice");
    let bob_pat = mint_pat(3, "dc-pat-bob");
    let carol_pat = mint_pat(4, "dc-pat-carol");
    let dave_pat = mint_pat(5, "dc-pat-dave");
    let eve_pat = mint_pat(6, "dc-pat-eve");

    // Register two canonical repo deploy keys: #1 bound to BOB, #2 bound to standalone BOT.
    for (num, principal, pubkey, tag) in [
        (1_u64, BOB, k_bob_dk, "dc-dk-bob"),
        (2, BOT, k_bot_dk, "dc-dk-bot"),
    ] {
        let (_, dk_out) = node
            .runtime()
            .block_on(node.admit_deploy_key_durable_in(
                &req,
                &op_session(ADMIN, tag),
                &DeployKeyCommand {
                    number: DeployKeyNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: DeployKeyAction::Create {
                        principal,
                        public_key: pubkey,
                        scope_bits: DEPLOY_KEY_SCOPE_ALL,
                        ref_scope_spec: String::new(),
                        label: tag.into(),
                    },
                },
                limits,
            ))
            .unwrap();
        assert!(matches!(dk_out.outcome, DecisionOutcome::Committed { .. }));
    }

    let find_line = |rendered: &str, needle: &str| -> Option<String> {
        rendered
            .lines()
            .find(|line| line.starts_with(needle))
            .map(ToOwned::to_owned)
    };

    // 2. Active baseline:
    //    - HTTP v4: Alice (Owner) + Bob (Maintainer) get write scopes & ref_scope=all;
    //      Carol (Member) + Dave (Read collaborator) get attenuated read-only & ref_scope=none;
    //      stranger Eve is omitted!
    let http_1 = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now,
        ))
        .unwrap();
    let alice_line = find_line(&http_1, &hex_32(&alice_pat.token_sha256)).expect("alice row");
    assert!(alice_line.contains("receive") && alice_line.contains(" all token "));
    let bob_line = find_line(&http_1, &hex_32(&bob_pat.token_sha256)).expect("bob row");
    assert!(bob_line.contains("receive") && bob_line.contains(" all token "));
    let carol_line = find_line(&http_1, &hex_32(&carol_pat.token_sha256)).expect("carol row");
    assert!(
        carol_line.contains("read,issues-read none token ")
            && !carol_line.contains("receive")
            && !carol_line.contains("issues-write"),
        "org Member PAT must be attenuated to read-only: {carol_line}"
    );
    let dave_line = find_line(&http_1, &hex_32(&dave_pat.token_sha256)).expect("dave row");
    assert!(
        dave_line.contains("read,issues-read none token ") && !dave_line.contains("receive"),
        "Read collaborator PAT must be attenuated to read-only: {dave_line}"
    );
    assert!(find_line(&http_1, &hex_32(&eve_pat.token_sha256)).is_none());

    //    - SSH v2: Alice + Bob + Bob DK + Bot DK get read,write; Carol + Dave get read;
    //      stranger Eve is omitted!
    let ssh_1 = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    assert!(
        find_line(&ssh_1, &hex_32(&k_alice))
            .unwrap()
            .contains(" read,write ")
    );
    assert!(
        find_line(&ssh_1, &hex_32(&k_bob))
            .unwrap()
            .contains(" read,write ")
    );
    assert!(
        find_line(&ssh_1, &hex_32(&k_bob_dk))
            .unwrap()
            .contains(" read,write ")
    );
    assert!(
        find_line(&ssh_1, &hex_32(&k_bot_dk))
            .unwrap()
            .contains(" read,write ")
    );
    assert!(
        find_line(&ssh_1, &hex_32(&k_carol))
            .unwrap()
            .contains(" read all")
    );
    assert!(
        find_line(&ssh_1, &hex_32(&k_dave))
            .unwrap()
            .contains(" read all")
    );
    assert!(find_line(&ssh_1, &hex_32(&k_eve)).is_none());

    // 3. Transition BOB (#3) to ReadOnly while ORG_ACME (#1) stays Active:
    //    Bob's PAT, Bob's account SSH key, AND Bob's canonical repo deploy key
    //    must ALL attenuate to read-only, while Alice and Bot retain write!
    let bob_acct = AccountNumber::try_new(3).unwrap();
    let (_, ro_out) = node
        .runtime()
        .block_on(node.set_account_read_only_in(
            &req,
            &op_session(ADMIN, "dc-bob-ro"),
            bob_acct,
            now + 1,
            "bob read-only".into(),
            limits,
        ))
        .unwrap();
    assert!(matches!(ro_out.outcome, DecisionOutcome::Committed { .. }));

    let http_ro = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now + 2,
        ))
        .unwrap();
    let bob_ro_line = find_line(&http_ro, &hex_32(&bob_pat.token_sha256)).expect("bob ro row");
    assert!(
        bob_ro_line.contains("read,issues-read none token ") && !bob_ro_line.contains("receive"),
        "ReadOnly Maintainer PAT must attenuate to read-only: {bob_ro_line}"
    );
    assert!(
        find_line(&http_ro, &hex_32(&alice_pat.token_sha256))
            .unwrap()
            .contains("receive")
    );

    let ssh_ro = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    assert!(
        find_line(&ssh_ro, &hex_32(&k_bob))
            .unwrap()
            .contains(" read all")
    );
    assert!(
        find_line(&ssh_ro, &hex_32(&k_bob_dk))
            .unwrap()
            .contains(" read all"),
        "ReadOnly principal's canonical deploy key must attenuate to read-only: {ssh_ro}"
    );
    assert!(
        find_line(&ssh_ro, &hex_32(&k_alice))
            .unwrap()
            .contains(" read,write ")
    );
    assert!(
        find_line(&ssh_ro, &hex_32(&k_bot_dk))
            .unwrap()
            .contains(" read,write ")
    );

    // 4. Transition BOB (#3) to Deleted while ORG_ACME (#1) stays Active:
    //    Bob's PAT, account SSH key, AND canonical repo deploy key must ALL be
    //    omitted from derived files, while Alice and Bot remain present!
    let (_, res_out) = node
        .runtime()
        .block_on(node.restore_account_active_in(
            &req,
            &op_session(ADMIN, "dc-bob-restore"),
            bob_acct,
            now + 3,
            "restore".into(),
            limits,
        ))
        .unwrap();
    assert!(matches!(res_out.outcome, DecisionOutcome::Committed { .. }));
    let (_, cls_out) = node
        .runtime()
        .block_on(node.request_account_close_in(
            &req,
            &op_session(BOB, "dc-bob-close"),
            bob_acct,
            now + 4,
            now + 64,
            60,
            "close".into(),
            limits,
        ))
        .unwrap();
    assert!(matches!(cls_out.outcome, DecisionOutcome::Committed { .. }));
    let (_, del_out) = node
        .runtime()
        .block_on(node.commit_account_deletion_in(
            &req,
            &op_session(ADMIN, "dc-bob-delete"),
            bob_acct,
            now + 65,
            fgit_crypto::sha256_digest(b"dc-bob-delete-retention"),
            "delete".into(),
            limits,
        ))
        .unwrap();
    assert!(matches!(del_out.outcome, DecisionOutcome::Committed { .. }));

    let http_del = node
        .runtime()
        .block_on(node.render_http_credentials_v4_in(
            &req,
            TENANT,
            REPO_A,
            node.repository_incarnation_id(),
            now + 66,
        ))
        .unwrap();
    assert!(find_line(&http_del, &hex_32(&bob_pat.token_sha256)).is_none());
    assert!(find_line(&http_del, &hex_32(&alice_pat.token_sha256)).is_some());

    let ssh_del = node
        .runtime()
        .block_on(node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
        .unwrap();
    assert!(find_line(&ssh_del, &hex_32(&k_bob)).is_none());
    assert!(
        find_line(&ssh_del, &hex_32(&k_bob_dk)).is_none(),
        "Deleted principal's canonical deploy key must be omitted from ssh deploy keys file: {ssh_del}"
    );
    assert!(find_line(&ssh_del, &hex_32(&k_alice)).is_some());
    assert!(find_line(&ssh_del, &hex_32(&k_bot_dk)).is_some());

    node.shutdown().unwrap();
}
