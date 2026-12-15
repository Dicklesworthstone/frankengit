#![forbid(unsafe_code)]
//! Integration tests for private repositories, visibility, owner-granted
//! collaborator access, and authorization before disclosure on every `fg`
//! surface (`frankengit-epic-zy8q.28`).
//!
//! Covers BOTH SHA-1 and SHA-256 against a live multi-repository `fg` HTTP
//! listener with a shared canonical identity authority, serving:
//! - `/acme/private-vault.git` (owned by Alice, starts fail-closed `Private`,
//!   seeded with secret canary content in Git blobs, issues, and events)
//! - `/acme/public-showcase.git` (owned by Alice, flipped to `Public`, seeded
//!   with public showcase content in Git blobs, issues, and events)
//! - `/acme/absent-ghost.git` (unconfigured absent-repository control oracle)
//!
//! Proves every acceptance criterion:
//! 1. Adversarial zero-disclosure scan across Git transport, attempt-scoped
//!    receive routes (`frankengit-g8fo`), UI shells, source & regex search,
//!    issues & issue search, pulls, events, outcomes, releases, discovery,
//!    visibility, collaborators, and `/metrics`: zero private bytes, names,
//!    or counts disclosed without authorization.
//! 2. Exact byte-for-byte HTTP status + headers + body equivalence between
//!    private-unauthorized (anonymous, stranger, revoked collaborator, revoked
//!    collaborator agent credential) and absent repository on EVERY `fg` route,
//!    paired with an anonymous-readable `Public` repository twin.
//! 3. Collaborator lifecycle (`Read` -> `Write` -> `Revoked`) across Git HTTP,
//!    UI, source/search, issues, events, discovery (`/api/v1/repositories`),
//!    SSH (`authorize_account_ssh_key_in`), AND collaborator-sponsored
//!    `fgagent_` credentials: revoked collaborator refused on the VERY NEXT
//!    request, paired with current collaborator Carol permitted on the exact
//!    same surfaces.
//! 4. Same-publication `public -> private` flip changes BOTH
//!    `GET <route>/api/v1/visibility` (authenticated read) AND
//!    `GET /api/v1/repositories/public` in the exact same publication, and
//!    immediately closes anonymous access to match absent byte-for-byte.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{DsseEd25519SigningKey, GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::agent_credential::{ISSUES_READ, ISSUES_WRITE, SOURCE_READ};
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::{AccountNumber, ExpectedVersion};
use fgit_identity::deploy_key::{DeployKeyRefusal, DeployKeyScope};
use fgit_node::account_records::RepositoryAccessRefusal;
use fgit_node::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use fgit_node::{
    CreateAccountAgentCredentialRequest, CreateAccountTokenRequest, HttpMetricsConfig,
    IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig, OneNode,
    generate_account_session_token,
};
use fgit_ssh::AuthRefusal;
use fgit_ssh::command::SshGitService;
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RepositoryId, TenantId};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> std::io::Result<Self> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-private-repos-{tag}-{}-{seq}",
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

const TENANT: TenantId = TenantId::from_bytes([0x12; 16]);
const IDENTITY_REPO: RepositoryId = RepositoryId::from_bytes([0x20; 16]);
const PRIVATE_REPO: RepositoryId = RepositoryId::from_bytes([0x21; 16]);
const PUBLIC_REPO: RepositoryId = RepositoryId::from_bytes([0x22; 16]);

const ADMIN: PrincipalId = PrincipalId::from_bytes([0x30; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x41; 16]); // Owner (account 1)
const BOB: PrincipalId = PrincipalId::from_bytes([0x42; 16]); // Collaborator -> revoked (account 2)
const CAROL: PrincipalId = PrincipalId::from_bytes([0x43; 16]); // Active collaborator twin (account 3)
const DAVE: PrincipalId = PrincipalId::from_bytes([0x44; 16]); // Stranger (account 4)
const AGENT_BOB: PrincipalId = PrincipalId::from_bytes([0x52; 16]);
const AGENT_CAROL: PrincipalId = PrincipalId::from_bytes([0x53; 16]);

const PRIVATE_ROUTE: &str = "/acme/private-vault.git";
const PUBLIC_ROUTE: &str = "/acme/public-showcase.git";
const ABSENT_ROUTE: &str = "/acme/absent-ghost.git";
const PRIVATE_CANARY: &str = "SECRET_CANARY_VAULT_7741";
const PUBLIC_MARKER: &str = "PUBLIC_SHOWCASE_MARKER_8821";
const RECEIVE_NONCE_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn init_serving_node(
    root: &Path,
    repo: RepositoryId,
    format: GitHashAlgorithm,
    metrics: Option<HttpMetricsConfig>,
    lfs_root: Option<PathBuf>,
) -> OneNode {
    let mut config = NodeConfig::new(root.to_path_buf(), TENANT, repo)
        .with_object_format(format)
        .with_http_protection_admin();
    if let Some(m) = metrics {
        config = config.with_http_metrics(m);
    }
    if let Some(lfs) = lfs_root {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&lfs).unwrap();
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&lfs).unwrap();
        }
        config = config.with_http_lfs_root(lfs);
    }
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn write_loose(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend(length.to_le_bytes());
    zlib.extend((!length).to_le_bytes());
    zlib.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65_521;
        (a, (b + a) % 65_521)
    });
    zlib.extend(((b << 16) | a).to_be_bytes());
    let name = id.to_string();
    let directory = root.join("objects").join(&name[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(&name[2..]), zlib).unwrap();
    id
}

fn seed_repo_commit(
    dir: &TempDir,
    tag: &str,
    node: &OneNode,
    format: GitHashAlgorithm,
    filename: &str,
    content: &str,
) -> GitOid {
    let src = dir.path().join(format!("seed-{tag}"));
    fs::create_dir_all(src.join("refs/heads")).unwrap();
    fs::write(src.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    let git_cfg = match format {
        GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
        }
    };
    fs::write(src.join("config"), git_cfg).unwrap();
    let blob = write_loose(
        &src,
        format,
        GitObjectKind::Blob,
        "blob",
        content.as_bytes(),
    );
    let tree_entry = [format!("100644 {filename}\0").as_bytes(), blob.as_bytes()].concat();
    let tree = write_loose(&src, format, GitObjectKind::Tree, "tree", &tree_entry);
    let commit_body = format!(
        "tree {tree}\n\
         author Owner <owner@example.invalid> 1750000000 +0000\n\
         committer Owner <owner@example.invalid> 1750000000 +0000\n\n\
         seed {tag}: {content}\n"
    );
    let commit_oid = write_loose(
        &src,
        format,
        GitObjectKind::Commit,
        "commit",
        commit_body.as_bytes(),
    );
    fs::write(src.join("refs/heads/main"), format!("{commit_oid}\n")).unwrap();
    let req = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            &src,
            ALICE,
            format!("seed-import-{tag}").as_bytes(),
        ))
        .unwrap();
    assert_eq!(imported.commands.len(), 1);
    commit_oid
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RawHttpResponse {
    raw: Vec<u8>,
    status: u16,
    head: String,
    body: String,
}

fn http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &str,
    body: Option<&str>,
) -> RawHttpResponse {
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
    let ct_line = match content_type {
        Some(ct) => format!("Content-Type: {ct}\r\n"),
        None => String::new(),
    };
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_line}{ct_line}{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        addr.port(),
        payload.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .unwrap_or_else(|err| panic!("http_raw read_to_end failed on {method} {path}: {err}"));
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let (head, body_text) = text
        .split_once("\r\n\r\n")
        .map(|(h, b)| (h.to_owned(), b.to_owned()))
        .unwrap_or_else(|| (text.clone(), String::new()));
    RawHttpResponse {
        raw,
        status,
        head,
        body: body_text,
    }
}

fn assert_no_private_canary(resp: &RawHttpResponse, context: &str) {
    let full = String::from_utf8_lossy(&resp.raw);
    assert!(
        !full.contains(PRIVATE_CANARY),
        "private canary leaked in {context}: {full}"
    );
    assert!(
        !full.contains(&hex_bytes(PRIVATE_CANARY.as_bytes())),
        "hex-encoded private canary leaked in {context}: {full}"
    );
    assert!(
        !full.contains("private-vault"),
        "private repo route leaked in {context}: {full}"
    );
    assert!(
        !full.contains(&PRIVATE_REPO.to_string()),
        "private repo ID leaked in {context}: {full}"
    );
}

fn create_account_with_pat_and_ssh(
    id_node: &OneNode,
    num: u64,
    principal: PrincipalId,
    handle: &str,
    ssh_seed: u8,
) -> (String, [u8; 32], String) {
    let req = id_node.request_context();
    let acc_num = AccountNumber::try_new(num).unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, &format!("create-acct-{num}")),
            &AccountCommand {
                number: acc_num,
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

    let pubkey = test_pubkey(ssh_seed);
    let snap = id_node
        .runtime()
        .block_on(id_node.read_account_in(&req, acc_num))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, &format!("ssh-key-{num}")),
            &AccountCommand {
                number: acc_num,
                expected_version: ExpectedVersion::Exactly(snap.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: pubkey,
                    label: format!("{handle}-key"),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let session_token = generate_account_session_token();
    let now = now_secs();
    let snap = id_node
        .runtime()
        .block_on(id_node.read_account_in(&req, acc_num))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, &format!("session-{num}")),
            &AccountCommand {
                number: acc_num,
                expected_version: ExpectedVersion::Exactly(snap.version),
                action: AccountAction::StartSession {
                    session_id: 1,
                    token_sha256: sha256_digest(session_token.as_bytes()),
                    strength_tag: 3,
                    issued_at: now.saturating_sub(60),
                    expires_at: now.saturating_add(86_400),
                    label: format!("{handle}-session"),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let issued = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &req,
            &op_session(ADMIN, &format!("pat-{num}")),
            CreateAccountTokenRequest {
                account_number: acc_num,
                explicit_number: None,
                scopes: vec![
                    "read".into(),
                    "receive".into(),
                    "lfs-read".into(),
                    "lfs-write".into(),
                    "source-read".into(),
                    "issues-read".into(),
                    "issues-write".into(),
                    "pulls-read".into(),
                    "pulls-write".into(),
                    "outcomes-read".into(),
                    "releases-read".into(),
                    "protection-read".into(),
                    "protection-write".into(),
                ],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: format!("{handle}-pat"),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        issued.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    (issued.raw_token, pubkey, session_token)
}

fn run_private_repositories_matrix(format: GitHashAlgorithm, tag: &str) {
    let dir = TempDir::new(tag).unwrap();
    let id_root = dir.path().join("identity");
    let private_root = dir.path().join("private");
    let public_root = dir.path().join("public");

    let metrics_bound: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let metrics_cfg = HttpMetricsConfig {
        listen_address: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        bound_address: Some(Arc::clone(&metrics_bound)),
        ..HttpMetricsConfig::default()
    };

    let id_node = init_serving_node(&id_root, IDENTITY_REPO, format, None, None);
    let private_node = init_serving_node(
        &private_root,
        PRIVATE_REPO,
        format,
        Some(metrics_cfg),
        Some(dir.path().join("private-lfs")),
    );
    let public_node = init_serving_node(
        &public_root,
        PUBLIC_REPO,
        format,
        None,
        Some(dir.path().join("public-lfs")),
    );

    // Seed real Git blobs/commits into both repositories.
    seed_repo_commit(
        &dir,
        &format!("{tag}-private"),
        &private_node,
        format,
        "vault.txt",
        &format!("classified payload {PRIVATE_CANARY}\n"),
    );
    seed_repo_commit(
        &dir,
        &format!("{tag}-public"),
        &public_node,
        format,
        "readme.txt",
        &format!("public documentation {PUBLIC_MARKER}\n"),
    );

    // Create 4 accounts on the shared identity authority.
    let (pat_alice, ssh_alice, ses_alice) =
        create_account_with_pat_and_ssh(&id_node, 1, ALICE, "alice", 0xA1);
    let (pat_bob, ssh_bob, ses_bob) =
        create_account_with_pat_and_ssh(&id_node, 2, BOB, "bob", 0xB2);
    let (pat_carol, ssh_carol, _ses_carol) =
        create_account_with_pat_and_ssh(&id_node, 3, CAROL, "carol", 0xC3);
    let (pat_dave, ssh_dave, ses_dave) =
        create_account_with_pat_and_ssh(&id_node, 4, DAVE, "dave", 0xD4);

    let req = id_node.request_context();
    for (repo, route, key) in [
        (PRIVATE_REPO, PRIVATE_ROUTE, "assign-private"),
        (PUBLIC_REPO, PUBLIC_ROUTE, "assign-public"),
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

    // Non-owner attempting to change visibility is refused at canonical admission.
    let non_owner_flip = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &req,
            &op_session(DAVE, "dave-flip-private"),
            PRIVATE_REPO,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ));
    assert!(matches!(
        non_owner_flip,
        Err(RepositoryAccessRefusal::NotRepositoryOwner { .. })
    ));

    // Owner Alice sets public-showcase to Public; private-vault remains
    // fail-closed Private (even before any RepositoryAccess event!).
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &req,
            &op_session(ALICE, "alice-public-vis"),
            PUBLIC_REPO,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Owner Alice grants Bob (Read) and Carol (Write) on private-vault.
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.grant_repository_collaborator_in(
            &req,
            &op_session(ALICE, "grant-bob-read"),
            PRIVATE_REPO,
            AccountNumber::try_new(2).unwrap(),
            CollaboratorPermission::Read,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.grant_repository_collaborator_in(
            &req,
            &op_session(ALICE, "grant-carol-write"),
            PRIVATE_REPO,
            AccountNumber::try_new(3).unwrap(),
            CollaboratorPermission::Write,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(req);

    // Issue collaborator-sponsored agent credentials on private_node for Bob and Carol.
    let priv_req = private_node.request_context();
    for (num, principal, handle) in [(2_u64, BOB, "bob"), (3_u64, CAROL, "carol")] {
        let (_, out) = private_node
            .runtime()
            .block_on(private_node.admit_account_durable_in(
                &priv_req,
                &op_session(ADMIN, &format!("priv-acct-{num}")),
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
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    let now = now_secs();
    let bob_agent = private_node
        .runtime()
        .block_on(private_node.create_account_agent_credential_in(
            &priv_req,
            &op_session(BOB, "bob-agent-issue"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                agent_principal: AGENT_BOB,
                issued_at: now.saturating_sub(10),
                expires_at: now + 3600,
                operations: ISSUES_READ | ISSUES_WRITE | SOURCE_READ,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        bob_agent.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let carol_agent = private_node
        .runtime()
        .block_on(private_node.create_account_agent_credential_in(
            &priv_req,
            &op_session(CAROL, "carol-agent-issue"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::try_new(3).unwrap(),
                agent_principal: AGENT_CAROL,
                issued_at: now.saturating_sub(10),
                expires_at: now + 3600,
                operations: ISSUES_READ | ISSUES_WRITE | SOURCE_READ,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        carol_agent.outcome.outcome,
        DecisionOutcome::Committed { .. }
    ));
    drop(priv_req);

    // Start live multi-repo HTTP listener + live /metrics listener.
    let id_cfg = IdentityAuthorityConfig::for_node(&id_node);
    let services = HttpRepositoryServices {
        receive: true,
        issues: true,
        outcomes: true,
        pulls: true,
        source: true,
    };
    let route_private =
        HttpRepositoryRoute::try_new_canonical(PRIVATE_ROUTE.into(), &private_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_public =
        HttpRepositoryRoute::try_new_canonical(PUBLIC_ROUTE.into(), &public_node, services)
            .unwrap()
            .with_identity_authority(id_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res = private_node.serve_http_repositories_until_stopped(
            &listener,
            4,
            vec![route_private, route_public],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
        );
        let _ = private_node.shutdown();
        let _ = public_node.shutdown();
        res
    });

    // Seed real canary issues on BOTH private-vault and public-showcase as owner Alice.
    let priv_issue = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/issues/1/open"),
        Some(&pat_alice),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: open-priv-issue-1\r\n",
        Some(&format!(
            "expected_version=0&title=VaultSecret+{PRIVATE_CANARY}&body=top+secret+{PRIVATE_CANARY}"
        )),
    );
    assert_eq!(
        priv_issue.status, 200,
        "owner opens private issue: {}",
        priv_issue.body
    );

    let pub_issue = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/issues/1/open"),
        Some(&pat_alice),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: open-pub-issue-1\r\n",
        Some(&format!(
            "expected_version=0&title=PublicWelcome+{PUBLIC_MARKER}&body=hello+{PUBLIC_MARKER}"
        )),
    );
    assert_eq!(
        pub_issue.status, 200,
        "owner opens public issue: {}",
        pub_issue.body
    );

    // =========================================================================
    // AC2 + AC1: Exact byte-for-byte status, headers, and body equivalence
    // between private-unauthorized and absent on EVERY fg route (anonymous &
    // stranger Dave), paired with anonymous-readable Public repository twin!
    // =========================================================================
    let receive_alias_info =
        format!("/.fgit-receive/{RECEIVE_NONCE_64}/info/refs?service=git-receive-pack");
    let receive_alias_rpc = format!("/.fgit-receive/{RECEIVE_NONCE_64}/git-receive-pack");
    let tree_query = format!("object_format={}&ref=refs/heads/main", format.as_str());
    let regex_query = format!(
        "object_format={}&ref=refs/heads/main&pattern_hex={}",
        format.as_str(),
        hex_bytes(PRIVATE_CANARY.as_bytes())
    );
    let pub_regex_query = format!(
        "object_format={}&ref=refs/heads/main&pattern_hex={}",
        format.as_str(),
        hex_bytes(PUBLIC_MARKER.as_bytes())
    );
    let issue_query = format!("query={PRIVATE_CANARY}&state=all&after=0&limit=10&max_scan=50");
    let pub_issue_query = format!("query={PUBLIC_MARKER}&state=all&after=0&limit=10&max_scan=50");
    let lfs_oid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let lfs_download_batch = format!(
        "{{\"operation\":\"download\",\"transfers\":[\"basic\"],\"objects\":[{{\"oid\":\"{lfs_oid}\",\"size\":16}}]}}"
    );
    let lfs_upload_batch = format!(
        "{{\"operation\":\"upload\",\"transfers\":[\"basic\"],\"objects\":[{{\"oid\":\"{lfs_oid}\",\"size\":16}}]}}"
    );
    let lfs_put_path = format!("/info/lfs/objects/{lfs_oid}");
    let surfaces: Vec<(&str, &str, Option<&str>, Option<&str>)> = vec![
        ("GET", "/info/refs?service=git-upload-pack", None, None),
        ("POST", "/git-upload-pack", None, Some("")),
        ("GET", "/info/refs?service=git-receive-pack", None, None),
        ("GET", &receive_alias_info, None, None),
        ("POST", &receive_alias_rpc, None, Some("")),
        ("GET", "/ui/", None, None),
        ("GET", "/ui/browser.mjs", None, None),
        ("GET", "/ui/account", None, None),
        ("GET", "/ui/usage", None, None),
        ("GET", "/api/v1/account", None, None),
        ("GET", "/api/v1/account/tokens", None, None),
        ("GET", "/api/v1/account?x=1", None, None),
        ("PUT", "/api/v1/account", None, None),
        ("GET", "/api/v1/account/nope", None, None),
        ("GET", "/api/v1/account/usage", None, None),
        ("POST", "/api/v1/plane/intent", None, Some("")),
        ("GET", "/api/v1/plane/intent", None, None),
        (
            "POST",
            "/info/lfs/objects/batch",
            Some("application/vnd.git-lfs+json"),
            Some(&lfs_download_batch),
        ),
        ("PUT", &lfs_put_path, None, Some("")),
        (
            "POST",
            "/api/v1/source/tree",
            Some("application/x-www-form-urlencoded"),
            Some(&tree_query),
        ),
        (
            "POST",
            "/api/v1/source/ref-history",
            Some("application/x-www-form-urlencoded"),
            Some(&tree_query),
        ),
        (
            "POST",
            "/api/v1/source/search-regex",
            Some("application/x-www-form-urlencoded"),
            Some(&regex_query),
        ),
        ("GET", "/api/v1/issues", None, None),
        (
            "POST",
            "/api/v1/issues/search",
            Some("application/x-www-form-urlencoded"),
            Some(&issue_query),
        ),
        ("GET", "/api/v1/pulls", None, None),
        ("GET", "/api/v1/events", None, None),
        (
            "POST",
            "/api/v1/outcomes",
            Some("application/x-www-form-urlencoded"),
            Some("idempotency_key=probe"),
        ),
        ("GET", "/api/v1/releases", None, None),
        ("GET", "/api/v1/visibility", None, None),
        ("GET", "/api/v1/collaborators", None, None),
    ];

    for (actor_name, token) in [
        ("anonymous", None),
        ("stranger_dave_pat", Some(pat_dave.as_str())),
        ("stranger_dave_session", Some(ses_dave.as_str())),
    ] {
        for &(method, suffix, ct, body) in &surfaces {
            let priv_resp = http_raw(
                addr,
                method,
                &format!("{PRIVATE_ROUTE}{suffix}"),
                token,
                ct,
                "",
                body,
            );
            let absent_resp = http_raw(
                addr,
                method,
                &format!("{ABSENT_ROUTE}{suffix}"),
                token,
                ct,
                "",
                body,
            );
            assert_eq!(
                priv_resp.status, 401,
                "{actor_name} on private {method} {suffix} must return 401, got {}",
                priv_resp.status
            );
            assert_eq!(
                priv_resp.raw,
                absent_resp.raw,
                "existence oracle! {actor_name} {method} {suffix} diverged between private and absent:\nPRIVATE:\n{}\nABSENT:\n{}",
                String::from_utf8_lossy(&priv_resp.raw),
                String::from_utf8_lossy(&absent_resp.raw)
            );
            assert_no_private_canary(&priv_resp, &format!("{actor_name} {method} {suffix}"));
        }
    }

    // Paired twin: Public repository IS readable anonymously across Git, UI,
    // source, regex search, issues, issue search, and events!
    let pub_upload = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/info/refs?service=git-upload-pack"),
        None,
        None,
        "",
        None,
    );
    assert_eq!(
        pub_upload.status, 200,
        "anonymous public upload-pack: {}",
        pub_upload.body
    );
    assert!(pub_upload.body.contains("refs/heads/main"));

    let pub_ui = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/ui/"),
        None,
        None,
        "",
        None,
    );
    assert_eq!(pub_ui.status, 200, "anonymous public UI");

    let pub_refs = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/source/tree"),
        None,
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&tree_query),
    );
    assert_eq!(
        pub_refs.status, 200,
        "anonymous public source tree: {}",
        pub_refs.body
    );

    // Public current-source access must not mint authenticated authority to
    // inspect deleted or unreachable reference tips. Exercise the production
    // route/privacy/authentication lifecycle, not a credential helper alone.
    let public_history_anonymous = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/source/ref-history"),
        None,
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&tree_query),
    );
    let absent_history_anonymous = http_raw(
        addr,
        "POST",
        &format!("{ABSENT_ROUTE}/api/v1/source/ref-history"),
        None,
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&tree_query),
    );
    assert_eq!(public_history_anonymous.status, 401);
    assert_eq!(public_history_anonymous.raw, absent_history_anonymous.raw);
    assert!(
        !public_history_anonymous
            .body
            .contains("reference_history_page")
    );
    let public_history_owner = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/source/ref-history"),
        Some(&pat_alice),
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&tree_query),
    );
    assert_eq!(
        public_history_owner.status, 200,
        "{}",
        public_history_owner.body
    );
    let history = fgit_schema::json::parse(public_history_owner.body.as_bytes()).unwrap();
    let fields = history.object().unwrap();
    assert_eq!(fields["type"].text(), Some("reference_history_page"));
    let fgit_schema::json::Value::Array(changes) = &fields["entries"] else {
        panic!("canonical reference history entries");
    };
    assert!(
        !changes.is_empty(),
        "the authenticated twin must disclose actual history"
    );

    let pub_search = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/source/search-regex"),
        None,
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&pub_regex_query),
    );
    assert_eq!(
        pub_search.status, 200,
        "anonymous public regex search: {}",
        pub_search.body
    );
    assert!(
        pub_search.body.contains(&hex_bytes(b"readme.txt"))
            && pub_search
                .body
                .contains(&hex_bytes(PUBLIC_MARKER.as_bytes())),
        "{}",
        pub_search.body
    );

    let pub_issues = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/api/v1/issues"),
        None,
        None,
        "",
        None,
    );
    assert_eq!(
        pub_issues.status, 200,
        "anonymous public issues: {}",
        pub_issues.body
    );
    assert!(pub_issues.body.contains(PUBLIC_MARKER));

    let pub_issue_search = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/issues/search"),
        None,
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&pub_issue_query),
    );
    assert_eq!(
        pub_issue_search.status, 200,
        "anonymous public issue search: {}",
        pub_issue_search.body
    );
    assert!(pub_issue_search.body.contains(PUBLIC_MARKER));

    let pub_events = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/api/v1/events"),
        None,
        None,
        "",
        None,
    );
    assert_eq!(
        pub_events.status, 200,
        "anonymous public events: {}",
        pub_events.body
    );

    // Public repo Git LFS download batch is permitted anonymously AND for stranger
    // Dave, while LFS upload batch is refused (403 lfs_scope_not_granted) for BOTH!
    let pub_lfs_anon_dl = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/info/lfs/objects/batch"),
        None,
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_download_batch),
    );
    assert_eq!(
        pub_lfs_anon_dl.status, 200,
        "anonymous public LFS download batch must succeed: {}",
        pub_lfs_anon_dl.body
    );
    let pub_lfs_anon_ul = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/info/lfs/objects/batch"),
        None,
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_upload_batch),
    );
    assert_eq!(
        pub_lfs_anon_ul.status, 403,
        "anonymous public LFS upload batch must be refused 403: {}",
        pub_lfs_anon_ul.body
    );
    let pub_lfs_dave_dl = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/info/lfs/objects/batch"),
        Some(&pat_dave),
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_download_batch),
    );
    assert_eq!(
        pub_lfs_dave_dl.status, 200,
        "stranger public LFS download batch must succeed: {}",
        pub_lfs_dave_dl.body
    );
    let pub_lfs_dave_ul = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/info/lfs/objects/batch"),
        Some(&pat_dave),
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_upload_batch),
    );
    assert_eq!(
        pub_lfs_dave_ul.status, 403,
        "stranger public LFS upload batch must be refused 403 even with lfs-write PAT: {}",
        pub_lfs_dave_ul.body
    );

    // Paired permitted twin for repository-mounted account routes on Private repo:
    // Owner Alice with a live fg_ses_ session succeeds (200) on BOTH JSON and UI,
    // whereas stranger Dave and non-owner Bob with live fg_ses_ sessions get 401
    // byte-identical to absent (zero 403 RepositoryNotOwnedByAccount oracle!).
    let alice_acct_on_priv = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/account"),
        Some(&ses_alice),
        None,
        "",
        None,
    );
    assert_eq!(
        alice_acct_on_priv.status, 200,
        "owner Alice session on private /api/v1/account: {}",
        alice_acct_on_priv.body
    );
    let alice_ui_acct_on_priv = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/ui/account"),
        Some(&ses_alice),
        None,
        "",
        None,
    );
    assert_eq!(
        alice_ui_acct_on_priv.status, 200,
        "owner Alice session on private /ui/account: {}",
        alice_ui_acct_on_priv.body
    );
    let bob_acct_on_priv = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/account"),
        Some(&ses_bob),
        None,
        "",
        None,
    );
    let bob_acct_on_absent = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/api/v1/account"),
        Some(&ses_bob),
        None,
        "",
        None,
    );
    assert_eq!(bob_acct_on_priv.status, 401);
    assert_eq!(
        bob_acct_on_priv.raw, bob_acct_on_absent.raw,
        "non-owner session on private /api/v1/account must match absent byte-for-byte"
    );

    // Public repo writes remain closed: anonymous -> 401, stranger Dave -> 403.
    let pub_anon_write = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/issues/2/open"),
        None,
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: anon-pub-write\r\n",
        Some("expected_version=0&title=bad&body=bad"),
    );
    assert_eq!(pub_anon_write.status, 401);
    let pub_dave_write = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/issues/2/open"),
        Some(&pat_dave),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: dave-pub-write\r\n",
        Some("expected_version=0&title=bad&body=bad"),
    );
    assert_eq!(pub_dave_write.status, 403);

    // =========================================================================
    // AC3: Collaborator permissions (Read -> Write -> Revoked) across EVERY
    // surface including SSH and sponsored fgagent_ credentials, paired with
    // current collaborator Carol!
    // =========================================================================
    // Bob (currently Read collaborator) can read every private surface...
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/info/refs?service=git-upload-pack"),
            Some(&pat_bob),
            None,
            "",
            None,
        )
        .status,
        200
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/ui/"),
            Some(&pat_bob),
            None,
            "",
            None
        )
        .status,
        200
    );
    let bob_issues = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&pat_bob),
        None,
        "",
        None,
    );
    assert_eq!(bob_issues.status, 200);
    assert!(bob_issues.body.contains(PRIVATE_CANARY));
    let bob_search = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/source/search-regex"),
        Some(&pat_bob),
        Some("application/x-www-form-urlencoded"),
        "",
        Some(&regex_query),
    );
    assert_eq!(bob_search.status, 200, "{}", bob_search.body);
    assert!(
        bob_search.body.contains(&hex_bytes(b"vault.txt"))
            && bob_search
                .body
                .contains(&hex_bytes(PRIVATE_CANARY.as_bytes())),
        "{}",
        bob_search.body
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/events"),
            Some(&pat_bob),
            None,
            "",
            None,
        )
        .status,
        200
    );
    // Read collaborator Bob CAN run Git LFS download batch (200) on private repo,
    // CANNOT run LFS upload batch (403) or PUT object (403), while Owner Alice
    // and Write collaborator Carol CAN run LFS upload batch (200)!
    let bob_lfs_dl = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/info/lfs/objects/batch"),
        Some(&pat_bob),
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_download_batch),
    );
    assert_eq!(
        bob_lfs_dl.status, 200,
        "Read collaborator Bob LFS download batch on private repo must succeed: {}",
        bob_lfs_dl.body
    );
    let bob_lfs_ul = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/info/lfs/objects/batch"),
        Some(&pat_bob),
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_upload_batch),
    );
    assert_eq!(
        bob_lfs_ul.status, 403,
        "Read collaborator Bob LFS upload batch on private repo must be refused 403: {}",
        bob_lfs_ul.body
    );
    let bob_lfs_put = http_raw(
        addr,
        "PUT",
        &format!("{PRIVATE_ROUTE}{lfs_put_path}"),
        Some(&pat_bob),
        None,
        "",
        Some("0123456789abcdef"),
    );
    assert_eq!(
        bob_lfs_put.status, 403,
        "Read collaborator Bob LFS PUT on private repo must be refused 403"
    );
    let alice_lfs_ul = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/info/lfs/objects/batch"),
        Some(&pat_alice),
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_upload_batch),
    );
    assert_eq!(
        alice_lfs_ul.status, 200,
        "Owner Alice LFS upload batch on private repo must succeed: {}",
        alice_lfs_ul.body
    );
    let carol_lfs_ul = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/info/lfs/objects/batch"),
        Some(&pat_carol),
        Some("application/vnd.git-lfs+json"),
        "Accept: application/vnd.git-lfs+json\r\n",
        Some(&lfs_upload_batch),
    );
    assert_eq!(
        carol_lfs_ul.status, 200,
        "Write collaborator Carol LFS upload batch on private repo must succeed: {}",
        carol_lfs_ul.body
    );
    // ...and Bob's agent credential can read issues, but CANNOT write issues while Bob is Read-only!
    let bob_agent_read = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&bob_agent.raw_token),
        None,
        "",
        None,
    );
    assert_eq!(
        bob_agent_read.status, 200,
        "Bob Read agent reads issues: {}",
        bob_agent_read.body
    );
    let bob_agent_write_denied = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/issues/2/open"),
        Some(&bob_agent.raw_token),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: bob-agent-write-read-only\r\n",
        Some("expected_version=0&title=denied&body=denied"),
    );
    assert_eq!(
        bob_agent_write_denied.status, 403,
        "Read collaborator's agent must get 403 on write: {}",
        bob_agent_write_denied.body
    );
    // Bob (Read) PAT is also refused write (403) and admin (403).
    assert_eq!(
        http_raw(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/issues/2/open"),
            Some(&pat_bob),
            Some("application/x-www-form-urlencoded"),
            "Idempotency-Key: bob-pat-write-read-only\r\n",
            Some("expected_version=0&title=denied&body=denied"),
        )
        .status,
        403
    );
    assert_eq!(
        http_raw(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
            Some(&pat_bob),
            Some("application/json"),
            "",
            Some("{\"visibility\":\"public\"}"),
        )
        .status,
        403
    );

    // SSH check before revocation: Owner & Carol (Write) get upload+receive;
    // Bob (Read) gets upload ONLY (receive -> ScopeNotGranted); Dave (stranger) gets NoBindingForKey!
    {
        let req = id_node.request_context();
        assert!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_alice,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::ReceivePack,
                ))
                .is_ok()
        );
        assert!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_carol,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::ReceivePack,
                ))
                .is_ok()
        );
        assert!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_bob,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::UploadPack,
                ))
                .is_ok()
        );
        assert_eq!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_bob,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::ReceivePack,
                )),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                requested: DeployKeyScope::Write,
            }))
        );
        assert_eq!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_dave,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::UploadPack,
                )),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
        );
    }

    // Discovery `/api/v1/repositories`:
    // - Alice & Bob & Carol see BOTH private-vault and public-showcase.
    // - Stranger Dave sees ONLY public-showcase (ZERO private-vault disclosure!).
    let disc_bob_before = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_bob),
        None,
        "",
        None,
    );
    assert_eq!(disc_bob_before.status, 200);
    assert!(disc_bob_before.body.contains(PRIVATE_ROUTE));
    assert!(disc_bob_before.body.contains(PUBLIC_ROUTE));

    let disc_dave = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_dave),
        None,
        "",
        None,
    );
    assert_eq!(disc_dave.status, 200);
    assert!(disc_dave.body.contains(PUBLIC_ROUTE));
    assert_no_private_canary(&disc_dave, "stranger /api/v1/repositories");

    // Upgrade Bob to Write via HTTP API (as owner Alice) -> Bob's agent & PAT can write!
    let upgrade_bob = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/collaborators"),
        Some(&pat_alice),
        Some("application/json"),
        "Idempotency-Key: upgrade-bob-write\r\n",
        Some("{\"account\":2,\"permission\":\"write\"}"),
    );
    assert_eq!(
        upgrade_bob.status, 200,
        "owner upgrades Bob to Write: {}",
        upgrade_bob.body
    );
    let bob_agent_write_ok = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/issues/2/open"),
        Some(&bob_agent.raw_token),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: bob-agent-write-ok\r\n",
        Some("expected_version=0&title=BobWriteAllowed&body=written+by+write+collab+agent"),
    );
    assert_eq!(
        bob_agent_write_ok.status, 200,
        "Write collaborator's agent succeeds on write: {}",
        bob_agent_write_ok.body
    );

    // NOW REVOKE BOB via HTTP DELETE (NO server restart!).
    let revoke_bob = http_raw(
        addr,
        "DELETE",
        &format!("{PRIVATE_ROUTE}/api/v1/collaborators/2"),
        Some(&pat_alice),
        None,
        "Idempotency-Key: revoke-bob-now\r\n",
        None,
    );
    assert_eq!(
        revoke_bob.status, 200,
        "owner revokes Bob: {}",
        revoke_bob.body
    );

    // IMMEDIATELY on the very next request:
    // 1. Revoked Bob (PAT and live fg_ses_ session) is refused (401 byte-identical
    //    to absent!) on EVERY route!
    for (bob_label, bob_tok) in [
        ("revoked_bob_pat", pat_bob.as_str()),
        ("revoked_bob_session", ses_bob.as_str()),
    ] {
        for &(method, suffix, ct, body) in &surfaces {
            let rev_resp = http_raw(
                addr,
                method,
                &format!("{PRIVATE_ROUTE}{suffix}"),
                Some(bob_tok),
                ct,
                "",
                body,
            );
            let absent_resp = http_raw(
                addr,
                method,
                &format!("{ABSENT_ROUTE}{suffix}"),
                Some(bob_tok),
                ct,
                "",
                body,
            );
            assert_eq!(rev_resp.status, 401);
            assert_eq!(
                rev_resp.raw, absent_resp.raw,
                "{bob_label} {method} {suffix} diverged from absent!"
            );
            assert_no_private_canary(&rev_resp, &format!("{bob_label} {method} {suffix}"));
        }
    }

    // 2. Revoked Bob's sponsored agent credential is refused (401 byte-identical to absent!)
    //    on the VERY NEXT request, while Carol's agent credential STILL SUCCEEDS!
    let bob_agent_after = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&bob_agent.raw_token),
        None,
        "",
        None,
    );
    let absent_agent = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/api/v1/issues"),
        Some(&bob_agent.raw_token),
        None,
        "",
        None,
    );
    assert_eq!(bob_agent_after.status, 401);
    assert_eq!(bob_agent_after.raw, absent_agent.raw);

    let carol_agent_after = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&carol_agent.raw_token),
        None,
        "",
        None,
    );
    assert_eq!(carol_agent_after.status, 200);
    assert!(carol_agent_after.body.contains(PRIVATE_CANARY));

    // 3. Revoked Bob disappears from `/api/v1/repositories` for private-vault,
    //    while current collaborator Carol STILL sees BOTH repos!
    let disc_bob_after = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_bob),
        None,
        "",
        None,
    );
    assert_eq!(disc_bob_after.status, 200);
    assert!(disc_bob_after.body.contains(PUBLIC_ROUTE));
    assert_no_private_canary(&disc_bob_after, "revoked Bob /api/v1/repositories");

    let disc_carol_after = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_carol),
        None,
        "",
        None,
    );
    assert_eq!(disc_carol_after.status, 200);
    assert!(disc_carol_after.body.contains(PRIVATE_ROUTE));
    assert!(disc_carol_after.body.contains(PUBLIC_ROUTE));

    // 4. Current collaborator Carol succeeds on EVERY private read/write surface!
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/info/refs?service=git-upload-pack"),
            Some(&pat_carol),
            None,
            "",
            None,
        )
        .status,
        200
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/ui/"),
            Some(&pat_carol),
            None,
            "",
            None
        )
        .status,
        200
    );
    assert_eq!(
        http_raw(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/source/search-regex"),
            Some(&pat_carol),
            Some("application/x-www-form-urlencoded"),
            "",
            Some(&regex_query),
        )
        .status,
        200
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/events"),
            Some(&pat_carol),
            None,
            "",
            None,
        )
        .status,
        200
    );

    // 5. Revoked Bob SSH key immediately refused with NoBindingForKey, while Carol still succeeds!
    {
        let req = id_node.request_context();
        assert_eq!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_bob,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::UploadPack,
                )),
            Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
        );
        assert!(
            id_node
                .runtime()
                .block_on(id_node.authorize_account_ssh_key_in(
                    &req,
                    &ssh_carol,
                    PRIVATE_REPO,
                    PRIVATE_REPO,
                    SshGitService::ReceivePack,
                ))
                .is_ok()
        );
    }

    // =========================================================================
    // AC4: Changing a repository from public -> private changes BOTH the
    // authenticated visibility read AND /api/v1/repositories/public in the
    // EXACT SAME PUBLICATION!
    // =========================================================================
    // Anonymous GET /api/v1/visibility on a public repo is refused (401 — authenticated read).
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PUBLIC_ROUTE}/api/v1/visibility"),
            None,
            None,
            "",
            None
        )
        .status,
        401
    );
    // Authenticated GET /api/v1/visibility reads "public" and /api/v1/repositories/public lists ONLY public-showcase.
    let vis_before = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/api/v1/visibility"),
        Some(&pat_alice),
        None,
        "",
        None,
    );
    assert_eq!(vis_before.status, 200);
    assert!(vis_before.body.contains("\"visibility\":\"public\""));

    let pub_list_before = http_raw(
        addr,
        "GET",
        "/api/v1/repositories/public",
        None,
        None,
        "",
        None,
    );
    assert_eq!(pub_list_before.status, 200);
    assert!(pub_list_before.body.contains(PUBLIC_ROUTE));
    assert_no_private_canary(&pub_list_before, "public list before flip");

    // Non-owner Carol cannot flip visibility (403).
    assert_eq!(
        http_raw(
            addr,
            "POST",
            &format!("{PUBLIC_ROUTE}/api/v1/visibility"),
            Some(&pat_carol),
            Some("application/json"),
            "",
            Some("{\"visibility\":\"private\"}"),
        )
        .status,
        403
    );

    // Owner Alice flips public-showcase from public -> private!
    let flip = http_raw(
        addr,
        "POST",
        &format!("{PUBLIC_ROUTE}/api/v1/visibility"),
        Some(&pat_alice),
        Some("application/json"),
        "Idempotency-Key: flip-public-to-private\r\n",
        Some("{\"visibility\":\"private\"}"),
    );
    assert_eq!(
        flip.status, 200,
        "owner flips public -> private: {}",
        flip.body
    );
    assert!(flip.body.contains("\"visibility\":\"private\""));

    // Same publication: BOTH visibility read AND public-repository list update immediately!
    let vis_after = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/api/v1/visibility"),
        Some(&pat_alice),
        None,
        "",
        None,
    );
    assert_eq!(vis_after.status, 200);
    assert!(vis_after.body.contains("\"visibility\":\"private\""));

    let pub_list_after = http_raw(
        addr,
        "GET",
        "/api/v1/repositories/public",
        None,
        None,
        "",
        None,
    );
    assert_eq!(pub_list_after.status, 200);
    assert!(
        pub_list_after.body.contains("\"repositories\":[]"),
        "flipped repo must vanish from /api/v1/repositories/public in the same publication: {}",
        pub_list_after.body
    );

    // And anonymous read of the now-private repo immediately matches absent byte-for-byte!
    let now_priv_anon = http_raw(
        addr,
        "GET",
        &format!("{PUBLIC_ROUTE}/info/refs?service=git-upload-pack"),
        None,
        None,
        "",
        None,
    );
    let absent_anon = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/info/refs?service=git-upload-pack"),
        None,
        None,
        "",
        None,
    );
    assert_eq!(now_priv_anon.status, 401);
    assert_eq!(now_priv_anon.raw, absent_anon.raw);

    // Check /metrics discloses ZERO private names, IDs, or canary bytes!
    if let Some(metrics_addr) = *metrics_bound.lock().unwrap() {
        let metrics_resp = http_raw(metrics_addr, "GET", "/metrics", None, None, "", None);
        assert_no_private_canary(&metrics_resp, "metrics listener");
    }

    assert_public_catalog_tracks_owner_lifecycle(&id_node, addr);

    // Cleanly stop server.
    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server_handle.join().unwrap();
    let _ = id_node.shutdown();
}

/// A still-public visibility row must not keep an owner's repositories in
/// anonymous discovery after closing/deletion. Exercise fresh canonical reads
/// on one running listener, including recovery from a cancelled close.
fn assert_public_catalog_tracks_owner_lifecycle(id_node: &OneNode, addr: SocketAddr) {
    let assert_listed = |expected: bool, phase: &str| {
        let reply = http_raw(
            addr,
            "GET",
            "/api/v1/repositories/public",
            None,
            None,
            "",
            None,
        );
        assert_eq!(reply.status, 200, "{phase}: {}", reply.body);
        assert!(reply.head.contains("Cache-Control: no-store"));
        assert_eq!(
            reply.body.contains(PUBLIC_ROUTE),
            expected,
            "{phase}: {}",
            reply.body
        );
        assert_eq!(
            reply.body.contains(&PUBLIC_REPO.to_string()),
            expected,
            "{phase}: {}",
            reply.body,
        );
        assert_no_private_canary(&reply, phase);
        if !expected {
            assert!(
                reply.body.contains("\"repositories\":[]"),
                "{phase}: {}",
                reply.body
            );
        }
    };
    let req = id_node.request_context();
    let (_, outcome) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &req,
            &op_session(ALICE, "catalog-public-again"),
            PUBLIC_REPO,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    assert_listed(true, "active public owner");

    let now = now_secs();
    let (_, outcome) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &req,
            &op_session(ADMIN, "catalog-read-only"),
            AccountNumber::FIRST,
            now,
            "catalog lifecycle test".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    assert_listed(true, "read-only public owner");

    let close = |key: &str| {
        let (_, outcome) = id_node
            .runtime()
            .block_on(id_node.request_account_close_in(
                &req,
                &op_session(ALICE, key),
                AccountNumber::FIRST,
                now,
                now + 3_600,
                3_600,
                "catalog lifecycle test".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    };
    close("catalog-close");
    assert_listed(false, "closing owner before cleanup");

    let (_, outcome) = id_node
        .runtime()
        .block_on(id_node.cancel_account_close_in(
            &req,
            &op_session(ALICE, "catalog-cancel-close"),
            AccountNumber::FIRST,
            now + 1,
            "keep account".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    assert_listed(true, "cancelled close restores public listing");

    close("catalog-close-again");
    assert_listed(false, "closing owner again");
    // Commit the authenticated deletion decision without purging any files:
    // the catalog must honor canonical lifecycle rather than storage absence.
    let (_, outcome) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &req,
            &op_session(ADMIN, "catalog-delete"),
            AccountNumber::FIRST,
            now + 3_600,
            sha256_digest(b"catalog deletion test retention root"),
            "catalog lifecycle test".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(outcome.outcome, DecisionOutcome::Committed { .. }));
    assert_listed(false, "deleted owner before cleanup");
}

#[test]
fn private_repositories_enforce_privacy_collaborators_and_same_publication_flip_sha1() {
    run_private_repositories_matrix(GitHashAlgorithm::Sha1, "sha1");
}

#[test]
fn private_repositories_enforce_privacy_collaborators_and_same_publication_flip_sha256() {
    run_private_repositories_matrix(GitHashAlgorithm::Sha256, "sha256");
}
