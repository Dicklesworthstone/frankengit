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
use fgit_forge::event::agent_credential::{ISSUES_READ, ISSUES_WRITE, OUTCOMES_READ, SOURCE_READ};
use fgit_forge::event::repository_access::{
    CollaboratorPermission, RepositoryAccessAction, RepositoryAccessCommand, RepositoryVisibility,
};
use fgit_forge::{AccountNumber, ExpectedVersion};
use fgit_identity::deploy_key::{DeployKeyRefusal, DeployKeyScope};
use fgit_node::account_records::RepositoryAccessRefusal;
use fgit_node::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use fgit_node::{
    CreateAccountAgentCredentialRequest, CreateAccountTokenRequest, HttpIngressPolicy,
    HttpMetricsConfig, IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig, OneNode,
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

fn encode_basic_header(user_pass: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = user_pass.as_bytes();
    let mut encoded = String::from("Authorization: Basic ");
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        encoded.push(char::from(ALPHABET[usize::from(first >> 2)]));
        encoded.push(char::from(
            ALPHABET[usize::from(((first & 3) << 4) | (second >> 4))],
        ));
        encoded.push(if chunk.len() > 1 {
            char::from(ALPHABET[usize::from(((second & 15) << 2) | (third >> 6))])
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            char::from(ALPHABET[usize::from(third & 63)])
        } else {
            '='
        });
    }
    encoded.push_str("\r\n");
    encoded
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
    // These tests compare many refusals from one address, more than the default
    // limit on refused credentials allows in a minute. That limit has its own
    // tests in http_idle_connection_lockout.rs.
    let ingress = HttpIngressPolicy::new()
        .with_auth_failure_limit(10_000, Duration::from_secs(60))
        .unwrap();
    let mut config = NodeConfig::new(root.to_path_buf(), TENANT, repo)
        .with_object_format(format)
        .with_http_ingress_policy(ingress)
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
    http_raw_bytes(
        addr,
        method,
        path,
        bearer,
        content_type,
        extra_headers,
        body.map(str::as_bytes),
    )
}

fn http_raw_bytes(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &str,
    body: Option<&[u8]>,
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let payload = body.unwrap_or(&[]);
    let auth_line = match bearer {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let ct_line = match content_type {
        Some(ct) => format!("Content-Type: {ct}\r\n"),
        None => String::new(),
    };
    let head_bytes = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_line}{ct_line}{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        addr.port(),
        payload.len()
    );
    let _ = stream.write_all(head_bytes.as_bytes());
    if !payload.is_empty() {
        let _ = stream.write_all(payload);
    }
    let _ = stream.flush();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap_or_else(|err| {
        panic!("http_raw_bytes read_to_end failed on {method} {path}: {err}")
    });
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
    let services = HttpRepositoryServices::ALL;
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
    let metrics_addr_opt = *metrics_bound.lock().unwrap();
    if let Some(metrics_addr) = metrics_addr_opt {
        let metrics_resp = http_raw(metrics_addr, "GET", "/metrics", None, None, "", None);
        assert_no_private_canary(&metrics_resp, "metrics listener");
    }

    // While the identity store cannot be read, a private repository still gives
    // the same answer as an absent one, so a failure does not show which names
    // exist. Afterwards the owner is served again.
    let owner_reads = || {
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
            Some(&pat_alice),
            None,
            "",
            None,
        )
    };
    assert_eq!(owner_reads().status, 200, "before the outage");
    let id_away = dir.path().join("identity.away");
    std::fs::rename(&id_root, &id_away).unwrap();
    for (actor_name, token) in [
        ("anonymous", None),
        ("stranger_dave_pat", Some(pat_dave.as_str())),
        ("stranger_dave_session", Some(ses_dave.as_str())),
        ("badly formatted token", Some("not-a-token")),
    ] {
        for &(method, suffix, ct, body) in &surfaces {
            let [private, absent] = [PRIVATE_ROUTE, ABSENT_ROUTE].map(|route| {
                http_raw(
                    addr,
                    method,
                    &format!("{route}{suffix}"),
                    token,
                    ct,
                    "",
                    body,
                )
            });
            assert_eq!(
                String::from_utf8_lossy(&private.raw),
                String::from_utf8_lossy(&absent.raw),
                "{actor_name} {method} {suffix}: an unreadable identity store shows that the private repository exists"
            );
            if token.is_none() {
                assert_eq!(private.status, 503, "{method} {suffix}");
            }
        }
    }
    std::fs::rename(&id_away, &id_root).unwrap();
    let owner_again = owner_reads();
    assert_eq!(owner_again.status, 200, "{}", owner_again.body);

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

#[cfg(unix)]
#[test]
fn private_repo_closes_plane_channel_workflow_artifact_deprovisioned_agent_and_deleted_discovery_leaks()
 {
    use std::io::Cursor;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    use fgit_forge::AggregateVersion;
    use fgit_node::DeprovisionPrincipalRequest;
    use fgit_node::TRUSTED_WORKFLOW_ARTIFACT_TRUST;
    use fgit_node::plane_channel::{
        MAX_SIGNED_FRAME_BYTES, PLANE_CHANNEL_VERSION, PlaneChannelConfig, PlaneMessage,
        RevokeAgentCredentialIntent,
    };
    use fgit_object_fabric::artifact::storage::{
        ArtifactOperation, ArtifactScope, LocalArtifactStore,
    };
    use fgit_object_fabric::{ArtifactIdentity, ArtifactPayloadKind, MediaType, RetentionProfile};
    use fgit_types::{Digest, DigestAlgorithmId, DigestBytes};

    const FILE_AUTH_REPO: RepositoryId = RepositoryId::from_bytes([0x23; 16]);
    const FILE_AUTH_ROUTE: &str = "/acme/file-auth-repo.git";
    const AGENT_ALICE: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
    const PRIV_ARTIFACT_CANARY: &[u8] = b"PRIVATE_WORKFLOW_ARTIFACT_CANARY_8822";
    const PUB_ARTIFACT_CANARY: &[u8] = b"HIDDEN_REF_ARTIFACT_CANARY_9911";

    let dir = TempDir::new("hardening-audit").unwrap();
    let format = GitHashAlgorithm::Sha1;
    let now = now_secs();

    // 1. Shared identity authority with owner Alice (1), collaborator Bob (2),
    //    collaborator Carol (3), and non-collaborator stranger Dave (4).
    let id_node = init_serving_node(&dir.path().join("id"), IDENTITY_REPO, format, None, None);
    let (_pat_alice_base, ssh_alice, _) =
        create_account_with_pat_and_ssh(&id_node, 1, ALICE, "alice", 0x61);
    let (_pat_bob_base, _ssh_bob, _) =
        create_account_with_pat_and_ssh(&id_node, 2, BOB, "bob", 0x62);
    let (_pat_carol_base, _ssh_carol, _) =
        create_account_with_pat_and_ssh(&id_node, 3, CAROL, "carol", 0x63);
    let (_pat_dave_base, ssh_dave, _) =
        create_account_with_pat_and_ssh(&id_node, 4, DAVE, "dave", 0x64);

    // Issue artifact-read-capable canonical PATs for Alice (owner), Bob (Read collaborator on public),
    // and Dave (authenticated stranger on both public and private).
    let id_req = id_node.request_context();
    let mint_art_pat = |num: u64, tag: &str| -> String {
        let issued = id_node
            .runtime()
            .block_on(id_node.create_account_token_in(
                &id_req,
                &op_session(ADMIN, tag),
                CreateAccountTokenRequest {
                    account_number: AccountNumber::try_new(num).unwrap(),
                    explicit_number: None,
                    scopes: vec![
                        "read".into(),
                        "receive".into(),
                        "issues-read".into(),
                        "issues-write".into(),
                        "artifact-read".into(),
                    ],
                    ref_scope_spec: String::new(),
                    expires_at: None,
                    label: tag.to_owned(),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            issued.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        issued.raw_token
    };
    let pat_alice = mint_art_pat(1, "art-pat-alice");
    let pat_bob = mint_art_pat(2, "art-pat-bob");
    let pat_dave = mint_art_pat(4, "art-pat-dave");

    // Assign canonical ownership of PRIVATE_REPO, PUBLIC_REPO, and FILE_AUTH_REPO to Alice.
    for (repo_id, route, key) in [
        (PRIVATE_REPO, PRIVATE_ROUTE, "own-priv"),
        (PUBLIC_REPO, PUBLIC_ROUTE, "own-pub"),
        (FILE_AUTH_REPO, FILE_AUTH_ROUTE, "own-file"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.assign_repository_owner_in(
                &id_req,
                &op_session(ADMIN, key),
                repo_id,
                AccountNumber::FIRST,
                route.into(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    // Flip PUBLIC_REPO -> Public; keep PRIVATE_REPO and FILE_AUTH_REPO fail-closed Private.
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &id_req,
            &op_session(ALICE, "vis-pub"),
            PUBLIC_REPO,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    // Grant Bob explicit Read collaborator on PUBLIC_REPO, and Carol Write collaborator on PRIVATE_REPO.
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.grant_repository_collaborator_in(
            &id_req,
            &op_session(ALICE, "grant-bob-pub-read"),
            PUBLIC_REPO,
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
            &id_req,
            &op_session(ALICE, "grant-carol-priv-write"),
            PRIVATE_REPO,
            AccountNumber::try_new(3).unwrap(),
            CollaboratorPermission::Write,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);

    // 2. Write real 0600 Ed25519 plane key ring bound to TENANT + PRIVATE_REPO.
    let plane_key = DsseEd25519SigningKey::from_seed([0x77; 32]);
    let wrong_plane_key = DsseEd25519SigningKey::from_seed([0x78; 32]);
    let plane_keys_path = dir.path().join("plane.keys");
    let plane_keys_body = format!(
        "frankengit-plane-keys-v1 {} {}\nplane-k1 {} {} {} revoke_agent_credential\n",
        hex_bytes(TENANT.as_bytes()),
        hex_bytes(PRIVATE_REPO.as_bytes()),
        hex_bytes(plane_key.verifying_key().as_bytes()),
        now.saturating_sub(60),
        now + 3_600,
    );
    fs::write(&plane_keys_path, plane_keys_body).unwrap();
    fs::set_permissions(&plane_keys_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 3. Provision PRIVATE_REPO (with plane channel + workflow artifacts), PUBLIC_REPO
    //    (with workflow artifacts), and FILE_AUTH_REPO (with file-based hex64 token).
    let priv_art_root = dir.path().join("priv-artifacts");
    let pub_art_root = dir.path().join("pub-artifacts");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&priv_art_root)
        .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&pub_art_root)
        .unwrap();

    let (mut private_node, _) = OneNode::init(
        NodeConfig::new(dir.path().join("priv"), TENANT, PRIVATE_REPO)
            .with_object_format(format)
            .with_http_protection_admin()
            .with_workflow_artifact_root(priv_art_root.clone())
            .with_plane_channel(PlaneChannelConfig {
                keys_file: plane_keys_path,
                staging_root: None,
                credential_key_file: None,
            }),
    )
    .unwrap();
    private_node.bring_into_service_at_current_head().unwrap();

    let (mut public_node, _) = OneNode::init(
        NodeConfig::new(dir.path().join("pub"), TENANT, PUBLIC_REPO)
            .with_object_format(format)
            .with_http_protection_admin()
            .with_workflow_artifact_root(pub_art_root.clone()),
    )
    .unwrap();
    public_node.bring_into_service_at_current_head().unwrap();

    let file_auth_node = init_serving_node(
        &dir.path().join("file-auth"),
        FILE_AUTH_REPO,
        format,
        None,
        None,
    );

    // Store real verified workflow artifacts in BOTH repositories.
    let store_artifact = |root: &Path, node: &OneNode, payload: &[u8]| -> String {
        let scope = ArtifactScope::new(
            TENANT,
            node.repository_id(),
            node.repository_incarnation_id(),
            TRUSTED_WORKFLOW_ARTIFACT_TRUST,
        )
        .unwrap();
        let store = LocalArtifactStore::open(root, scope).unwrap();
        let digest = Digest::new(
            DigestAlgorithmId::try_new(2).unwrap(),
            DigestBytes::try_new(&sha256_digest(payload)).unwrap(),
        );
        let identity = ArtifactIdentity::new(
            digest,
            payload.len() as u64,
            MediaType::parse("text/plain").unwrap(),
            ArtifactPayloadKind::CiArtifact,
            None,
            None,
            None,
            RetentionProfile::HotEphemeral {
                ttl_seconds: 86_400,
            },
        );
        store
            .put_reader(
                &identity,
                &mut Cursor::new(payload),
                &ArtifactOperation::new(4096, Duration::from_secs(10), &|| true).unwrap(),
            )
            .unwrap();
        hex_bytes(identity.artifact_id().bytes().as_bytes())
    };
    let priv_art_id = store_artifact(&priv_art_root, &private_node, PRIV_ARTIFACT_CANARY);
    let pub_art_id = store_artifact(&pub_art_root, &public_node, PUB_ARTIFACT_CANARY);

    // Issue two sponsored agent credentials on private_node:
    // - alice_agent: revoked via valid signed plane-channel POST (permitted twin)
    // - carol_agent: deprovisioned via shared identity_authority (verifies inspect_agent_sponsor_in + routing::with_identity_authority)
    let priv_req = private_node.request_context();
    for (num, principal, handle) in [(1_u64, ALICE, "alice"), (3_u64, CAROL, "carol")] {
        let (_, out) = private_node
            .runtime()
            .block_on(private_node.admit_account_durable_in(
                &priv_req,
                &op_session(ADMIN, &format!("local-acct-{num}")),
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
    let alice_agent = private_node
        .runtime()
        .block_on(private_node.create_account_agent_credential_in(
            &priv_req,
            &op_session(ALICE, "alice-agent-issue"),
            CreateAccountAgentCredentialRequest {
                account_number: AccountNumber::FIRST,
                agent_principal: AGENT_ALICE,
                issued_at: now.saturating_sub(10),
                expires_at: now + 3_600,
                operations: ISSUES_READ,
                source_scope: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(
        alice_agent.outcome.outcome,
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
                expires_at: now + 3_600,
                operations: ISSUES_READ,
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

    // File-based hex64 credential for Alice on FILE_AUTH_REPO.
    let file_hex_token = "a".repeat(64);
    let file_creds_path = dir.path().join("file_auth.creds");
    let file_creds_body = format!(
        "frankengit-http-credentials-v1 {} {} {}\n{} {} read,issues-read\n",
        hex_bytes(TENANT.as_bytes()),
        hex_bytes(FILE_AUTH_REPO.as_bytes()),
        hex_bytes(file_auth_node.repository_incarnation_id().as_bytes()),
        hex_bytes(&sha256_digest(file_hex_token.as_bytes())),
        hex_bytes(ALICE.as_bytes()),
    );
    fs::write(&file_creds_path, file_creds_body).unwrap();
    fs::set_permissions(&file_creds_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Start live multi-repo HTTP listener (note: identity_authority is attached ONLY via
    // HttpRepositoryRoute::with_identity_authority — proving routing.rs rebuilds profile.nodes!).
    let id_cfg = IdentityAuthorityConfig::for_node(&id_node);
    let services = HttpRepositoryServices::ALL;
    let route_private =
        HttpRepositoryRoute::try_new_canonical(PRIVATE_ROUTE.into(), &private_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_public =
        HttpRepositoryRoute::try_new_canonical(PUBLIC_ROUTE.into(), &public_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_file_auth = HttpRepositoryRoute::try_new(
        FILE_AUTH_ROUTE.into(),
        &file_auth_node,
        &file_creds_path,
        services,
    )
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
            vec![route_private, route_public, route_file_auth],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
        );
        let _ = private_node.shutdown();
        let _ = public_node.shutdown();
        let _ = file_auth_node.shutdown();
        res
    });

    // =========================================================================
    // 1. Plane channel non-empty body existence oracle on Private repo
    //    + valid Ed25519-signed permitted twin!
    // =========================================================================
    let valid_plane_msg = PlaneMessage {
        channel_version: PLANE_CHANNEL_VERSION,
        tenant_id: TENANT,
        repository_id: PRIVATE_REPO,
        key_id: "plane-k1".to_owned(),
        sequence: 1,
        issued_at: now.saturating_sub(5),
        expires_at: now + 120,
        intent_kind: "revoke_agent_credential".to_owned(),
        intent_body: RevokeAgentCredentialIntent {
            actor: ALICE,
            credential_id: alice_agent.credential_id,
            expected_version: AggregateVersion::FIRST,
        }
        .encode(),
        staged_file: None,
    };
    let wrong_sig_frame = valid_plane_msg.sign_frame(&wrong_plane_key).unwrap();
    let oversized_frame = vec![0x42_u8; MAX_SIGNED_FRAME_BYTES + 1];

    for (label, probe_body) in [
        (
            "unsigned non-empty body",
            b"unsigned-plane-probe".as_slice(),
        ),
        ("wrong-key signed frame", wrong_sig_frame.as_slice()),
        ("oversized frame body", oversized_frame.as_slice()),
    ] {
        let priv_resp = http_raw_bytes(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/plane/intent"),
            None,
            Some("application/octet-stream"),
            "",
            Some(probe_body),
        );
        let absent_resp = http_raw_bytes(
            addr,
            "POST",
            &format!("{ABSENT_ROUTE}/api/v1/plane/intent"),
            None,
            Some("application/octet-stream"),
            "",
            Some(probe_body),
        );
        assert_eq!(
            priv_resp.status, 401,
            "plane probe ({label}) must return 401, got {}: {}",
            priv_resp.status, priv_resp.body
        );
        assert_eq!(
            priv_resp.raw,
            absent_resp.raw,
            "plane channel existence oracle on {label}:\nPRIVATE:\n{}\nABSENT:\n{}",
            String::from_utf8_lossy(&priv_resp.raw),
            String::from_utf8_lossy(&absent_resp.raw),
        );
    }

    // Permitted twin: validly Ed25519-signed plane frame succeeds on Private repo!
    let valid_plane_frame = valid_plane_msg.sign_frame(&plane_key).unwrap();
    let plane_ok = http_raw_bytes(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/plane/intent"),
        None,
        Some("application/octet-stream"),
        "",
        Some(&valid_plane_frame),
    );
    assert_eq!(
        plane_ok.status, 200,
        "validly signed plane frame must succeed on private repo: {}",
        plane_ok.body
    );
    assert!(
        plane_ok.body.contains("\"outcome\":\"accepted\""),
        "unexpected plane receipt: {}",
        plane_ok.body
    );

    // =========================================================================
    // 2. Hidden-ref workflow artifact non-disclosure on Private & Public repos
    //    + owner & explicit Read collaborator permitted twins!
    // =========================================================================
    for suffix in [
        format!("/api/v1/artifacts/{priv_art_id}"),
        format!("/api/v1/artifacts/{priv_art_id}/content"),
    ] {
        for (actor, tok) in [
            ("anonymous", None),
            ("stranger_dave", Some(pat_dave.as_str())),
        ] {
            let priv_resp = http_raw(
                addr,
                "GET",
                &format!("{PRIVATE_ROUTE}{suffix}"),
                tok,
                None,
                "",
                None,
            );
            let absent_resp = http_raw(
                addr,
                "GET",
                &format!("{ABSENT_ROUTE}{suffix}"),
                tok,
                None,
                "",
                None,
            );
            assert_eq!(priv_resp.status, 401, "{actor} private artifact {suffix}");
            assert_eq!(
                priv_resp.raw, absent_resp.raw,
                "{actor} private artifact oracle"
            );
            assert!(
                !priv_resp
                    .body
                    .contains(std::str::from_utf8(PRIV_ARTIFACT_CANARY).unwrap())
            );
        }
    }
    // Public repo: anonymous MUST receive 401; authenticated stranger Dave (even with
    // explicit `artifact-read` PAT scope!) MUST receive 403 and ZERO artifact bytes!
    for suffix in [
        format!("/api/v1/artifacts/{pub_art_id}"),
        format!("/api/v1/artifacts/{pub_art_id}/content"),
    ] {
        let anon_pub_art = http_raw(
            addr,
            "GET",
            &format!("{PUBLIC_ROUTE}{suffix}"),
            None,
            None,
            "",
            None,
        );
        assert_eq!(
            anon_pub_art.status, 401,
            "anonymous public workflow artifact {suffix} must refuse 401: {}",
            anon_pub_art.body
        );
        assert!(
            !anon_pub_art
                .body
                .contains(std::str::from_utf8(PUB_ARTIFACT_CANARY).unwrap())
        );

        let dave_pub_art = http_raw(
            addr,
            "GET",
            &format!("{PUBLIC_ROUTE}{suffix}"),
            Some(&pat_dave),
            None,
            "",
            None,
        );
        assert_eq!(
            dave_pub_art.status, 403,
            "stranger Dave on public workflow artifact {suffix} must refuse 403: {}",
            dave_pub_art.body
        );
        assert!(
            dave_pub_art.body.contains("artifact_read_not_granted"),
            "unexpected refusal body: {}",
            dave_pub_art.body
        );
        assert!(
            !dave_pub_art
                .body
                .contains(std::str::from_utf8(PUB_ARTIFACT_CANARY).unwrap())
        );
    }
    // Permitted twins: owner Alice & explicit Read collaborator Bob CAN read workflow artifacts!
    for (actor, route, art_id, expected_canary, tok) in [
        (
            "owner_alice_public",
            PUBLIC_ROUTE,
            pub_art_id.as_str(),
            PUB_ARTIFACT_CANARY,
            pat_alice.as_str(),
        ),
        (
            "read_collab_bob_public",
            PUBLIC_ROUTE,
            pub_art_id.as_str(),
            PUB_ARTIFACT_CANARY,
            pat_bob.as_str(),
        ),
        (
            "owner_alice_private",
            PRIVATE_ROUTE,
            priv_art_id.as_str(),
            PRIV_ARTIFACT_CANARY,
            pat_alice.as_str(),
        ),
    ] {
        let ok = http_raw(
            addr,
            "GET",
            &format!("{route}/api/v1/artifacts/{art_id}/content"),
            Some(tok),
            None,
            "",
            None,
        );
        assert_eq!(
            ok.status, 200,
            "{actor} workflow artifact read: {}",
            ok.body
        );
        assert_eq!(
            ok.body.as_bytes(),
            expected_canary,
            "{actor} workflow artifact payload mismatch"
        );
    }

    // =========================================================================
    // 3. Deprovisioned agent sponsor oracle (`inspect_agent_sponsor_in` +
    //    `HttpRepositoryRoute::with_identity_authority` node-lane rebuild!)
    // =========================================================================
    let carol_agent_before = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&carol_agent.raw_token),
        None,
        "",
        None,
    );
    assert_eq!(
        carol_agent_before.status, 200,
        "carol agent permitted twin before deprovision: {}",
        carol_agent_before.body
    );

    // Deprovision AGENT_CAROL in shared identity authority without restarting HTTP server.
    let id_req = id_node.request_context();
    let deprov = id_node
        .runtime()
        .block_on(id_node.deprovision_principal_in(
            &id_req,
            &op_session(ADMIN, "deprov-agent-carol"),
            &DeprovisionPrincipalRequest {
                target_principal: AGENT_CAROL,
                reason: "audit deprovision".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(deprov.receipt.is_complete());
    drop(id_req);

    // After deprovisioning: BOTH non-agent routes (`/ui/`, which previously leaked 403!)
    // and agent routes (`/api/v1/issues`) MUST return 401 byte-identical to absent!
    for suffix in ["/ui/", "/api/v1/issues"] {
        let priv_resp = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}{suffix}"),
            Some(&carol_agent.raw_token),
            None,
            "",
            None,
        );
        let absent_resp = http_raw(
            addr,
            "GET",
            &format!("{ABSENT_ROUTE}{suffix}"),
            Some(&carol_agent.raw_token),
            None,
            "",
            None,
        );
        assert_eq!(
            priv_resp.status, 401,
            "deprovisioned agent on private {suffix} must return 401, got {}: {}",
            priv_resp.status, priv_resp.body
        );
        assert_eq!(
            priv_resp.raw, absent_resp.raw,
            "deprovisioned agent existence oracle on {suffix}"
        );
    }

    // =========================================================================
    // 4. File-based credential discovery hides Deleted-owner repositories AND
    //    SSH `authorize_account_ssh_key_in` returns NoBindingForKey (no oracle!)
    //    for strangers probing a Deleted owner's Private repository.
    // =========================================================================
    let disc_before = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&file_hex_token),
        None,
        "",
        None,
    );
    assert_eq!(
        disc_before.status, 200,
        "file-based discovery permitted twin before owner delete: {}",
        disc_before.body
    );
    assert!(disc_before.body.contains(FILE_AUTH_ROUTE));

    // Close and delete Alice's account in shared identity authority (files still on disk).
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &op_session(ALICE, "del-alice-close"),
            AccountNumber::FIRST,
            now,
            now + 3_600,
            3_600,
            "audit delete".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // While Alice's account is `Closing` (`owner_read_only == true`), her file
    // credential is attenuated to `CredentialSource::AttenuatedGrant`. Verify
    // that `Authorization: Basic` STILL fails closed (`401`) on native APIs
    // (`/api/v1/issues` and `/api/v1/usage`), while the EXACT SAME `Basic`
    // header succeeds (`200`) on Git transport (`git-upload-pack`), and the
    // EXACT SAME token as `Bearer` succeeds (`200`) on both native APIs.
    let file_basic = encode_basic_header(&format!("git:{file_hex_token}"));
    for native_suffix in ["/api/v1/issues", "/api/v1/usage"] {
        let basic_resp = http_raw(
            addr,
            "GET",
            &format!("{FILE_AUTH_ROUTE}{native_suffix}"),
            None,
            None,
            &file_basic,
            None,
        );
        assert_eq!(
            basic_resp.status, 401,
            "attenuated file token via Basic auth must be refused 401 on {native_suffix}: {}",
            basic_resp.body
        );
        let bearer_resp = http_raw(
            addr,
            "GET",
            &format!("{FILE_AUTH_ROUTE}{native_suffix}"),
            Some(&file_hex_token),
            None,
            "",
            None,
        );
        assert_eq!(
            bearer_resp.status, 200,
            "attenuated file token via Bearer auth permitted twin on {native_suffix}: {}",
            bearer_resp.body
        );
    }
    let git_basic_resp = http_raw(
        addr,
        "GET",
        &format!("{FILE_AUTH_ROUTE}/info/refs?service=git-upload-pack"),
        None,
        None,
        &file_basic,
        None,
    );
    assert_eq!(
        git_basic_resp.status, 200,
        "attenuated file token via Basic auth permitted twin on Git upload-pack: {}",
        git_basic_resp.body
    );

    let (_, out) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &op_session(ADMIN, "del-alice-commit"),
            AccountNumber::FIRST,
            now + 3_600,
            sha256_digest(b"audit delete retention root"),
            "audit delete".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // File-based discovery must immediately hide Deleted-owner FILE_AUTH_REPO!
    let disc_after = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&file_hex_token),
        None,
        "",
        None,
    );
    assert_eq!(
        disc_after.status, 401,
        "file-based discovery must hide deleted-owner repo: {}",
        disc_after.body
    );
    assert!(!disc_after.body.contains(FILE_AUTH_ROUTE));

    // SSH on Deleted owner's Private repo: stranger Dave gets NoBindingForKey (no oracle!),
    // while owner Alice still receives DeployKeyRefusal::Revoked!
    assert_eq!(
        id_node
            .runtime()
            .block_on(id_node.authorize_account_ssh_key_in(
                &id_req,
                &ssh_dave,
                PRIVATE_REPO,
                PRIVATE_REPO,
                SshGitService::UploadPack,
            )),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
        "stranger probing deleted owner's private repo over SSH must get NoBindingForKey"
    );
    assert_eq!(
        id_node
            .runtime()
            .block_on(id_node.authorize_account_ssh_key_in(
                &id_req,
                &ssh_alice,
                PRIVATE_REPO,
                PRIVATE_REPO,
                SshGitService::UploadPack,
            )),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::Revoked)),
        "deleted owner on own repo over SSH must still receive Revoked"
    );
    drop(id_req);

    // Clean shutdown.
    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server_handle.join().unwrap();
    let _ = id_node.shutdown();
}

#[cfg(unix)]
#[test]
fn events_long_poll_wait_revalidates_live_authorization_before_disclosure() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc;

    use fgit_node::DeprovisionPrincipalRequest;

    const FILE_WAIT_REPO: RepositoryId = RepositoryId::from_bytes([0x24; 16]);
    const FILE_WAIT_ROUTE: &str = "/acme/file-wait-repo.git";

    fn extract_json_string(body: &str, key: &str) -> String {
        let needle = format!("\"{key}\":\"");
        let start = body
            .find(&needle)
            .unwrap_or_else(|| panic!("missing {needle} in {body}"))
            + needle.len();
        let end = body[start..].find('"').unwrap();
        body[start..start + end].to_owned()
    }

    fn spawn_wait_get(
        addr: SocketAddr,
        path: String,
        bearer: Option<String>,
    ) -> (mpsc::Receiver<()>, std::thread::JoinHandle<RawHttpResponse>) {
        let (tx, rx) = mpsc::sync_channel(1);
        let handle = std::thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let auth_line = match &bearer {
                Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
                None => String::new(),
            };
            let head_bytes = format!(
                "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n{auth_line}Content-Length: 0\r\nConnection: close\r\n\r\n",
                addr.port(),
            );
            stream.write_all(head_bytes.as_bytes()).unwrap();
            stream.flush().unwrap();
            let _ = tx.send(());
            let mut raw = Vec::new();
            stream
                .read_to_end(&mut raw)
                .unwrap_or_else(|err| panic!("wait read_to_end failed on GET {path}: {err}"));
            let text = String::from_utf8_lossy(&raw).into_owned();
            let status = text
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|code| code.parse::<u16>().ok())
                .unwrap_or(0);
            let (head, body_text) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
            RawHttpResponse {
                raw,
                status,
                head: head.to_owned(),
                body: body_text.to_owned(),
            }
        });
        (rx, handle)
    }

    let dir = TempDir::new("events-wait-reval").unwrap();
    let format = GitHashAlgorithm::Sha1;
    let now = now_secs();

    // 1. Shared identity authority with owner Alice (1), collaborator Bob (2),
    //    and collaborator Carol (3).
    let id_node = init_serving_node(&dir.path().join("id"), IDENTITY_REPO, format, None, None);
    let (pat_alice, _, _) = create_account_with_pat_and_ssh(&id_node, 1, ALICE, "alice", 0x71);
    let (pat_bob, _, _) = create_account_with_pat_and_ssh(&id_node, 2, BOB, "bob", 0x72);
    let (_pat_carol_base, _, _) =
        create_account_with_pat_and_ssh(&id_node, 3, CAROL, "carol", 0x73);

    let id_req = id_node.request_context();
    let mint_pat = |num: u64, tag: &str| {
        let issued = id_node
            .runtime()
            .block_on(id_node.create_account_token_in(
                &id_req,
                &op_session(ADMIN, tag),
                CreateAccountTokenRequest {
                    account_number: AccountNumber::try_new(num).unwrap(),
                    explicit_number: None,
                    scopes: vec!["read".into(), "issues-read".into()],
                    ref_scope_spec: String::new(),
                    expires_at: None,
                    label: tag.to_owned(),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            issued.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        issued
    };
    let carol_pat_1 = mint_pat(3, "carol-wait-pat-1");
    let carol_pat_2 = mint_pat(3, "carol-wait-pat-2");

    for (repo_id, route, key) in [
        (PRIVATE_REPO, PRIVATE_ROUTE, "wait-own-priv"),
        (PUBLIC_REPO, PUBLIC_ROUTE, "wait-own-pub"),
        (FILE_WAIT_REPO, FILE_WAIT_ROUTE, "wait-own-file"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.assign_repository_owner_in(
                &id_req,
                &op_session(ADMIN, key),
                repo_id,
                AccountNumber::FIRST,
                route.into(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &id_req,
            &op_session(ALICE, "wait-vis-pub"),
            PUBLIC_REPO,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    for (repo_id, acct, key) in [
        (PRIVATE_REPO, 2, "wait-grant-bob-priv"),
        (PRIVATE_REPO, 3, "wait-grant-carol-priv"),
        (FILE_WAIT_REPO, 3, "wait-grant-carol-file"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.grant_repository_collaborator_in(
                &id_req,
                &op_session(ALICE, key),
                repo_id,
                AccountNumber::try_new(acct).unwrap(),
                CollaboratorPermission::Read,
                None,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    drop(id_req);

    // 2. Provision PRIVATE_REPO, PUBLIC_REPO, and FILE_WAIT_REPO (file-based
    //    token for Read collaborator Carol -> ingress wraps in AttenuatedGrant).
    let private_node =
        init_serving_node(&dir.path().join("priv"), PRIVATE_REPO, format, None, None);
    let public_node = init_serving_node(&dir.path().join("pub"), PUBLIC_REPO, format, None, None);
    let file_wait_node = init_serving_node(
        &dir.path().join("file-wait"),
        FILE_WAIT_REPO,
        format,
        None,
        None,
    );

    let file_carol_token = "c".repeat(64);
    let file_alice_token = "a".repeat(64);
    let file_creds_path = dir.path().join("file_wait.creds");
    let file_creds_body = format!(
        "frankengit-http-credentials-v1 {} {} {}\n{} {} issues-read\n{} {} issues-read\n",
        hex_bytes(TENANT.as_bytes()),
        hex_bytes(FILE_WAIT_REPO.as_bytes()),
        hex_bytes(file_wait_node.repository_incarnation_id().as_bytes()),
        hex_bytes(&sha256_digest(file_carol_token.as_bytes())),
        hex_bytes(CAROL.as_bytes()),
        hex_bytes(&sha256_digest(file_alice_token.as_bytes())),
        hex_bytes(ALICE.as_bytes()),
    );
    fs::write(&file_creds_path, file_creds_body).unwrap();
    fs::set_permissions(&file_creds_path, fs::Permissions::from_mode(0o600)).unwrap();

    let id_cfg = IdentityAuthorityConfig::for_node(&id_node);
    let services = HttpRepositoryServices::ALL;
    let route_private =
        HttpRepositoryRoute::try_new_canonical(PRIVATE_ROUTE.into(), &private_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_public =
        HttpRepositoryRoute::try_new_canonical(PUBLIC_ROUTE.into(), &public_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_file_wait = HttpRepositoryRoute::try_new(
        FILE_WAIT_ROUTE.into(),
        &file_wait_node,
        &file_creds_path,
        services,
    )
    .unwrap()
    .with_identity_authority(id_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res = private_node.serve_http_repositories_until_stopped(
            &listener,
            6,
            vec![route_private, route_public, route_file_wait],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
        );
        let _ = private_node.shutdown();
        let _ = public_node.shutdown();
        let _ = file_wait_node.shutdown();
        res
    });

    let open_issue = |route: &str, num: u64, key: &str, title: &str| {
        let resp = http_raw(
            addr,
            "POST",
            &format!("{route}/api/v1/issues/{num}/open"),
            Some(&pat_alice),
            Some("application/x-www-form-urlencoded"),
            &format!("Idempotency-Key: {key}\r\n"),
            Some(&format!(
                "expected_version=0&title={title}&body=body+{title}"
            )),
        );
        assert_eq!(
            resp.status, 200,
            "open issue {num} on {route}: {}",
            resp.body
        );
    };

    // Seed baseline issue #1 on each repo and capture tail cursors.
    open_issue(PRIVATE_ROUTE, 1, "seed-priv-1", "SEED_PRIV_1");
    open_issue(PUBLIC_ROUTE, 1, "seed-pub-1", "SEED_PUB_1");
    open_issue(FILE_WAIT_ROUTE, 1, "seed-file-1", "SEED_FILE_1");

    let tail_for = |route: &str, tok: Option<&str>| -> String {
        let resp = http_raw(
            addr,
            "GET",
            &format!("{route}/api/v1/events"),
            tok,
            None,
            "",
            None,
        );
        assert_eq!(resp.status, 200, "tail read {route}: {}", resp.body);
        extract_json_string(&resp.body, "resume_after")
    };

    let mut priv_tail = tail_for(PRIVATE_ROUTE, Some(&carol_pat_1.raw_token));
    let mut pub_tail = tail_for(PUBLIC_ROUTE, None);
    let file_tail = tail_for(FILE_WAIT_ROUTE, Some(&file_carol_token));

    // =========================================================================
    // 1. Permitted twin: active collaborator Carol on Private repo wakes with
    //    200 OK when Alice opens issue #2 during wait_ms.
    // =========================================================================
    let (rx, waiter) = spawn_wait_get(
        addr,
        format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}&wait_ms=5000"),
        Some(carol_pat_1.raw_token.clone()),
    );
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    open_issue(PRIVATE_ROUTE, 2, "wait-priv-2", "WAIT_PERMITTED_PRIV_TWIN");
    let twin = waiter.join().unwrap();
    assert_eq!(twin.status, 200, "active collaborator wait: {}", twin.body);
    assert!(
        twin.body.contains(&hex_bytes(b"WAIT_PERMITTED_PRIV_TWIN")),
        "expected permitted event payload: {}",
        twin.body
    );
    priv_tail = extract_json_string(&twin.body, "resume_after");

    // =========================================================================
    // 2. Revoked collaborator Bob during wait_ms on Private repo -> 401 and
    //    ZERO disclosure of issue #3 (Carol twin still sees issue #3!).
    // =========================================================================
    let (rx, waiter) = spawn_wait_get(
        addr,
        format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}&wait_ms=5000"),
        Some(pat_bob),
    );
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.revoke_repository_collaborator_in(
            &id_req,
            &op_session(ALICE, "wait-revoke-bob"),
            PRIVATE_REPO,
            AccountNumber::try_new(2).unwrap(),
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    open_issue(
        PRIVATE_ROUTE,
        3,
        "wait-priv-3",
        "WAIT_REVOKED_COLLAB_SECRET",
    );
    let revoked_collab = waiter.join().unwrap();
    assert_eq!(
        revoked_collab.status, 401,
        "revoked collaborator during wait_ms must get 401: {}",
        revoked_collab.body
    );
    assert!(revoked_collab.body.contains("\"type\":\"event_error\""));
    assert!(
        !revoked_collab
            .body
            .contains(&hex_bytes(b"WAIT_REVOKED_COLLAB_SECRET"))
    );
    let carol_twin = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}"),
        Some(&carol_pat_1.raw_token),
        None,
        "",
        None,
    );
    assert_eq!(carol_twin.status, 200);
    assert!(
        carol_twin
            .body
            .contains(&hex_bytes(b"WAIT_REVOKED_COLLAB_SECRET"))
    );
    priv_tail = extract_json_string(&carol_twin.body, "resume_after");

    // =========================================================================
    // 3. Revoked canonical PAT during wait_ms on Private repo -> 401 and ZERO
    //    disclosure of issue #4 (Carol's second PAT twin still sees issue #4!).
    // =========================================================================
    let (rx, waiter) = spawn_wait_get(
        addr,
        format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}&wait_ms=5000"),
        Some(carol_pat_1.raw_token.clone()),
    );
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.revoke_account_token_in(
            &id_req,
            &op_session(CAROL, "wait-revoke-carol-pat1"),
            AccountNumber::try_new(3).unwrap(),
            carol_pat_1.number,
            None,
            "revoke during wait".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    open_issue(PRIVATE_ROUTE, 4, "wait-priv-4", "WAIT_REVOKED_PAT_SECRET");
    let revoked_pat = waiter.join().unwrap();
    assert_eq!(
        revoked_pat.status, 401,
        "revoked PAT during wait_ms must get 401: {}",
        revoked_pat.body
    );
    assert!(revoked_pat.body.contains("\"type\":\"event_error\""));
    assert!(
        !revoked_pat
            .body
            .contains(&hex_bytes(b"WAIT_REVOKED_PAT_SECRET"))
    );
    let carol_pat2_twin = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}"),
        Some(&carol_pat_2.raw_token),
        None,
        "",
        None,
    );
    assert_eq!(carol_pat2_twin.status, 200);
    assert!(
        carol_pat2_twin
            .body
            .contains(&hex_bytes(b"WAIT_REVOKED_PAT_SECRET"))
    );
    priv_tail = extract_json_string(&carol_pat2_twin.body, "resume_after");

    // =========================================================================
    // 4. PublicAnonymousRead: permitted twin while Public -> 200 OK; then
    //    Public -> Private flip during wait_ms -> 401 and ZERO disclosure!
    // =========================================================================
    let (rx, waiter) = spawn_wait_get(
        addr,
        format!("{PUBLIC_ROUTE}/api/v1/events?after={pub_tail}&wait_ms=5000"),
        None,
    );
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    open_issue(PUBLIC_ROUTE, 2, "wait-pub-2", "WAIT_PERMITTED_PUB_ANON");
    let pub_twin = waiter.join().unwrap();
    assert_eq!(pub_twin.status, 200, "public anon wait: {}", pub_twin.body);
    assert!(
        pub_twin
            .body
            .contains(&hex_bytes(b"WAIT_PERMITTED_PUB_ANON"))
    );
    pub_tail = extract_json_string(&pub_twin.body, "resume_after");

    let (rx, waiter) = spawn_wait_get(
        addr,
        format!("{PUBLIC_ROUTE}/api/v1/events?after={pub_tail}&wait_ms=5000"),
        None,
    );
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &id_req,
            &op_session(ALICE, "wait-flip-pub-private"),
            PUBLIC_REPO,
            RepositoryVisibility::Private,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    open_issue(PUBLIC_ROUTE, 3, "wait-pub-3", "WAIT_FLIPPED_PRIVATE_SECRET");
    let flipped = waiter.join().unwrap();
    assert_eq!(
        flipped.status, 401,
        "public->private flip during anonymous wait_ms must get 401: {}",
        flipped.body
    );
    assert!(flipped.body.contains("\"type\":\"event_error\""));
    assert!(
        !flipped
            .body
            .contains(&hex_bytes(b"WAIT_FLIPPED_PRIVATE_SECRET"))
    );

    // =========================================================================
    // 5. Principal deprovisioning during wait_ms across BOTH canonical PAT AND
    //    file-based Read-collaborator credential (`AttenuatedGrant`) -> 401!
    //    Also verifies operator ADMIN (!= owner ALICE) can revoke CAROL's
    //    collaborator grants during deprovisioning while non-owner SetVisibility
    //    remains strictly refused (`ProtectedRefTransitionDenied`).
    // =========================================================================
    let id_req = id_node.request_context();
    let (_, non_owner_vis) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &op_session(ADMIN, "non-owner-admin-vis-must-refuse"),
            &fgit_forge::event::repository_access::RepositoryAccessCommand {
                repository_id: PRIVATE_REPO,
                expected_version: ExpectedVersion::Exactly(
                    id_node
                        .runtime()
                        .block_on(id_node.read_repository_access_in(&id_req, PRIVATE_REPO))
                        .unwrap()
                        .unwrap()
                        .version,
                ),
                action: fgit_forge::event::repository_access::RepositoryAccessAction::SetVisibility {
                    visibility: RepositoryVisibility::Public,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(
        matches!(
            non_owner_vis.outcome,
            DecisionOutcome::Refused {
                code: fgit_types::RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ),
        "non-owner operator SetVisibility must remain refused: {:?}",
        non_owner_vis.outcome
    );
    drop(id_req);

    let (rx_pat, wait_pat) = spawn_wait_get(
        addr,
        format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}&wait_ms=5000"),
        Some(carol_pat_2.raw_token),
    );
    let (rx_file, wait_file) = spawn_wait_get(
        addr,
        format!("{FILE_WAIT_ROUTE}/api/v1/events?after={file_tail}&wait_ms=5000"),
        Some(file_carol_token),
    );
    rx_pat.recv().unwrap();
    rx_file.recv().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let id_req = id_node.request_context();
    let deprov = id_node
        .runtime()
        .block_on(id_node.deprovision_principal_in(
            &id_req,
            &op_session(ADMIN, "wait-deprov-carol"),
            &DeprovisionPrincipalRequest {
                target_principal: CAROL,
                reason: "deprovision during wait_ms".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(deprov.receipt.is_complete());
    let revoked_collabs = deprov
        .receipt
        .revoked_credentials
        .iter()
        .filter(|e| {
            e.kind
                == fgit_forge::event::principal_lifecycle::DeprovisionedCredentialKind::RepositoryCollaborator
        })
        .count();
    assert_eq!(
        revoked_collabs, 2,
        "operator deprovisioning must revoke Carol's collaborator grants on Alice's repos: {:?}",
        deprov.receipt.revoked_credentials
    );
    drop(id_req);
    open_issue(PRIVATE_ROUTE, 5, "wait-priv-5", "WAIT_DEPROV_PAT_SECRET");
    open_issue(FILE_WAIT_ROUTE, 2, "wait-file-2", "WAIT_DEPROV_FILE_SECRET");
    let deprov_pat = wait_pat.join().unwrap();
    let deprov_file = wait_file.join().unwrap();
    assert_eq!(
        deprov_pat.status, 401,
        "deprovisioned PAT during wait_ms must get 401: {}",
        deprov_pat.body
    );
    assert!(
        !deprov_pat
            .body
            .contains(&hex_bytes(b"WAIT_DEPROV_PAT_SECRET"))
    );
    assert_eq!(
        deprov_file.status, 401,
        "deprovisioned AttenuatedGrant file token during wait_ms must get 401: {}",
        deprov_file.body
    );
    assert!(
        !deprov_file
            .body
            .contains(&hex_bytes(b"WAIT_DEPROV_FILE_SECRET"))
    );

    // =========================================================================
    // 6. Owner account transitions to Deleted during wait_ms -> refuses even on
    //    an empty-tail wait timeout (401 for canonical PAT; 403 for file token)!
    // =========================================================================
    priv_tail = tail_for(PRIVATE_ROUTE, Some(&pat_alice));
    let file_tail_alice = tail_for(FILE_WAIT_ROUTE, Some(&file_alice_token));
    let (rx_del_pat, wait_del_pat) = spawn_wait_get(
        addr,
        format!("{PRIVATE_ROUTE}/api/v1/events?after={priv_tail}&wait_ms=600"),
        Some(pat_alice.clone()),
    );
    let (rx_del_file, wait_del_file) = spawn_wait_get(
        addr,
        format!("{FILE_WAIT_ROUTE}/api/v1/events?after={file_tail_alice}&wait_ms=600"),
        Some(file_alice_token),
    );
    rx_del_pat.recv().unwrap();
    rx_del_file.recv().unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &op_session(ALICE, "wait-del-close"),
            AccountNumber::FIRST,
            now,
            now + 3_600,
            3_600,
            "wait delete".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &op_session(ADMIN, "wait-del-commit"),
            AccountNumber::FIRST,
            now + 3_600,
            sha256_digest(b"wait delete retention root"),
            "wait delete".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    let deleted_wait_pat = wait_del_pat.join().unwrap();
    let deleted_wait_file = wait_del_file.join().unwrap();
    assert_eq!(
        deleted_wait_pat.status, 401,
        "deleted owner PAT during wait_ms must get 401: {}",
        deleted_wait_pat.body
    );
    assert!(deleted_wait_pat.body.contains("\"type\":\"event_error\""));
    assert!(!deleted_wait_pat.body.contains("forge_event_page"));
    assert_eq!(
        deleted_wait_file.status, 403,
        "deleted owner file token during wait_ms must get 403 Forbidden: {}",
        deleted_wait_file.body
    );
    assert!(deleted_wait_file.body.contains("\"type\":\"event_error\""));
    assert!(!deleted_wait_file.body.contains("forge_event_page"));

    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server_handle.join().unwrap();
    let _ = id_node.shutdown();
}

#[test]
fn organisation_owned_private_repo_http_pat_discovery_agent_and_lifecycle_enforcement() {
    use fgit_forge::event::organisation::{
        OrganisationAction, OrganisationCommand, OrganisationRole,
    };
    use fgit_forge::{AggregateVersion, OrganisationNumber};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0x60; 16]);
    const AGENT_ALICE: PrincipalId = PrincipalId::from_bytes([0x51; 16]);
    const AGENT_DAVE: PrincipalId = PrincipalId::from_bytes([0x54; 16]);
    const AGENT_MANAGED: PrincipalId = PrincipalId::from_bytes([0x55; 16]);
    const ORG_FILE_REPO: RepositoryId = RepositoryId::from_bytes([0x24; 16]);
    const ORG_FILE_ROUTE: &str = "/acme/org-file.git";

    let dir = TempDir::new("org-http-access").unwrap();
    let format = GitHashAlgorithm::Sha1;
    let now = now_secs();

    // 1. Shared identity authority with Organisation account #1 (ORG_ACME) and
    //    human accounts #2 (ALICE = Owner), #3 (BOB = Maintainer), #4 (CAROL =
    //    Member), and #5 (DAVE = outsider).
    let id_node = init_serving_node(&dir.path().join("id"), IDENTITY_REPO, format, None, None);
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "org-http-create-org-acct"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ORG_ACME,
                    kind: AccountKind::Organisation,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "acme".into(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);

    let (pat_alice, _, ses_alice) =
        create_account_with_pat_and_ssh(&id_node, 2, ALICE, "alice", 0x81);
    let (pat_bob, _, ses_bob) = create_account_with_pat_and_ssh(&id_node, 3, BOB, "bob", 0x82);
    let (pat_carol, _, _) = create_account_with_pat_and_ssh(&id_node, 4, CAROL, "carol", 0x83);
    let (pat_dave, _, ses_dave) = create_account_with_pat_and_ssh(&id_node, 5, DAVE, "dave", 0x84);
    let (_, _, _) =
        create_account_with_pat_and_ssh(&id_node, 6, AGENT_MANAGED, "agent-managed", 0x85);

    let org_num = OrganisationNumber::try_new(1).unwrap();
    let admit_org = |actor: PrincipalId, cmd: &OrganisationCommand, key: &str| {
        let req = id_node.request_context();
        let (_, terminal) = id_node
            .runtime()
            .block_on(id_node.admit_organisation_durable_in(
                &req,
                &op_session(actor, key),
                cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(
            matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
            "org command {key} must commit: {:?}",
            terminal.outcome
        );
    };
    admit_org(
        ADMIN,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::NewStream,
            action: OrganisationAction::Create {
                slug: "acme".into(),
                display_name: "Acme Corp".into(),
                initial_owners: vec![ADMIN, ALICE],
            },
        },
        "org-http-create-acme",
    );
    admit_org(
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
            action: OrganisationAction::AddMember {
                principal: BOB,
                role: OrganisationRole::Maintainer,
            },
        },
        "org-http-add-bob",
    );
    admit_org(
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
            action: OrganisationAction::AddMember {
                principal: CAROL,
                role: OrganisationRole::Member,
            },
        },
        "org-http-add-carol",
    );

    let id_req = id_node.request_context();
    for (repo_id, route, key) in [
        (PRIVATE_REPO, PRIVATE_ROUTE, "org-http-own-priv"),
        (ORG_FILE_REPO, ORG_FILE_ROUTE, "org-http-own-file"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.assign_repository_owner_in(
                &id_req,
                &op_session(ADMIN, key),
                repo_id,
                AccountNumber::FIRST,
                route.into(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }
    drop(id_req);

    // 2. Provision org-owned private repo (PAT + agent) and file-token repo.
    let private_node =
        init_serving_node(&dir.path().join("priv"), PRIVATE_REPO, format, None, None);
    let _ = seed_repo_commit(
        &dir,
        "org-priv",
        &private_node,
        format,
        "secret.txt",
        PRIVATE_CANARY,
    );
    let org_file_node = init_serving_node(
        &dir.path().join("org-file"),
        ORG_FILE_REPO,
        format,
        None,
        None,
    );

    // Seed matching sponsor accounts on `private_node` and issue sponsored
    // `fgagent_` credentials for Owner Alice, Maintainer Bob, Member Carol, and outsider Dave.
    let priv_req = private_node.request_context();
    for (num, principal, handle) in [
        (2_u64, ALICE, "alice"),
        (3, BOB, "bob"),
        (4, CAROL, "carol"),
        (5, DAVE, "dave"),
    ] {
        let (_, out) = private_node
            .runtime()
            .block_on(private_node.admit_account_durable_in(
                &priv_req,
                &op_session(ADMIN, &format!("org-http-local-acct-{num}")),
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
    let issue_agent = |num: u64, sponsor: PrincipalId, agent: PrincipalId, key: &str| {
        let issued = private_node
            .runtime()
            .block_on(private_node.create_account_agent_credential_in(
                &priv_req,
                &op_session(sponsor, key),
                CreateAccountAgentCredentialRequest {
                    account_number: AccountNumber::try_new(num).unwrap(),
                    agent_principal: agent,
                    issued_at: now.saturating_sub(10),
                    expires_at: now + 3600,
                    operations: ISSUES_READ | ISSUES_WRITE | SOURCE_READ | OUTCOMES_READ,
                    source_scope: None,
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            issued.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        issued.raw_token
    };
    let alice_agent = issue_agent(2, ALICE, AGENT_ALICE, "org-http-alice-agent");
    let alice_managed_agent = issue_agent(2, ALICE, AGENT_MANAGED, "org-http-alice-managed-agent");
    let bob_agent = issue_agent(3, BOB, AGENT_BOB, "org-http-bob-agent");
    let carol_agent = issue_agent(4, CAROL, AGENT_CAROL, "org-http-carol-agent");
    let dave_agent = issue_agent(5, DAVE, AGENT_DAVE, "org-http-dave-agent");
    drop(priv_req);

    let file_alice_token = "a".repeat(64);
    let file_bob_token = "b".repeat(64);
    let file_creds_path = dir.path().join("org_file.creds");
    let file_creds_body = format!(
        "frankengit-http-credentials-v1 {} {} {}\n{} {} read,issues-read,issues-write\n{} {} read,issues-read,issues-write\n",
        hex_bytes(TENANT.as_bytes()),
        hex_bytes(ORG_FILE_REPO.as_bytes()),
        hex_bytes(org_file_node.repository_incarnation_id().as_bytes()),
        hex_bytes(&sha256_digest(file_alice_token.as_bytes())),
        hex_bytes(ALICE.as_bytes()),
        hex_bytes(&sha256_digest(file_bob_token.as_bytes())),
        hex_bytes(BOB.as_bytes()),
    );
    fs::write(&file_creds_path, file_creds_body).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&file_creds_path, fs::Permissions::from_mode(0o600)).unwrap();

    let id_cfg = IdentityAuthorityConfig::for_node(&id_node);
    let services = HttpRepositoryServices::ALL;
    let route_private =
        HttpRepositoryRoute::try_new_canonical(PRIVATE_ROUTE.into(), &private_node, services)
            .unwrap()
            .with_identity_authority(id_cfg.clone());
    let route_org_file = HttpRepositoryRoute::try_new(
        ORG_FILE_ROUTE.into(),
        &org_file_node,
        &file_creds_path,
        services,
    )
    .unwrap()
    .with_identity_authority(id_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop_flag);
    let server_handle = std::thread::spawn(move || {
        let res = private_node.serve_http_repositories_until_stopped(
            &listener,
            6,
            vec![route_private, route_org_file],
            &|| Ok(stop_srv.load(Ordering::Acquire)),
        );
        let _ = private_node.shutdown();
        let _ = org_file_node.shutdown();
        res
    });

    let open_issue_raw = |route: &str, num: u64, token: &str, key: &str, title: &str| {
        http_raw(
            addr,
            "POST",
            &format!("{route}/api/v1/issues/{num}/open"),
            Some(token),
            Some("application/x-www-form-urlencoded"),
            &format!("Idempotency-Key: {key}\r\n"),
            Some(&format!(
                "expected_version=0&title={title}&body=body+{title}"
            )),
        )
    };

    // 3. Outsider Dave (PAT + sponsored agent) -> 401 byte-identical to absent
    //    repo across Git, issues, collaborators, usage, and hidden from discovery.
    for suffix in [
        "/info/refs?service=git-upload-pack",
        "/api/v1/issues",
        "/api/v1/collaborators",
        "/api/v1/usage",
    ] {
        let absent = http_raw(
            addr,
            "GET",
            &format!("{ABSENT_ROUTE}{suffix}"),
            Some(&pat_dave),
            None,
            "",
            None,
        );
        let priv_dave = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}{suffix}"),
            Some(&pat_dave),
            None,
            "",
            None,
        );
        assert_eq!(absent.status, 401);
        assert_eq!(
            priv_dave.raw, absent.raw,
            "outsider PAT must be byte-identical to absent on {suffix}"
        );
    }
    let absent_agent = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/api/v1/issues"),
        Some(&dave_agent),
        None,
        "",
        None,
    );
    let priv_dave_agent = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&dave_agent),
        None,
        "",
        None,
    );
    assert_eq!(priv_dave_agent.status, 401);
    assert_eq!(priv_dave_agent.raw, absent_agent.raw);
    let disc_dave = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_dave),
        None,
        "",
        None,
    );
    assert_eq!(disc_dave.status, 401);
    assert_no_private_canary(&disc_dave, "outsider Dave org discovery");

    // 4. Org Owner Alice (PAT) -> discovery, Git read, visibility, collaborators,
    //    usage (Admin), and issue write ALL succeed (200).
    let disc_alice = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_alice),
        None,
        "",
        None,
    );
    assert_eq!(disc_alice.status, 200);
    assert!(
        disc_alice.body.contains(PRIVATE_ROUTE),
        "org owner Alice must discover org private repo: {}",
        disc_alice.body
    );
    for suffix in [
        "/info/refs?service=git-upload-pack",
        "/api/v1/visibility",
        "/api/v1/collaborators",
        "/api/v1/usage",
    ] {
        let resp = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}{suffix}"),
            Some(&pat_alice),
            None,
            "",
            None,
        );
        assert_eq!(
            resp.status, 200,
            "org owner Alice must succeed on {suffix}: {}",
            resp.body
        );
    }
    let alice_open = open_issue_raw(PRIVATE_ROUTE, 1, &pat_alice, "org-alice-1", "ORG_ALICE_1");
    assert_eq!(
        alice_open.status, 200,
        "org owner write: {}",
        alice_open.body
    );

    // 4b. Org Owner Alice mutates org-owned repo collaborators & visibility over live HTTP
    //     (backed by canonical `RepositoryAccessValidation` org-owner authorization):
    //     - Grant outsider Dave (account 5) Read -> Dave immediately reads (200) and cannot write (403).
    //     - Revoke Dave -> Dave immediately returns to 401 byte-identical to absent!
    //     - Flip Private -> Public -> anonymous /api/v1/repositories/public lists PRIVATE_ROUTE & reads succeed.
    //     - Flip Public -> Private -> anonymous returns to 401 byte-identical to absent!
    //     - Non-Owner Maintainer Bob & Member Carol are refused (403); outsider Dave is refused 401 byte-identical.
    for (role_label, tok) in [("maintainer_bob", &pat_bob), ("member_carol", &pat_carol)] {
        assert_eq!(
            http_raw(
                addr,
                "POST",
                &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
                Some(tok),
                Some("application/json"),
                &format!("Idempotency-Key: deny-vis-{role_label}\r\n"),
                Some("{\"visibility\":\"public\"}"),
            )
            .status,
            403,
            "{role_label} must be refused POST /api/v1/visibility"
        );
        assert_eq!(
            http_raw(
                addr,
                "POST",
                &format!("{PRIVATE_ROUTE}/api/v1/collaborators"),
                Some(tok),
                Some("application/json"),
                &format!("Idempotency-Key: deny-collab-{role_label}\r\n"),
                Some("{\"account\":5,\"permission\":\"read\"}"),
            )
            .status,
            403,
            "{role_label} must be refused POST /api/v1/collaborators"
        );
    }
    let absent_vis_post = http_raw(
        addr,
        "POST",
        &format!("{ABSENT_ROUTE}/api/v1/visibility"),
        Some(&pat_dave),
        Some("application/json"),
        "Idempotency-Key: dave-vis-absent\r\n",
        Some("{\"visibility\":\"public\"}"),
    );
    let priv_vis_post = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
        Some(&pat_dave),
        Some("application/json"),
        "Idempotency-Key: dave-vis-priv\r\n",
        Some("{\"visibility\":\"public\"}"),
    );
    assert_eq!(absent_vis_post.status, 401);
    assert_eq!(priv_vis_post.raw, absent_vis_post.raw);

    let grant_dave = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/collaborators"),
        Some(&pat_alice),
        Some("application/json"),
        "Idempotency-Key: org-alice-grant-dave\r\n",
        Some("{\"account\":5,\"permission\":\"read\"}"),
    );
    assert_eq!(
        grant_dave.status, 200,
        "org owner Alice grants Dave Read: {}",
        grant_dave.body
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&pat_dave),
            None,
            "",
            None,
        )
        .status,
        200,
        "Dave immediately reads after org owner grant"
    );
    assert_eq!(
        open_issue_raw(PRIVATE_ROUTE, 90, &pat_dave, "dave-read-only-write", "NOPE").status,
        403,
        "Read collaborator Dave still refused write"
    );
    let revoke_dave = http_raw(
        addr,
        "DELETE",
        &format!("{PRIVATE_ROUTE}/api/v1/collaborators/5"),
        Some(&pat_alice),
        None,
        "Idempotency-Key: org-alice-revoke-dave\r\n",
        None,
    );
    assert_eq!(
        revoke_dave.status, 200,
        "org owner Alice revokes Dave: {}",
        revoke_dave.body
    );
    let absent_dave_issues = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/api/v1/issues"),
        Some(&pat_dave),
        None,
        "",
        None,
    );
    let revoked_dave_issues = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&pat_dave),
        None,
        "",
        None,
    );
    assert_eq!(revoked_dave_issues.status, 401);
    assert_eq!(revoked_dave_issues.raw, absent_dave_issues.raw);

    let flip_public = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
        Some(&pat_alice),
        Some("application/json"),
        "Idempotency-Key: org-alice-flip-public\r\n",
        Some("{\"visibility\":\"public\"}"),
    );
    assert_eq!(
        flip_public.status, 200,
        "org owner Alice flips org repo public: {}",
        flip_public.body
    );
    assert!(flip_public.body.contains("\"visibility\":\"public\""));
    let pub_list = http_raw(
        addr,
        "GET",
        "/api/v1/repositories/public",
        None,
        None,
        "",
        None,
    );
    assert_eq!(pub_list.status, 200);
    assert!(
        pub_list.body.contains(PRIVATE_ROUTE),
        "public list must immediately show org repo after Alice flips public: {}",
        pub_list.body
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            None,
            None,
            "",
            None,
        )
        .status,
        200
    );
    // While org repo is Public: non-member stranger `dave_agent` retains
    // `ISSUES_READ` (200) but MUST be refused `OUTCOMES_READ` (403), whereas
    // org Owner/Maintainer/Member agents retain `OUTCOMES_READ` (200).
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&dave_agent),
            None,
            "",
            None,
        )
        .status,
        200,
        "stranger agent ISSUES_READ on public org repo must succeed"
    );
    assert_eq!(
        http_raw(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/outcomes"),
            Some(&dave_agent),
            None,
            "Idempotency-Key: dave-pub-outcome\r\n",
            None,
        )
        .status,
        403,
        "stranger agent OUTCOMES_READ on public org repo must be refused 403"
    );
    for (label, tok) in [
        ("owner_alice", &alice_agent),
        ("maintainer_bob", &bob_agent),
        ("member_carol", &carol_agent),
    ] {
        let resp = http_raw(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/outcomes"),
            Some(tok),
            None,
            &format!("Idempotency-Key: org-pub-outcome-{label}\r\n"),
            None,
        );
        assert_eq!(
            resp.status, 200,
            "{label} agent OUTCOMES_READ on public org repo must succeed: {}",
            resp.body
        );
    }
    let flip_private = http_raw(
        addr,
        "POST",
        &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
        Some(&pat_alice),
        Some("application/json"),
        "Idempotency-Key: org-alice-flip-private\r\n",
        Some("{\"visibility\":\"private\"}"),
    );
    assert_eq!(
        flip_private.status, 200,
        "org owner Alice restores org repo private: {}",
        flip_private.body
    );
    let absent_anon_issues = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/api/v1/issues"),
        None,
        None,
        "",
        None,
    );
    let priv_anon_issues = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        None,
        None,
        "",
        None,
    );
    assert_eq!(priv_anon_issues.status, 401);
    assert_eq!(priv_anon_issues.raw, absent_anon_issues.raw);

    // 4c. Shared-identity account self-management (`fg_ses_`) on org-owned Private repo:
    //     Org Owner Alice succeeds (200) on `/api/v1/account` and `/ui/account`;
    //     non-owner Maintainer Bob and outsider Dave receive 401 byte-identical to absent!
    for sub in ["/api/v1/account", "/ui/account"] {
        let resp = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}{sub}"),
            Some(&ses_alice),
            None,
            "",
            None,
        );
        assert_eq!(
            resp.status, 200,
            "org owner Alice fg_ses_ on shared-identity org repo {sub}: {}",
            resp.body
        );
    }
    for (label, ses) in [("maintainer_bob", &ses_bob), ("outsider_dave", &ses_dave)] {
        let absent_acct = http_raw(
            addr,
            "GET",
            &format!("{ABSENT_ROUTE}/api/v1/account"),
            Some(ses),
            None,
            "",
            None,
        );
        let priv_acct = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/account"),
            Some(ses),
            None,
            "",
            None,
        );
        assert_eq!(priv_acct.status, 401, "{label} fg_ses_ on private org repo");
        assert_eq!(
            priv_acct.raw, absent_acct.raw,
            "{label} fg_ses_ on private org repo must match absent byte-for-byte"
        );
    }

    // 4d. Agent principal's OWN canonical AccountLifecycleState (`ReadOnly` -> `Deleted`)
    //     while sponsor Alice and owning org ORG_ACME both remain `Active`:
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            80,
            &alice_managed_agent,
            "org-agent-managed-active-80",
            "MANAGED_ACTIVE",
        )
        .status,
        200,
        "active managed agent principal sponsored by Alice must write"
    );
    let managed_acct = AccountNumber::try_new(6).unwrap();
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &id_req,
            &op_session(ADMIN, "org-http-managed-agent-ro"),
            managed_acct,
            now + 100,
            "agent principal read-only test".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            81,
            &alice_managed_agent,
            "org-agent-managed-ro-81",
            "MANAGED_RO_DENY",
        )
        .status,
        403,
        "ReadOnly agent principal must be refused write even when sponsor Alice is Active"
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&alice_managed_agent),
            None,
            "",
            None,
        )
        .status,
        200,
        "ReadOnly agent principal retains read"
    );
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            81,
            &alice_agent,
            "org-agent-alice-twin-81",
            "ALICE_AGENT_TWIN",
        )
        .status,
        200,
        "active agent twin sponsored by Alice must still write"
    );
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.restore_account_active_in(
            &id_req,
            &op_session(ADMIN, "org-http-managed-agent-restore"),
            managed_acct,
            now + 101,
            "restore before close".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &op_session(AGENT_MANAGED, "org-http-managed-agent-close"),
            managed_acct,
            now + 102,
            now + 3_702,
            3_600,
            "agent principal close test".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &op_session(ADMIN, "org-http-managed-agent-delete"),
            managed_acct,
            now + 3_702,
            sha256_digest(b"org-http-managed-agent-delete-retention"),
            "agent principal delete test".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    for suffix in ["/api/v1/issues", "/info/refs?service=git-upload-pack"] {
        let absent_del_ag = http_raw(
            addr,
            "GET",
            &format!("{ABSENT_ROUTE}{suffix}"),
            Some(&alice_managed_agent),
            None,
            "",
            None,
        );
        let priv_del_ag = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}{suffix}"),
            Some(&alice_managed_agent),
            None,
            "",
            None,
        );
        assert_eq!(
            priv_del_ag.status, 401,
            "Deleted agent principal must fail closed 401 on {suffix}"
        );
        assert_eq!(
            priv_del_ag.raw, absent_del_ag.raw,
            "Deleted agent principal on {suffix} must match absent byte-for-byte"
        );
    }
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&alice_agent),
            None,
            "",
            None,
        )
        .status,
        200,
        "active agent twin sponsored by Alice must remain unaffected"
    );

    // 5. Org Maintainer Bob (PAT + sponsored agent) -> discovery, Git read, and
    //    issue write succeed (200); Admin routes (collaborators, usage) return 403.
    let disc_bob = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_bob),
        None,
        "",
        None,
    );
    assert_eq!(disc_bob.status, 200);
    assert!(disc_bob.body.contains(PRIVATE_ROUTE));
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
    let bob_open = open_issue_raw(PRIVATE_ROUTE, 2, &pat_bob, "org-bob-2", "ORG_BOB_2");
    assert_eq!(
        bob_open.status, 200,
        "maintainer PAT write: {}",
        bob_open.body
    );
    let bob_agent_open = open_issue_raw(
        PRIVATE_ROUTE,
        3,
        &bob_agent,
        "org-bob-agent-3",
        "ORG_BOB_AGENT_3",
    );
    assert_eq!(
        bob_agent_open.status, 200,
        "maintainer agent write: {}",
        bob_agent_open.body
    );
    for admin_suffix in ["/api/v1/collaborators", "/api/v1/usage"] {
        let resp = http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}{admin_suffix}"),
            Some(&pat_bob),
            None,
            "",
            None,
        );
        assert_eq!(
            resp.status, 403,
            "maintainer must be refused Admin {admin_suffix}: {}",
            resp.body
        );
    }

    // 6. Org Member Carol (PAT + sponsored agent) -> discovery & reads succeed
    //    (200); writes return 403 Forbidden.
    let disc_carol = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_carol),
        None,
        "",
        None,
    );
    assert_eq!(disc_carol.status, 200);
    assert!(disc_carol.body.contains(PRIVATE_ROUTE));
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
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
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&carol_agent),
            None,
            "",
            None,
        )
        .status,
        200
    );
    assert_eq!(
        open_issue_raw(PRIVATE_ROUTE, 4, &pat_carol, "org-carol-4", "CAROL_DENY").status,
        403
    );
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            4,
            &carol_agent,
            "org-carol-agent-4",
            "CAROL_AGENT_DENY",
        )
        .status,
        403
    );

    // 7. Live role downgrade (Bob: Maintainer -> Member) takes effect on the
    //    very next request without server restart.
    admit_org(
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
            action: OrganisationAction::SetRole {
                principal: BOB,
                role: OrganisationRole::Member,
            },
        },
        "org-http-downgrade-bob",
    );
    assert_eq!(
        open_issue_raw(PRIVATE_ROUTE, 5, &pat_bob, "org-bob-down-5", "BOB_DOWN_PAT").status,
        403
    );
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            5,
            &bob_agent,
            "org-bob-down-agent-5",
            "BOB_DOWN_AGENT",
        )
        .status,
        403
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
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
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&bob_agent),
            None,
            "",
            None,
        )
        .status,
        200
    );

    // 8. Live member removal (Carol removed) -> immediate 401 byte-identical to
    //    absent across PAT, agent, and discovery; Alice twin still succeeds.
    admit_org(
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(4).unwrap()),
            action: OrganisationAction::RemoveMember { principal: CAROL },
        },
        "org-http-remove-carol",
    );
    let absent_issues_pat = http_raw(
        addr,
        "GET",
        &format!("{ABSENT_ROUTE}/api/v1/issues"),
        Some(&pat_carol),
        None,
        "",
        None,
    );
    let carol_removed_pat = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&pat_carol),
        None,
        "",
        None,
    );
    assert_eq!(carol_removed_pat.status, 401);
    assert_eq!(carol_removed_pat.raw, absent_issues_pat.raw);
    let carol_removed_agent = http_raw(
        addr,
        "GET",
        &format!("{PRIVATE_ROUTE}/api/v1/issues"),
        Some(&carol_agent),
        None,
        "",
        None,
    );
    assert_eq!(carol_removed_agent.status, 401);
    assert_eq!(carol_removed_agent.raw, absent_agent.raw);
    let disc_carol_after = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&pat_carol),
        None,
        "",
        None,
    );
    assert_eq!(disc_carol_after.status, 401);
    assert_no_private_canary(&disc_carol_after, "removed Carol org discovery");

    // 9. Non-owner caller AccountLifecycleState (`ReadOnly` then `Deleted`) while
    //    the owning organisation account stays `Active`:
    //    Promote Bob back to Maintainer first, verify PAT + file-token writes work.
    admit_org(
        ALICE,
        &OrganisationCommand {
            number: org_num,
            expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(5).unwrap()),
            action: OrganisationAction::SetRole {
                principal: BOB,
                role: OrganisationRole::Maintainer,
            },
        },
        "org-http-repromote-bob",
    );
    assert_eq!(
        open_issue_raw(PRIVATE_ROUTE, 6, &pat_bob, "org-bob-reprom-6", "BOB_REPROM").status,
        200
    );
    assert_eq!(
        open_issue_raw(
            ORG_FILE_ROUTE,
            1,
            &file_bob_token,
            "org-file-bob-1",
            "BOB_FILE_1",
        )
        .status,
        200
    );

    let bob_acct = AccountNumber::try_new(3).unwrap();
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &id_req,
            &op_session(ADMIN, "org-http-bob-readonly"),
            bob_acct,
            now,
            "caller read-only test".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);

    // ReadOnly Bob: writes refused (403) on PAT, agent, and file token; reads
    // still succeed (200); active owner twin Alice still writes (200).
    assert_eq!(
        open_issue_raw(PRIVATE_ROUTE, 7, &pat_bob, "org-bob-ro-pat-7", "BOB_RO_PAT").status,
        403
    );
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            7,
            &bob_agent,
            "org-bob-ro-agent-7",
            "BOB_RO_AGENT",
        )
        .status,
        403
    );
    assert_eq!(
        open_issue_raw(
            ORG_FILE_ROUTE,
            2,
            &file_bob_token,
            "org-bob-ro-file-2",
            "BOB_RO_FILE",
        )
        .status,
        403
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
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
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&bob_agent),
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
            &format!("{ORG_FILE_ROUTE}/api/v1/issues"),
            Some(&file_bob_token),
            None,
            "",
            None,
        )
        .status,
        200
    );
    assert_eq!(
        open_issue_raw(
            PRIVATE_ROUTE,
            7,
            &pat_alice,
            "org-alice-twin-7",
            "ALICE_TWIN_7",
        )
        .status,
        200
    );

    // Transition Bob to Deleted while ORG_ACME stays Active -> 401 across PAT,
    // sponsored agent, file token, AND hidden from file-token discovery!
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.restore_account_active_in(
            &id_req,
            &op_session(ADMIN, "org-http-bob-restore"),
            bob_acct,
            now + 1,
            "restore before close".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &op_session(BOB, "org-http-bob-close"),
            bob_acct,
            now + 2,
            now + 3_602,
            3_600,
            "caller close test".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &op_session(ADMIN, "org-http-bob-delete"),
            bob_acct,
            now + 3_602,
            sha256_digest(b"org-http-bob-delete-retention"),
            "caller delete test".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);

    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&pat_bob),
            None,
            "",
            None,
        )
        .status,
        401
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&bob_agent),
            None,
            "",
            None,
        )
        .status,
        401
    );
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{ORG_FILE_ROUTE}/api/v1/issues"),
            Some(&file_bob_token),
            None,
            "",
            None,
        )
        .status,
        401
    );
    let disc_bob_file = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&file_bob_token),
        None,
        "",
        None,
    );
    assert_eq!(disc_bob_file.status, 401);
    assert!(
        !disc_bob_file.body.contains(ORG_FILE_ROUTE),
        "deleted caller file token must not discover org repo: {}",
        disc_bob_file.body
    );
    let disc_alice_file = http_raw(
        addr,
        "GET",
        "/api/v1/repositories",
        Some(&file_alice_token),
        None,
        "",
        None,
    );
    assert_eq!(disc_alice_file.status, 200);
    assert!(
        disc_alice_file.body.contains(ORG_FILE_ROUTE),
        "active org owner file token must still discover org repo: {}",
        disc_alice_file.body
    );
    // Active owner twin Alice remains unaffected on both canonical PAT and file token.
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/issues"),
            Some(&pat_alice),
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
            &format!("{ORG_FILE_ROUTE}/api/v1/issues"),
            Some(&file_alice_token),
            None,
            "",
            None,
        )
        .status,
        200
    );

    // 8. Transition org Owner Alice to ReadOnly while ORG_ACME stays Active ->
    //    Alice retains GET /api/v1/collaborators (200), but POST /api/v1/visibility
    //    (HTTP) AND direct `set_repository_visibility_in` are refused (`403` / `AccountReadOnly`)!
    let alice_acct = AccountNumber::try_new(2).unwrap();
    let id_req = id_node.request_context();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &id_req,
            &op_session(ADMIN, "org-http-alice-ro"),
            alice_acct,
            now + 4_000,
            "org owner read-only check".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let direct_ro_err = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &id_req,
            &op_session(ALICE, "org-alice-ro-direct-vis"),
            PRIVATE_REPO,
            RepositoryVisibility::Public,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert!(
        matches!(
            direct_ro_err,
            RepositoryAccessRefusal::AccountReadOnly(num) if num == alice_acct
        ),
        "ReadOnly org owner direct mutation must refuse AccountReadOnly, got {direct_ro_err:?}"
    );
    // Also prove canonical admission itself refuses raw `admit_repository_access_durable_in`
    // for ReadOnly org Owner Alice AND for active non-Owner Member Carol!
    let cur_ver = id_node
        .runtime()
        .block_on(id_node.read_repository_access_in(&id_req, PRIVATE_REPO))
        .unwrap()
        .expect("access stream exists")
        .version;
    for (actor, key) in [
        (ALICE, "org-adm-ro-alice-vis"),
        (CAROL, "org-adm-member-carol-vis"),
    ] {
        let (_, adm_out) = id_node
            .runtime()
            .block_on(id_node.admit_repository_access_durable_in(
                &id_req,
                &op_session(actor, key),
                &RepositoryAccessCommand {
                    repository_id: PRIVATE_REPO,
                    expected_version: ExpectedVersion::Exactly(cur_ver),
                    action: RepositoryAccessAction::SetVisibility {
                        visibility: RepositoryVisibility::Public,
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(
            matches!(
                adm_out.outcome,
                DecisionOutcome::Refused {
                    code: fgit_types::RefusalCode::ProtectedRefTransitionDenied,
                    ..
                }
            ),
            "canonical admission must refuse {key} with ProtectedRefTransitionDenied, got {:?}",
            adm_out.outcome
        );
    }
    drop(id_req);
    assert_eq!(
        http_raw(
            addr,
            "GET",
            &format!("{PRIVATE_ROUTE}/api/v1/collaborators"),
            Some(&pat_alice),
            None,
            "",
            None,
        )
        .status,
        200,
        "ReadOnly org owner retains Admin GET /api/v1/collaborators"
    );
    assert_eq!(
        http_raw(
            addr,
            "POST",
            &format!("{PRIVATE_ROUTE}/api/v1/visibility"),
            Some(&pat_alice),
            Some("application/json"),
            "Idempotency-Key: org-alice-ro-http-vis\r\n",
            Some("{\"visibility\":\"public\"}"),
        )
        .status,
        403,
        "ReadOnly org owner must be refused POST /api/v1/visibility"
    );

    stop_flag.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = server_handle.join().unwrap();
    let _ = id_node.shutdown();
}
