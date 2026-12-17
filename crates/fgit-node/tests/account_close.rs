#![forbid(unsafe_code)]

//! Real-node integration tests for canonical account close, read-only mode,
//! canonical close notice, entitlement non-deletion invariance, authenticated
//! retention deletion, marker-free byte scans, >65,536-object paginated GC,
//! and crash-and-resume completion (`frankengit-epic-zy8q.40`).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{
    DsseEd25519SigningKey, GitObjectKind, VerifyingKey, git_object_id, sha256_digest,
};
use fgit_forge::aggregate::{
    AccountNumber, AttachmentNumber, DeployKeyNumber, DiscussionNumber, ExpectedVersion,
    IssueNumber, PullRequestNumber, ReleaseNumber,
};
use fgit_forge::event::account::{
    AccountAction, AccountCommand, AccountIdentityKey, AccountKind, AccountLifecycleState,
};
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::deploy_key::{
    DEPLOY_KEY_SCOPE_READ, DEPLOY_KEY_SCOPE_WRITE, DeployKeyAction, DeployKeyCommand,
};
use fgit_forge::event::discussion::{DiscussionAction, DiscussionCommand};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::release::ReleaseAssetMeta;
use fgit_forge::event::repository_access::RepositoryVisibility;
use fgit_identity::deploy_key::{DeployKeyBinding, DeployKeyRefusal, DeployKeyScope};
use fgit_node::account_close::{
    AccountDeletionCrashPoint, AccountDeletionOptions, AccountDeletionRefusal,
    HttpCredentialRegenTarget, REPOSITORY_DELETION_TOMBSTONE_FILE, SshKeyRegenTarget,
    execute_account_deletion_from_storage, scan_paths_for_markers,
};
use fgit_node::account_export::{
    AccountExportCredential, AccountExportOptions, export_account_from_storage,
    verify_manifest_files_offline,
};
use fgit_node::account_records::{
    AccountOperationRefusal, CreateAccountTokenRequest, IdentityAuthorityConfig,
    generate_account_session_token, write_private_derived_file_atomic,
};
use fgit_node::capacity_quota::{AccountCapacityCaps, CapacityQuotaConfig, CapacityQuotaStore};
use fgit_node::releases_attachments::{
    AttachReleaseAssetInput, CreateAttachmentInput, CreateReleaseInput,
};
use fgit_node::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use fgit_node::storage_maintenance::NodeGcOptions;
use fgit_node::{
    CanonicalDeployKeyAuthorizer, GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig,
    OneNode,
};
use fgit_ssh::command::SshGitService;
use fgit_ssh::{AuthRefusal, SshCommandAuthorizer, StaticDeployKeyAuthorizer};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};

const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const ID_REPO: RepositoryId = RepositoryId::from_bytes([0x60; 16]);
const REPO_A: RepositoryId = RepositoryId::from_bytes([0x6A; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0xA1; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0xB2; 16]);
const ROUTE_A: &str = "/acme/close-target.git";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut base = std::env::temp_dir();
        if base.ancestors().any(|a| a.join(".git").exists()) {
            base = PathBuf::from("/tmp");
        }
        let path = base.join(format!(
            "fgit-account-close-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
        }
        Self { path }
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn test_pubkey(seed: u8) -> [u8; 32] {
    *DsseEd25519SigningKey::from_seed([seed; 32])
        .verifying_key()
        .as_bytes()
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn write_loose_object(
    root: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut frame = vec![0x78, 0x01, 0x01];
    frame.extend(length.to_le_bytes());
    frame.extend((!length).to_le_bytes());
    frame.extend(&raw);
    let (a, b) = raw.iter().fold((1u32, 0u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    frame.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    let dir = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(&hex[2..]), frame).unwrap();
    id
}

fn push_commit_with_blob(
    node: &OneNode,
    principal: PrincipalId,
    key: &str,
    blob_bytes: &[u8],
    commit_msg: &str,
    ref_name: &str,
    tag_name: Option<&str>,
) -> GitOid {
    let loose_dir = TempDir::new("loose-push");
    fs::create_dir_all(loose_dir.path().join("refs/heads")).unwrap();
    fs::create_dir_all(loose_dir.path().join("refs/tags")).unwrap();
    fs::write(loose_dir.path().join("HEAD"), format!("ref: {ref_name}\n")).unwrap();
    fs::write(
        loose_dir.path().join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let blob_oid = write_loose_object(
        loose_dir.path(),
        GitHashAlgorithm::Sha1,
        GitObjectKind::Blob,
        "blob",
        blob_bytes,
    );
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 README.md\0");
    tree_body.extend_from_slice(blob_oid.as_bytes());
    let tree_oid = write_loose_object(
        loose_dir.path(),
        GitHashAlgorithm::Sha1,
        GitObjectKind::Tree,
        "tree",
        &tree_body,
    );
    let commit_body = format!(
        "tree {tree_oid}\nauthor Alice <alice@example.invalid> 1700000000 +0000\ncommitter Alice <alice@example.invalid> 1700000000 +0000\n\n{commit_msg}\n"
    )
    .into_bytes();
    let commit_oid = write_loose_object(
        loose_dir.path(),
        GitHashAlgorithm::Sha1,
        GitObjectKind::Commit,
        "commit",
        &commit_body,
    );
    let ref_path = loose_dir.path().join(ref_name);
    if let Some(parent) = ref_path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&ref_path, format!("{commit_oid}\n")).unwrap();
    if let Some(tag) = tag_name {
        let tag_path = loose_dir.path().join(tag);
        if let Some(parent) = tag_path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&tag_path, format!("{commit_oid}\n")).unwrap();
    }
    let req = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            loose_dir.path(),
            principal,
            key.as_bytes(),
        ))
        .expect("import loose commit must succeed");
    assert!(
        imported
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    commit_oid
}

struct HttpReply {
    status: u16,
    headers: String,
    body: String,
}

fn http_raw(
    addr: SocketAddr,
    method: &str,
    target: &str,
    bearer: Option<&str>,
    content_type: Option<&str>,
    extra_headers: &str,
    body: Option<&str>,
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).expect("connect loopback HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let payload = body.unwrap_or("");
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(tok) = bearer {
        let _ =
            std::fmt::Write::write_fmt(&mut raw, format_args!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(ct) = content_type {
        let _ = std::fmt::Write::write_fmt(&mut raw, format_args!("Content-Type: {ct}\r\n"));
    }
    raw.push_str(extra_headers);
    if !payload.is_empty() || matches!(method, "POST" | "PUT") {
        let _ = std::fmt::Write::write_fmt(
            &mut raw,
            format_args!("Content-Length: {}\r\n", payload.len()),
        );
    }
    raw.push_str("\r\n");
    raw.push_str(payload);
    stream.write_all(raw.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).unwrap();
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    HttpReply {
        status,
        headers: head.to_owned(),
        body: body_part.to_owned(),
    }
}

struct AccountFixture {
    id_storage: PathBuf,
    repo_storage: PathBuf,
    alice_session: String,
    alice_pat: String,
    alice_ssh_key: [u8; 32],
    bob_pat: String,
    bob_ssh_key: [u8; 32],
    commit_oid: GitOid,
    feature_oid: GitOid,
    repo_incarnation: fgit_types::RepositoryIncarnationId,
}

fn seed_account_fixture(
    work: &Path,
    blob_marker: &str,
    issue_marker: &str,
    pr_marker: &str,
    disc_marker: &str,
    rel_marker: &str,
    att_marker: &str,
    install_protection: bool,
) -> AccountFixture {
    let id_storage = work.join("id-store");
    let repo_storage = work.join("repo-store");
    fs::create_dir_all(&id_storage).unwrap();
    fs::create_dir_all(&repo_storage).unwrap();

    let (mut id_node, _) =
        OneNode::init(NodeConfig::new(id_storage.clone(), TENANT, ID_REPO)).unwrap();
    id_node.bring_into_service_at_current_head().unwrap();
    let (mut repo_node, _) =
        OneNode::init(NodeConfig::new(repo_storage.clone(), TENANT, REPO_A)).unwrap();
    repo_node.bring_into_service_at_current_head().unwrap();
    let repo_incarnation = repo_node.repository_incarnation_id();

    let id_req = id_node.request_context();
    if install_protection {
        let prot_cmd = ProtectionCommand {
            expected_version: ExpectedVersion::NewStream,
            expected_epoch: fgit_types::PolicyEpoch::FIRST,
            protection: ReviewProtection {
                administrators: vec![ADMIN],
                branches: Vec::new(),
                ref_policy: None,
            },
        };
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.admit_review_protection_durable_in(
                &id_req,
                &op_session(ADMIN, "prot-init"),
                &prot_cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Create Account #1 (Alice) and Account #2 (Bob).
    for (num, principal, handle, key) in [
        (1_u64, ALICE, "alice", "acct-create-1"),
        (2_u64, BOB, "bob", "acct-create-2"),
    ] {
        let cmd = AccountCommand {
            number: AccountNumber::try_new(num).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: AccountAction::Create {
                principal,
                kind: AccountKind::Human,
                identity: AccountIdentityKey::OperatorHandle {
                    handle: handle.to_owned(),
                },
            },
        };
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &op_session(ADMIN, key),
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Start live session + SSH key for Alice, and SSH key for Bob.
    let now = now_secs();
    let alice_session = generate_account_session_token();
    let alice_ssh_key = test_pubkey(0x51);
    let bob_ssh_key = test_pubkey(0x52);
    let acct1 = id_node
        .runtime()
        .block_on(id_node.read_account_in(&id_req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "alice-ses-1"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(acct1.version),
                action: AccountAction::StartSession {
                    session_id: 1,
                    token_sha256: sha256_digest(alice_session.as_bytes()),
                    strength_tag: 3,
                    issued_at: now.saturating_sub(60),
                    expires_at: now.saturating_add(86_400),
                    label: "owner-web".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let acct1 = id_node
        .runtime()
        .block_on(id_node.read_account_in(&id_req, AccountNumber::FIRST))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "alice-ssh-1"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::Exactly(acct1.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: alice_ssh_key,
                    label: "alice-laptop".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let acct2 = id_node
        .runtime()
        .block_on(id_node.read_account_in(&id_req, AccountNumber::try_new(2).unwrap()))
        .unwrap()
        .unwrap();
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "bob-ssh-1"),
            &AccountCommand {
                number: AccountNumber::try_new(2).unwrap(),
                expected_version: ExpectedVersion::Exactly(acct2.version),
                action: AccountAction::AddSshKey {
                    key_id: 1,
                    public_key: bob_ssh_key,
                    label: "bob-laptop".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Assign REPO_A to Account #1 (Alice) and mark private.
    let (_, out) = id_node
        .runtime()
        .block_on(id_node.assign_repository_owner_in(
            &id_req,
            &op_session(ADMIN, "assign-repo-a"),
            REPO_A,
            AccountNumber::FIRST,
            ROUTE_A.to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = id_node
        .runtime()
        .block_on(id_node.set_repository_visibility_in(
            &id_req,
            &op_session(ALICE, "vis-repo-a"),
            REPO_A,
            RepositoryVisibility::Private,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Issue full-scope PAT for Alice and read/write PAT for Bob.
    let alice_pat = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ADMIN, "pat-alice"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::FIRST,
                explicit_number: None,
                scopes: vec![
                    "read".into(),
                    "receive".into(),
                    "issues-read".into(),
                    "issues-write".into(),
                    "pulls-read".into(),
                    "pulls-write".into(),
                    "discussions-read".into(),
                    "discussions-write".into(),
                    "releases-read".into(),
                    "releases-write".into(),
                    "attachments-read".into(),
                    "attachments-write".into(),
                    "outcomes-read".into(),
                ],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "alice-full".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap()
        .raw_token;
    let bob_pat = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ADMIN, "pat-bob"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                explicit_number: None,
                scopes: vec!["read".into(), "receive".into()],
                ref_scope_spec: String::new(),
                expires_at: None,
                label: "bob-rw".into(),
            },
            AdmissionLimits::default(),
        ))
        .unwrap()
        .raw_token;

    // Seed Git objects (main + feature + tag v1.0.0), issue, PR, discussion, release + asset, attachment.
    let commit_oid = push_commit_with_blob(
        &repo_node,
        ALICE,
        "seed-git",
        format!("Seed blob payload {blob_marker}\n").as_bytes(),
        &format!("Seed commit {blob_marker}"),
        "refs/heads/main",
        Some("refs/tags/v1.0.0"),
    );
    let feature_oid = push_commit_with_blob(
        &repo_node,
        ALICE,
        "seed-git-feature",
        format!("Feature blob payload {blob_marker}\n").as_bytes(),
        &format!("Feature commit {blob_marker}"),
        "refs/heads/feature",
        None,
    );

    let repo_req = repo_node.request_context();
    let (_, out) = repo_node
        .runtime()
        .block_on(repo_node.admit_issue_durable_in(
            &repo_req,
            &op_session(ALICE, "seed-issue-1"),
            &IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: format!("Issue {issue_marker}"),
                    body: format!("Issue body containing {issue_marker}"),
                    labels: vec!["bug".into()],
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = repo_node
        .runtime()
        .block_on(repo_node.admit_pull_request_durable_in(
            &repo_req,
            &op_session(ALICE, "seed-pr-1"),
            &PullRequestCommand {
                number: PullRequestNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/feature").unwrap(),
                    target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                    source_tip: feature_oid,
                    target_tip: commit_oid,
                    title: format!("PR {pr_marker}"),
                    body: format!("PR body containing {pr_marker}"),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, out) = repo_node
        .runtime()
        .block_on(repo_node.admit_discussion_durable_in(
            &repo_req,
            &op_session(ALICE, "seed-disc-1"),
            &DiscussionCommand {
                number: DiscussionNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: DiscussionAction::Open {
                    title: format!("Discussion {disc_marker}"),
                    body: format!("Discussion body {disc_marker}"),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let (_, rel_snap) = repo_node
        .runtime()
        .block_on(repo_node.create_release_in(
            &repo_req,
            &op_session(ALICE, "seed-rel-1"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: format!("Release {rel_marker}"),
                body: format!("Release notes {rel_marker}"),
                draft: false,
                prerelease: false,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();

    let asset_bytes = format!("Release asset payload {rel_marker}\n").into_bytes();
    let _ = repo_node
        .runtime()
        .block_on(repo_node.attach_release_asset_bytes_in(
            &repo_req,
            &op_session(ALICE, "seed-rel-1-asset"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "release.bin".to_owned(),
                    media_type: "application/octet-stream".to_owned(),
                    byte_length: asset_bytes.len() as u64,
                    sha256: sha256_digest(&asset_bytes),
                },
            },
            &asset_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();

    let att_bytes = format!("Attachment payload {att_marker}\n").into_bytes();
    let _ = repo_node
        .runtime()
        .block_on(repo_node.create_attachment_bytes_in(
            &repo_req,
            &op_session(ALICE, "seed-att-1"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(IssueNumber::try_new(1).unwrap()),
                filename: "trace.log".to_owned(),
                media_type: "text/plain".to_owned(),
                byte_length: att_bytes.len() as u64,
                sha256: sha256_digest(&att_bytes),
            },
            &att_bytes,
            AdmissionLimits::default(),
        ))
        .unwrap();

    drop(id_req);
    drop(repo_req);
    let _ = id_node.shutdown();
    let _ = repo_node.shutdown();

    AccountFixture {
        id_storage,
        repo_storage,
        alice_session,
        alice_pat,
        alice_ssh_key,
        bob_pat,
        bob_ssh_key,
        commit_oid,
        feature_oid,
        repo_incarnation,
    }
}

#[test]
fn read_only_and_closing_refuse_every_write_surface_while_permitting_reads_clone_ui_and_export() {
    let work = TempDir::new("ro-closing");
    let fx = seed_account_fixture(
        work.path(),
        "RO-BLOB",
        "RO-ISS",
        "RO-PR",
        "RO-DISC",
        "RO-REL",
        "RO-ATT",
        true,
    );

    // Start live loopback HTTP server for REPO_A pointing at the shared identity authority.
    let (mut id_open, mut repo_open) = (
        OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO)).unwrap(),
        OneNode::open_existing(NodeConfig::new(fx.repo_storage.clone(), TENANT, REPO_A)).unwrap(),
    );
    id_open.bring_into_service_at_current_head().unwrap();
    repo_open.bring_into_service_at_current_head().unwrap();
    let id_cfg = IdentityAuthorityConfig::for_node(&id_open);

    // Register a write-scoped canonical deploy key on REPO_A and configure a
    // file/static fallback write-scoped deploy key wrapped in
    // CanonicalDeployKeyAuthorizer (matching production `fg serve-ssh`).
    let deploy_key_pub = test_pubkey(0x63);
    let static_deploy_key_pub = test_pubkey(0x64);
    let unknown_ssh_key = test_pubkey(0x65);
    {
        let repo_req = repo_open.request_context();
        let dk_cmd = DeployKeyCommand {
            number: DeployKeyNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: DeployKeyAction::Create {
                principal: ALICE,
                public_key: deploy_key_pub,
                scope_bits: DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE,
                ref_scope_spec: String::new(),
                label: "ci-write-deploy-key".to_owned(),
            },
        };
        let (_, dk_out) = repo_open
            .runtime()
            .block_on(repo_open.admit_deploy_key_durable_in(
                &repo_req,
                &op_session(ADMIN, "repo-a-deploy-key-1"),
                &dk_cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(dk_out.outcome, DecisionOutcome::Committed { .. }));
    }
    let mut repo_ssh_open = OneNode::open_existing(
        NodeConfig::new(fx.repo_storage.clone(), TENANT, REPO_A)
            .with_identity_authority(id_cfg.clone()),
    )
    .unwrap();
    repo_ssh_open.bring_into_service_at_current_head().unwrap();
    let static_fallback: Arc<dyn SshCommandAuthorizer> =
        Arc::new(StaticDeployKeyAuthorizer::new(vec![
            DeployKeyBinding::register(
                REPO_A,
                ALICE,
                VerifyingKey::from_bytes(static_deploy_key_pub),
                &[DeployKeyScope::Read, DeployKeyScope::Write],
            )
            .unwrap(),
        ]));
    let ssh_authorizer =
        CanonicalDeployKeyAuthorizer::for_node(&repo_ssh_open, Some(static_fallback));

    let route = HttpRepositoryRoute::try_new_canonical(
        ROUTE_A.into(),
        &repo_open,
        HttpRepositoryServices::ALL,
    )
    .unwrap()
    .with_identity_authority(id_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv_handle = std::thread::spawn(move || {
        let _ = repo_open.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_srv.load(Ordering::Acquire))
        });
        let _ = repo_open.shutdown();
    });
    std::thread::sleep(Duration::from_millis(40));

    // Baseline Active: writes succeed across HTTP + SSH.
    let active_iss = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/api/v1/issues/2/open"),
        Some(&fx.alice_pat),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: active-open-2\r\n",
        Some("expected_version=0&title=Active+Issue&body=Allowed+while+active"),
    );
    assert_eq!(
        active_iss.status, 200,
        "active issue write: {}",
        active_iss.body
    );
    let id_req = id_open.request_context();
    let repo_ssh_req = repo_ssh_open.request_context();
    assert!(
        id_open
            .runtime()
            .block_on(id_open.authorize_account_ssh_key_in(
                &id_req,
                &fx.alice_ssh_key,
                REPO_A,
                REPO_A,
                SshGitService::ReceivePack,
            ))
            .is_ok(),
        "SSH receive must succeed while Active"
    );
    assert!(
        repo_ssh_open
            .runtime()
            .block_on(repo_ssh_open.authorize_canonical_deploy_key_in(
                &repo_ssh_req,
                &deploy_key_pub,
                REPO_A,
                REPO_A,
                SshGitService::ReceivePack,
            ))
            .is_ok(),
        "direct canonical deploy-key receive-pack must succeed while Active"
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&deploy_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok(),
        "CanonicalDeployKeyAuthorizer deploy-key receive-pack must succeed while Active"
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&static_deploy_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok(),
        "fallback file/static deploy-key receive-pack must succeed while Active"
    );

    // Move Account #1 -> ReadOnly.
    let now = now_secs();
    let (_, out) = id_open
        .runtime()
        .block_on(id_open.set_account_read_only_in(
            &id_req,
            &op_session(ADMIN, "set-ro-1"),
            AccountNumber::FIRST,
            now,
            "operator read-only".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // Helper verifying EVERY write surface refuses with expected_cause and EVERY read surface passes!
    let assert_read_only_or_closing_matrix =
        |expected_cause: &str, expected_state: &str, tag: &str| {
            // 1. HTTP Git push discovery -> 403 typed refusal.
            let r_push_disc = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/info/refs?service=git-receive-pack"),
                Some(&fx.alice_pat),
                None,
                "",
                None,
            );
            assert_eq!(
                r_push_disc.status, 403,
                "{tag} push discovery: {}",
                r_push_disc.body
            );
            assert!(
                r_push_disc.body.contains(expected_cause),
                "{tag}: {}",
                r_push_disc.body
            );

            // 2. HTTP Git receive-pack -> 403 typed refusal.
            let r_push = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/git-receive-pack"),
                Some(&fx.alice_pat),
                Some("application/x-git-receive-pack-request"),
                "",
                Some("0000"),
            );
            assert_eq!(
                r_push.status, 403,
                "{tag} git-receive-pack: {}",
                r_push.body
            );
            assert!(
                r_push.body.contains(expected_cause),
                "{tag}: {}",
                r_push.body
            );

            // 3. HTTP issue mutation -> 403 typed refusal.
            let r_iss = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/issues/3/open"),
                Some(&fx.alice_pat),
                Some("application/x-www-form-urlencoded"),
                &format!("Idempotency-Key: {tag}-iss-3\r\n"),
                Some("expected_version=0&title=Blocked&body=Blocked"),
            );
            assert_eq!(r_iss.status, 403, "{tag} issue write: {}", r_iss.body);
            assert!(r_iss.body.contains(expected_cause));

            // 4. HTTP PR mutation -> 403 typed refusal.
            let r_pr = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/pulls/2/open"),
                Some(&fx.alice_pat),
                Some("application/x-www-form-urlencoded"),
                &format!("Idempotency-Key: {tag}-pr-2\r\n"),
                Some(&format!(
                    "expected_version=0&object_format=sha1&source_ref=refs/heads/feature&target_ref=refs/heads/main&source_tip={}&target_tip={}&title=Blocked&body=Blocked",
                    fx.feature_oid, fx.commit_oid
                )),
            );
            assert_eq!(r_pr.status, 403, "{tag} pr write: {}", r_pr.body);
            assert!(r_pr.body.contains(expected_cause));

            // 5. HTTP visibility mutation -> 403 typed refusal.
            let r_vis = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/visibility"),
                Some(&fx.alice_pat),
                Some("application/x-www-form-urlencoded"),
                &format!("Idempotency-Key: {tag}-vis\r\n"),
                Some("visibility=public"),
            );
            assert_eq!(r_vis.status, 403, "{tag} visibility write: {}", r_vis.body);
            assert!(r_vis.body.contains(expected_cause));

            // 6. HTTP collaborator grant -> 403 typed refusal.
            let r_col = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/collaborators"),
                Some(&fx.alice_pat),
                Some("application/x-www-form-urlencoded"),
                &format!("Idempotency-Key: {tag}-col\r\n"),
                Some("account=2&permission=read"),
            );
            assert_eq!(
                r_col.status, 403,
                "{tag} collaborator write: {}",
                r_col.body
            );
            assert!(r_col.body.contains(expected_cause));

            // 7. HTTP account PAT creation & SSH key add -> 403 typed refusal.
            let r_tok = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/account/tokens"),
                Some(&fx.alice_session),
                Some("application/json"),
                "",
                Some("{\"scopes\":[\"read\"],\"label\":\"blocked\"}"),
            );
            assert_eq!(r_tok.status, 403, "{tag} token create: {}", r_tok.body);
            assert!(r_tok.body.contains(expected_cause));

            let extra_key = hex_bytes(&test_pubkey(0x77));
            let r_ssh = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/account/ssh-keys"),
                Some(&fx.alice_session),
                Some("application/json"),
                "",
                Some(&format!(
                    "{{\"public_key\":\"{extra_key}\",\"label\":\"blocked\"}}"
                )),
            );
            assert_eq!(r_ssh.status, 403, "{tag} ssh-key add: {}", r_ssh.body);
            assert!(r_ssh.body.contains(expected_cause));

            // 8. SSH git-receive-pack -> refused; SSH git-upload-pack -> PERMITTED!
            let ssh_recv = id_open
                .runtime()
                .block_on(id_open.authorize_account_ssh_key_in(
                    &id_req,
                    &fx.alice_ssh_key,
                    REPO_A,
                    REPO_A,
                    SshGitService::ReceivePack,
                ));
            assert!(matches!(
                ssh_recv,
                Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                    requested: DeployKeyScope::Write
                }))
            ));
            assert!(
                id_open
                    .runtime()
                    .block_on(id_open.authorize_account_ssh_key_in(
                        &id_req,
                        &fx.alice_ssh_key,
                        REPO_A,
                        REPO_A,
                        SshGitService::UploadPack,
                    ))
                    .is_ok(),
                "{tag} SSH upload-pack (clone/fetch) must still succeed"
            );

            // 8b. SSH canonical deploy key (direct AND via CanonicalDeployKeyAuthorizer)
            //     plus fallback file/static deploy key: ReceivePack refused, UploadPack permitted!
            let direct_dk_recv =
                repo_ssh_open
                    .runtime()
                    .block_on(repo_ssh_open.authorize_canonical_deploy_key_in(
                        &repo_ssh_req,
                        &deploy_key_pub,
                        REPO_A,
                        REPO_A,
                        SshGitService::ReceivePack,
                    ));
            assert!(
                matches!(
                    direct_dk_recv,
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                        requested: DeployKeyScope::Write
                    }))
                ),
                "{tag} direct canonical deploy-key receive-pack must be refused: {direct_dk_recv:?}"
            );
            assert!(
                repo_ssh_open
                    .runtime()
                    .block_on(repo_ssh_open.authorize_canonical_deploy_key_in(
                        &repo_ssh_req,
                        &deploy_key_pub,
                        REPO_A,
                        REPO_A,
                        SshGitService::UploadPack,
                    ))
                    .is_ok(),
                "{tag} direct canonical deploy-key upload-pack must remain permitted"
            );

            let auth_dk_recv = ssh_authorizer.authorize_command_grant(
                &deploy_key_pub,
                REPO_A,
                SshGitService::ReceivePack,
            );
            assert!(
                matches!(
                    auth_dk_recv,
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                        requested: DeployKeyScope::Write
                    }))
                ),
                "{tag} CanonicalDeployKeyAuthorizer deploy-key receive-pack must be refused: {auth_dk_recv:?}"
            );
            assert!(
                ssh_authorizer
                    .authorize_command_grant(&deploy_key_pub, REPO_A, SshGitService::UploadPack)
                    .is_ok(),
                "{tag} CanonicalDeployKeyAuthorizer deploy-key upload-pack must remain permitted"
            );

            let fallback_dk_recv = ssh_authorizer.authorize_command_grant(
                &static_deploy_key_pub,
                REPO_A,
                SshGitService::ReceivePack,
            );
            assert!(
                matches!(
                    fallback_dk_recv,
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
                        requested: DeployKeyScope::Write
                    }))
                ),
                "{tag} fallback file/static deploy-key receive-pack must be refused: {fallback_dk_recv:?}"
            );
            assert!(
                ssh_authorizer
                    .authorize_command_grant(
                        &static_deploy_key_pub,
                        REPO_A,
                        SshGitService::UploadPack,
                    )
                    .is_ok(),
                "{tag} fallback file/static deploy-key upload-pack must remain permitted"
            );

            // Unknown key still receives NoBindingForKey (zero private-repo existence oracle).
            let unknown_res = ssh_authorizer.authorize_command_grant(
                &unknown_ssh_key,
                REPO_A,
                SshGitService::ReceivePack,
            );
            assert!(
                matches!(
                    unknown_res,
                    Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey))
                ),
                "{tag} unknown SSH key must receive NoBindingForKey: {unknown_res:?}"
            );

            // 9. Direct node writes refused with typed AccountReadOnly / AccountClosing.
            let direct_vis = id_open
                .runtime()
                .block_on(id_open.set_repository_visibility_in(
                    &id_req,
                    &op_session(ALICE, &format!("{tag}-direct-vis")),
                    REPO_A,
                    RepositoryVisibility::Public,
                    None,
                    AdmissionLimits::default(),
                ));
            assert_eq!(direct_vis.unwrap_err().refusal_cause(), expected_cause);

            // 10. PERMITTED READ SURFACES: clone/fetch discovery, UI reads, API reads, visibility, account UI, AND full account export!
            let ok_clone = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/info/refs?service=git-upload-pack"),
                Some(&fx.alice_pat),
                None,
                "",
                None,
            );
            assert_eq!(
                ok_clone.status, 200,
                "{tag} upload-pack discovery must pass"
            );
            assert!(ok_clone.body.contains("refs/heads/main"));

            let ok_iss = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/api/v1/issues"),
                Some(&fx.alice_pat),
                None,
                "",
                None,
            );
            assert_eq!(ok_iss.status, 200, "{tag} issues read must pass");

            let ok_ui_iss = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/ui/issues/"),
                Some(&fx.alice_pat),
                None,
                "",
                None,
            );
            assert_eq!(ok_ui_iss.status, 200, "{tag} UI issues read must pass");

            let ok_vis = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/api/v1/visibility"),
                Some(&fx.alice_pat),
                None,
                "",
                None,
            );
            assert_eq!(ok_vis.status, 200, "{tag} visibility read must pass");
            assert!(
                ok_vis
                    .body
                    .contains(&format!("\"account_state\":\"{expected_state}\"")),
                "{tag} visibility must expose account_state={expected_state}: {}",
                ok_vis.body
            );

            let ok_acct = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/api/v1/account"),
                Some(&fx.alice_session),
                None,
                "",
                None,
            );
            assert_eq!(ok_acct.status, 200, "{tag} account API read must pass");
            assert!(
                ok_acct
                    .body
                    .contains(&format!("\"state\":\"{expected_state}\"")),
                "{tag} account API state: {}",
                ok_acct.body
            );

            let ok_ui_acct = http_raw(
                addr,
                "GET",
                &format!("{ROUTE_A}/ui/account"),
                Some(&fx.alice_session),
                None,
                "",
                None,
            );
            assert_eq!(ok_ui_acct.status, 200, "{tag} UI account read must pass");
            assert!(
                ok_ui_acct
                    .headers
                    .contains("Content-Security-Policy: default-src 'none'")
            );
            assert!(ok_ui_acct.body.contains(expected_state));

            let export_dir = work.path().join(format!("export-{tag}"));
            let exp = export_account_from_storage(
                &fx.id_storage,
                TENANT,
                ID_REPO,
                &fx.repo_storage,
                &BTreeMap::new(),
                AccountNumber::FIRST,
                &AccountExportCredential::PersonalAccessToken(fx.alice_pat.clone()),
                &export_dir,
                &AccountExportOptions::new(now_secs()),
            )
            .expect("account export must succeed in read_only/closing state");
            assert!(verify_manifest_files_offline(&export_dir, Some(exp.manifest_sha256)).is_ok());

            // Privacy guarantee: unauthorized Bob still receives 401 Unauthorized (never 403 lifecycle leak!).
            let unauth = http_raw(
                addr,
                "POST",
                &format!("{ROUTE_A}/api/v1/issues/4/open"),
                Some(&fx.bob_pat),
                Some("application/x-www-form-urlencoded"),
                &format!("Idempotency-Key: {tag}-bob\r\n"),
                Some("expected_version=0&title=Leak&body=Probe"),
            );
            assert_eq!(
                unauth.status, 401,
                "private repo unauthorized caller must still get 401"
            );
        };

    assert_read_only_or_closing_matrix("account_read_only", "read_only", "ro");

    // Owner requests close over HTTP API (`POST /api/v1/account/close`) with owner session!
    // Notice: fg opens zero outbound connections; notice lives canonically in account state.
    let del_date = now_secs() + 3_660;
    let close_resp = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/api/v1/account/close"),
        Some(&fx.alice_session),
        Some("application/json"),
        "",
        Some(&format!(
            "{{\"deletion_date\":{del_date},\"notice_period_secs\":3600,\"reason\":\"owner closing\"}}"
        )),
    );
    assert_eq!(
        close_resp.status, 200,
        "owner close request: {}",
        close_resp.body
    );
    assert!(close_resp.body.contains("\"state\":\"closing\""));
    assert!(
        close_resp
            .body
            .contains(&format!("\"deletion_date\":{del_date}"))
    );
    assert!(close_resp.body.contains(&ALICE.to_string()));

    // Verify canonical close notice is shown to owner in BOTH `/api/v1/account` AND `/ui/account`!
    let acct_closing = http_raw(
        addr,
        "GET",
        &format!("{ROUTE_A}/api/v1/account"),
        Some(&fx.alice_session),
        None,
        "",
        None,
    );
    assert_eq!(acct_closing.status, 200);
    assert!(acct_closing.body.contains("\"close_notice\":{"));
    assert!(
        acct_closing
            .body
            .contains(&format!("\"requested_by\":\"{ALICE}\""))
    );
    assert!(
        acct_closing
            .body
            .contains(&format!("\"deletion_date\":{del_date}"))
    );

    let ui_closing = http_raw(
        addr,
        "GET",
        &format!("{ROUTE_A}/ui/account"),
        Some(&fx.alice_session),
        None,
        "",
        None,
    );
    assert_eq!(ui_closing.status, 200);
    assert!(ui_closing.body.contains("Account Close Notice"));
    assert!(ui_closing.body.contains(&ALICE.to_string()));
    assert!(ui_closing.body.contains(&del_date.to_string()));

    assert_read_only_or_closing_matrix("account_closing", "closing", "closing");

    // Owner cancels close BEFORE deletion_date -> restores `read_only` (cannot launder admin read-only into active!).
    let cancel_resp = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/api/v1/account/close/cancel"),
        Some(&fx.alice_session),
        Some("application/json"),
        "",
        Some("{\"reason\":\"staying\"}"),
    );
    assert_eq!(
        cancel_resp.status, 200,
        "cancel close: {}",
        cancel_resp.body
    );
    assert!(cancel_resp.body.contains("\"state\":\"read_only\""));

    // Admin restores Active -> writes work again!
    let (_, out) = id_open
        .runtime()
        .block_on(id_open.restore_account_active_in(
            &id_req,
            &op_session(ADMIN, "restore-active-1"),
            AccountNumber::FIRST,
            now_secs(),
            "restored".to_owned(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let restored_iss = http_raw(
        addr,
        "POST",
        &format!("{ROUTE_A}/api/v1/issues/3/open"),
        Some(&fx.alice_pat),
        Some("application/x-www-form-urlencoded"),
        "Idempotency-Key: restored-iss-3\r\n",
        Some("expected_version=0&title=Restored&body=Writable+again"),
    );
    assert_eq!(
        restored_iss.status, 200,
        "restored issue write: {}",
        restored_iss.body
    );
    assert!(
        repo_ssh_open
            .runtime()
            .block_on(repo_ssh_open.authorize_canonical_deploy_key_in(
                &repo_ssh_req,
                &deploy_key_pub,
                REPO_A,
                REPO_A,
                SshGitService::ReceivePack,
            ))
            .is_ok(),
        "direct canonical deploy-key receive-pack must succeed again after Active restore"
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&deploy_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok(),
        "CanonicalDeployKeyAuthorizer deploy-key receive-pack must succeed again after Active restore"
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&static_deploy_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok(),
        "fallback deploy-key receive-pack must succeed again after Active restore"
    );

    stop.store(true, Ordering::Release);
    let _ = TcpStream::connect(addr);
    let _ = srv_handle.join();
    drop(ssh_authorizer);
    drop(repo_ssh_req);
    let _ = repo_ssh_open.shutdown();
    drop(id_req);
    let _ = id_open.shutdown();
}

#[test]
fn entitlement_changes_expiry_tampering_or_missed_pushes_never_delete_or_hide_data() {
    let work = TempDir::new("entitlement-invariance");
    let fx = seed_account_fixture(
        work.path(),
        "ENT-BLOB",
        "ENT-ISS",
        "ENT-PR",
        "ENT-DISC",
        "ENT-REL",
        "ENT-ATT",
        true,
    );

    // 1. Export baseline snapshot BEFORE any entitlement changes.
    let exp_before = work.path().join("export-before");
    let r_before = export_account_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        &BTreeMap::new(),
        AccountNumber::FIRST,
        &AccountExportCredential::PersonalAccessToken(fx.alice_pat.clone()),
        &exp_before,
        &AccountExportOptions::new(now_secs()),
    )
    .unwrap();

    // 2. Configure BOTH a display-only support entitlement file AND tight capacity quota caps
    //    (simulating lower entitlement caps, expired entitlement file, tampered file, missing file).
    let ent_file = work.path().join("entitlement.json");
    let quota_dir = work.path().join("quota-state");
    let quota_store = CapacityQuotaStore::open(quota_dir.clone()).unwrap();
    quota_store
        .set_account_caps(
            ALICE,
            AccountCapacityCaps {
                account_stored_bytes_cap: Some(1), // Lower than stored bytes!
                repo_stored_bytes_cap: Some(1),
                writes_per_window_cap: Some(0),
                write_window_secs: 60,
                active_agent_credentials_cap: Some(0),
            },
        )
        .unwrap();

    // Cycle support entitlement file through expired -> tampered -> absent (missed push).
    for (label, content) in [
        (
            "expired",
            Some("{\"format\":\"frankengit-entitlement-v1\",\"expired\":true}\n"),
        ),
        ("tampered", Some("NOT-VALID-SIGNED-ENTITLEMENT\n")),
        ("missing", None),
    ] {
        match content {
            Some(bytes) => write_private_derived_file_atomic(&ent_file, bytes.as_bytes()).unwrap(),
            None => {
                let _ = fs::remove_file(&ent_file);
            }
        }
        let mut repo_node = OneNode::open_existing(
            NodeConfig::new(fx.repo_storage.clone(), TENANT, REPO_A)
                .with_support_entitlement_file(ent_file.clone())
                .with_capacity_quota(CapacityQuotaConfig::new(quota_dir.clone())),
        )
        .unwrap();
        repo_node.bring_into_service_at_current_head().unwrap();

        let mut id_node =
            OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO))
                .unwrap();
        id_node.bring_into_service_at_current_head().unwrap();
        let id_req = id_node.request_context();
        let acct = id_node
            .runtime()
            .block_on(id_node.read_account_in(&id_req, AccountNumber::FIRST))
            .unwrap()
            .unwrap();
        assert_eq!(
            acct.lifecycle,
            AccountLifecycleState::Active,
            "entitlement state {label} must NEVER mutate AccountLifecycleState"
        );
        drop(id_req);
        let _ = id_node.shutdown();
        let _ = repo_node.shutdown();

        // Full export MUST still succeed and produce bit-identical repository part hashes!
        let exp_after = work.path().join(format!("export-{label}"));
        let r_after = export_account_from_storage(
            &fx.id_storage,
            TENANT,
            ID_REPO,
            &fx.repo_storage,
            &BTreeMap::new(),
            AccountNumber::FIRST,
            &AccountExportCredential::PersonalAccessToken(fx.alice_pat.clone()),
            &exp_after,
            &AccountExportOptions::new(now_secs()),
        )
        .expect("entitlement lapse/tamper/cap lowering must never hide or delete data");
        assert_eq!(r_before.manifest_sha256, r_after.manifest_sha256);
    }
}

#[test]
fn deletion_requires_authenticated_decision_and_enforces_deletion_date_with_permitted_twin() {
    let work = TempDir::new("auth-gates");
    let fx = seed_account_fixture(
        work.path(),
        "GATE-BLOB",
        "GATE-ISS",
        "GATE-PR",
        "GATE-DISC",
        "GATE-REL",
        "GATE-ATT",
        true,
    );
    let t0 = now_secs();

    // 1. Unauthenticated session -> REFUSED (`unauthorized_deletion_decision`).
    let unauth_sess = LoopbackReceiveSession::anonymous();
    let err = execute_account_deletion_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        AccountNumber::FIRST,
        &unauth_sess,
        &AccountDeletionOptions::new(t0 + 100_000),
    )
    .unwrap_err();
    assert_eq!(err.refusal_cause(), "unauthorized_deletion_decision");

    // 2. Non-admin (owner ALICE) -> REFUSED (`unauthorized_deletion_decision`).
    let err = execute_account_deletion_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        AccountNumber::FIRST,
        &op_session(ALICE, "del-by-nonadmin"),
        &AccountDeletionOptions::new(t0 + 100_000),
    )
    .unwrap_err();
    assert_eq!(err.refusal_cause(), "unauthorized_deletion_decision");

    // 3. Admin while Active -> REFUSED (`account_not_closing`).
    let err = execute_account_deletion_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        AccountNumber::FIRST,
        &op_session(ADMIN, "del-while-active"),
        &AccountDeletionOptions::new(t0 + 100_000),
    )
    .unwrap_err();
    assert_eq!(err.refusal_cause(), "account_not_closing");

    // 4. Move to Closing with deletion_date = t0 + 86_400.
    let del_date = t0 + 86_400;
    {
        let mut id_node =
            OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO))
                .unwrap();
        id_node.bring_into_service_at_current_head().unwrap();
        let req = id_node.request_context();
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.request_account_close_in(
                &req,
                &op_session(ALICE, "req-close-gates"),
                AccountNumber::FIRST,
                t0,
                del_date,
                86_400,
                "closing for gate test".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
        drop(req);
        let _ = id_node.shutdown();
    }

    // 5. Authenticated admin decision 1 second BEFORE deletion_date -> REFUSED (`deletion_date_not_reached`), data untouched!
    let err = execute_account_deletion_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        AccountNumber::FIRST,
        &op_session(ADMIN, "del-too-early"),
        &AccountDeletionOptions::new(del_date - 1),
    )
    .unwrap_err();
    assert_eq!(err.refusal_cause(), "deletion_date_not_reached");
    let pre_scan = scan_paths_for_markers(&[fx.repo_storage.as_path()], &[b"GATE-ISS"]).unwrap();
    assert!(
        pre_scan.marker_hits > 0,
        "early refusal must leave data intact"
    );

    // 6. Paired permitted twin: authenticated admin decision AT deletion_date -> ACCEPTED!
    let mut opts = AccountDeletionOptions::new(del_date);
    opts.edge_log_reference = Some("edge-kv-log-2026-12-13".to_owned());
    let receipt = execute_account_deletion_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        AccountNumber::FIRST,
        &op_session(ADMIN, "del-at-date"),
        &opts,
    )
    .expect("authenticated admin deletion at deletion_date must succeed");
    assert_eq!(receipt.state_before, "closing");
    assert_eq!(receipt.state_after, "deleted");
    assert_eq!(receipt.deletion_date, del_date);
    assert_eq!(receipt.decided_by, ADMIN);
    assert!(receipt.edge_generated_pages_note.contains("Workers KV"));
    assert!(
        receipt
            .edge_generated_pages_note
            .contains("edge-kv-log-2026-12-13")
    );
    assert!(receipt.backup_retention_statement.contains("retention"));
    assert!(
        fx.repo_storage
            .join(REPOSITORY_DELETION_TOMBSTONE_FILE)
            .is_file()
    );
}

#[test]
fn deletion_and_paginated_gc_purge_every_planted_marker_across_all_surfaces() {
    let work = TempDir::new("marker-purge");
    let m_git = "FGIT-ZY8Q40-MARKER-GIT-BLOB-9911";
    let m_iss = "FGIT-ZY8Q40-MARKER-ISSUE-9922";
    let m_pr = "FGIT-ZY8Q40-MARKER-PR-9933";
    let m_disc = "FGIT-ZY8Q40-MARKER-DISC-9944";
    let m_rel = "FGIT-ZY8Q40-MARKER-REL-9955";
    let m_att = "FGIT-ZY8Q40-MARKER-ATT-9966";
    let m_idx = "FGIT-ZY8Q40-MARKER-IDX-9977";
    let m_cache = "FGIT-ZY8Q40-MARKER-CACHE-9988";

    let fx = seed_account_fixture(work.path(), m_git, m_iss, m_pr, m_disc, m_rel, m_att, true);

    // Plant index + cache markers inside repo_storage AND in external index/cache dirs.
    let internal_idx = fx.repo_storage.join("derived-index-store").join("bodies");
    let internal_cache = fx.repo_storage.join("upload-visibility");
    let ext_idx = work.path().join("ext-search-index");
    let ext_cache = work.path().join("ext-cache");
    for d in [&internal_idx, &internal_cache, &ext_idx, &ext_cache] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(internal_idx.join("idx-01.bin"), format!("index {m_idx}\n")).unwrap();
    fs::write(ext_idx.join("ext-01.bin"), format!("ext index {m_idx}\n")).unwrap();
    fs::write(
        internal_cache.join("vis.cache"),
        format!("cache {m_cache}\n"),
    )
    .unwrap();
    fs::write(
        ext_cache.join("cache-01.bin"),
        format!("ext cache {m_cache}\n"),
    )
    .unwrap();

    // Render derived HTTP credentials & SSH deploy-keys files BEFORE deletion (containing Alice + Bob).
    let http_creds_file = work.path().join("derived-http.creds");
    let ssh_keys_file = work.path().join("derived-ssh.keys");
    let bob_repo_id = RepositoryId::from_bytes([0x6B; 16]);
    {
        let mut id_node =
            OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO))
                .unwrap();
        id_node.bring_into_service_at_current_head().unwrap();
        let req = id_node.request_context();
        // Assign bob_repo_id to Bob so Bob survives in a separate credential file test too.
        let _ = id_node
            .runtime()
            .block_on(id_node.assign_repository_owner_in(
                &req,
                &op_session(ADMIN, "assign-bob-repo"),
                bob_repo_id,
                AccountNumber::try_new(2).unwrap(),
                "/acme/bob.git".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        let http_before = id_node
            .runtime()
            .block_on(id_node.render_http_credentials_v4_in(
                &req,
                TENANT,
                REPO_A,
                fx.repo_incarnation,
                now_secs(),
            ))
            .unwrap();
        let ssh_before = id_node
            .runtime()
            .block_on(id_node.render_ssh_deploy_keys_v2_in(&req, REPO_A))
            .unwrap();
        write_private_derived_file_atomic(&http_creds_file, http_before.as_bytes()).unwrap();
        write_private_derived_file_atomic(&ssh_keys_file, ssh_before.as_bytes()).unwrap();
        assert!(http_before.contains(&ALICE.to_string()));
        assert!(ssh_before.contains(&hex_bytes(&fx.alice_ssh_key)));
        drop(req);
        let _ = id_node.shutdown();
    }

    let alice_principal_str = ALICE.to_string();
    let alice_ssh_hex = hex_bytes(&fx.alice_ssh_key);
    let alice_pat_sha_hex = hex_bytes(&sha256_digest(fx.alice_pat.as_bytes()));
    let all_markers: Vec<&[u8]> = vec![
        m_git.as_bytes(),
        m_iss.as_bytes(),
        m_pr.as_bytes(),
        m_disc.as_bytes(),
        m_rel.as_bytes(),
        m_att.as_bytes(),
        m_idx.as_bytes(),
        m_cache.as_bytes(),
        alice_principal_str.as_bytes(),
        alice_ssh_hex.as_bytes(),
        alice_pat_sha_hex.as_bytes(),
    ];
    // Pre-deletion scan MUST find our planted markers (proving the scanner works!).
    let before_scan = scan_paths_for_markers(
        &[
            fx.repo_storage.as_path(),
            ext_idx.as_path(),
            ext_cache.as_path(),
            http_creds_file.as_path(),
            ssh_keys_file.as_path(),
        ],
        &all_markers,
    )
    .unwrap();
    assert!(
        before_scan.marker_hits >= 11,
        "expected >= 11 pre-deletion marker hits, got {}",
        before_scan.marker_hits
    );

    // Run `run_gc_in(apply: true)` at the repository's final head BEFORE deletion
    // (real-world scenario: a closing read-only repo already published a GC retention
    // root at its final authority head and must still delete cleanly without collision).
    {
        let mut repo_node =
            OneNode::open_existing(NodeConfig::new(fx.repo_storage.clone(), TENANT, REPO_A))
                .unwrap();
        repo_node.bring_into_service_at_current_head().unwrap();
        let gc_rep = repo_node
            .runtime()
            .block_on(repo_node.run_gc_in(
                &repo_node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("pre-deletion fg gc --apply must succeed");
        assert!(gc_rep.retention_root_published);
        let _ = repo_node.shutdown();
    }

    // Close and delete Alice's account after deletion_date.
    let t0 = now_secs();
    let del_date = t0 + 3_600;
    {
        let mut id_node =
            OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO))
                .unwrap();
        id_node.bring_into_service_at_current_head().unwrap();
        let req = id_node.request_context();
        id_node
            .runtime()
            .block_on(id_node.request_account_close_in(
                &req,
                &op_session(ALICE, "close-marker-test"),
                AccountNumber::FIRST,
                t0,
                del_date,
                3_600,
                "full purge test".to_owned(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        drop(req);
        let _ = id_node.shutdown();
    }

    let receipt_path = work.path().join("deletion-receipt.json");
    let mut opts = AccountDeletionOptions::new(del_date);
    opts.external_index_dirs.push(ext_idx);
    opts.external_cache_dirs.push(ext_cache);
    opts.http_credential_targets
        .push(HttpCredentialRegenTarget {
            path: http_creds_file,
            target_tenant: TENANT,
            target_repository: REPO_A,
            target_incarnation: fx.repo_incarnation,
        });
    opts.ssh_deploy_key_targets.push(SshKeyRegenTarget {
        path: ssh_keys_file,
        target_repository: REPO_A,
    });
    opts.receipt_out = Some(receipt_path.clone());

    let receipt = execute_account_deletion_from_storage(
        &fx.id_storage,
        TENANT,
        ID_REPO,
        &fx.repo_storage,
        AccountNumber::FIRST,
        &op_session(ADMIN, "delete-marker-test"),
        &opts,
    )
    .expect("authenticated account deletion must succeed");
    assert!(receipt.total_bytes_reclaimed > 0);
    assert!(receipt.tokens_revoked >= 1);
    assert!(receipt_path.is_file());

    // Post-deletion raw byte scan across EVERY surface MUST find ZERO planted markers!
    let post_scan_roots: Vec<&Path> = vec![
        fx.repo_storage.as_path(),
        opts.external_index_dirs[0].as_path(),
        opts.external_cache_dirs[0].as_path(),
        opts.http_credential_targets[0].path.as_path(),
        opts.ssh_deploy_key_targets[0].path.as_path(),
    ];
    let after_scan = scan_paths_for_markers(&post_scan_roots, &all_markers).unwrap();
    assert_eq!(
        after_scan.marker_hits, 0,
        "zero planted markers may survive deletion; matched files: {:?}",
        after_scan.matched_files
    );

    // Confirm Bob's surviving account credentials remain intact on the identity node!
    let mut id_node =
        OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO)).unwrap();
    id_node.bring_into_service_at_current_head().unwrap();
    let req = id_node.request_context();
    let bob_ssh = id_node
        .runtime()
        .block_on(id_node.render_ssh_deploy_keys_v2_in(&req, bob_repo_id))
        .unwrap();
    assert!(bob_ssh.contains(&hex_bytes(&fx.bob_ssh_key)));
    // Alice's session, PAT, and SSH key are all permanently rejected.
    assert!(matches!(
        id_node
            .runtime()
            .block_on(id_node.authenticate_account_session_in(
                &req,
                fx.alice_session.as_bytes(),
                del_date,
                None,
            )),
        Err(AccountOperationRefusal::AccountDeleted(_))
    ));
    drop(req);
    let _ = id_node.shutdown();
}

#[test]
fn paginated_gc_and_deletion_exceed_former_65536_object_physical_scan_cap() {
    let work = TempDir::new("over-65536");
    let repo_dir = work.path().join("huge-repo");
    fs::create_dir_all(&repo_dir).unwrap();

    let (mut node, _) = OneNode::init(NodeConfig::new(repo_dir.clone(), TENANT, REPO_A)).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    // Seed 1 live commit so the namespace object directory exists and live objects stay retained.
    let live_commit = push_commit_with_blob(
        &node,
        ALICE,
        "huge-live-1",
        b"live-object-must-survive\n",
        "Live commit",
        "refs/heads/main",
        None,
    );

    // Locate the real loose object directory (`objects/<ns_hex>/<alg_hex>/`).
    let objects_root = repo_dir.join("objects");
    let ns_dir = fs::read_dir(&objects_root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .expect("namespace directory under objects/");
    let alg_dir = fs::read_dir(&ns_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_dir())
        .expect("algorithm directory under objects/<ns>/");

    // Plant 66,000 unreferenced physical loose objects (> former 65,536 hard cap!),
    // with a unique marker inside object #65,999.
    const ORPHAN_COUNT: usize = 66_000;
    let marker = b"FGIT-OVER-65536-MARKER-TAIL";
    for idx in 0..ORPHAN_COUNT {
        let mut oid_bytes = [0_u8; 20];
        oid_bytes[0] = 0xfe;
        oid_bytes[1] = 0xed;
        oid_bytes[12..20].copy_from_slice(&(idx as u64).to_be_bytes());
        let oid = GitOid::from_hex(GitHashAlgorithm::Sha1, &hex_bytes(&oid_bytes)).unwrap();
        let file_path = alg_dir.join(oid.to_string());
        if idx + 1 == ORPHAN_COUNT {
            fs::write(&file_path, marker).unwrap();
        } else {
            fs::write(&file_path, b"orphan").unwrap();
        }
    }

    // Use a command-sized 120 s deadline rather than the 15 s Database default
    // (`request_context()`) so 66,000-object paginated GC sweeps never flake
    // `Cancelled` on loaded hosts (matching `fg gc` via `command_request_context`).
    let gc_timeout = GitDaemonSessionTimeout::try_new(Duration::from_secs(120)).unwrap();

    // 1. Dry-run paginated GC across all 66,000+ objects MUST succeed with >= 17 pages (no PhysicalInventoryLimitExceeded!).
    let dry = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.command_request_context(Some(gc_timeout)),
            NodeGcOptions {
                apply: false,
                grace_generations: 0,
                max_candidates: 4096,
                physical_scan_page_size: 4096,
                ..NodeGcOptions::default()
            },
        ))
        .expect("dry-run paginated GC over 66,000 objects must not hit 65,536 cliff");
    assert!(
        dry.physical_scan_pages >= 17,
        "expected >= 17 scan pages for 66k+ objects, got {}",
        dry.physical_scan_pages
    );
    assert!(dry.total_candidates >= ORPHAN_COUNT);
    assert_eq!(dry.physically_deleted_objects, 0);
    assert!(dry.reclaimable_object_bytes > 0);

    // 2. Apply paginated GC across all 66,000+ objects MUST reclaim every single orphan while preserving live commit!
    let applied = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.command_request_context(Some(gc_timeout)),
            NodeGcOptions {
                apply: true,
                grace_generations: 0,
                max_candidates: 4096,
                physical_scan_page_size: 4096,
                ..NodeGcOptions::default()
            },
        ))
        .expect("apply paginated GC over 66,000 objects must succeed");
    assert!(applied.physical_scan_pages >= 17);
    assert_eq!(applied.physically_deleted_objects, ORPHAN_COUNT);
    assert!(applied.freed_object_bytes > 0);
    // Live commit and its tree/blob remain retained!
    assert!(applied.retained_objects >= 3);

    // Planted marker inside object #65,999 is completely gone!
    let scan = scan_paths_for_markers(&[repo_dir.as_path()], &[marker.as_slice()]).unwrap();
    assert_eq!(scan.marker_hits, 0);

    // Verify live commit is still readable after 66,000-object sweep.
    let refs = node
        .runtime()
        .block_on(node.list_refs_in(&node.request_context(), &Default::default(), None, 10, None))
        .unwrap();
    assert_eq!(refs.1.len(), 1);
    assert_eq!(refs.1[0].1, live_commit);

    // 3. Small-page pagination (page_size = 16) with grace_generations = 1 across 40 orphans
    //    verifies grace survives across pages and reclaims once matured!
    for idx in 0..40_u64 {
        let mut oid_bytes = [0_u8; 20];
        oid_bytes[0] = 0xab;
        oid_bytes[12..20].copy_from_slice(&idx.to_be_bytes());
        let oid = GitOid::from_hex(GitHashAlgorithm::Sha1, &hex_bytes(&oid_bytes)).unwrap();
        fs::write(alg_dir.join(oid.to_string()), b"grace-orphan").unwrap();
    }
    let g1 = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.command_request_context(Some(gc_timeout)),
            NodeGcOptions {
                apply: true,
                grace_generations: 1,
                max_candidates: 16,
                physical_scan_page_size: 16,
                ..NodeGcOptions::default()
            },
        ))
        .unwrap();
    assert!(g1.physical_scan_pages >= 3);
    assert_eq!(g1.tombstoned_in_grace, 40);
    assert_eq!(g1.physically_deleted_objects, 0);

    // Advance authority head by 1 generation so grace matures across all 40 orphans.
    let _ = push_commit_with_blob(
        &node,
        ALICE,
        "advance-gen",
        b"advance-gen\n",
        "Advance generation",
        "refs/heads/advance",
        None,
    );
    let g2 = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.command_request_context(Some(gc_timeout)),
            NodeGcOptions {
                apply: true,
                grace_generations: 1,
                max_candidates: 16,
                physical_scan_page_size: 16,
                ..NodeGcOptions::default()
            },
        ))
        .unwrap();
    assert_eq!(g2.physically_deleted_objects, 40);

    let _ = node.shutdown();
}

#[test]
fn crash_during_deletion_resumes_and_completes_with_zero_markers_remaining() {
    let crash_points = [
        AccountDeletionCrashPoint::AfterDecisionCommit,
        AccountDeletionCrashPoint::BeforeRepoGc,
        AccountDeletionCrashPoint::AfterRepoObjectPurgeBeforeAuthorityPurge,
        AccountDeletionCrashPoint::BeforeCredentialRegen,
    ];

    for point in crash_points {
        let work = TempDir::new(point.as_str());
        let marker = format!("FGIT-CRASH-MARKER-{}", point.as_str());
        let fx = seed_account_fixture(
            work.path(),
            &marker,
            &marker,
            &marker,
            &marker,
            &marker,
            &marker,
            true,
        );
        let http_creds_file = work.path().join("http.creds");
        let ext_cache = work.path().join("ext-cache");
        fs::create_dir_all(&ext_cache).unwrap();
        fs::write(ext_cache.join("c.bin"), format!("cache {marker}\n")).unwrap();

        let t0 = now_secs();
        let del_date = t0 + 3_600;
        {
            let mut id_node =
                OneNode::open_existing(NodeConfig::new(fx.id_storage.clone(), TENANT, ID_REPO))
                    .unwrap();
            id_node.bring_into_service_at_current_head().unwrap();
            let req = id_node.request_context();
            let rendered = id_node
                .runtime()
                .block_on(id_node.render_http_credentials_v4_in(
                    &req,
                    TENANT,
                    REPO_A,
                    fx.repo_incarnation,
                    t0,
                ))
                .unwrap();
            write_private_derived_file_atomic(&http_creds_file, rendered.as_bytes()).unwrap();
            id_node
                .runtime()
                .block_on(id_node.request_account_close_in(
                    &req,
                    &op_session(ALICE, "crash-req-close"),
                    AccountNumber::FIRST,
                    t0,
                    del_date,
                    3_600,
                    "crash test".to_owned(),
                    AdmissionLimits::default(),
                ))
                .unwrap();
            drop(req);
            let _ = id_node.shutdown();
        }

        // First attempt: injected crash at `point`!
        let mut crash_opts = AccountDeletionOptions::new(del_date);
        crash_opts.external_cache_dirs.push(ext_cache.clone());
        crash_opts
            .http_credential_targets
            .push(HttpCredentialRegenTarget {
                path: http_creds_file.clone(),
                target_tenant: TENANT,
                target_repository: REPO_A,
                target_incarnation: fx.repo_incarnation,
            });
        crash_opts.crash_point = Some(point);
        let crashed = execute_account_deletion_from_storage(
            &fx.id_storage,
            TENANT,
            ID_REPO,
            &fx.repo_storage,
            AccountNumber::FIRST,
            &op_session(ADMIN, "crash-del-1"),
            &crash_opts,
        );
        assert!(
            matches!(crashed, Err(AccountDeletionRefusal::InjectedCrash(p)) if p == point),
            "expected injected crash at {}, got {crashed:?}",
            point.as_str()
        );

        // Resume attempt with fresh nodes and zero in-memory state: MUST complete cleanly!
        let mut resume_opts = AccountDeletionOptions::new(del_date + 5);
        resume_opts.resume = true;
        resume_opts.external_cache_dirs.push(ext_cache.clone());
        resume_opts
            .http_credential_targets
            .push(HttpCredentialRegenTarget {
                path: http_creds_file.clone(),
                target_tenant: TENANT,
                target_repository: REPO_A,
                target_incarnation: fx.repo_incarnation,
            });
        let receipt = execute_account_deletion_from_storage(
            &fx.id_storage,
            TENANT,
            ID_REPO,
            &fx.repo_storage,
            AccountNumber::FIRST,
            &op_session(ADMIN, "crash-del-resume"),
            &resume_opts,
        )
        .unwrap_or_else(|e| panic!("resume after {} must succeed: {e}", point.as_str()));
        assert!(receipt.resumed);
        assert_eq!(receipt.state_after, "deleted");
        assert!(
            fx.repo_storage
                .join(REPOSITORY_DELETION_TOMBSTONE_FILE)
                .is_file()
        );

        let alice_principal = ALICE.to_string();
        let after = scan_paths_for_markers(
            &[
                fx.repo_storage.as_path(),
                ext_cache.as_path(),
                http_creds_file.as_path(),
            ],
            &[marker.as_bytes(), alice_principal.as_bytes()],
        )
        .unwrap();
        assert_eq!(
            after.marker_hits,
            0,
            "zero markers may remain after crash-resume at {}; matched: {:?}",
            point.as_str(),
            after.matched_files
        );
    }
}

#[test]
fn single_node_local_ownership_deploy_keys_honor_owner_lifecycle() {
    // Covers the single-node layout (account, repository ownership, canonical
    // deploy key, and fallback static deploy key all stored on REPO_A's own
    // node without external `IdentityAuthorityConfig`), closing Z2 coverage.
    let dir = TempDir::new("single-node-deploy-key-lifecycle");
    let (mut node, _) =
        OneNode::init(NodeConfig::new(dir.path().to_path_buf(), TENANT, REPO_A)).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    let req = node.request_context();

    // 1. Create owner Account #1 (Alice) and assign local ownership of REPO_A.
    let (_, out) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "local-create-alice"),
            &AccountCommand {
                number: AccountNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "alice-single-node".into(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    let (_, out) = node
        .runtime()
        .block_on(node.assign_repository_owner_in(
            &req,
            &op_session(ADMIN, "local-assign-owner"),
            REPO_A,
            AccountNumber::FIRST,
            ROUTE_A.into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    // 2. Register one write-scoped canonical deploy key AND one static fallback deploy key.
    let canonical_key_pub = test_pubkey(0x5a);
    let fallback_key_pub = test_pubkey(0x5b);
    let unknown_key_pub = test_pubkey(0x5c);
    let (_, out) = node
        .runtime()
        .block_on(node.admit_deploy_key_durable_in(
            &req,
            &op_session(ADMIN, "local-create-dk"),
            &DeployKeyCommand {
                number: DeployKeyNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: DeployKeyAction::Create {
                    principal: ALICE,
                    public_key: canonical_key_pub,
                    scope_bits: DEPLOY_KEY_SCOPE_READ | DEPLOY_KEY_SCOPE_WRITE,
                    ref_scope_spec: String::new(),
                    label: "single-node-canonical-dk".into(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    let static_fallback: Arc<dyn SshCommandAuthorizer> =
        Arc::new(StaticDeployKeyAuthorizer::new(vec![
            DeployKeyBinding::register(
                REPO_A,
                ALICE,
                VerifyingKey::from_bytes(fallback_key_pub),
                &[DeployKeyScope::Read, DeployKeyScope::Write],
            )
            .unwrap(),
        ]));
    let ssh_authorizer = CanonicalDeployKeyAuthorizer::for_node(&node, Some(static_fallback));

    // Active owner: BOTH canonical and fallback deploy keys allow ReceivePack & UploadPack.
    assert!(
        node.runtime()
            .block_on(node.authorize_canonical_deploy_key_in(
                &req,
                &canonical_key_pub,
                REPO_A,
                REPO_A,
                SshGitService::ReceivePack,
            ))
            .is_ok()
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&canonical_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok()
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&fallback_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok()
    );

    // Move local owner -> ReadOnly: ReceivePack MUST refuse while UploadPack stays permitted!
    let now = now_secs();
    let (_, out) = node
        .runtime()
        .block_on(node.set_account_read_only_in(
            &req,
            &op_session(ADMIN, "local-set-ro"),
            AccountNumber::FIRST,
            now,
            "single-node read-only".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));

    assert_eq!(
        node.runtime()
            .block_on(node.authorize_canonical_deploy_key_in(
                &req,
                &canonical_key_pub,
                REPO_A,
                REPO_A,
                SshGitService::ReceivePack,
            )),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );
    assert_eq!(
        ssh_authorizer.authorize_command_grant(
            &canonical_key_pub,
            REPO_A,
            SshGitService::ReceivePack
        ),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );
    assert_eq!(
        ssh_authorizer.authorize_command_grant(
            &fallback_key_pub,
            REPO_A,
            SshGitService::ReceivePack
        ),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&canonical_key_pub, REPO_A, SshGitService::UploadPack)
            .is_ok(),
        "single-node canonical deploy-key read must remain permitted while ReadOnly"
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&fallback_key_pub, REPO_A, SshGitService::UploadPack)
            .is_ok(),
        "single-node fallback deploy-key read must remain permitted while ReadOnly"
    );
    assert_eq!(
        ssh_authorizer.authorize_command_grant(
            &unknown_key_pub,
            REPO_A,
            SshGitService::ReceivePack
        ),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::NoBindingForKey)),
        "unknown key must not receive a ScopeNotGranted existence oracle"
    );

    // Restore Active: ReceivePack succeeds again on BOTH canonical & fallback deploy keys!
    let (_, out) = node
        .runtime()
        .block_on(node.restore_account_active_in(
            &req,
            &op_session(ADMIN, "local-restore-active"),
            AccountNumber::FIRST,
            now + 1,
            "single-node restore".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    assert!(
        ssh_authorizer
            .authorize_command_grant(&canonical_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok()
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&fallback_key_pub, REPO_A, SshGitService::ReceivePack)
            .is_ok()
    );

    // Move local owner -> Closing: ReceivePack MUST refuse again while UploadPack stays permitted.
    let (_, out) = node
        .runtime()
        .block_on(node.request_account_close_in(
            &req,
            &op_session(ADMIN, "local-request-close"),
            AccountNumber::FIRST,
            now + 2,
            now + 2 + 86_400,
            86_400,
            "single-node closing".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    assert_eq!(
        ssh_authorizer.authorize_command_grant(
            &canonical_key_pub,
            REPO_A,
            SshGitService::ReceivePack
        ),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );
    assert_eq!(
        ssh_authorizer.authorize_command_grant(
            &fallback_key_pub,
            REPO_A,
            SshGitService::ReceivePack
        ),
        Err(AuthRefusal::DeployKey(DeployKeyRefusal::ScopeNotGranted {
            requested: DeployKeyScope::Write,
        }))
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&canonical_key_pub, REPO_A, SshGitService::UploadPack)
            .is_ok(),
        "single-node canonical deploy-key read must remain permitted while Closing"
    );
    assert!(
        ssh_authorizer
            .authorize_command_grant(&fallback_key_pub, REPO_A, SshGitService::UploadPack)
            .is_ok(),
        "single-node fallback deploy-key read must remain permitted while Closing"
    );

    drop(ssh_authorizer);
    drop(req);
    node.shutdown().unwrap();
}
