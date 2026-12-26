#![forbid(unsafe_code)]
//! Integration tests for account export, manifest integrity, read-only serving,
//! credential read-access authorization, named resource bounds, documentation
//! coverage, fresh-node re-import verification, and Node archive/migrate oracle
//! parity (`frankengit-epic-zy8q.41`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::discussion::{DiscussionAction, DiscussionCommand, DiscussionEdit};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::milestone::{MilestoneAction, MilestoneCommand, MilestoneEdit};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::pull_request_comment::PullRequestCommentCommand;
use fgit_forge::event::pull_request_labels::PullRequestLabelsCommand;
use fgit_forge::event::release::ReleaseAssetMeta;
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, ReviewCommand, ReviewDecision, ReviewSubject,
};
use fgit_forge::preparation::{MergeMetadata, MergePreparation, PreparationLimits};
use fgit_forge::{
    AccountNumber, AggregateVersion, AttachmentNumber, DiscussionNumber, ExpectedVersion,
    IssueNumber, MilestoneNumber, PrincipalTokenNumber, PullRequestNumber, ReleaseNumber,
};
use fgit_identity::session::AuthenticationStrength;
use fgit_node::account_export::format::hex_32;
use fgit_node::smart_http::server::{HttpRepositoryRoute, HttpRepositoryServices};
use fgit_node::{
    AccountExportBounds, AccountExportCredential, AccountExportOptions, AccountExportRefusal,
    AttachReleaseAssetInput, CreateAccountTokenRequest, CreateAttachmentInput, CreateReleaseInput,
    ExportBoundKind, ExportPartKind, GitDaemonSessionTimeout, LoopbackReceiveSession, NodeConfig,
    OneNode, export_account_from_storage, export_account_with_nodes_in,
    generate_account_session_token, verify_account_export_by_reimport,
    verify_manifest_files_offline,
};
use fgit_types::cell::CellState;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

const TENANT: TenantId = TenantId::from_bytes([0x41; 16]);
const IDENTITY_REPO: RepositoryId = RepositoryId::from_bytes([0x40; 16]);
const REPO_A: RepositoryId = RepositoryId::from_bytes([0x4A; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x10; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0xA1; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0xB2; 16]);
const ROUTE_A: &str = "/acme/alpha";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut base = std::env::temp_dir();
        // `scripts/migrate_native_pulls.mjs` refuses workdirs placed inside a
        // Git worktree (`pull_worktree_path`); if a remote runner rewrites
        // TMPDIR inside the checkout, use `/tmp` directly.
        if base.join(".git").exists() || base.ancestors().any(|anc| anc.join(".git").exists()) {
            base = PathBuf::from("/tmp");
        }
        let path = base.join(format!(
            "fgit-account-export-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create private temp dir");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir_all(&path).expect("create temp dir");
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

fn commit_body(tree: GitOid, parents: &[GitOid], msg: &str) -> Vec<u8> {
    let mut out = format!("tree {tree}\n");
    for p in parents {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("parent {p}\n"));
    }
    out.push_str("author Alice <alice@example.invalid> 1700000000 +0000\n");
    out.push_str("committer Alice <alice@example.invalid> 1700000000 +0000\n\n");
    out.push_str(msg);
    out.push('\n');
    out.into_bytes()
}

fn require_committed(outcome: &DecisionOutcome, label: &str) {
    assert!(
        matches!(outcome, DecisionOutcome::Committed { .. }),
        "{label} expected Committed, got {outcome:?}"
    );
}

struct PopulatedFixture {
    _temp: TempDir,
    identity_storage: PathBuf,
    repo_storage: PathBuf,
    alice_read_pat: String,
    alice_no_read_pat: String,
    alice_revoked_pat: String,
    alice_session_token: String,
    bob_read_pat: String,
    repo_incarnation_hex: String,
}

fn build_populated_fixture(tag: &str, format: GitHashAlgorithm) -> PopulatedFixture {
    let temp = TempDir::new(tag);
    let identity_storage = temp.path().join("identity-store");
    let repo_storage = temp.path().join("repo-store");
    fs::create_dir_all(&identity_storage).unwrap();
    fs::create_dir_all(&repo_storage).unwrap();
    let now = now_secs();

    // 1. Initialize identity node, create Account #1 (Alice) & Account #2 (Bob),
    //    assign REPO_A to Alice, issue PATs & session.
    let (mut id_node, _) = OneNode::init(
        NodeConfig::new(identity_storage.clone(), TENANT, IDENTITY_REPO).with_object_format(format),
    )
    .expect("init identity node");
    id_node.bring_into_service_at_current_head().unwrap();
    let id_req = id_node.request_context();
    let limits = AdmissionLimits::default();

    for (num, principal, handle) in [(1, ALICE, "alice"), (2, BOB, "bob")] {
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &op_session(ADMIN, &format!("create-acct-{num}")),
                &AccountCommand {
                    number: AccountNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::ExternalNumericId {
                            provider: "github".to_owned(),
                            external_id: 1000 + num,
                            login: handle.to_owned(),
                        },
                    },
                },
                limits,
            ))
            .unwrap();
        require_committed(&term.outcome, "create account");
    }

    let (_, term) = id_node
        .runtime()
        .block_on(id_node.assign_repository_owner_in(
            &id_req,
            &op_session(ADMIN, "assign-repo-a"),
            REPO_A,
            AccountNumber::try_new(1).unwrap(),
            ROUTE_A.to_owned(),
            limits,
        ))
        .unwrap();
    require_committed(&term.outcome, "assign repo owner");

    let alice_read = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ADMIN, "pat-alice-read"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(1).unwrap()),
                scopes: vec!["read".to_owned()],
                ref_scope_spec: String::new(),
                expires_at: Some(now + 86_400),
                label: "alice-read".to_owned(),
            },
            limits,
        ))
        .unwrap();

    let alice_no_read = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ADMIN, "pat-alice-noread"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(2).unwrap()),
                scopes: vec!["outcomes-read".to_owned()],
                ref_scope_spec: String::new(),
                expires_at: Some(now + 86_400),
                label: "alice-outcomes-only".to_owned(),
            },
            limits,
        ))
        .unwrap();

    let alice_revoked = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ADMIN, "pat-alice-revoked"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(1).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(3).unwrap()),
                scopes: vec!["read".to_owned()],
                ref_scope_spec: String::new(),
                expires_at: Some(now + 86_400),
                label: "alice-to-revoke".to_owned(),
            },
            limits,
        ))
        .unwrap();
    let (_, rev_term) = id_node
        .runtime()
        .block_on(id_node.revoke_account_token_in(
            &id_req,
            &op_session(ADMIN, "revoke-pat-3"),
            AccountNumber::try_new(1).unwrap(),
            PrincipalTokenNumber::try_new(3).unwrap(),
            None,
            "test-revoked".to_owned(),
            limits,
        ))
        .unwrap();
    require_committed(&rev_term.outcome, "revoke pat");

    let bob_read = id_node
        .runtime()
        .block_on(id_node.create_account_token_in(
            &id_req,
            &op_session(ADMIN, "pat-bob-read"),
            CreateAccountTokenRequest {
                account_number: AccountNumber::try_new(2).unwrap(),
                explicit_number: Some(PrincipalTokenNumber::try_new(4).unwrap()),
                scopes: vec!["read".to_owned()],
                ref_scope_spec: String::new(),
                expires_at: Some(now + 86_400),
                label: "bob-read".to_owned(),
            },
            limits,
        ))
        .unwrap();

    let alice_session_token = generate_account_session_token();
    let (_, sess_term) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &op_session(ADMIN, "sess-alice-1"),
            &AccountCommand {
                number: AccountNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: AccountAction::StartSession {
                    session_id: 1,
                    token_sha256: sha256_digest(alice_session_token.as_bytes()),
                    strength_tag: AuthenticationStrength::MultiFactor.tag(),
                    issued_at: now,
                    expires_at: now + 3600,
                    label: "alice-session".to_owned(),
                },
            },
            limits,
        ))
        .unwrap();
    require_committed(&sess_term.outcome, "start alice session");
    id_node.shutdown().unwrap();

    // 2. Initialize REPO_A and populate EVERY record type.
    let (mut repo_node, _) = OneNode::init(
        NodeConfig::new(repo_storage.clone(), TENANT, REPO_A).with_object_format(format),
    )
    .expect("init repo node");
    repo_node.bring_into_service_at_current_head().unwrap();
    let repo_incarnation_hex = repo_node.repository_incarnation_id().to_string();
    let req = repo_node.request_context();

    // 2a. Git commits, branches (`refs/heads/main`, `refs/heads/feature`), and tag (`refs/tags/v1.0.0`).
    let loose_dir = temp.path().join("loose-seed");
    fs::create_dir_all(loose_dir.join("refs/heads")).unwrap();
    fs::create_dir_all(loose_dir.join("refs/tags")).unwrap();
    fs::write(loose_dir.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        loose_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .unwrap();
    let blob_base = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"hello frankengit\n",
    );
    let blob_main = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"main branch file\n",
    );
    let blob_feat = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Blob,
        "blob",
        b"feature branch addition\n",
    );
    let tree_base = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Tree,
        "tree",
        &[b"100644 README.md\0".as_slice(), blob_base.as_bytes()].concat(),
    );
    let tree_main = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Tree,
        "tree",
        &[
            b"100644 README.md\0".as_slice(),
            blob_base.as_bytes(),
            b"100644 main.txt\0".as_slice(),
            blob_main.as_bytes(),
        ]
        .concat(),
    );
    let tree_feat = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Tree,
        "tree",
        &[
            b"100644 README.md\0".as_slice(),
            blob_base.as_bytes(),
            b"100644 feature.txt\0".as_slice(),
            blob_feat.as_bytes(),
        ]
        .concat(),
    );
    let base_commit = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit_body(tree_base, &[], "Initial commit"),
    );
    let main_commit = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit_body(tree_main, &[base_commit], "Main branch update"),
    );
    let feat_commit = write_loose_object(
        &loose_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        &commit_body(tree_feat, &[base_commit], "Feature branch commit"),
    );
    fs::write(
        loose_dir.join("refs/heads/main"),
        format!("{main_commit}\n"),
    )
    .unwrap();
    fs::write(
        loose_dir.join("refs/heads/feature"),
        format!("{feat_commit}\n"),
    )
    .unwrap();
    fs::write(
        loose_dir.join("refs/tags/v1.0.0"),
        format!("{base_commit}\n"),
    )
    .unwrap();
    let imported = repo_node
        .runtime()
        .block_on(repo_node.import_loose_git_directory_durable_in(
            &req,
            &loose_dir,
            ALICE,
            b"seed-git",
        ))
        .unwrap();
    for cmd in &imported.commands {
        require_committed(&cmd.terminal.outcome, "import loose ref");
    }

    // 2b. Milestones (#1 open with edit + due_at, #2 closed after issue membership).
    let ms1 = MilestoneNumber::try_new(1).unwrap();
    let ms2 = MilestoneNumber::try_new(2).unwrap();
    for (key, cmd) in [
        (
            "ms-1-open",
            MilestoneCommand {
                number: ms1,
                expected_version: ExpectedVersion::NewStream,
                action: MilestoneAction::Open {
                    title: "v1.0".to_owned(),
                    body: "Initial milestone\nwith newline".to_owned(),
                    due_at: Some(1_900_000_000),
                },
            },
        ),
        (
            "ms-1-edit",
            MilestoneCommand {
                number: ms1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: MilestoneAction::Edit(MilestoneEdit {
                    title: Some("v1.0 GA".to_owned()),
                    body: None,
                    due_at: None,
                }),
            },
        ),
        (
            "ms-2-open",
            MilestoneCommand {
                number: ms2,
                expected_version: ExpectedVersion::NewStream,
                action: MilestoneAction::Open {
                    title: "Archive Milestone".to_owned(),
                    body: "Closed later".to_owned(),
                    due_at: None,
                },
            },
        ),
    ] {
        let (_, term) = repo_node
            .runtime()
            .block_on(repo_node.admit_milestone_durable_in(
                &req,
                &op_session(ALICE, key),
                &cmd,
                limits,
            ))
            .unwrap();
        require_committed(&term.outcome, key);
    }

    // 2c. Issues (#1 closed & locked with multiline/emoji, labels, assignee, milestone #1, 2 comments;
    //     #2 open with milestone #2, 1 comment).
    let iss1 = IssueNumber::try_new(1).unwrap();
    let iss2 = IssueNumber::try_new(2).unwrap();
    let issue_steps: Vec<(&str, IssueCommand)> = vec![
        (
            "iss-1-open",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Export parity check".to_owned(),
                    body: "Line 1\nLine 2\r\nTab\t\"quoted\" 🦀".to_owned(),
                    labels: vec!["bug".to_owned(), "p1".to_owned()],
                },
            },
        ),
        (
            "iss-1-assign",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
                action: IssueAction::Assign {
                    assignees: vec![ALICE],
                },
            },
        ),
        (
            "iss-1-ms",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: IssueAction::SetMilestone {
                    milestone: ms1,
                    expected_milestone_version: AggregateVersion::try_new(2).unwrap(),
                },
            },
        ),
        (
            "iss-1-c1",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
                action: IssueAction::Comment {
                    body: "First comment\nwith details".to_owned(),
                },
            },
        ),
        (
            "iss-1-c2",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(4).unwrap()),
                action: IssueAction::Comment {
                    body: "Second comment 🦀".to_owned(),
                },
            },
        ),
        (
            "iss-1-lock",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(5).unwrap()),
                action: IssueAction::Lock,
            },
        ),
        (
            "iss-1-close",
            IssueCommand {
                number: iss1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(6).unwrap()),
                action: IssueAction::Close,
            },
        ),
        (
            "iss-2-open",
            IssueCommand {
                number: iss2,
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Second open issue".to_owned(),
                    body: "Tracks milestone 2".to_owned(),
                    labels: vec!["enhancement".to_owned()],
                },
            },
        ),
        (
            "iss-2-ms",
            IssueCommand {
                number: iss2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
                action: IssueAction::SetMilestone {
                    milestone: ms2,
                    expected_milestone_version: AggregateVersion::try_new(1).unwrap(),
                },
            },
        ),
        (
            "iss-2-c1",
            IssueCommand {
                number: iss2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: IssueAction::Comment {
                    body: "Open issue note".to_owned(),
                },
            },
        ),
    ];
    for (key, cmd) in issue_steps {
        let (_, term) = repo_node
            .runtime()
            .block_on(repo_node.admit_issue_durable_in(&req, &op_session(ALICE, key), &cmd, limits))
            .unwrap();
        require_committed(&term.outcome, key);
    }

    // Close milestone #2 after assigning issue #2.
    let (_, term) = repo_node
        .runtime()
        .block_on(repo_node.admit_milestone_durable_in(
            &req,
            &op_session(ALICE, "ms-2-close"),
            &MilestoneCommand {
                number: ms2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: MilestoneAction::Close,
            },
            limits,
        ))
        .unwrap();
    require_committed(&term.outcome, "ms-2-close");

    // 2d. Pull request #1 with labels, 2 comments, and 1 real candidate approval review by BOB.
    let pr1 = PullRequestNumber::FIRST;
    let source_ref = RefName::try_new(b"refs/heads/feature").unwrap();
    let target_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let pr_data = PullRequestData {
        source_ref: source_ref.clone(),
        target_ref: target_ref.clone(),
        source_tip: feat_commit,
        target_tip: main_commit,
        title: "Add feature file".to_owned(),
        body: "PR body\nwith line break 🦀".to_owned(),
    };
    let (_, term) = repo_node
        .runtime()
        .block_on(repo_node.admit_pull_request_durable_in(
            &req,
            &op_session(ALICE, "pr-1-open"),
            &PullRequestCommand {
                number: pr1,
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: pr_data,
            },
            limits,
        ))
        .unwrap();
    require_committed(&term.outcome, "pr-1-open");

    let (_, term) = repo_node
        .runtime()
        .block_on(repo_node.admit_pull_request_labels_durable_in(
            &req,
            &op_session(ALICE, "pr-1-labels"),
            &PullRequestLabelsCommand {
                number: pr1,
                expected_version: ExpectedVersion::NewStream,
                labels: vec!["feature".to_owned()],
            },
            limits,
        ))
        .unwrap();
    require_committed(&term.outcome, "pr-1-labels");

    for (ver, key, body) in [
        (
            ExpectedVersion::NewStream,
            "pr-1-c1",
            "Looks clean\non first pass",
        ),
        (
            ExpectedVersion::Exactly(AggregateVersion::FIRST),
            "pr-1-c2",
            "Confirmed tests pass 🦀",
        ),
    ] {
        let (_, term) = repo_node
            .runtime()
            .block_on(repo_node.admit_pull_request_comment_durable_in(
                &req,
                &op_session(ALICE, key),
                &PullRequestCommentCommand {
                    number: pr1,
                    expected_version: ver,
                    body: body.to_owned(),
                    anchor: None,
                },
                limits,
            ))
            .unwrap();
        require_committed(&term.outcome, key);
    }

    let prepared = repo_node
        .runtime()
        .block_on(repo_node.prepare_merge_bundle_in(
            &req,
            &target_ref,
            &source_ref,
            &RefVisibility::new(),
            &MergeMetadata {
                author: "Alice <alice@example.invalid>".into(),
                committer: "Alice <alice@example.invalid>".into(),
                timestamp: 1_700_000_010,
                message: b"Merge feature into main\n".to_vec(),
            },
            PreparationLimits::default(),
        ))
        .unwrap();
    let MergePreparation::Clean(plan) = prepared.outcome else {
        panic!("expected clean merge candidate");
    };
    let mat = repo_node
        .runtime()
        .block_on(repo_node.materialize_admission_in(&req))
        .unwrap();
    let review_cmd = CandidateReviewCommand {
        candidate: CandidateBinding {
            merge_base: plan.base,
            commit: plan.commit,
        },
        review: ReviewCommand {
            expected_version: ExpectedVersion::NewStream,
            subject: ReviewSubject {
                pull_request: pr1,
                pull_request_version: AggregateVersion::FIRST,
                source_ref,
                target_ref,
                source_tip: feat_commit,
                target_tip: main_commit,
                policy_epoch: mat.basis().body().policy_epoch,
            },
            decision: ReviewDecision::Approve,
            reason: "LGTM verified candidate".to_owned(),
        },
    };
    let (_, term) = repo_node
        .runtime()
        .block_on(repo_node.admit_candidate_review_durable_in(
            &req,
            &op_session(BOB, "pr-1-rev-bob"),
            &review_cmd,
            prepared.bundle.as_deref(),
            limits,
        ))
        .unwrap();
    require_committed(&term.outcome, "pr-1-rev-bob");

    // 2e. Standalone discussions (#1 open with 2 comments, #2 edited + commented + locked + closed).
    let d1 = DiscussionNumber::try_new(1).unwrap();
    let d2 = DiscussionNumber::try_new(2).unwrap();
    let disc_steps: Vec<(&str, DiscussionCommand)> = vec![
        (
            "d1-open",
            DiscussionCommand {
                number: d1,
                expected_version: ExpectedVersion::NewStream,
                action: DiscussionAction::Open {
                    title: "Architecture Q&A".to_owned(),
                    body: "Opening post\nmultiline".to_owned(),
                },
            },
        ),
        (
            "d1-c1",
            DiscussionCommand {
                number: d1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
                action: DiscussionAction::Comment {
                    body: "Reply one".to_owned(),
                },
            },
        ),
        (
            "d1-c2",
            DiscussionCommand {
                number: d1,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: DiscussionAction::Comment {
                    body: "Reply two 🦀".to_owned(),
                },
            },
        ),
        (
            "d2-open",
            DiscussionCommand {
                number: d2,
                expected_version: ExpectedVersion::NewStream,
                action: DiscussionAction::Open {
                    title: "RFC Draft".to_owned(),
                    body: "Initial draft".to_owned(),
                },
            },
        ),
        (
            "d2-edit",
            DiscussionCommand {
                number: d2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(1).unwrap()),
                action: DiscussionAction::Edit(DiscussionEdit {
                    title: Some("RFC Final".to_owned()),
                    body: Some("Final text\narchived".to_owned()),
                }),
            },
        ),
        (
            "d2-c1",
            DiscussionCommand {
                number: d2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: DiscussionAction::Comment {
                    body: "Closing note".to_owned(),
                },
            },
        ),
        (
            "d2-lock",
            DiscussionCommand {
                number: d2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
                action: DiscussionAction::Lock,
            },
        ),
        (
            "d2-close",
            DiscussionCommand {
                number: d2,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(4).unwrap()),
                action: DiscussionAction::Close,
            },
        ),
    ];
    for (key, cmd) in disc_steps {
        let (_, term) = repo_node
            .runtime()
            .block_on(repo_node.admit_discussion_durable_in(
                &req,
                &op_session(ALICE, key),
                &cmd,
                limits,
            ))
            .unwrap();
        require_committed(&term.outcome, key);
    }

    // 2f. Release #1 on refs/tags/v1.0.0 with 2 verified custody assets, plus 2 attachments.
    let (_, rel_snap) = repo_node
        .runtime()
        .block_on(repo_node.create_release_in(
            &req,
            &op_session(ALICE, "rel-1-create"),
            CreateReleaseInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").unwrap(),
                name: "Release 1.0.0".to_owned(),
                body: "Release notes\nwith verified assets".to_owned(),
                draft: false,
                prerelease: false,
            },
            limits,
        ))
        .unwrap();
    let asset1_bytes = b"binary-tarball-payload-0123456789abcdef".to_vec();
    let (_, rel_snap) = repo_node
        .runtime()
        .block_on(repo_node.attach_release_asset_bytes_in(
            &req,
            &op_session(ALICE, "rel-1-asset-1"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "app-v1.0.0.tar.gz".to_owned(),
                    media_type: "application/gzip".to_owned(),
                    byte_length: asset1_bytes.len() as u64,
                    sha256: sha256_digest(&asset1_bytes),
                },
            },
            &asset1_bytes,
            limits,
        ))
        .unwrap();
    let asset2_bytes = b"sha256sum app-v1.0.0.tar.gz\n".to_vec();
    let _ = repo_node
        .runtime()
        .block_on(repo_node.attach_release_asset_bytes_in(
            &req,
            &op_session(ALICE, "rel-1-asset-2"),
            AttachReleaseAssetInput {
                number: ReleaseNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::Exactly(rel_snap.version),
                asset: ReleaseAssetMeta {
                    name: "SHA256SUMS.txt".to_owned(),
                    media_type: "text/plain".to_owned(),
                    byte_length: asset2_bytes.len() as u64,
                    sha256: sha256_digest(&asset2_bytes),
                },
            },
            &asset2_bytes,
            limits,
        ))
        .unwrap();

    let att1_bytes = b"issue-1-screenshot-bytes".to_vec();
    let _ = repo_node
        .runtime()
        .block_on(repo_node.create_attachment_bytes_in(
            &req,
            &op_session(ALICE, "att-1"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).unwrap(),
                target: AttachmentTarget::Issue(iss1),
                filename: "trace.log".to_owned(),
                media_type: "text/plain".to_owned(),
                byte_length: att1_bytes.len() as u64,
                sha256: sha256_digest(&att1_bytes),
            },
            &att1_bytes,
            limits,
        ))
        .unwrap();
    let att2_bytes = b"pr-1-diagram-bytes-xyz".to_vec();
    let _ = repo_node
        .runtime()
        .block_on(repo_node.create_attachment_bytes_in(
            &req,
            &op_session(ALICE, "att-2"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(2).unwrap(),
                target: AttachmentTarget::PullRequest(pr1),
                filename: "design.bin".to_owned(),
                media_type: "application/octet-stream".to_owned(),
                byte_length: att2_bytes.len() as u64,
                sha256: sha256_digest(&att2_bytes),
            },
            &att2_bytes,
            limits,
        ))
        .unwrap();

    repo_node.shutdown().unwrap();

    PopulatedFixture {
        _temp: temp,
        identity_storage,
        repo_storage,
        alice_read_pat: alice_read.raw_token,
        alice_no_read_pat: alice_no_read.raw_token,
        alice_revoked_pat: alice_revoked.raw_token,
        alice_session_token,
        bob_read_pat: bob_read.raw_token,
        repo_incarnation_hex,
    }
}

fn collect_relative_files(root: &Path, dir: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            collect_relative_files(root, &p, out);
        } else {
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('\\', "/");
            out.insert(rel);
        }
    }
}

fn normalize_export_file_for_doc_check(rel: &str, repo_id_hex: &str) -> String {
    if rel == "manifest.json" {
        return rel.to_owned();
    }
    let replaced = rel.replace(repo_id_hex, "<repository-id>");
    if let Some(prefix) = replaced.strip_suffix(".json")
        && let Some((dir, name)) = prefix.rsplit_once('/')
        && name.starts_with("page-")
        && name.len() == 11
        && name[5..].bytes().all(|b| b.is_ascii_digit())
    {
        return format!("{dir}/page-NNNNNN.json");
    }
    for prefix in [
        "repositories/<repository-id>/releases_attachments/assets/releases/",
        "repositories/<repository-id>/releases_attachments/assets/attachments/",
    ] {
        if let Some(rest) = replaced.strip_prefix(prefix)
            && rest.len() == 64
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return format!("{prefix}<sha256>");
        }
    }
    replaced
}

#[test]
fn full_repository_all_record_types_export_reimport_and_doc_coverage() {
    let fixture = build_populated_fixture("full-roundtrip", GitHashAlgorithm::Sha1);
    let export_temp = TempDir::new("full-out");
    let export_dir = export_temp.path().join("account-1");

    // Capture source repository head before export.
    let head_before = {
        let mut node = OneNode::open_existing(NodeConfig::new(
            fixture.repo_storage.clone(),
            TENANT,
            REPO_A,
        ))
        .unwrap();
        node.verify_read_only_at_current_head().unwrap();
        let req = node.request_context();
        let auth = node
            .runtime()
            .block_on(node.authenticate_authority_head_in(&req))
            .unwrap();
        let body = auth.body().unwrap();
        let id = fgit_authority::authority_head_identity(&body).unwrap();
        node.shutdown().unwrap();
        id
    };

    let receipt = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
        &export_dir,
        &AccountExportOptions::new(now_secs()),
    )
    .expect("full account export must succeed");

    // Source canonical state must be completely unchanged by export.
    let head_after = {
        let mut node = OneNode::open_existing(NodeConfig::new(
            fixture.repo_storage.clone(),
            TENANT,
            REPO_A,
        ))
        .unwrap();
        node.verify_read_only_at_current_head().unwrap();
        let req = node.request_context();
        let auth = node
            .runtime()
            .block_on(node.authenticate_authority_head_in(&req))
            .unwrap();
        let body = auth.body().unwrap();
        let id = fgit_authority::authority_head_identity(&body).unwrap();
        node.shutdown().unwrap();
        id
    };
    assert_eq!(
        head_before, head_after,
        "export must never mutate source head"
    );
    assert_eq!(receipt.manifest.repositories.len(), 1);
    assert_eq!(receipt.events.len(), 5);

    // Ensure no credential bytes ever leaked into any exported file.
    let mut all_files = BTreeSet::new();
    collect_relative_files(&export_dir, &export_dir, &mut all_files);
    for rel in &all_files {
        let bytes = fs::read(export_dir.join(rel)).unwrap();
        assert!(
            !bytes
                .windows(fixture.alice_read_pat.len())
                .any(|w| w == fixture.alice_read_pat.as_bytes()),
            "credential leaked into {rel}"
        );
    }

    // Re-import into a brand-new fresh node and verify refs byte-for-byte & records field-by-field.
    let fresh_temp = TempDir::new("fresh-node");
    let verified = verify_account_export_by_reimport(
        &export_dir,
        Some(receipt.manifest_sha256),
        fresh_temp.path(),
        ALICE,
        "reimport-full-v1",
        AdmissionLimits::default(),
        None,
    )
    .expect("re-import into fresh node must match byte-for-byte and field-by-field");
    assert_eq!(verified.repositories.len(), 1);
    let r = &verified.repositories[0];
    assert_eq!(r.repository_id, REPO_A);
    assert_eq!(r.refs_verified, 3);
    assert_eq!(r.milestones_verified, 2);
    assert_eq!(r.issues_verified, 2);
    assert_eq!(r.issue_comments_verified, 3);
    assert_eq!(r.pull_requests_verified, 1);
    assert_eq!(r.pull_reviews_observed, 1);
    assert_eq!(r.pull_comments_verified, 2);
    assert_eq!(r.discussions_verified, 2);
    assert_eq!(r.discussion_comments_verified, 3);
    assert_eq!(r.releases_verified, 1);
    assert_eq!(r.release_assets_verified, 2);
    assert_eq!(r.attachments_verified, 2);

    // Doc-consistency check: every single file produced in this real export,
    // plus every schema and manifest field, must be documented in docs/ACCOUNT_EXPORT_FORMAT.md.
    let doc_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ACCOUNT_EXPORT_FORMAT.md");
    let doc = fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", doc_path.display()));
    let repo_hex = REPO_A.to_string();
    for rel in &all_files {
        let pattern = normalize_export_file_for_doc_check(rel, &repo_hex);
        assert!(
            doc.contains(&pattern),
            "docs/ACCOUNT_EXPORT_FORMAT.md does not document exported file pattern {pattern:?} (from real file {rel:?})"
        );
    }
    for required_token in [
        "frankengit.account-export-manifest.v1",
        "git-bundle-v2",
        "git-bundle-v3",
        "git-empty-v1",
        "frankengit-issue-read-archive-v2",
        "frankengit-pull-read-archive-v1",
        "frankengit-discussion-read-archive-v1",
        "frankengit.forge-records-sidecar.v1",
        "identity_snapshot",
        "total_files",
        "total_bytes",
        "snapshot_token",
        "root_file",
        "root_sha256",
        "byte_length",
        "sha256",
    ] {
        assert!(
            doc.contains(required_token),
            "docs/ACCOUNT_EXPORT_FORMAT.md missing documented field/schema {required_token:?}"
        );
    }
}

#[test]
fn export_succeeds_against_verified_read_only_node_where_writes_refuse() {
    let fixture = build_populated_fixture("readonly-node", GitHashAlgorithm::Sha1);
    let mut id_node = OneNode::open_existing(NodeConfig::new(
        fixture.identity_storage.clone(),
        TENANT,
        IDENTITY_REPO,
    ))
    .unwrap();
    id_node.verify_read_only_at_current_head().unwrap();
    assert_eq!(id_node.cell_state(), CellState::VerifiedReadOnly);

    let mut repo_node = OneNode::open_existing(NodeConfig::new(
        fixture.repo_storage.clone(),
        TENANT,
        REPO_A,
    ))
    .unwrap();
    repo_node.verify_read_only_at_current_head().unwrap();
    assert_eq!(repo_node.cell_state(), CellState::VerifiedReadOnly);

    // Prove writes ARE refused while node is in VerifiedReadOnly.
    let repo_req = repo_node.request_context();
    let write_err = repo_node
        .runtime()
        .block_on(repo_node.admit_issue_durable_in(
            &repo_req,
            &op_session(ALICE, "write-on-ro-must-refuse"),
            &IssueCommand {
                number: IssueNumber::try_new(99).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Should fail".to_owned(),
                    body: String::new(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect_err("writes on VerifiedReadOnly node must refuse");
    assert!(
        write_err.to_string().contains("VerifiedReadOnly")
            || write_err.to_string().contains("VERIFIED_READ_ONLY")
            || format!("{write_err:?}").contains("CellState"),
        "expected CellState refusal on write, got {write_err:?}"
    );

    // Export directly against the VerifiedReadOnly nodes -> MUST SUCCEED!
    let export_temp = TempDir::new("ro-export");
    let export_dir = export_temp.path().join("export-ro");
    let mut nodes = BTreeMap::new();
    nodes.insert(REPO_A, &repo_node);
    let id_req = id_node.request_context();
    let receipt = id_node
        .runtime()
        .block_on(export_account_with_nodes_in(
            &id_node,
            &id_req,
            AccountNumber::try_new(1).unwrap(),
            &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat),
            &nodes,
            &export_dir,
            &AccountExportOptions::new(now_secs()),
        ))
        .expect("export against VerifiedReadOnly node must succeed");

    repo_node.shutdown().unwrap();
    id_node.shutdown().unwrap();

    let fresh = TempDir::new("ro-fresh");
    let verified = verify_account_export_by_reimport(
        &export_dir,
        Some(receipt.manifest_sha256),
        fresh.path(),
        ALICE,
        "reimport-ro",
        AdmissionLimits::default(),
        None,
    )
    .expect("export from read-only node must verify by fresh re-import");
    assert_eq!(verified.repositories[0].refs_verified, 3);
    assert_eq!(verified.repositories[0].issues_verified, 2);
}

#[test]
fn credential_without_read_access_is_refused_paired_with_permitted_twins() {
    let fixture = build_populated_fixture("cred-auth", GitHashAlgorithm::Sha1);
    let now = now_secs();

    // Mark REPO_A Private so non-owner Bob has zero read access until explicitly granted.
    {
        let mut id_node = OneNode::open_existing(NodeConfig::new(
            fixture.identity_storage.clone(),
            TENANT,
            IDENTITY_REPO,
        ))
        .unwrap();
        id_node.bring_into_service_at_current_head().unwrap();
        let req = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.set_repository_visibility_in(
                &req,
                &op_session(ALICE, "make-private"),
                REPO_A,
                RepositoryVisibility::Private,
                None,
                AdmissionLimits::default(),
            ))
            .unwrap();
        require_committed(&term.outcome, "make repo private");
        id_node.shutdown().unwrap();
    }

    let out_temp = TempDir::new("cred-out");

    // Refusal 1: Bob's PAT without collaborator grant -> ReadAccessDenied, export dir NOT created!
    let bob_denied_dir = out_temp.path().join("bob-denied");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.bob_read_pat.clone()),
        &bob_denied_dir,
        &AccountExportOptions::new(now),
    )
    .expect_err("non-collaborator PAT must be refused on private repo");
    assert!(matches!(err, AccountExportRefusal::ReadAccessDenied { .. }));
    assert_eq!(err.cause_code(), "read_access_denied");
    assert!(
        !bob_denied_dir.exists(),
        "refused export must not create destination"
    );

    // Refusal 2: Owner Alice's PAT lacking read scope (outcomes-read only) -> ReadAccessDenied!
    let no_scope_dir = out_temp.path().join("no-scope");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_no_read_pat.clone()),
        &no_scope_dir,
        &AccountExportOptions::new(now),
    )
    .expect_err("PAT lacking read scope must be refused");
    assert!(matches!(err, AccountExportRefusal::ReadAccessDenied { .. }));
    assert_eq!(err.cause_code(), "read_access_denied");
    assert!(!no_scope_dir.exists());

    // Refusal 3: Revoked PAT -> Unauthenticated!
    let revoked_dir = out_temp.path().join("revoked");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_revoked_pat.clone()),
        &revoked_dir,
        &AccountExportOptions::new(now),
    )
    .expect_err("revoked PAT must be refused");
    assert!(matches!(err, AccountExportRefusal::Unauthenticated { .. }));
    assert_eq!(err.cause_code(), "unauthenticated");
    assert!(!revoked_dir.exists());

    // Refusal 4: Malformed token -> Unauthenticated!
    let bad_dir = out_temp.path().join("bad-tok");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken("not-a-valid-pat".to_owned()),
        &bad_dir,
        &AccountExportOptions::new(now),
    )
    .expect_err("malformed PAT must be refused");
    assert_eq!(err.cause_code(), "unauthenticated");
    assert!(!bad_dir.exists());

    // Refusal 5: Pre-auth account-existence oracle — malformed and revoked
    // credentials probing an absent AccountNumber(999) MUST return
    // `Unauthenticated`, NEVER `UnknownAccount(999)`.
    let absent_account = AccountNumber::try_new(999).unwrap();
    for (label, cred) in [
        (
            "bad-absent-acct",
            AccountExportCredential::PersonalAccessToken("not-a-valid-pat".to_owned()),
        ),
        (
            "revoked-absent-acct",
            AccountExportCredential::PersonalAccessToken(fixture.alice_revoked_pat.clone()),
        ),
    ] {
        let dir = out_temp.path().join(label);
        let err = export_account_from_storage(
            &fixture.identity_storage,
            TENANT,
            IDENTITY_REPO,
            &fixture.repo_storage,
            &BTreeMap::new(),
            absent_account,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .expect_err("invalid credential probing absent account must return Unauthenticated");
        assert!(
            matches!(err, AccountExportRefusal::Unauthenticated { .. }),
            "{label} expected Unauthenticated, got {err:?}"
        );
        assert!(!dir.exists());
    }

    // Refusal 6: Repository-ownership enumeration oracle —
    // - Revoked credential with `--repo <absent>` returns `Unauthenticated` (not `RepositoryNotOwnedByAccount`).
    // - Authenticated non-owner Bob with `--repo <absent>` returns `ReadAccessDenied` (indistinguishable from probing Alice's real private repo).
    // - Permitted owner twin Alice with `--repo <absent>` still receives `RepositoryNotOwnedByAccount`.
    let unowned_repo = RepositoryId::from_bytes([0xEE; 16]);
    let mut filter_opts = AccountExportOptions::new(now);
    filter_opts.only_repositories = Some(vec![unowned_repo]);

    let revoked_filter_dir = out_temp.path().join("revoked-filter");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_revoked_pat.clone()),
        &revoked_filter_dir,
        &filter_opts,
    )
    .expect_err("revoked PAT with --repo filter must return Unauthenticated");
    assert!(
        matches!(err, AccountExportRefusal::Unauthenticated { .. }),
        "expected Unauthenticated, got {err:?}"
    );
    assert!(!revoked_filter_dir.exists());

    let bob_filter_dir = out_temp.path().join("bob-filter");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.bob_read_pat.clone()),
        &bob_filter_dir,
        &filter_opts,
    )
    .expect_err("non-owner probing unowned repo must return ReadAccessDenied");
    assert!(
        matches!(err, AccountExportRefusal::ReadAccessDenied { .. }),
        "non-owner probing unowned repo must not get RepositoryNotOwnedByAccount oracle, got {err:?}"
    );
    assert!(!bob_filter_dir.exists());

    let alice_filter_dir = out_temp.path().join("alice-filter");
    let err = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
        &alice_filter_dir,
        &filter_opts,
    )
    .expect_err("owner passing unowned repo must get RepositoryNotOwnedByAccount");
    assert!(
        matches!(
            err,
            AccountExportRefusal::RepositoryNotOwnedByAccount { repository_id, .. }
                if repository_id == unowned_repo
        ),
        "owner expected RepositoryNotOwnedByAccount, got {err:?}"
    );
    assert!(!alice_filter_dir.exists());

    // Permitted twin 1: Owner Alice's active PAT with read scope -> SUCCEEDS!
    let alice_ok_dir = out_temp.path().join("alice-ok");
    let r1 = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
        &alice_ok_dir,
        &AccountExportOptions::new(now),
    )
    .expect("owner PAT with read scope must succeed");
    assert!(alice_ok_dir.join("manifest.json").is_file());
    verify_manifest_files_offline(&alice_ok_dir, Some(r1.manifest_sha256)).unwrap();

    // Permitted twin 2: Owner Alice's active account session -> SUCCEEDS!
    let sess_ok_dir = out_temp.path().join("alice-sess-ok");
    let r2 = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::AccountSession(fixture.alice_session_token.clone()),
        &sess_ok_dir,
        &AccountExportOptions::new(now),
    )
    .expect("owner account session must succeed");
    verify_manifest_files_offline(&sess_ok_dir, Some(r2.manifest_sha256)).unwrap();

    // Grant Bob CollaboratorPermission::Read on REPO_A, then prove Bob's SAME PAT now SUCCEEDS!
    {
        let mut id_node = OneNode::open_existing(NodeConfig::new(
            fixture.identity_storage.clone(),
            TENANT,
            IDENTITY_REPO,
        ))
        .unwrap();
        id_node.bring_into_service_at_current_head().unwrap();
        let req = id_node.request_context();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.grant_repository_collaborator_in(
                &req,
                &op_session(ALICE, "grant-bob-read"),
                REPO_A,
                AccountNumber::try_new(2).unwrap(),
                CollaboratorPermission::Read,
                None,
                AdmissionLimits::default(),
            ))
            .unwrap();
        require_committed(&term.outcome, "grant bob read collaborator");
        id_node.shutdown().unwrap();
    }
    let bob_ok_dir = out_temp.path().join("bob-collab-ok");
    let r3 = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.bob_read_pat.clone()),
        &bob_ok_dir,
        &AccountExportOptions::new(now),
    )
    .expect("read collaborator PAT must succeed after grant");
    verify_manifest_files_offline(&bob_ok_dir, Some(r3.manifest_sha256)).unwrap();
}

#[test]
fn exceeding_bounds_refuses_with_named_bound_and_never_reports_partial_complete() {
    let fixture = build_populated_fixture("bounds", GitHashAlgorithm::Sha1);
    let now = now_secs();
    let out_temp = TempDir::new("bounds-out");

    let cases: Vec<(&str, ExportBoundKind, AccountExportBounds)> = vec![
        (
            "max-issues",
            ExportBoundKind::MaxIssues,
            AccountExportBounds {
                max_issues: 1,
                ..Default::default()
            },
        ),
        (
            "max-milestones",
            ExportBoundKind::MaxMilestones,
            AccountExportBounds {
                max_milestones: 1,
                ..Default::default()
            },
        ),
        (
            "max-pulls",
            ExportBoundKind::MaxPulls,
            AccountExportBounds {
                max_pulls: 0,
                ..Default::default()
            },
        ),
        (
            "max-discussions",
            ExportBoundKind::MaxDiscussions,
            AccountExportBounds {
                max_discussions: 1,
                ..Default::default()
            },
        ),
        (
            "max-releases",
            ExportBoundKind::MaxReleases,
            AccountExportBounds {
                max_releases: 0,
                ..Default::default()
            },
        ),
        (
            "max-git-bytes",
            ExportBoundKind::MaxGitBundleBytes,
            AccountExportBounds {
                max_git_bundle_bytes: 32,
                ..Default::default()
            },
        ),
        (
            "max-total-bytes",
            ExportBoundKind::MaxTotalBytes,
            AccountExportBounds {
                max_total_bytes: 64,
                ..Default::default()
            },
        ),
    ];

    for (label, expected_bound, bounds) in cases {
        let dir = out_temp.path().join(label);
        let mut opts = AccountExportOptions::new(now);
        opts.bounds = bounds;
        let err = export_account_from_storage(
            &fixture.identity_storage,
            TENANT,
            IDENTITY_REPO,
            &fixture.repo_storage,
            &BTreeMap::new(),
            AccountNumber::try_new(1).unwrap(),
            &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
            &dir,
            &opts,
        )
        .expect_err(&format!("expected bound error for {label}"));
        match &err {
            AccountExportRefusal::BoundExceeded { bound, .. } => {
                assert_eq!(*bound, expected_bound, "wrong bound reported for {label}");
            }
            other => {
                panic!("expected BoundExceeded({expected_bound:?}) for {label}, got {other:?}")
            }
        }
        assert_eq!(
            err.cause_code(),
            format!("bound_exceeded:{}", expected_bound.as_str())
        );
        assert!(
            !dir.join("manifest.json").exists(),
            "refused export ({label}) must NEVER publish manifest.json"
        );
        let verify_err = verify_manifest_files_offline(&dir, None)
            .expect_err("partial refused export must never verify as complete");
        assert_eq!(verify_err.cause_code(), "missing_file");
    }

    // Paired permitted twin at exact observed counts succeeds cleanly!
    let ok_dir = out_temp.path().join("exact-bounds-ok");
    let mut exact_opts = AccountExportOptions::new(now);
    exact_opts.bounds = AccountExportBounds {
        max_issues: 2,
        max_milestones: 2,
        max_pulls: 1,
        max_reviews: 1,
        max_comments: 2,
        max_discussions: 2,
        max_releases: 1,
        max_attachments: 2,
        ..Default::default()
    };
    let receipt = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
        &ok_dir,
        &exact_opts,
    )
    .expect("exact-fit bounds twin must succeed");
    verify_manifest_files_offline(&ok_dir, Some(receipt.manifest_sha256)).unwrap();
}

fn export_alice(
    fixture: &PopulatedFixture,
    dir: &Path,
    options: &AccountExportOptions,
) -> Result<fgit_node::AccountExportReceipt, AccountExportRefusal> {
    export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
        dir,
        options,
    )
}

#[test]
fn each_git_limit_refuses_by_name_below_its_exact_need_and_admits_it_in_both_formats() {
    type Set = fn(&mut AccountExportBounds, u64);
    let limits: [(ExportBoundKind, Set); 4] = [
        (ExportBoundKind::MaxGitContentBytes, |bounds, value| {
            bounds.max_git_content_bytes = value;
        }),
        (ExportBoundKind::MaxGitObjects, |bounds, value| {
            bounds.max_git_objects = value;
        }),
        (ExportBoundKind::MaxGitLinks, |bounds, value| {
            bounds.max_git_links = value;
        }),
        (ExportBoundKind::MaxGitRefs, |bounds, value| {
            bounds.max_git_refs = value;
        }),
    ];
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let fixture = build_populated_fixture(&format!("git-limits-{format:?}"), format);
        let out = TempDir::new("git-limits-out");
        let unlimited = export_alice(
            &fixture,
            &out.path().join("default"),
            &AccountExportOptions::new(now_secs()),
        )
        .expect("the default limits admit the fixture");
        let bundle = unlimited.manifest.repositories[0].git.root_sha256;

        for (kind, set) in limits {
            // Raise the limit to what each refusal asks for. The value that is
            // admitted in the end is then the exact need.
            let mut value = 1;
            let exact = loop {
                let dir = out.path().join(format!("{}-{value}", kind.as_str()));
                let mut options = AccountExportOptions::new(now_secs());
                set(&mut options.bounds, value);
                match export_alice(&fixture, &dir, &options) {
                    Ok(receipt) => {
                        let git = &receipt.manifest.repositories[0].git;
                        assert_eq!(
                            git.root_sha256, bundle,
                            "a limit must not change the bundle"
                        );
                        break value;
                    }
                    Err(AccountExportRefusal::BoundExceeded {
                        bound,
                        limit,
                        observed,
                        ..
                    }) => {
                        assert_eq!((bound, limit), (kind, value));
                        assert!(observed > value, "{kind:?}: {observed} after {value}");
                        assert!(!dir.join("manifest.json").exists());
                        value = observed;
                    }
                    Err(other) => panic!("{kind:?} at {value}: {other}"),
                }
                assert!(value < 1 << 20, "{kind:?} does not converge");
            };
            assert!(exact > 1, "{kind:?} was never refused");
        }
    }
}

#[test]
fn an_export_that_runs_out_of_time_says_so_and_the_default_time_admits_it() {
    let fixture = build_populated_fixture("time", GitHashAlgorithm::Sha1);
    let out = TempDir::new("time-out");
    let mut options = AccountExportOptions::new(now_secs());
    // Only the repository is timed: the identity request below has its own time.
    let allowed = Duration::from_millis(1);
    options.repository_timeout = Some(GitDaemonSessionTimeout::try_new(allowed).unwrap());

    let mut identity = OneNode::open_existing(NodeConfig::new(
        fixture.identity_storage.clone(),
        TENANT,
        IDENTITY_REPO,
    ))
    .unwrap();
    identity.verify_read_only_at_current_head().unwrap();
    let mut source = OneNode::open_existing(NodeConfig::new(
        fixture.repo_storage.clone(),
        TENANT,
        REPO_A,
    ))
    .unwrap();
    source.verify_read_only_at_current_head().unwrap();
    let nodes = BTreeMap::from([(REPO_A, &source)]);
    let credential = AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone());
    let run = |dir: &Path, options: &AccountExportOptions| {
        identity.runtime().block_on(export_account_with_nodes_in(
            &identity,
            &identity.command_request_context(None),
            AccountNumber::try_new(1).unwrap(),
            &credential,
            &nodes,
            dir,
            options,
        ))
    };

    let dir = out.path().join("short");
    let refusal = run(&dir, &options).expect_err("one millisecond is not enough");
    assert_eq!(refusal.cause_code(), "deadline_exceeded");
    assert!(
        matches!(
            refusal,
            AccountExportRefusal::TimeExpired { repository_id, part: ExportPartKind::Git, allowed: said }
                if repository_id == REPO_A && said == allowed
        ),
        "{refusal:?}"
    );
    assert!(refusal.to_string().contains("1ms"), "{refusal}");
    assert!(!dir.join("manifest.json").exists());

    options.repository_timeout = None;
    let dir = out.path().join("default");
    run(&dir, &options).expect("the default time is enough");
    assert!(dir.join("manifest.json").exists());

    // The test import has the same time rule.
    let fresh = TempDir::new("time-fresh");
    let refusal = verify_account_export_by_reimport(
        &dir,
        None,
        &fresh.path().join("short"),
        ALICE,
        "time-short",
        AdmissionLimits::default(),
        Some(GitDaemonSessionTimeout::try_new(allowed).unwrap()),
    )
    .expect_err("one millisecond is not enough");
    assert_eq!(refusal.cause_code(), "deadline_exceeded", "{refusal}");
    verify_account_export_by_reimport(
        &dir,
        None,
        &fresh.path().join("default"),
        ALICE,
        "time-default",
        AdmissionLimits::default(),
        None,
    )
    .expect("the default time is enough");

    source.shutdown().unwrap();
    identity.shutdown().unwrap();
}

#[test]
fn rust_archives_match_node_oracle_export_and_accepted_by_node_migrate_scripts() {
    // Verify node 22+ is available on this host so oracle parity is proven genuinely.
    let node_check = Command::new("node").arg("--version").output();
    let Ok(out) = node_check else {
        panic!("node executable is required for oracle archive/migrate parity test");
    };
    assert!(out.status.success(), "node --version failed");

    let fixture = build_populated_fixture("node-oracle", GitHashAlgorithm::Sha1);
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let work = TempDir::new("oracle-work");

    // 1. Start a live loopback HTTP server serving REPO_A read-only (receive: false)
    //    with a 64-hex operator token for the Node archive/migrate scripts.
    let raw_hex_token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let token_hash_hex = hex_32(&sha256_digest(raw_hex_token.as_bytes()));
    let creds_file = work.path().join("http.creds");
    let token_file = work.path().join("operator.token");
    let creds_body = format!(
        "frankengit-http-credentials-v1 {TENANT} {REPO_A} {}\n{token_hash_hex} {ALICE} read,issues-read,issues-write,outcomes-read,pulls-read,pulls-write,reviews-read,discussions-read,discussions-write\n",
        fixture.repo_incarnation_hex
    );
    fs::write(&creds_file, creds_body).unwrap();
    fs::write(&token_file, raw_hex_token).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&creds_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&token_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://127.0.0.1:{}", addr.port());

    let mut srv_node = OneNode::open_existing(
        NodeConfig::new(fixture.repo_storage.clone(), TENANT, REPO_A).with_http_discussions(),
    )
    .unwrap();
    srv_node.bring_into_service_at_current_head().unwrap();
    let route = HttpRepositoryRoute::try_new(
        ROUTE_A.to_owned(),
        &srv_node,
        &creds_file,
        // Served READ-ONLY over HTTP!
        HttpRepositoryServices::ALL.with_receive(false),
    )
    .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let srv_handle = std::thread::spawn(move || {
        let _ = srv_node.serve_http_repositories_until_stopped(&listener, 4, vec![route], &|| {
            Ok(stop_srv.load(Ordering::Acquire))
        });
        let _ = srv_node.shutdown();
    });
    std::thread::sleep(Duration::from_millis(50));

    // 2. Run Rust account export using the SAME source URL prefix and page_size=10.
    let rust_export_dir = work.path().join("rust-export");
    let mut opts = AccountExportOptions::new(now_secs());
    opts.source_url_prefix = base_url.clone();
    opts.page_size = 10;
    let rust_receipt = export_account_from_storage(
        &fixture.identity_storage,
        TENANT,
        IDENTITY_REPO,
        &fixture.repo_storage,
        &BTreeMap::new(),
        AccountNumber::try_new(1).unwrap(),
        &AccountExportCredential::PersonalAccessToken(fixture.alice_read_pat.clone()),
        &rust_export_dir,
        &opts,
    )
    .expect("rust account export against live read-only repo must succeed");

    // 3. Run the three Node archive oracle scripts against the live HTTP server (same snapshot!).
    let oracle_issues = work.path().join("oracle-issues");
    let oracle_pulls = work.path().join("oracle-pulls");
    let oracle_discussions = work.path().join("oracle-discussions");

    let run_node = |script: &str, args: &[&str]| -> String {
        let output = Command::new("node")
            .arg(repo_root.join(script))
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("failed running {script}: {e}"));
        assert!(
            output.status.success(),
            "{script} {:?} failed (status {:?})\nstdout: {}\nstderr: {}",
            args,
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };

    let tenant_s = TENANT.to_string();
    let repo_s = REPO_A.to_string();
    let token_s = token_file.to_str().unwrap().to_owned();

    let oracle_iss_out = run_node(
        "scripts/archive_native_issues.mjs",
        &[
            "export",
            "--url",
            &format!("{base_url}{ROUTE_A}/ui/issues/"),
            "--tenant",
            &tenant_s,
            "--repository",
            &repo_s,
            "--token-file",
            &token_s,
            "--workdir",
            oracle_issues.to_str().unwrap(),
            "--page-size",
            "10",
            "--include-milestones",
        ],
    );
    let oracle_pr_out = run_node(
        "scripts/archive_native_pulls.mjs",
        &[
            "export",
            "--url",
            &format!("{base_url}{ROUTE_A}/ui/pulls/"),
            "--tenant",
            &tenant_s,
            "--repository",
            &repo_s,
            "--token-file",
            &token_s,
            "--workdir",
            oracle_pulls.to_str().unwrap(),
            "--page-size",
            "10",
        ],
    );
    let oracle_disc_out = run_node(
        "scripts/archive_native_discussions.mjs",
        &[
            "export",
            "--url",
            &format!("{base_url}{ROUTE_A}/ui/discussions/"),
            "--tenant",
            &tenant_s,
            "--repository",
            &repo_s,
            "--token-file",
            &token_s,
            "--workdir",
            oracle_discussions.to_str().unwrap(),
            "--page-size",
            "10",
        ],
    );

    // Stop the HTTP server cleanly; offline inspection + migrate prepare need ZERO network.
    stop.store(true, Ordering::Release);
    let _ = std::net::TcpStream::connect(addr);
    srv_handle.join().unwrap();

    // 4. Compare EVERY Rust archive against the Node oracle archive AND run `inspect` + `migrate prepare`!
    let repo_m = &rust_receipt.manifest.repositories[0];
    let rust_repo_dir = rust_export_dir.join("repositories").join(&repo_s);
    let rust_issues_dir = rust_repo_dir.join("issues");
    let rust_pulls_dir = rust_repo_dir.join("pulls");
    let rust_disc_dir = rust_repo_dir.join("discussions");

    let rust_iss_sha = hex_32(&repo_m.issues.root_sha256.unwrap());
    let rust_pr_sha = hex_32(&repo_m.pulls.root_sha256.unwrap());
    let rust_disc_sha = hex_32(&repo_m.discussions.root_sha256.unwrap());

    // 4a. Node archive `inspect` MUST accept all three Rust-written archive directories!
    let _ = run_node(
        "scripts/archive_native_issues.mjs",
        &[
            "inspect",
            "--workdir",
            rust_issues_dir.to_str().unwrap(),
            "--confirm",
            &rust_iss_sha,
        ],
    );
    let _ = run_node(
        "scripts/archive_native_pulls.mjs",
        &[
            "inspect",
            "--workdir",
            rust_pulls_dir.to_str().unwrap(),
            "--confirm",
            &rust_pr_sha,
        ],
    );
    let _ = run_node(
        "scripts/archive_native_discussions.mjs",
        &[
            "inspect",
            "--workdir",
            rust_disc_dir.to_str().unwrap(),
            "--confirm",
            &rust_disc_sha,
        ],
    );

    // 4b. Byte-for-byte parity between Rust-written archives and Node-oracle archives at the SAME snapshot!
    assert!(
        oracle_iss_out.contains(&rust_iss_sha),
        "Rust issues archive.json SHA-256 ({rust_iss_sha}) should match Node oracle ({oracle_iss_out})"
    );
    assert!(
        oracle_pr_out.contains(&rust_pr_sha),
        "Rust pulls archive.json SHA-256 ({rust_pr_sha}) should match Node oracle ({oracle_pr_out})"
    );
    assert!(
        oracle_disc_out.contains(&rust_disc_sha),
        "Rust discussions archive.json SHA-256 ({rust_disc_sha}) should match Node oracle ({oracle_disc_out})"
    );

    // 4c. All three Node `migrate_native_*.mjs prepare` scripts MUST accept the Rust-written archives!
    let ms_map = work.path().join("milestone-map.json");
    fs::write(
        &ms_map,
        "{\"schema\":\"frankengit-native-milestone-map-v1\",\"mappings\":[{\"source\":1,\"destination\":101},{\"source\":2,\"destination\":102}]}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ms_map, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mig_issues_dir = work.path().join("mig-issues");
    let _ = run_node(
        "scripts/migrate_native_issues.mjs",
        &[
            "prepare",
            "--workdir",
            mig_issues_dir.to_str().unwrap(),
            "--url",
            &format!("{base_url}{ROUTE_A}/ui/issues/"),
            "--tenant",
            &tenant_s,
            "--repository",
            &repo_s,
            "--token-file",
            &token_s,
            "--archive",
            rust_issues_dir.to_str().unwrap(),
            "--archive-sha256",
            &rust_iss_sha,
            "--milestone-map",
            ms_map.to_str().unwrap(),
        ],
    );

    let pull_sel = work.path().join("pull-selection.json");
    let dest_repo_hex = "4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b";
    let dest_incarnation_hex = "dddddddddddddddddddddddddddddddd";
    fs::write(
        &pull_sel,
        format!(
            "{{\"endpoint\":\"{base_url}{ROUTE_A}\",\"scope\":{{\"tenant_id\":\"{TENANT}\",\"repository_id\":\"{dest_repo_hex}\",\"repository_incarnation\":\"{dest_incarnation_hex}\",\"principal_id\":\"{ALICE}\",\"object_format\":\"sha1\"}},\"number_start\":\"100\"}}\n"
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&pull_sel, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mig_pulls_dir = work.path().join("mig-pulls");
    let _ = run_node(
        "scripts/migrate_native_pulls.mjs",
        &[
            "prepare",
            "--archive-dir",
            rust_pulls_dir.to_str().unwrap(),
            "--archive-confirm",
            &rust_pr_sha,
            "--selection",
            pull_sel.to_str().unwrap(),
            "--token-file",
            &token_s,
            "--workdir",
            mig_pulls_dir.to_str().unwrap(),
        ],
    );

    let mig_disc_dir = work.path().join("mig-discussions");
    let _ = run_node(
        "scripts/migrate_native_discussions.mjs",
        &[
            "prepare",
            "--workdir",
            mig_disc_dir.to_str().unwrap(),
            "--url",
            &format!("{base_url}{ROUTE_A}/ui/discussions/"),
            "--tenant",
            &tenant_s,
            "--repository",
            &repo_s,
            "--token-file",
            &token_s,
            "--archive",
            rust_disc_dir.to_str().unwrap(),
            "--archive-sha256",
            &rust_disc_sha,
        ],
    );
}

#[test]
fn organisation_export_and_zero_repo_or_deleted_account_refusals() {
    use fgit_forge::OrganisationNumber;
    use fgit_forge::event::organisation::{
        OrganisationAction, OrganisationCommand, OrganisationRole,
    };
    use fgit_node::DeprovisionPrincipalRequest;

    const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0x60; 16]);
    const CAROL: PrincipalId = PrincipalId::from_bytes([0xC3; 16]);
    const DAVE: PrincipalId = PrincipalId::from_bytes([0xD4; 16]);
    const EMPTY_USER: PrincipalId = PrincipalId::from_bytes([0xE5; 16]);
    const REPO_ORG: RepositoryId = RepositoryId::from_bytes([0x4C; 16]);

    let work = TempDir::new("org-and-lifecycle");
    let id_storage = work.path().join("identity");
    let org_repo_storage = work.path().join("org-repo");
    let now = now_secs();

    let (mut id_node, _) = OneNode::init(
        NodeConfig::new(id_storage.clone(), TENANT, IDENTITY_REPO)
            .with_object_format(GitHashAlgorithm::Sha1),
    )
    .unwrap();
    id_node.bring_into_service_at_current_head().unwrap();

    let (mut org_repo_node, _) = OneNode::init(
        NodeConfig::new(org_repo_storage.clone(), TENANT, REPO_ORG)
            .with_object_format(GitHashAlgorithm::Sha1),
    )
    .unwrap();
    org_repo_node.bring_into_service_at_current_head().unwrap();
    let org_repo_req = org_repo_node.request_context();
    let (_, iss_out) = org_repo_node
        .runtime()
        .block_on(org_repo_node.admit_issue_durable_in(
            &org_repo_req,
            &op_session(ALICE, "org-export-seed-issue"),
            &IssueCommand {
                number: IssueNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Org secret issue".into(),
                    body: "ORG_EXPORT_CANARY_9911".into(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(iss_out.outcome, DecisionOutcome::Committed { .. }));
    drop(org_repo_req);
    org_repo_node.shutdown().unwrap();

    let id_req = id_node.request_context();
    let create_account = |num: u64, principal: PrincipalId, kind: AccountKind, handle: &str| {
        let acc = AccountNumber::try_new(num).unwrap();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &op_session(ADMIN, &format!("exp-acct-{num}")),
                &AccountCommand {
                    number: acc,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.into(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        acc
    };
    let mint_creds = |acc: AccountNumber, tag: &str| -> (String, String) {
        let pat = id_node
            .runtime()
            .block_on(id_node.create_account_token_in(
                &id_req,
                &op_session(ADMIN, &format!("exp-pat-{tag}")),
                CreateAccountTokenRequest {
                    account_number: acc,
                    explicit_number: None,
                    scopes: vec!["read".into(), "source-read".into()],
                    ref_scope_spec: String::new(),
                    expires_at: None,
                    label: format!("{tag}-pat"),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            pat.outcome.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let sess_tok = generate_account_session_token();
        let snap = id_node
            .runtime()
            .block_on(id_node.read_account_in(&id_req, acc))
            .unwrap()
            .unwrap();
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &op_session(ADMIN, &format!("exp-sess-{tag}")),
                &AccountCommand {
                    number: acc,
                    expected_version: ExpectedVersion::Exactly(snap.version),
                    action: AccountAction::StartSession {
                        session_id: 1,
                        token_sha256: sha256_digest(sess_tok.as_bytes()),
                        strength_tag: AuthenticationStrength::MultiFactor.tag(),
                        issued_at: now.saturating_sub(60),
                        expires_at: now.saturating_add(86_400),
                        label: format!("{tag}-sess"),
                    },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        (pat.raw_token, sess_tok)
    };

    let org_acc = create_account(1, ORG_ACME, AccountKind::Organisation, "acme");
    let alice_acc = create_account(2, ALICE, AccountKind::Human, "alice");
    let bob_acc = create_account(3, BOB, AccountKind::Human, "bob");
    let carol_acc = create_account(4, CAROL, AccountKind::Human, "carol");
    let dave_acc = create_account(5, DAVE, AccountKind::Human, "dave");
    let empty_acc = create_account(6, EMPTY_USER, AccountKind::Human, "empty");

    let (alice_pat, alice_sess) = mint_creds(alice_acc, "alice");
    let (bob_pat, bob_sess) = mint_creds(bob_acc, "bob");
    let (carol_pat, carol_sess) = mint_creds(carol_acc, "carol");
    let (dave_pat, dave_sess) = mint_creds(dave_acc, "dave");
    let (empty_pat, empty_sess) = mint_creds(empty_acc, "empty");

    let org_num = OrganisationNumber::try_new(1).unwrap();
    for (actor, cmd, key) in [
        (
            ADMIN,
            OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::NewStream,
                action: OrganisationAction::Create {
                    slug: "acme".into(),
                    display_name: "Acme Corp".into(),
                    initial_owners: vec![ADMIN, ALICE],
                },
            },
            "exp-org-create",
        ),
        (
            ALICE,
            OrganisationCommand {
                number: org_num,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: OrganisationAction::AddMember {
                    principal: CAROL,
                    role: OrganisationRole::Member,
                },
            },
            "exp-org-add-carol",
        ),
    ] {
        let (_, term) = id_node
            .runtime()
            .block_on(id_node.admit_organisation_durable_in(
                &id_req,
                &op_session(actor, key),
                &cmd,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    // Assign REPO_ORG to ORG_ACME (defaults fail-closed Private) and grant BOB
    // direct Read collaborator on REPO_ORG to test deleted-owner AccountSession.
    let (_, term) = id_node
        .runtime()
        .block_on(id_node.assign_repository_owner_in(
            &id_req,
            &op_session(ADMIN, "exp-own-org-repo"),
            REPO_ORG,
            org_acc,
            "/acme/org-secret.git".into(),
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    let (_, term) = id_node
        .runtime()
        .block_on(id_node.grant_repository_collaborator_in(
            &id_req,
            &op_session(ORG_ACME, "exp-grant-bob-org"),
            REPO_ORG,
            bob_acc,
            CollaboratorPermission::Read,
            None,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    drop(id_req);
    id_node.shutdown().unwrap();

    let out = TempDir::new("org-and-lifecycle-out");
    let missing_repo_root = work.path().join("does-not-exist-repo");

    // 1. Outsider Dave (PAT + AccountSession) MUST fail with ReadAccessDenied
    //    BEFORE opening repository storage on disk (even with missing_repo_root).
    for (label, cred) in [
        (
            "dave-pat",
            AccountExportCredential::PersonalAccessToken(dave_pat.clone()),
        ),
        (
            "dave-sess",
            AccountExportCredential::AccountSession(dave_sess.clone()),
        ),
    ] {
        let dir = out.path().join(label);
        let err = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &missing_repo_root,
            &BTreeMap::new(),
            org_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .expect_err("outsider must be refused before opening repo storage");
        assert!(
            matches!(err, AccountExportRefusal::ReadAccessDenied { .. }),
            "{label} expected ReadAccessDenied, got {err:?}"
        );
        assert!(!dir.exists());
    }

    // 2. Org Owner Alice and Org Member Carol MUST BOTH succeed via PAT and
    //    AccountSession on ORG_ACME's private repository!
    for (label, cred) in [
        (
            "alice-org-pat",
            AccountExportCredential::PersonalAccessToken(alice_pat.clone()),
        ),
        (
            "alice-org-sess",
            AccountExportCredential::AccountSession(alice_sess.clone()),
        ),
        (
            "carol-org-pat",
            AccountExportCredential::PersonalAccessToken(carol_pat.clone()),
        ),
        (
            "carol-org-sess",
            AccountExportCredential::AccountSession(carol_sess.clone()),
        ),
    ] {
        let dir = out.path().join(label);
        let receipt = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &org_repo_storage,
            &BTreeMap::new(),
            org_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .unwrap_or_else(|e| panic!("{label} must succeed: {e}"));
        verify_manifest_files_offline(&dir, Some(receipt.manifest_sha256)).unwrap();
    }

    // 3. Zero-repository account IDOR refusal: stranger Dave (PAT + Session)
    //    must be refused when exporting empty_acc; empty_acc's own credentials
    //    (PAT + Session) succeed!
    for (label, cred) in [
        (
            "dave-empty-pat",
            AccountExportCredential::PersonalAccessToken(dave_pat),
        ),
        (
            "dave-empty-sess",
            AccountExportCredential::AccountSession(dave_sess),
        ),
    ] {
        let dir = out.path().join(label);
        let err = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &org_repo_storage,
            &BTreeMap::new(),
            empty_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .expect_err("stranger must be refused exporting zero-repo account");
        assert!(
            matches!(err, AccountExportRefusal::ReadAccessDenied { .. }),
            "{label} expected ReadAccessDenied, got {err:?}"
        );
        assert!(!dir.exists());
    }
    for (label, cred) in [
        (
            "empty-own-pat",
            AccountExportCredential::PersonalAccessToken(empty_pat.clone()),
        ),
        (
            "empty-own-sess",
            AccountExportCredential::AccountSession(empty_sess.clone()),
        ),
    ] {
        let dir = out.path().join(label);
        let receipt = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &org_repo_storage,
            &BTreeMap::new(),
            empty_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .unwrap_or_else(|e| panic!("{label} must succeed: {e}"));
        verify_manifest_files_offline(&dir, Some(receipt.manifest_sha256)).unwrap();
    }

    // 4. Remove Carol from org + deprovision empty_user + delete org_acc ->
    //    verify immediate revocations across PAT and AccountSession!
    {
        let mut id_open =
            OneNode::open_existing(NodeConfig::new(id_storage.clone(), TENANT, IDENTITY_REPO))
                .unwrap();
        id_open.bring_into_service_at_current_head().unwrap();
        let req = id_open.request_context();
        let (_, term) = id_open
            .runtime()
            .block_on(id_open.admit_organisation_durable_in(
                &req,
                &op_session(ALICE, "exp-org-remove-carol"),
                &OrganisationCommand {
                    number: org_num,
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(2).unwrap(),
                    ),
                    action: OrganisationAction::RemoveMember { principal: CAROL },
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        let deprov = id_open
            .runtime()
            .block_on(id_open.deprovision_principal_in(
                &req,
                &op_session(ADMIN, "exp-deprov-empty"),
                &DeprovisionPrincipalRequest {
                    target_principal: EMPTY_USER,
                    reason: "deprovision empty owner".into(),
                    http_credentials_files: Vec::new(),
                    ssh_deploy_keys_files: Vec::new(),
                    target_repositories: Vec::new(),
                },
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(deprov.receipt.is_complete());
        drop(req);
        id_open.shutdown().unwrap();
    }

    // Removed org member Carol immediately refused (PAT + Session); Alice twin succeeds!
    for (label, cred) in [
        (
            "carol-removed-pat",
            AccountExportCredential::PersonalAccessToken(carol_pat),
        ),
        (
            "carol-removed-sess",
            AccountExportCredential::AccountSession(carol_sess),
        ),
    ] {
        let dir = out.path().join(label);
        let err = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &org_repo_storage,
            &BTreeMap::new(),
            org_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .expect_err("removed org member must be refused");
        assert!(matches!(err, AccountExportRefusal::ReadAccessDenied { .. }));
        assert!(!dir.exists());
    }
    let alice_twin_dir = out.path().join("alice-twin-after-carol");
    let alice_twin = export_account_from_storage(
        &id_storage,
        TENANT,
        IDENTITY_REPO,
        &org_repo_storage,
        &BTreeMap::new(),
        org_acc,
        &AccountExportCredential::PersonalAccessToken(alice_pat.clone()),
        &alice_twin_dir,
        &AccountExportOptions::new(now),
    )
    .expect("remaining org owner Alice must still export");
    verify_manifest_files_offline(&alice_twin_dir, Some(alice_twin.manifest_sha256)).unwrap();

    // Deprovisioned zero-repo owner refused on both PAT and AccountSession!
    for (label, cred) in [
        (
            "empty-deprov-pat",
            AccountExportCredential::PersonalAccessToken(empty_pat),
        ),
        (
            "empty-deprov-sess",
            AccountExportCredential::AccountSession(empty_sess),
        ),
    ] {
        let dir = out.path().join(label);
        let err = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &org_repo_storage,
            &BTreeMap::new(),
            empty_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .expect_err("deprovisioned principal must be refused even on zero-repo account");
        assert!(matches!(err, AccountExportRefusal::Unauthenticated { .. }));
        assert!(!dir.exists());
    }

    // 5. Delete org_acc -> active direct collaborator Bob's AccountSession AND
    //    PAT (and Alice's PAT/Session) MUST ALL be refused with Unauthenticated!
    {
        let mut id_open =
            OneNode::open_existing(NodeConfig::new(id_storage.clone(), TENANT, IDENTITY_REPO))
                .unwrap();
        id_open.bring_into_service_at_current_head().unwrap();
        let req = id_open.request_context();
        let (_, term) = id_open
            .runtime()
            .block_on(id_open.request_account_close_in(
                &req,
                &op_session(ORG_ACME, "exp-org-close"),
                org_acc,
                now,
                now + 3_600,
                3_600,
                "delete org test".into(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        let (_, term) = id_open
            .runtime()
            .block_on(id_open.commit_account_deletion_in(
                &req,
                &op_session(ADMIN, "exp-org-delete"),
                org_acc,
                now + 3_600,
                sha256_digest(b"exp-org-delete-retention"),
                "delete org test".into(),
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        drop(req);
        id_open.shutdown().unwrap();
    }
    for (label, cred) in [
        (
            "bob-deleted-org-sess",
            AccountExportCredential::AccountSession(bob_sess),
        ),
        (
            "bob-deleted-org-pat",
            AccountExportCredential::PersonalAccessToken(bob_pat),
        ),
        (
            "alice-deleted-org-sess",
            AccountExportCredential::AccountSession(alice_sess),
        ),
        (
            "alice-deleted-org-pat",
            AccountExportCredential::PersonalAccessToken(alice_pat),
        ),
    ] {
        let dir = out.path().join(label);
        let err = export_account_from_storage(
            &id_storage,
            TENANT,
            IDENTITY_REPO,
            &org_repo_storage,
            &BTreeMap::new(),
            org_acc,
            &cred,
            &dir,
            &AccountExportOptions::new(now),
        )
        .expect_err("deleted target account must refuse collaborator and org owner sessions/PATs");
        assert!(
            matches!(err, AccountExportRefusal::Unauthenticated { .. }),
            "{label} expected Unauthenticated, got {err:?}"
        );
        assert!(!dir.exists());
    }
}
