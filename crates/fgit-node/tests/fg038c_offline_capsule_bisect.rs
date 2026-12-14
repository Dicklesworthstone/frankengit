#![forbid(unsafe_code)]

//! FG-038c real-node integration evidence (`frankengit-fg038c-bisection-evidence-mtpu`):
//!
//! Proves across BOTH SHA-1 and SHA-256 on real `OneNode` storage (zero mocks,
//! zero external `git`):
//! 1. Multi-decision history -> `checkpoint_repository_in` -> post-checkpoint
//!    suffix mutations (issues, PRs, refs, policy epoch bump, accounts,
//!    collaborator grant & revoke, principal deprovision).
//! 2. `fg backup export` -> move original node & source aside (clean offline
//!    environment) -> `fg backup verify` -> `fg backup restore`.
//! 3. Offline `snapshot_history_in`, `read_pull_requests_at_historical_head_in`
//!    (across checkpoint + policy epoch transitions!), `bisect_forge_trusted_local_in`
//!    (monotone policy threshold + non-monotone multi-flip issue/PR/ref) produce
//!    byte-identical answers and JSON receipts matching the pre-export live node.
//! 4. Current authorization (`check_historical_snapshot_read_access_in`) refuses
//!    revoked collaborator and deprovisioned principal fail-closed on BOTH live
//!    and restored offline nodes while owner retains historical inspection with
//!    historical `policy_epoch` visible as data.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::{IdempotencyKey, TerminalOutcome};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::ExpectedVersion;
use fgit_forge::aggregate::{AccountNumber, AggregateVersion, IssueNumber, PullRequestNumber};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::issue::{IssueAction, IssueCommand, IssueState};
use fgit_forge::event::protection::{ProtectionCommand, ReviewProtection};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::repository_access::{CollaboratorPermission, RepositoryVisibility};
use fgit_forge::snapshot::{
    PositionTarget, SnapshotLimits, SnapshotRefusal, project_snapshot_from_history,
};
use fgit_node::outcome_checkpoint::RepositoryCheckpointLimits;
use fgit_node::source_retrieval::backup;
use fgit_node::source_retrieval::bisection::{Predicate, PullState, Query};
use fgit_node::{DeprovisionPrincipalRequest, LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::vocabulary::DecisionOutcome;
use fgit_types::{
    DecisionSequence, GitHashAlgorithm, GitOid, HeadGeneration, PolicyEpoch, PrincipalId, RefName,
    RepositoryId, TenantId,
};

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "fg038c-node-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn committed(outcome: TerminalOutcome) -> DecisionSequence {
    assert!(
        matches!(outcome.outcome, DecisionOutcome::Committed { .. }),
        "expected committed outcome, got {:?}",
        outcome.outcome
    );
    outcome.decision_sequence
}

fn session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("key"),
    )
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    label: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{label} {}\0", body.len()).as_bytes(), body].concat();
    let len = u16::try_from(raw.len()).expect("small fixture object");
    let mut encoded = vec![0x78, 0x01, 0x01];
    encoded.extend_from_slice(&len.to_le_bytes());
    encoded.extend_from_slice(&(!len).to_le_bytes());
    encoded.extend_from_slice(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    encoded.extend_from_slice(&((b << 16) | a).to_be_bytes());
    let text = id.to_string();
    let dir = git_dir.join("objects").join(&text[..2]);
    fs::create_dir_all(&dir).expect("objects dir");
    fs::write(dir.join(&text[2..]), encoded).expect("write loose object");
    id
}

fn seed_source_git_dir(root: &Path, format: GitHashAlgorithm) -> (PathBuf, GitOid, GitOid) {
    let git_dir = root.join("source-git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    if format == GitHashAlgorithm::Sha256 {
        fs::write(
            git_dir.join("config"),
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
        )
        .expect("config");
    }
    let blob1 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"v1\n");
    let blob2 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"v2\n");
    let tree1 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Tree,
        "tree",
        &[b"100644 README\0".as_slice(), blob1.as_bytes()].concat(),
    );
    let tree2 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Tree,
        "tree",
        &[b"100644 README\0".as_slice(), blob2.as_bytes()].concat(),
    );
    let main_tip = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        format!(
            "tree {tree1}\nauthor FG038C <fg038c@example.invalid> 1 +0000\ncommitter FG038C <fg038c@example.invalid> 1 +0000\n\nbase\n"
        )
        .as_bytes(),
    );
    let topic_tip = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        format!(
            "tree {tree2}\nparent {main_tip}\nauthor FG038C <fg038c@example.invalid> 2 +0000\ncommitter FG038C <fg038c@example.invalid> 2 +0000\n\ntopic\n"
        )
        .as_bytes(),
    );
    fs::write(git_dir.join("refs/heads/main"), format!("{main_tip}\n")).expect("main ref");
    fs::write(git_dir.join("refs/heads/topic"), format!("{topic_tip}\n")).expect("topic ref");
    (git_dir, main_tip, topic_tip)
}

fn extract_json_string_field(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in {json}"))
        + needle.len();
    let end = json[start..]
        .find('"')
        .unwrap_or_else(|| panic!("unterminated string for {key}"));
    json[start..start + end].to_owned()
}

fn run_offline_capsule_and_bisection_roundtrip(format: GitHashAlgorithm) {
    let fmt_label = match format {
        GitHashAlgorithm::Sha1 => "sha1",
        GitHashAlgorithm::Sha256 => "sha256",
    };
    let scratch = ScratchDir::new(fmt_label);
    let live_root = scratch.path().join("live-node");
    let archive_path = scratch.path().join("exported-capsule.fgsrc");
    let verify_scratch = scratch.path().join("verify-scratch");
    let restored_root = scratch.path().join("restored-offline");

    let tenant = TenantId::from_bytes([0x11; 16]);
    let repo = RepositoryId::from_bytes([0x22; 16]);
    let owner = PrincipalId::from_bytes([0x33; 16]);
    let collab = PrincipalId::from_bytes([0x44; 16]);
    let deprov = PrincipalId::from_bytes([0x55; 16]);

    let (git_dir, main_tip, topic_tip) = seed_source_git_dir(scratch.path(), format);

    let (mut node, _) = OneNode::init(
        NodeConfig::new(live_root.clone(), tenant, repo)
            .with_object_format(format)
            .with_worker_threads(2),
    )
    .expect("init live node");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("bring live node into service");
    let req = node.request_context();

    // 1. Import commits/refs (decision 1).
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(&req, &git_dir, owner, b"fg038c-imp"))
        .expect("import source git");
    let import_seq = committed(imported.commands.into_iter().last().expect("cmd").terminal);

    // 2. Multi-flip issue lifecycle: open -> close -> (checkpoint) -> reopen -> close.
    let issue_open_seq = committed(
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(owner, "iss-1"),
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: "Historical bisection probe".to_owned(),
                        body: "Multi-flip issue".to_owned(),
                        labels: Vec::new(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("open issue")
            .1,
    );
    let issue_close_1_seq = committed(
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(owner, "iss-2"),
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    action: IssueAction::Close,
                },
                AdmissionLimits::default(),
            ))
            .expect("close issue 1")
            .1,
    );

    // 3. Open PR #1 before checkpoint.
    let pr_data = PullRequestData {
        source_ref: RefName::try_new(b"refs/heads/topic").expect("topic"),
        target_ref: RefName::try_new(b"refs/heads/main").expect("main"),
        source_tip: topic_tip,
        target_tip: main_tip,
        title: "Offline capsule PR".to_owned(),
        body: "Verify historical PR across checkpoint".to_owned(),
    };
    let pr_open_seq = committed(
        node.runtime()
            .block_on(node.admit_pull_request_durable_in(
                &req,
                &session(owner, "pr-1"),
                &PullRequestCommand {
                    number: PullRequestNumber::FIRST,
                    expected_version: ExpectedVersion::NewStream,
                    action: PullRequestAction::Open,
                    data: pr_data.clone(),
                },
                AdmissionLimits::default(),
            ))
            .expect("open pr")
            .1,
    );

    // 4. Activate FullClosure repository checkpoint mid-history!
    let cp = node
        .runtime()
        .block_on(node.checkpoint_repository_in(&req, RepositoryCheckpointLimits::default()))
        .expect("checkpoint repository");
    assert!(cp.published);

    // 5. Post-checkpoint suffix mutations:
    //    - policy epoch bump (1 -> 2),
    //    - issue reopen & second close,
    //    - PR close,
    //    - accounts + private repo + collaborator grant & revoke + principal deprovision.
    let policy_bump_seq = committed(
        node.runtime()
            .block_on(node.admit_review_protection_durable_in(
                &req,
                &session(owner, "prot-1"),
                &ProtectionCommand {
                    expected_version: ExpectedVersion::NewStream,
                    expected_epoch: PolicyEpoch::try_new(1).expect("e1"),
                    protection: ReviewProtection {
                        administrators: vec![owner],
                        branches: Vec::new(),
                        ref_policy: None,
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("install review protection")
            .1,
    );
    let issue_reopen_seq = committed(
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(owner, "iss-3"),
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(2).expect("v2"),
                    ),
                    action: IssueAction::Reopen,
                },
                AdmissionLimits::default(),
            ))
            .expect("reopen issue")
            .1,
    );
    let issue_close_2_seq = committed(
        node.runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(owner, "iss-4"),
                &IssueCommand {
                    number: IssueNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(3).expect("v3"),
                    ),
                    action: IssueAction::Close,
                },
                AdmissionLimits::default(),
            ))
            .expect("close issue 2")
            .1,
    );
    let pr_close_seq = committed(
        node.runtime()
            .block_on(node.admit_pull_request_durable_in(
                &req,
                &session(owner, "pr-2"),
                &PullRequestCommand {
                    number: PullRequestNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    action: PullRequestAction::Close,
                    data: pr_data,
                },
                AdmissionLimits::default(),
            ))
            .expect("close pr")
            .1,
    );

    let acct1 = AccountNumber::try_new(1).expect("acct 1");
    let acct2 = AccountNumber::try_new(2).expect("acct 2");
    committed(
        node.runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &session(owner, "acct-owner"),
                &AccountCommand {
                    number: acct1,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal: owner,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: "owner".to_owned(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("owner account")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.admit_account_durable_in(
                &req,
                &session(owner, "acct-collab"),
                &AccountCommand {
                    number: acct2,
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal: collab,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: "collab".to_owned(),
                        },
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("collab account")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.assign_repository_owner_in(
                &req,
                &session(owner, "own-repo"),
                repo,
                acct1,
                "/owner/repo.git".to_owned(),
                AdmissionLimits::default(),
            ))
            .expect("assign repo")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.set_repository_visibility_in(
                &req,
                &session(owner, "set-priv"),
                repo,
                RepositoryVisibility::Private,
                None,
                AdmissionLimits::default(),
            ))
            .expect("set private")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.grant_repository_collaborator_in(
                &req,
                &session(owner, "grant-collab"),
                repo,
                acct2,
                CollaboratorPermission::Read,
                None,
                AdmissionLimits::default(),
            ))
            .expect("grant collab")
            .1,
    );
    committed(
        node.runtime()
            .block_on(node.revoke_repository_collaborator_in(
                &req,
                &session(owner, "revoke-collab"),
                repo,
                acct2,
                None,
                AdmissionLimits::default(),
            ))
            .expect("revoke collab")
            .1,
    );
    let deprov_res = node
        .runtime()
        .block_on(node.deprovision_principal_in(
            &req,
            &session(owner, "deprov"),
            &DeprovisionPrincipalRequest {
                target_principal: deprov,
                reason: "offboarded".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            AdmissionLimits::default(),
        ))
        .expect("deprovision");
    assert!(deprov_res.receipt.containment_failures.is_empty());

    // Capture live baselines BEFORE export!
    let live_history = node
        .runtime()
        .block_on(node.snapshot_history_in(&req))
        .expect("live history");
    let live_admission = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("live admission");
    let live_pre_cp_snap = project_snapshot_from_history(
        PositionTarget::Decision(pr_open_seq),
        live_admission.basis().id(),
        live_admission.basis().body(),
        &[],
        &live_history,
        &BTreeMap::new(),
        &SnapshotLimits::default(),
    )
    .expect("live pre-cp snapshot");
    assert_eq!(live_pre_cp_snap.historical_policy_epoch.get(), 1);
    let live_pre_cp_prs = node
        .runtime()
        .block_on(node.read_pull_requests_at_historical_head_in(
            &req,
            &Default::default(),
            0,
            10,
            live_pre_cp_snap.effective_head_id,
        ))
        .expect("live pre-checkpoint PR read across checkpoint & policy epoch");
    assert_eq!(live_pre_cp_prs.pull_requests.len(), 1);

    // Live bisection queries (policy threshold, multi-flip issue, closed PR, ref).
    let q_policy = Query::new(
        DecisionSequence::try_new(1).expect("1"),
        Predicate::PolicyAtLeast(PolicyEpoch::try_new(2).expect("e2")),
    );
    let q_issue_1 = Query::new(
        DecisionSequence::try_new(1).expect("1"),
        Predicate::IssueState {
            number: IssueNumber::FIRST,
            state: IssueState::Closed,
        },
    );
    let q_issue_2 = Query::new(
        issue_reopen_seq,
        Predicate::IssueState {
            number: IssueNumber::FIRST,
            state: IssueState::Closed,
        },
    );
    let q_pr_closed = Query::new(
        DecisionSequence::try_new(1).expect("1"),
        Predicate::PullRequestState {
            number: PullRequestNumber::FIRST,
            state: PullState::Closed,
        },
    );
    let q_ref = Query::new(
        DecisionSequence::try_new(1).expect("1"),
        Predicate::RefEquals {
            name: RefName::try_new(b"refs/heads/main").expect("main"),
            target: main_tip,
        },
    );

    let live_policy = node
        .runtime()
        .block_on(node.bisect_forge_trusted_local_in(&req, &q_policy))
        .expect("live policy bisect");
    let live_issue_1 = node
        .runtime()
        .block_on(node.bisect_forge_trusted_local_in(&req, &q_issue_1))
        .expect("live issue 1 bisect");
    let live_issue_2 = node
        .runtime()
        .block_on(node.bisect_forge_trusted_local_in(&req, &q_issue_2))
        .expect("live issue 2 bisect");
    let live_pr = node
        .runtime()
        .block_on(node.bisect_forge_trusted_local_in(&req, &q_pr_closed))
        .expect("live pr bisect");
    let live_ref = node
        .runtime()
        .block_on(node.bisect_forge_trusted_local_in(&req, &q_ref))
        .expect("live ref bisect");

    assert_eq!(live_policy.search.transition_found, Some(policy_bump_seq));
    assert_eq!(
        live_issue_1.search.transition_found,
        Some(issue_close_1_seq)
    );
    assert_eq!(
        live_issue_2.search.transition_found,
        Some(issue_close_2_seq)
    );
    assert_eq!(live_pr.search.transition_found, Some(pr_close_seq));
    assert_eq!(live_ref.search.transition_found, Some(import_seq));
    assert!(issue_open_seq < issue_close_1_seq);

    // Current authorization checks on live node before export.
    assert!(
        node.runtime()
            .block_on(node.check_historical_snapshot_read_access_in(&req, owner))
            .is_ok()
    );
    assert!(matches!(
        node.runtime()
            .block_on(node.check_historical_snapshot_read_access_in(&req, collab)),
        Err(SnapshotRefusal::AccessDenied { .. })
    ));
    assert!(matches!(
        node.runtime()
            .block_on(node.check_historical_snapshot_read_access_in(&req, deprov)),
        Err(SnapshotRefusal::AccessDenied { .. })
    ));

    node.shutdown().expect("shutdown live node before export");

    // 6. Export immutable capsule archive via `fg backup export`.
    let mut export_out = Vec::new();
    backup::run(
        &[
            "export".to_owned(),
            live_root.to_string_lossy().into_owned(),
            archive_path.to_string_lossy().into_owned(),
            tenant.to_string(),
            repo.to_string(),
            "--trusted-local".to_owned(),
            "--object-format".to_owned(),
            fmt_label.to_owned(),
        ],
        &mut export_out,
    )
    .expect("backup export");
    let export_json = String::from_utf8(export_out).expect("utf8 export receipt");
    let archive_sha = extract_json_string_field(&export_json, "sha256");

    // 7. Isolate offline environment: rename original node and source git dir aside.
    fs::rename(&live_root, scratch.path().join("live-node.isolated")).expect("isolate live node");
    fs::rename(&git_dir, scratch.path().join("source-git.isolated")).expect("isolate source git");
    assert!(!live_root.exists() && !git_dir.exists());

    // 8. Verify archive digest & restore into clean directory with distinct instance.
    let mut verify_out = Vec::new();
    backup::run(
        &[
            "verify".to_owned(),
            archive_path.to_string_lossy().into_owned(),
            verify_scratch.to_string_lossy().into_owned(),
            "--trusted-local".to_owned(),
            "--expected-sha256".to_owned(),
            archive_sha.clone(),
            "--verification-instance".to_owned(),
            "901".to_owned(),
        ],
        &mut verify_out,
    )
    .expect("backup verify");
    let mut restore_out = Vec::new();
    backup::run(
        &[
            "restore".to_owned(),
            archive_path.to_string_lossy().into_owned(),
            restored_root.to_string_lossy().into_owned(),
            "--trusted-local".to_owned(),
            "--expected-sha256".to_owned(),
            archive_sha,
            "--destination-instance".to_owned(),
            "902".to_owned(),
        ],
        &mut restore_out,
    )
    .expect("backup restore");

    // 9. Open restored offline node and prove byte-identical snapshots, PRs across checkpoint,
    //    bisection receipts, and current-policy authorization!
    let mut restored = OneNode::open_existing(
        NodeConfig::new(restored_root.clone(), tenant, repo)
            .with_object_format(format)
            .with_worker_threads(2),
    )
    .expect("open restored offline node");
    let r_req = restored.request_context();
    let r_head = restored
        .runtime()
        .block_on(restored.authenticate_authority_head_in(&r_req))
        .expect("restored head");
    restored
        .bring_into_service(r_head.receipt().generation())
        .expect("bring restored node into service");

    let restored_history = restored
        .runtime()
        .block_on(restored.snapshot_history_in(&r_req))
        .expect("restored history");
    let restored_admission = restored
        .runtime()
        .block_on(restored.materialize_admission_in(&r_req))
        .expect("restored admission");
    let restored_pre_cp_snap = project_snapshot_from_history(
        PositionTarget::Decision(pr_open_seq),
        restored_admission.basis().id(),
        restored_admission.basis().body(),
        &[],
        &restored_history,
        &BTreeMap::new(),
        &SnapshotLimits::default(),
    )
    .expect("restored pre-cp snapshot");
    assert_eq!(restored_pre_cp_snap, live_pre_cp_snap);

    let restored_pre_cp_prs = restored
        .runtime()
        .block_on(restored.read_pull_requests_at_historical_head_in(
            &r_req,
            &Default::default(),
            0,
            10,
            restored_pre_cp_snap.effective_head_id,
        ))
        .expect("restored pre-checkpoint PR read");
    assert_eq!(
        restored_pre_cp_prs.pull_requests,
        live_pre_cp_prs.pull_requests
    );

    for (label, query, live_report) in [
        ("policy", &q_policy, &live_policy),
        ("issue_1", &q_issue_1, &live_issue_1),
        ("issue_2", &q_issue_2, &live_issue_2),
        ("pr_closed", &q_pr_closed, &live_pr),
        ("ref_equals", &q_ref, &live_ref),
    ] {
        let offline_1 = restored
            .runtime()
            .block_on(restored.bisect_forge_trusted_local_in(&r_req, query))
            .unwrap_or_else(|e| panic!("offline bisect {label}: {e}"));
        let offline_2 = restored
            .runtime()
            .block_on(restored.bisect_forge_trusted_local_in(&r_req, query))
            .unwrap_or_else(|e| panic!("offline bisect repeat {label}: {e}"));
        assert_eq!(
            offline_1.to_json(),
            live_report.to_json(),
            "{fmt_label}/{label}: offline capsule bisection receipt must be byte-identical to live"
        );
        assert_eq!(
            offline_1.to_json(),
            offline_2.to_json(),
            "{fmt_label}/{label}: repeated offline bisection must be deterministic"
        );
    }

    // Current authorization STILL prevents revoked historical disclosure offline!
    assert!(
        restored
            .runtime()
            .block_on(restored.check_historical_snapshot_read_access_in(&r_req, owner))
            .is_ok()
    );
    assert!(matches!(
        restored
            .runtime()
            .block_on(restored.check_historical_snapshot_read_access_in(&r_req, collab)),
        Err(SnapshotRefusal::AccessDenied { .. })
    ));
    assert!(matches!(
        restored
            .runtime()
            .block_on(restored.check_historical_snapshot_read_access_in(&r_req, deprov)),
        Err(SnapshotRefusal::AccessDenied { .. })
    ));

    restored.shutdown().expect("shutdown restored node");
}

#[test]
fn offline_capsule_checkpoint_suffix_and_bisection_match_live_in_sha1_and_sha256() {
    run_offline_capsule_and_bisection_roundtrip(GitHashAlgorithm::Sha1);
    run_offline_capsule_and_bisection_roundtrip(GitHashAlgorithm::Sha256);
}
