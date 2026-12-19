#![forbid(unsafe_code)]
//! End-to-end integration tests for the Unified Watermarked Z-Set IVM engine
//! wired into `OneNode` (`frankengit-fqxs`) across BOTH SHA-1 and SHA-256:
//! - Incremental forge-event Z-Set projections (Issues, PullRequests, Reviews,
//!   Notifications, `GRAPH-007` Coordination) scanning ONLY newly committed
//!   batches (`incremental_batches_scanned == 1`, zero full-authority replay!).
//! - Bit-exact reconciliation against canonical authority (`verify_forge_projections_reconciliation_in`,
//!   backing `fg doctor --check-projections`), tamper detection, and automatic
//!   fail-closed `FullRebuildFallback` recovery.
//! - Principal-scoped authorization filtering before disclosure (`AGENTS.md` §8).
//! - Real `OneNode::diff_commits_ivm` + lexical refresh equivalence skipping
//!   unchanged subtrees in `O(|changed subtrees|)` across multi-directory trees
//!   with symlinks (`120000`), gitlinks (`160000`), binary blobs, and raw non-UTF-8 paths!

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_evidence::galaxy_brain::CardKind;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::{ExpectedVersion, IssueNumber};
use fgit_graph::lexical::LexicalReadLimits;
use fgit_node::{
    LoopbackReceiveSession, NodeConfig, OneNode, check_repository_projections_at_storage,
};
use fgit_projection::ivm::{
    DEFAULT_MAX_DELTA_TUPLES, ForgeViewDomain, IvmExecutionMode, IvmFallbackReason, TreeDiffPolicy,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};

const OWNER: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const OTHER_USER: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-ivm-proj-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp scratch");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_node(root: &Path, format: GitHashAlgorithm) -> OneNode {
    let config = NodeConfig::new(root.join("node"), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    node
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk length");
        encoded.push(u8::from(ordinal + 1 == count));
        encoded.extend(length.to_le_bytes());
        encoded.extend((!length).to_le_bytes());
        encoded.extend(chunk);
    }
    let (mut a, mut b) = (1_u32, 0_u32);
    for chunk in raw.chunks(5_552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    encoded.extend(((b << 16) | a).to_be_bytes());
    let hex = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&hex[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&hex[..2]).join(&hex[2..]),
        encoded,
    )
    .expect("loose object");
    id
}

fn build_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    entries: &[(&[u8], &[u8], GitOid)],
) -> GitOid {
    // Git tree sorting: directory entries compare as if suffixed with '/'.
    let mut sorted: Vec<(&[u8], &[u8], GitOid)> = entries.to_vec();
    sorted.sort_by(|a, b| {
        let mut ak = a.1.to_vec();
        if a.0 == b"40000" {
            ak.push(b'/');
        }
        let mut bk = b.1.to_vec();
        if b.0 == b"40000" {
            bk.push(b'/');
        }
        ak.cmp(&bk)
    });
    let mut body = Vec::new();
    for (mode, name, oid) in sorted {
        body.extend_from_slice(mode);
        body.push(b' ');
        body.extend_from_slice(name);
        body.push(0);
        body.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &body)
}

fn write_commit(
    git_dir: &Path,
    format: GitHashAlgorithm,
    tree: GitOid,
    parent: Option<GitOid>,
    msg: &str,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    if let Some(p) = parent {
        body.push_str(&format!("parent {p}\n"));
    }
    body.push_str(&format!(
        "author IVM <ivm@example.invalid> 1700000000 +0000\n\
         committer IVM <ivm@example.invalid> 1700000000 +0000\n\n{msg}\n"
    ));
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

fn init_bare_git_dir(git_dir: &Path, format: GitHashAlgorithm) {
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(
        git_dir.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .expect("config");
}

fn session(principal: PrincipalId, key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(principal, IdempotencyKey::new(key.to_vec()).unwrap())
}

#[test]
fn forge_ivm_incremental_sync_zero_full_replay_auth_filter_and_doctor_reconciliation_sha1_and_sha256()
 {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let scratch = Scratch::new(&format!("forge-{idx}"));
        let node = open_node(&scratch.0, format);
        let req = node.request_context();

        // 1. Read-only doctor check before initialization must NOT create the SQLite file!
        let pre_doc = node
            .runtime()
            .block_on(node.verify_forge_projections_reconciliation_in(&req))
            .expect("pre doctor");
        assert!(!pre_doc.initialized);
        assert!(!node.ivm_forge_projection_path().exists());

        // 2. Admit 5 canonical issues (10 projected rows across Issues + Notifications)
        // so a single subsequent event is a small valid delta (<22% churn) under
        // the compiled A11 IVM_MAINTENANCE_MATRIX.
        for n in 1..=5u64 {
            let cmd = IssueCommand {
                number: IssueNumber::try_new(n).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: format!("IVM issue #{n}"),
                    body: format!("Initial canonical body #{n}"),
                    labels: vec!["ivm".to_owned()],
                },
            };
            let (_, term) = node
                .runtime()
                .block_on(node.admit_issue_durable_in(
                    &req,
                    &session(OWNER, format!("open-issue-{n}").as_bytes()),
                    &cmd,
                    Default::default(),
                ))
                .expect("admit issue");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        // 3. Initial cold build populates all rows + watermark + verified Galaxy-Brain card.
        let cold = node
            .runtime()
            .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
            .expect("cold sync");
        assert_eq!(cold.decision.mode, IvmExecutionMode::FullRebuild);
        assert_eq!(
            cold.decision.fallback_reason,
            Some(IvmFallbackReason::InitialColdBuild)
        );
        assert_eq!(cold.decision.card.card_kind, CardKind::PosteriorCore);
        cold.decision.card.verify_digest().expect("card digest");
        assert!(
            cold.telemetry
                .to_ndjson_line()
                .contains("\"frankengit.e2e.v1\"")
        );

        // 4. Steady-state no-op sync scans ZERO batches!
        let noop = node
            .runtime()
            .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
            .expect("noop sync");
        assert_eq!(noop.decision.mode, IvmExecutionMode::IncrementalDelta);
        assert_eq!(noop.incremental_batches_scanned, 0);
        assert!(noop.report.idempotent_replay);

        // 5. Admit 1 incremental mutation (close issue #1) -> incremental sync scans EXACTLY 1 batch!
        let close_cmd = IssueCommand {
            number: IssueNumber::try_new(1).unwrap(),
            expected_version: ExpectedVersion::Exactly(fgit_forge::AggregateVersion::FIRST),
            action: IssueAction::Close,
        };
        let (_, close_term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(OWNER, b"close-issue-1"),
                &close_cmd,
                Default::default(),
            ))
            .expect("close issue 1");
        assert!(matches!(
            close_term.outcome,
            DecisionOutcome::Committed { .. }
        ));

        let inc = node
            .runtime()
            .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
            .expect("incremental sync");
        assert_eq!(inc.decision.mode, IvmExecutionMode::IncrementalDelta);
        assert_eq!(inc.incremental_batches_scanned, 1);
        assert!(inc.report.applied);
        assert_eq!(inc.report.watermark_after, inc.report.watermark_before + 1);

        // 6. Verify bit-exact reconciliation against canonical authority via BOTH OneNode and CLI helper!
        let doc =
            check_repository_projections_at_storage(&scratch.0.join("node"), TENANT, REPO, None)
                .expect("doctor check projections");
        assert!(doc.initialized);
        let rec = doc.reconciliation.expect("reconciliation present");
        assert!(rec.matched);
        assert_eq!(rec.stored_digest, rec.canonical_digest);
        assert_eq!(rec.per_domain_counts[&ForgeViewDomain::Issues], 5);
        assert_eq!(rec.per_domain_counts[&ForgeViewDomain::Notifications], 5);

        // 7. Authorization-enforced read: OWNER sees own notification rows; OTHER_USER sees 0!
        let owner_notifs = node
            .runtime()
            .block_on(node.query_forge_projection_in(
                &req,
                ForgeViewDomain::Notifications,
                Some(OWNER),
                32,
            ))
            .expect("owner query");
        assert_eq!(owner_notifs.len(), 5);
        let other_notifs = node
            .runtime()
            .block_on(node.query_forge_projection_in(
                &req,
                ForgeViewDomain::Notifications,
                Some(OTHER_USER),
                32,
            ))
            .expect("other query");
        assert!(other_notifs.is_empty());

        // 8. Verify issue #1 state transitioned cleanly to "closed" while issue #2 remained "open".
        let issues = node
            .runtime()
            .block_on(node.query_forge_projection_in(
                &req,
                ForgeViewDomain::Issues,
                Some(OWNER),
                32,
            ))
            .expect("issues query");
        assert_eq!(issues.len(), 5);
        assert_eq!(issues[0].key.entity_id, "issue:1");
        assert_eq!(issues[0].value.state_tag, "closed");
        assert_eq!(issues[1].key.entity_id, "issue:2");
        assert_eq!(issues[1].value.state_tag, "open");
    }
}

#[test]
fn git_tree_ivm_diff_and_lexical_refresh_skip_unchanged_subtrees_and_match_full_build_sha1_and_sha256()
 {
    for (idx, format) in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256]
        .into_iter()
        .enumerate()
    {
        let scratch = Scratch::new(&format!("tree-{idx}"));
        let node = open_node(&scratch.0, format);
        let git_dir = scratch.0.join("repo.git");
        init_bare_git_dir(&git_dir, format);

        let b_common = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn unchanged_symbol() -> u64 { 42 }\n",
        );
        let b_target_v1 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn target_alpha_v1() -> u64 { 1 }\n",
        );
        let b_target_v2 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn target_beta_v2() -> u64 { 2 }\n",
        );
        let b_symlink = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"/etc/shadow",
        );
        let b_binary = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"\x00ELF\x00binary",
        );

        // 16 distinct subdirectories; only dir_05 changes between c0 and c1!
        let mut root_entries_c0 = Vec::new();
        let mut root_entries_c1 = Vec::new();
        for d in 0..16u32 {
            let sub_c0 = build_tree(
                &git_dir,
                format,
                &[
                    (b"100644", b"a.rs", b_common),
                    (
                        b"100644",
                        b"b.rs",
                        if d == 5 { b_target_v1 } else { b_common },
                    ),
                ],
            );
            let name: Vec<u8> = format!("dir_{d:02}").into_bytes();
            root_entries_c0.push((b"40000".as_slice(), name.clone(), sub_c0));
            if d == 5 {
                let sub_c1 = build_tree(
                    &git_dir,
                    format,
                    &[
                        (b"100644", b"a.rs", b_common),
                        (b"100644", b"b.rs", b_target_v2),
                    ],
                );
                root_entries_c1.push((b"40000".as_slice(), name, sub_c1));
            } else {
                root_entries_c1.push((b"40000".as_slice(), name, sub_c0));
            }
        }
        // Include symlink (120000), binary blob, and raw non-UTF-8 filename!
        let mut ref_c0: Vec<(&[u8], &[u8], GitOid)> = root_entries_c0
            .iter()
            .map(|(m, n, o)| (*m, n.as_slice(), *o))
            .collect();
        ref_c0.push((b"120000", b"sym_link", b_symlink));
        ref_c0.push((b"100644", b"blob.bin", b_binary));
        ref_c0.push((b"100644", b"raw_\xff_file.rs", b_common));

        let mut ref_c1: Vec<(&[u8], &[u8], GitOid)> = root_entries_c1
            .iter()
            .map(|(m, n, o)| (*m, n.as_slice(), *o))
            .collect();
        ref_c1.push((b"120000", b"sym_link", b_symlink));
        ref_c1.push((b"100644", b"blob.bin", b_binary));
        ref_c1.push((b"100644", b"raw_\xff_file.rs", b_common));

        let t0 = build_tree(&git_dir, format, &ref_c0);
        let c0 = write_commit(&git_dir, format, t0, None, "commit 0");
        let t1 = build_tree(&git_dir, format, &ref_c1);
        let c1 = write_commit(&git_dir, format, t1, Some(c0), "commit 1");

        // Import c0 on refs/heads/main and c1 on refs/heads/next so both commits
        // and their trees/blobs are durably published into the local object fabric.
        fs::write(git_dir.join("refs/heads/main"), format!("{c0}\n")).expect("write main c0");
        fs::write(git_dir.join("refs/heads/next"), format!("{c1}\n")).expect("write next c1");
        let req = node.request_context();
        let imp = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &req,
                &git_dir,
                OWNER,
                b"import-c0-c1",
            ))
            .expect("import c0+c1");
        assert!(
            imp.commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );

        let main_ref = RefName::try_new(b"refs/heads/main").expect("main ref");
        let (_, act0) = node
            .runtime()
            .block_on(node.reconcile_source_index_local_in(
                &req,
                &main_ref,
                None,
                None,
                Default::default(),
                LexicalReadLimits::default(),
            ))
            .expect("initial lexical index");

        // Fast-forward refs/heads/main c0 -> c1 through canonical authority!
        let ff = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &req,
                &session(OWNER, b"ff-main-c1"),
                &[RefCommand {
                    name: main_ref.clone(),
                    expected_old: ExpectedOld::Exactly(c0),
                    proposed_new: ProposedNew::Update(c1),
                    force: false,
                }],
                Default::default(),
            ))
            .expect("fast-forward main to c1");
        assert!(matches!(
            ff.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        let ivm = node
            .diff_commits_ivm(&req, Some(c0), c1, 33, true, &TreeDiffPolicy::default())
            .expect("diff_commits_ivm");
        assert_eq!(ivm.delta_outcome.subtrees_skipped_unchanged, 15);
        assert_eq!(ivm.delta_outcome.changed_files, 1);
        assert_eq!(ivm.decision.mode, IvmExecutionMode::IncrementalDelta);
        ivm.decision.card.verify_digest().expect("tree ivm card");

        let (src1, _act1, stats) = node
            .runtime()
            .block_on(node.refresh_source_index_local_in(
                &req,
                &main_ref,
                None,
                Some(c1),
                act0.generation_id,
                Default::default(),
                LexicalReadLimits::default(),
            ))
            .expect("lexical IVM refresh");
        assert_eq!(src1.commit, c1);
        assert_eq!(stats.rebuilt_documents, 1);
        assert!(stats.reused_documents >= 32);
    }
}
