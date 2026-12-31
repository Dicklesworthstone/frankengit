#![forbid(unsafe_code)]

//! Companion E2E & Algebraic-Equivalence Campaign for the Unified Z-Set IVM
//! Engine (`frankengit-2fbv`, `A2-T`).
//!
//! Strictly `#![forbid(unsafe_code)]`, zero floating point, zero `#[allow]`.
//! Covers:
//! 1. 50-step scripted history in BOTH SHA-1 and SHA-256 mixing Git tree
//!    additions, edits, deletions, directory renames, 2-parent merges, and
//!    non-ancestor force-pushes with canonical forge issues, PRs, notifications,
//!    and `GRAPH-007` coordination events — verifying 100% byte-identical parity
//!    against a clean full-rebuild oracle after EVERY step;
//! 2. Real 6,645-file dogfood-shape repository 1-commit 3-file-edit incremental
//!    refresh benchmark across SHA-1 & SHA-256 (5 raw A/A samples + p95 vs full
//!    rebuild, verifying `ivm_mode == incremental_delta`, `changed_files == 3`,
//!    new token immediately found, and retracted token absent);
//! 3. Real child-process `SIGKILL` mid-delta-apply crash/recovery proving atomic
//!    SQLite rollback & idempotent exact convergence with zero duplicate rows;
//! 4. Corrupt SQLite projection + missing-watermark/tampered-row fail-closed
//!    `full_rebuild_fallback`;
//! 5. Pre-allocation delta-budget ceiling (`|Δ| > max_delta_tuples`) triggering
//!    `full_rebuild_fallback`;
//! 6. Cross-principal and post-revocation zero-disclosure authorization checks.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use fgit_admission::AdmissionLimits;
use fgit_agent::{
    CapabilityGrantPolicyMode, ClassSet, LogicalTime, OperationClass,
    revocation_id_to_capability_id,
};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{
    CapabilityToken, ChainCaveat, DsseEd25519SigningKey, GitObjectKind, RootCapabilityParams,
    git_object_id, sha1_digest, sha256_digest, submission_revocable_ids,
};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::notification::{
    NotificationAction, NotificationCommand, NotificationMode, NotificationTarget,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::source_search::SearchLimits;
use fgit_forge::source_symbols::{MAX_SYMBOL_WORK, SymbolMatchMode, SymbolQuery};
use fgit_forge::{AggregateVersion, ExpectedVersion, IssueNumber, PullRequestNumber};
use fgit_git_object::ParseLimits;
use fgit_graph::lexical::{LexicalChannel, LexicalQuery, LexicalQueryLimits, LexicalReadLimits};
use fgit_node::source_retrieval::command_budget::OperatorDeadline;
use fgit_node::{LoopbackReceiveSession, NodeCapabilityAdmissionExpectation, NodeConfig, OneNode};
use fgit_projection::identity::ProjectionPosition;
use fgit_projection::ivm::{
    DEFAULT_MAX_DELTA_TUPLES, ForgeDeltaBatch, ForgeRowKey, ForgeRowValue, ForgeViewDomain,
    IvmExecutionMode, IvmFallbackReason, IvmProjectionStore, TreeDiffPolicy, ZSetDelta,
};
use fgit_resource::{Grade, ResourceVector};
use fgit_runtime::BudgetClass;
use fgit_types::{
    DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId,
    RefName, RepositoryId, TenantId,
};
use fgit_wire::receive::{ReceiveContext, ReceiveLimits, SignedPushProfile};
use fgit_wire::{Capabilities, GitObjectFormat, Packet, WireLimits, encode_packets};

/// Publishes a non-ancestor root commit pointing at an already-stored tree
/// onto `refs/heads/main` through the node's real pack-receive admission path.
fn force_push_root_commit_loopback(
    node: &OneNode,
    git_dir: &Path,
    format: GitHashAlgorithm,
    old_tip: GitOid,
    tree: GitOid,
    msg: &str,
    ts: u64,
    key: &str,
) -> GitOid {
    let body = format!(
        "tree {tree}\nauthor A2T <a2t@example.invalid> {ts} +0000\n\
         committer A2T <a2t@example.invalid> {ts} +0000\n\n{msg}\n"
    );
    let new_commit = write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    );
    let size = u16::try_from(body.len()).expect("commit body fits in u16");
    let mut pack = b"PACK\0\0\0\x02\0\0\0\x01".to_vec();
    let mut header = vec![(1 << 4) | (size & 0x0f) as u8];
    let mut remaining = size >> 4;
    while remaining != 0 {
        *header.last_mut().expect("non-empty header") |= 0x80;
        header.push((remaining & 0x7f) as u8);
        remaining >>= 7;
    }
    pack.extend(header);
    pack.extend([0x78, 0x01, 0x01]);
    pack.extend(size.to_le_bytes());
    pack.extend((!size).to_le_bytes());
    pack.extend(body.as_bytes());
    let (a, b) = body.bytes().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
    pack.extend(((b << 16) | a).to_be_bytes());
    let (wire_format, name) = match format {
        GitHashAlgorithm::Sha1 => (GitObjectFormat::Sha1, "sha1"),
        GitHashAlgorithm::Sha256 => (GitObjectFormat::Sha256, "sha256"),
    };
    let trailer = match format {
        GitHashAlgorithm::Sha1 => sha1_digest(&pack).to_vec(),
        GitHashAlgorithm::Sha256 => sha256_digest(&pack).to_vec(),
    };
    pack.extend(trailer);

    let command =
        format!("{old_tip} {new_commit} refs/heads/main\0report-status object-format={name}");
    let mut input = encode_packets(
        &[Packet::Data(command.into_bytes()), Packet::Flush],
        &WireLimits::default(),
    )
    .expect("encode receive-pack command");
    input.extend(pack);

    let limits = ReceiveLimits::default();
    let context = ReceiveContext::new(
        wire_format,
        Capabilities::parse_v1(
            format!("report-status delete-refs object-format={name}").as_bytes(),
            &limits.wire,
        )
        .expect("parse receive capabilities"),
        limits,
        SignedPushProfile::Refuse,
    )
    .expect("construct ReceiveContext");
    let req = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&req))
        .expect("materialize admission for force-push");
    let mut live = || true;
    let adv = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &req,
            &session(OWNER, key.as_bytes()),
            &materialized,
            context,
            &input,
            ParseLimits {
                tree_reference_bytes: format.digest_len(),
                ..ParseLimits::default()
            },
            AdmissionLimits::default(),
            &mut live,
        ))
        .expect("force-push non-ancestor pack rewrite on main");
    assert!(
        adv.commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. })),
        "force-push command refused: {:?}",
        adv.commands
    );
    new_commit
}

const OWNER: PrincipalId = PrincipalId::from_bytes([0x41; 16]);
const OTHER_USER: PrincipalId = PrincipalId::from_bytes([0x42; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x61; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x62; 16]);
const ISSUER_SEED: [u8; 32] = [0x51; 32];
const EK1_SEED: [u8; 32] = [0x52; 32];
const EK2_SEED: [u8; 32] = [0x53; 32];
const ROOT_CAP_ID: [u8; 16] = [0x09; 16];
const REQ_BINDING: [u8; 32] = [0x88; 32];

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-ivm-a2t-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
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
    let config = NodeConfig::new(root.to_path_buf(), TENANT, REPO)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init_with_agent_revocations(config).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("auth head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    node
}

fn session(principal: PrincipalId, key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(principal, IdempotencyKey::new(key.to_vec()).unwrap())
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

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    header_name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let hex = id.to_string();
    let obj_path = git_dir.join("objects").join(&hex[..2]).join(&hex[2..]);
    if obj_path.exists() {
        return id;
    }
    let raw = [format!("{header_name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("chunk len");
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
    fs::create_dir_all(obj_path.parent().expect("obj dir")).expect("create obj dir");
    fs::write(&obj_path, encoded).expect("write loose obj");
    id
}

fn build_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    entries: &[(&[u8], &[u8], GitOid)],
) -> GitOid {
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
    parents: &[GitOid],
    msg: &str,
    ts: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for p in parents {
        body.push_str(&format!("parent {p}\n"));
    }
    body.push_str(&format!(
        "author A2T <a2t@example.invalid> {ts} +0000\n\
         committer A2T <a2t@example.invalid> {ts} +0000\n\n{msg}\n"
    ));
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

/// Renders a recursive Git tree from a map of `dir/file -> blob_oid`.
fn build_nested_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    files: &BTreeMap<(String, String), GitOid>,
) -> GitOid {
    let mut by_dir: BTreeMap<String, Vec<(String, GitOid)>> = BTreeMap::new();
    for ((dir, file), oid) in files {
        by_dir
            .entry(dir.clone())
            .or_default()
            .push((file.clone(), *oid));
    }
    let mut root_entries: Vec<(Vec<u8>, GitOid)> = Vec::new();
    for (dir, entries) in by_dir {
        let refs: Vec<(&[u8], &[u8], GitOid)> = entries
            .iter()
            .map(|(f, o)| (b"100644".as_slice(), f.as_bytes(), *o))
            .collect();
        let sub = build_tree(git_dir, format, &refs);
        root_entries.push((dir.into_bytes(), sub));
    }
    let root_refs: Vec<(&[u8], &[u8], GitOid)> = root_entries
        .iter()
        .map(|(d, o)| (b"40000".as_slice(), d.as_slice(), *o))
        .collect();
    build_tree(git_dir, format, &root_refs)
}

fn snapshot_all_forge_domains(
    node: &OneNode,
    principal: Option<PrincipalId>,
) -> BTreeMap<ForgeViewDomain, Vec<(String, String, String, u64)>> {
    let req = node.request_context();
    let mut out = BTreeMap::new();
    for domain in ForgeViewDomain::ALL {
        let rows = node
            .runtime()
            .block_on(node.query_forge_projection_in(&req, domain, principal, 256))
            .expect("query forge projection");
        let projected: Vec<(String, String, String, u64)> = rows
            .into_iter()
            .map(|r| {
                (
                    r.key.entity_id,
                    r.key.scope_key,
                    r.value.state_tag,
                    r.value.version,
                )
            })
            .collect();
        out.insert(domain, projected);
    }
    out
}

fn assert_forge_step_isomorphic(node: &OneNode, step: usize) -> (String, IvmExecutionMode) {
    let req = node.request_context();
    let sync = node
        .runtime()
        .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
        .expect("sync_forge_projections_in");
    sync.decision
        .card
        .verify_digest()
        .expect("galaxy brain card digest");
    // Step 1 is the initial cold build (existing_wm=None -> total_items=0).
    // Steps 2..=3 warm up the table (total_existing_rows in {2, 4}, where
    // 2 * changed/total >= 444_444 ppm expected-loss crossover -> FullRebuild).
    // From step 4 onward (total_existing_rows >= 6 -> p_large <= 333_333 ppm),
    // EVERY step MUST execute as IncrementalDelta (no silent fallback to full
    // rebuild!).
    match step {
        1 => {
            assert_eq!(
                sync.decision.mode,
                IvmExecutionMode::FullRebuild,
                "step 1 must perform initial cold FullRebuild"
            );
            assert_eq!(
                sync.decision.fallback_reason,
                Some(IvmFallbackReason::InitialColdBuild),
                "step 1 must record InitialColdBuild"
            );
        }
        2..=3 => {
            assert_eq!(
                sync.decision.mode,
                IvmExecutionMode::FullRebuild,
                "warm-up step {step} (<= 4 rows) must select FullRebuild"
            );
            assert_eq!(
                sync.decision.fallback_reason,
                Some(IvmFallbackReason::ExpectedLossPrefersFullRebuild),
                "warm-up step {step} must record ExpectedLossPrefersFullRebuild"
            );
        }
        _ => {
            assert_eq!(
                sync.decision.mode,
                IvmExecutionMode::IncrementalDelta,
                "step {step} MUST execute incrementally via IncrementalDelta (fallback={:?})",
                sync.decision.fallback_reason
            );
            assert_eq!(
                sync.decision.fallback_reason, None,
                "step {step} incremental execution must not record a fallback reason"
            );
        }
    }
    let rec = node
        .runtime()
        .block_on(node.verify_forge_projections_reconciliation_in(&req))
        .expect("verify_forge_projections_reconciliation_in");
    assert!(
        rec.initialized,
        "step {step} projection must be initialized"
    );
    let report = rec.reconciliation.expect("reconciliation present");
    assert!(
        report.matched,
        "step {step} incremental IVM digest diverged from full canonical recompute: {report:?}"
    );
    assert_eq!(
        report.stored_digest, report.canonical_digest,
        "step {step} digest mismatch"
    );
    assert_eq!(
        report.stored_rows, report.canonical_rows,
        "step {step} row count mismatch"
    );
    // Verify paginated query views are deterministically ordered and non-leaking.
    let owner_rows = snapshot_all_forge_domains(node, Some(OWNER));
    let other_rows = snapshot_all_forge_domains(node, Some(OTHER_USER));
    assert!(
        other_rows[&ForgeViewDomain::Notifications].is_empty(),
        "step {step}: OTHER_USER must never see OWNER notifications"
    );
    assert_eq!(
        owner_rows[&ForgeViewDomain::Issues].len() as u64,
        report.per_domain_counts[&ForgeViewDomain::Issues]
    );
    (report.stored_digest, sync.decision.mode)
}

fn assert_search_parity_against_full_oracle(
    inc_node: &OneNode,
    oracle_root: &Path,
    git_dir: &Path,
    format: GitHashAlgorithm,
    commit: GitOid,
    step: usize,
    lex_term: &[u8],
    sym_name: &[u8],
) {
    let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let oracle_dir = oracle_root.join(format!("oracle-step-{step}"));
    let oracle = open_node(&oracle_dir, format);
    let oreq = oracle.request_context();
    if let Ok(entries) = fs::read_dir(git_dir.join("refs/heads")) {
        for entry in entries.flatten() {
            let _ = fs::remove_file(entry.path());
        }
    }
    fs::write(git_dir.join("refs/heads/main"), format!("{commit}\n")).expect("oracle main ref");
    let imp = oracle
        .runtime()
        .block_on(oracle.import_loose_git_directory_durable_in(
            &oreq,
            git_dir,
            OWNER,
            format!("oracle-imp-{step}").as_bytes(),
        ))
        .expect("oracle import");
    assert!(
        imp.commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
    );

    let _ = oracle
        .runtime()
        .block_on(oracle.reconcile_source_index_local_in(
            &oreq,
            &main_ref,
            None,
            None,
            Default::default(),
            LexicalReadLimits::default(),
        ))
        .expect("oracle lexical build");
    let _ = oracle
        .runtime()
        .block_on(oracle.reconcile_source_symbol_index_local_in(
            &oreq,
            &main_ref,
            None,
            None,
            SearchLimits::default(),
            Default::default(),
        ))
        .expect("oracle symbol build");

    let lex_q = LexicalQuery::new(LexicalChannel::Content, &[lex_term.to_vec()], &[]).unwrap();
    let inc_lex = inc_node
        .runtime()
        .block_on(inc_node.search_source_index_local_in(
            &inc_node.request_context(),
            &main_ref,
            None,
            Some(commit),
            None,
            None,
            &lex_q,
            None,
            LexicalQueryLimits::default(),
            LexicalReadLimits::default(),
        ))
        .expect("inc lexical search");
    let ora_lex = oracle
        .runtime()
        .block_on(oracle.search_source_index_local_in(
            &oreq,
            &main_ref,
            None,
            Some(commit),
            None,
            None,
            &lex_q,
            None,
            LexicalQueryLimits::default(),
            LexicalReadLimits::default(),
        ))
        .expect("oracle lexical search");

    let inc_lex_paths: Vec<Vec<u8>> = inc_lex
        .results
        .hits
        .iter()
        .map(|h| h.path.clone())
        .collect();
    let ora_lex_paths: Vec<Vec<u8>> = ora_lex
        .results
        .hits
        .iter()
        .map(|h| h.path.clone())
        .collect();
    assert_eq!(
        inc_lex_paths, ora_lex_paths,
        "step {step} ({format:?}): incremental lexical hits diverged from full oracle"
    );

    let sym_q = SymbolQuery::new(sym_name, SymbolMatchMode::Exact, &[], &[], MAX_SYMBOL_WORK)
        .expect("sym query");
    let (_, inc_sym) = inc_node
        .runtime()
        .block_on(inc_node.search_source_symbols_index_revalidated_local_in(
            &inc_node.request_context(),
            &main_ref,
            None,
            Some(commit),
            None,
            &sym_q,
            SearchLimits::default(),
            256 * 1024,
        ))
        .expect("inc symbol search");
    let (_, ora_sym) = oracle
        .runtime()
        .block_on(oracle.search_source_symbols_index_revalidated_local_in(
            &oreq,
            &main_ref,
            None,
            Some(commit),
            None,
            &sym_q,
            SearchLimits::default(),
            256 * 1024,
        ))
        .expect("oracle symbol search");

    assert_eq!(
        inc_sym.matches, ora_sym.matches,
        "step {step} ({format:?}): incremental symbol matches diverged from full oracle"
    );
    oracle.shutdown().expect("shutdown oracle");
}

#[test]
fn fifty_step_algebraic_isomorphism_sha1_and_sha256() {
    let mut format_rows = Vec::new();
    let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let feat_ref = RefName::try_new(b"refs/heads/feat").unwrap();

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new(&format!("50step-{}", format.as_str()));
        let node = open_node(&scratch.0.join("inc-node"), format);
        let oracle_root = scratch.0.join("oracles");
        fs::create_dir_all(&oracle_root).expect("oracle root");
        let git_dir = scratch.0.join("repo.git");
        init_bare_git_dir(&git_dir, format);

        let mut files: BTreeMap<(String, String), GitOid> = BTreeMap::new();
        for d in 0..8usize {
            let blob = write_loose_object(
                &git_dir,
                format,
                GitObjectKind::Blob,
                "blob",
                format!("pub fn steady_mod_{d}() -> u64 {{ {d} }}\n").as_bytes(),
            );
            files.insert((format!("dir_{d:02}"), "steady.rs".to_owned()), blob);
        }
        let target_v0 = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn ivm_step_sentinel() -> u64 { 0 }\n// token_step_0\n",
        );
        files.insert(("dir_old".to_owned(), "target.rs".to_owned()), target_v0);

        let t0 = build_nested_tree(&git_dir, format, &files);
        let c0 = write_commit(&git_dir, format, t0, &[], "step 0 genesis", 1_700_000_000);
        // Side branch commit for merge & PR source tip.
        let mut feat_files = files.clone();
        let feat_blob = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn feat_branch_fn() -> u64 { 77 }\n",
        );
        feat_files.insert(("dir_feat".to_owned(), "feat.rs".to_owned()), feat_blob);
        let t_feat = build_nested_tree(&git_dir, format, &feat_files);
        let c_feat = write_commit(
            &git_dir,
            format,
            t_feat,
            &[c0],
            "feature branch commit",
            1_700_000_010,
        );

        // Divergent non-ancestor commit for force-push rewrite check!
        let mut force_files = files.clone();
        force_files.remove(&("dir_old".to_owned(), "target.rs".to_owned()));
        let force_blob = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"pub fn force_rewritten_fn() -> u64 { 999 }\n// token_force_rewrite\n",
        );
        force_files.insert(
            ("dir_force".to_owned(), "rewritten.rs".to_owned()),
            force_blob,
        );
        let t_force = build_nested_tree(&git_dir, format, &force_files);
        let c_force = write_commit(
            &git_dir,
            format,
            t_force,
            &[],
            "divergent root for force-push",
            1_700_000_020,
        );

        fs::write(git_dir.join("refs/heads/main"), format!("{c0}\n")).expect("main");
        fs::write(git_dir.join("refs/heads/feat"), format!("{c_feat}\n")).expect("feat");
        fs::write(git_dir.join("refs/heads/force_src"), format!("{c_force}\n")).expect("force");

        let req = OperatorDeadline::default()
            .request(&node, BudgetClass::BackgroundController)
            .expect("background controller request");
        let imp = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &req,
                &git_dir,
                OWNER,
                b"seed-50step",
            ))
            .expect("seed import");
        assert!(
            imp.commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );

        let lex_init_req = OperatorDeadline::default()
            .request(&node, BudgetClass::BackgroundController)
            .expect("background controller lex init request");
        let (_, mut lex_act) = node
            .runtime()
            .block_on(node.reconcile_source_index_local_in(
                &lex_init_req,
                &main_ref,
                None,
                None,
                Default::default(),
                LexicalReadLimits::default(),
            ))
            .expect("initial lexical index");
        let sym_init_req = OperatorDeadline::default()
            .request(&node, BudgetClass::BackgroundController)
            .expect("background controller sym init request");
        let (_, mut sym_act) = node
            .runtime()
            .block_on(node.reconcile_source_symbol_index_local_in(
                &sym_init_req,
                &main_ref,
                None,
                None,
                SearchLimits::default(),
                Default::default(),
            ))
            .expect("initial symbol index");

        let mut cur_commit = c0;
        let mut issue_versions: BTreeMap<u64, AggregateVersion> = BTreeMap::new();
        let mut pr_version: Option<AggregateVersion> = None;
        let mut notif_version: Option<AggregateVersion> = None;
        let mut force_push_fallback_verified = false;
        let mut incremental_steps = 0usize;
        let mut warmup_rebuild_steps = 0usize;
        let mut final_digest = String::new();

        // Execute 50 scripted steps mixing forge mutations & Git tree transitions!
        for step in 1..=50usize {
            let req = OperatorDeadline::default()
                .request(&node, BudgetClass::BackgroundController)
                .expect("background controller step request");
            match step {
                // Steps 1..=15: Open 15 canonical issues (building steady state for incremental IVM).
                1..=15 => {
                    let n = step as u64;
                    let cmd = IssueCommand {
                        number: IssueNumber::try_new(n).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: IssueAction::Open {
                            title: format!("Issue #{n} ({})", format.as_str()),
                            body: format!("Canonical body #{n}"),
                            labels: vec!["a2t".to_owned()],
                        },
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_issue_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-open-{n}").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("open issue");
                    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
                    issue_versions.insert(n, AggregateVersion::FIRST);
                }
                // Steps 16..=20: Comment on issues 1..=5.
                16..=20 => {
                    let n = (step - 15) as u64;
                    let prev_v = issue_versions[&n];
                    let cmd = IssueCommand {
                        number: IssueNumber::try_new(n).unwrap(),
                        expected_version: ExpectedVersion::Exactly(prev_v),
                        action: IssueAction::Comment {
                            body: format!("Comment at step {step}"),
                        },
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_issue_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-comment-{n}").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("comment issue");
                    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
                    issue_versions.insert(n, prev_v.next().unwrap());
                }
                // Steps 21..=25: Add labels on issues 1..=5.
                21..=25 => {
                    let n = (step - 20) as u64;
                    let prev_v = issue_versions[&n];
                    let cmd = IssueCommand {
                        number: IssueNumber::try_new(n).unwrap(),
                        expected_version: ExpectedVersion::Exactly(prev_v),
                        action: IssueAction::AddLabels {
                            labels: vec![format!("step-{step}")],
                        },
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_issue_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-label-{n}").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("label issue");
                    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
                    issue_versions.insert(n, prev_v.next().unwrap());
                }
                // Steps 26..=30: Close issues 1..=5.
                26..=30 => {
                    let n = (step - 25) as u64;
                    let prev_v = issue_versions[&n];
                    let cmd = IssueCommand {
                        number: IssueNumber::try_new(n).unwrap(),
                        expected_version: ExpectedVersion::Exactly(prev_v),
                        action: IssueAction::Close,
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_issue_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-close-{n}").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("close issue");
                    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
                    issue_versions.insert(n, prev_v.next().unwrap());
                }
                // Steps 31..=35: Reopen issues 1..=5.
                31..=35 => {
                    let n = (step - 30) as u64;
                    let prev_v = issue_versions[&n];
                    let cmd = IssueCommand {
                        number: IssueNumber::try_new(n).unwrap(),
                        expected_version: ExpectedVersion::Exactly(prev_v),
                        action: IssueAction::Reopen,
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_issue_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-reopen-{n}").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("reopen issue");
                    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
                    issue_versions.insert(n, prev_v.next().unwrap());
                }
                // Steps 36..=39: PR Open -> Update -> Close -> Reopen.
                36..=39 => {
                    let (action, expected_version, title, body) = match step {
                        36 => (
                            PullRequestAction::Open,
                            ExpectedVersion::NewStream,
                            "PR #100 opened".to_owned(),
                            "PR body opened".to_owned(),
                        ),
                        37 => (
                            PullRequestAction::Update,
                            ExpectedVersion::Exactly(pr_version.unwrap()),
                            "PR #100 updated".to_owned(),
                            "PR body updated".to_owned(),
                        ),
                        38 => (
                            PullRequestAction::Close,
                            ExpectedVersion::Exactly(pr_version.unwrap()),
                            "PR #100 updated".to_owned(),
                            "PR body updated".to_owned(),
                        ),
                        _ => (
                            PullRequestAction::Reopen,
                            ExpectedVersion::Exactly(pr_version.unwrap()),
                            "PR #100 updated".to_owned(),
                            "PR body updated".to_owned(),
                        ),
                    };
                    let cmd = PullRequestCommand {
                        number: PullRequestNumber::try_new(100).unwrap(),
                        expected_version,
                        action,
                        data: PullRequestData {
                            source_ref: feat_ref.clone(),
                            target_ref: main_ref.clone(),
                            source_tip: c_feat,
                            target_tip: cur_commit,
                            title,
                            body,
                        },
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_pull_request_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-pr").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("admit pr");
                    assert!(
                        matches!(term.outcome, DecisionOutcome::Committed { .. }),
                        "step {step} PR command refused: {:?}",
                        term.outcome
                    );
                    pr_version = Some(match pr_version {
                        None => AggregateVersion::FIRST,
                        Some(v) => v.next().unwrap(),
                    });
                }
                // Steps 40..=42: Notification preference transitions (Subscribe -> Mark Read -> Muted).
                40..=42 => {
                    let (action, expected_version) = match step {
                        40 => (
                            NotificationAction::SetMode(NotificationMode::Subscribed),
                            ExpectedVersion::NewStream,
                        ),
                        41 => (
                            NotificationAction::SetReadThrough(Some(AggregateVersion::FIRST)),
                            ExpectedVersion::Exactly(notif_version.unwrap()),
                        ),
                        _ => (
                            NotificationAction::SetMode(NotificationMode::Muted),
                            ExpectedVersion::Exactly(notif_version.unwrap()),
                        ),
                    };
                    let cmd = NotificationCommand {
                        target: NotificationTarget::Issue(IssueNumber::try_new(1).unwrap()),
                        expected_version,
                        action,
                    };
                    let (_, term) = node
                        .runtime()
                        .block_on(node.admit_notification_durable_in(
                            &req,
                            &session(OWNER, format!("step-{step}-notif").as_bytes()),
                            &cmd,
                            Default::default(),
                        ))
                        .expect("admit notification");
                    assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
                    notif_version = Some(match notif_version {
                        None => AggregateVersion::FIRST,
                        Some(v) => v.next().unwrap(),
                    });
                }
                // Steps 43..=50: Git tree transitions (add, edit, delete, directory rename, merge, force-push!)
                _ => {
                    let (next_commit, is_force, probe_lex, probe_sym): (
                        GitOid,
                        bool,
                        &[u8],
                        &[u8],
                    ) = match step {
                        43 => {
                            // File addition
                            let b = write_loose_object(
                                &git_dir,
                                format,
                                GitObjectKind::Blob,
                                "blob",
                                b"pub fn added_step_43() -> u64 { 43 }\n// token_step_43\n",
                            );
                            files.insert(("dir_00".to_owned(), "added43.rs".to_owned()), b);
                            let t = build_nested_tree(&git_dir, format, &files);
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit],
                                    "add 43",
                                    1_700_001_043,
                                ),
                                false,
                                b"token_step_43",
                                b"added_step_43",
                            )
                        }
                        44 => {
                            // File edit
                            let b = write_loose_object(
                                &git_dir,
                                format,
                                GitObjectKind::Blob,
                                "blob",
                                b"pub fn edited_step_44() -> u64 { 44 }\n// token_step_44\n",
                            );
                            files.insert(("dir_00".to_owned(), "added43.rs".to_owned()), b);
                            let t = build_nested_tree(&git_dir, format, &files);
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit],
                                    "edit 44",
                                    1_700_001_044,
                                ),
                                false,
                                b"token_step_44",
                                b"edited_step_44",
                            )
                        }
                        45 => {
                            // File deletion
                            files.remove(&("dir_00".to_owned(), "added43.rs".to_owned()));
                            let t = build_nested_tree(&git_dir, format, &files);
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit],
                                    "del 45",
                                    1_700_001_045,
                                ),
                                false,
                                b"token_step_44",
                                b"edited_step_44",
                            )
                        }
                        46 => {
                            // Directory rename (`dir_old/target.rs` -> `dir_renamed/target.rs`)
                            let old_oid = files
                                .remove(&("dir_old".to_owned(), "target.rs".to_owned()))
                                .expect("dir_old target");
                            files.insert(
                                ("dir_renamed".to_owned(), "target.rs".to_owned()),
                                old_oid,
                            );
                            let t = build_nested_tree(&git_dir, format, &files);
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit],
                                    "rename dir 46",
                                    1_700_001_046,
                                ),
                                false,
                                b"token_step_0",
                                b"ivm_step_sentinel",
                            )
                        }
                        47 => {
                            // 2-parent merge commit combining `cur_commit` and `c_feat`
                            files.insert(("dir_feat".to_owned(), "feat.rs".to_owned()), feat_blob);
                            let t = build_nested_tree(&git_dir, format, &files);
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit, c_feat],
                                    "merge feat 47",
                                    1_700_001_047,
                                ),
                                false,
                                b"feat_branch_fn",
                                b"feat_branch_fn",
                            )
                        }
                        48 => {
                            // Non-ancestor force-push rewrite (`cur_commit` -> `c_force`, force=true)!
                            (c_force, true, b"token_force_rewrite", b"force_rewritten_fn")
                        }
                        49 => {
                            // Post-force-push incremental edit on new root line
                            let mut post_files = force_files.clone();
                            let b = write_loose_object(
                                &git_dir,
                                format,
                                GitObjectKind::Blob,
                                "blob",
                                b"pub fn post_force_step_49() -> u64 { 49 }\n// token_step_49\n",
                            );
                            post_files.insert(("dir_force".to_owned(), "step49.rs".to_owned()), b);
                            let t = build_nested_tree(&git_dir, format, &post_files);
                            force_files = post_files;
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit],
                                    "post-force 49",
                                    1_700_001_049,
                                ),
                                false,
                                b"token_step_49",
                                b"post_force_step_49",
                            )
                        }
                        _ => {
                            // Step 50: final edit verifying steady-state incremental parity
                            let mut post_files = force_files.clone();
                            let b = write_loose_object(
                                &git_dir,
                                format,
                                GitObjectKind::Blob,
                                "blob",
                                b"pub fn final_step_50() -> u64 { 50 }\n// token_step_50\n",
                            );
                            post_files.insert(("dir_force".to_owned(), "step50.rs".to_owned()), b);
                            let t = build_nested_tree(&git_dir, format, &post_files);
                            force_files = post_files;
                            (
                                write_commit(
                                    &git_dir,
                                    format,
                                    t,
                                    &[cur_commit],
                                    "final 50",
                                    1_700_001_050,
                                ),
                                false,
                                b"token_step_50",
                                b"final_step_50",
                            )
                        }
                    };

                    let next_commit = if is_force {
                        force_push_root_commit_loopback(
                            &node,
                            &git_dir,
                            format,
                            cur_commit,
                            t_force,
                            "divergent force-push step 48",
                            1_700_001_048,
                            &format!("adv-main-force-{step}"),
                        )
                    } else {
                        if let Ok(entries) = fs::read_dir(git_dir.join("refs/heads")) {
                            for entry in entries.flatten() {
                                let _ = fs::remove_file(entry.path());
                            }
                        }
                        let staging_ref = format!("refs/heads/stage_{step}");
                        fs::write(git_dir.join(&staging_ref), format!("{next_commit}\n"))
                            .expect("write stage ref");
                        let imp_s = node
                            .runtime()
                            .block_on(node.import_loose_git_directory_durable_in(
                                &req,
                                &git_dir,
                                OWNER,
                                format!("imp-step-{step}").as_bytes(),
                            ))
                            .expect("import step objects");
                        assert!(
                            imp_s.commands.iter().all(|c| matches!(
                                c.terminal.outcome,
                                DecisionOutcome::Committed { .. }
                            )),
                            "step {step} import refused: {:?}",
                            imp_s.commands
                        );
                        let adv = node
                            .runtime()
                            .block_on(node.admit_branch_updates_durable_in(
                                &req,
                                &session(OWNER, format!("adv-main-{step}").as_bytes()),
                                &[RefCommand {
                                    name: main_ref.clone(),
                                    expected_old: ExpectedOld::Exactly(cur_commit),
                                    proposed_new: ProposedNew::Update(next_commit),
                                    force: false,
                                }],
                                Default::default(),
                            ))
                            .expect("advance main");
                        assert!(matches!(
                            adv.commands[0].terminal.outcome,
                            DecisionOutcome::Committed { .. }
                        ));
                        next_commit
                    };

                    let ivm_diff = node
                        .diff_commits_ivm(
                            &req,
                            Some(cur_commit),
                            next_commit,
                            128,
                            !is_force,
                            &TreeDiffPolicy::default(),
                        )
                        .expect("diff_commits_ivm");
                    if is_force {
                        assert_eq!(
                            ivm_diff.decision.mode,
                            IvmExecutionMode::FullRebuildFallback
                        );
                        assert_eq!(
                            ivm_diff.decision.fallback_reason,
                            Some(IvmFallbackReason::NonAncestorOrForcePush)
                        );
                        force_push_fallback_verified = true;
                    }

                    let (_, next_lex_act, _) = node
                        .runtime()
                        .block_on(node.refresh_source_index_local_in(
                            &req,
                            &main_ref,
                            None,
                            Some(next_commit),
                            lex_act.generation_id,
                            Default::default(),
                            LexicalReadLimits::default(),
                        ))
                        .expect("refresh lexical");
                    lex_act = next_lex_act;
                    let (_, next_sym_act, _) = node
                        .runtime()
                        .block_on(node.refresh_source_symbol_index_local_in(
                            &req,
                            &main_ref,
                            None,
                            Some(next_commit),
                            sym_act.generation_id,
                            SearchLimits::default(),
                        ))
                        .expect("refresh symbol");
                    sym_act = next_sym_act;

                    cur_commit = next_commit;
                    assert_search_parity_against_full_oracle(
                        &node,
                        &oracle_root,
                        &git_dir,
                        format,
                        cur_commit,
                        step,
                        probe_lex,
                        probe_sym,
                    );
                }
            }

            let (digest, mode) = assert_forge_step_isomorphic(&node, step);
            final_digest = digest;
            if mode == IvmExecutionMode::IncrementalDelta {
                incremental_steps += 1;
            } else {
                warmup_rebuild_steps += 1;
            }
        }

        assert!(force_push_fallback_verified);
        assert_eq!(
            warmup_rebuild_steps, 3,
            "only steps 1..=3 (cold + <=4-row warm-up) may full-rebuild"
        );
        assert_eq!(
            incremental_steps, 47,
            "all 47 post-warmup steps (steps 4..=50) must execute via IncrementalDelta"
        );
        node.shutdown().expect("shutdown inc node");
        format_rows.push(format!(
            "{{\"hash_algorithm\":{:?},\"steps_verified\":50,\"incremental_steps\":{},\"warmup_rebuild_steps\":{},\"all_steps_byte_identical\":true,\"force_push_fallback_verified\":true,\"final_reconciliation_digest\":{:?}}}",
            format.as_str(),
            incremental_steps,
            warmup_rebuild_steps,
            final_digest
        ));
    }

    println!(
        "IVM_50STEP_SUMMARY_JSON={{\"formats\":[{}]}}",
        format_rows.join(",")
    );
}

#[test]
fn real_6645_file_dogfood_shape_3_file_edit_refresh_benchmark_sha1_and_sha256() {
    const TOTAL_FILES: usize = 6645;
    const NUM_DIRS: usize = 67;
    const SAMPLES: usize = 5;

    let main_ref = RefName::try_new(b"refs/heads/main").unwrap();
    let mut format_rows = Vec::new();

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new(&format!("6645-{}", format.as_str()));
        let node = open_node(&scratch.0.join("node"), format);
        let git_dir = scratch.0.join("repo.git");
        init_bare_git_dir(&git_dir, format);

        // Build 6,645 realistic ~1 KiB Rust files across 67 package directories using
        // 64 deduplicated pool blobs + 3 distinct target files in dirs 0, 33, 66.
        let pool_blobs: Vec<GitOid> = (0..64usize)
            .map(|p| {
                let mut src = format!("pub fn steady_pool_{p:02}(x: u64) -> u64 {{\n");
                for k in 0..24usize {
                    use std::fmt::Write as _;
                    let _ = writeln!(
                        &mut src,
                        "    let v_{k} = x.wrapping_add({k} + {p}); // steady_tok_{p:02}_{k:02}"
                    );
                }
                src.push_str("    x\n}\n");
                write_loose_object(
                    &git_dir,
                    format,
                    GitObjectKind::Blob,
                    "blob",
                    src.as_bytes(),
                )
            })
            .collect();

        let target_ids = [0usize, 3300usize, 6600usize];
        let target_dirs = [0usize, 33usize, 66usize];
        let mut dir_chunks: Vec<Vec<(String, GitOid)>> = Vec::with_capacity(NUM_DIRS);
        let mut dir_oids: Vec<GitOid> = Vec::with_capacity(NUM_DIRS);

        let mut created = 0usize;
        for _d in 0..NUM_DIRS {
            let mut entries = Vec::with_capacity(100);
            for _ in 0..100 {
                if created >= TOTAL_FILES {
                    break;
                }
                let (name, oid) = if target_ids.contains(&created) {
                    let b = write_loose_object(
                        &git_dir,
                        format,
                        GitObjectKind::Blob,
                        "blob",
                        format!("pub fn ivm_r0_f{created}() -> u64 {{ {created} }}\n// ivm_tok_r0_f{created}\n").as_bytes(),
                    );
                    (format!("target_{created:05}.rs"), b)
                } else {
                    (
                        format!("mod_{created:05}.rs"),
                        pool_blobs[created % pool_blobs.len()],
                    )
                };
                entries.push((name, oid));
                created += 1;
            }
            let refs: Vec<(&[u8], &[u8], GitOid)> = entries
                .iter()
                .map(|(n, o)| (b"100644".as_slice(), n.as_bytes(), *o))
                .collect();
            let sub = build_tree(&git_dir, format, &refs);
            dir_chunks.push(entries);
            dir_oids.push(sub);
        }
        assert_eq!(created, TOTAL_FILES);

        let make_root = |d_oids: &[GitOid]| -> GitOid {
            let names: Vec<String> = (0..d_oids.len()).map(|d| format!("pkg_{d:03}")).collect();
            let refs: Vec<(&[u8], &[u8], GitOid)> = names
                .iter()
                .zip(d_oids.iter())
                .map(|(n, &o)| (b"40000".as_slice(), n.as_bytes(), o))
                .collect();
            build_tree(&git_dir, format, &refs)
        };

        let r0 = make_root(&dir_oids);
        let c0 = write_commit(&git_dir, format, r0, &[], "seed 6645 files", 1_700_000_000);
        fs::write(git_dir.join("refs/heads/main"), format!("{c0}\n")).expect("main");

        // Pre-build 5 consecutive 1-commit 3-file-edit commits (c1..=c5) sharing all 64 unchanged subtrees!
        let mut commits = vec![c0];
        let mut cur_dir_oids = dir_oids.clone();
        for round in 1..=SAMPLES {
            for (&td, &fid) in target_dirs.iter().zip(target_ids.iter()) {
                let target_name = format!("target_{fid:05}.rs");
                let new_blob = write_loose_object(
                    &git_dir,
                    format,
                    GitObjectKind::Blob,
                    "blob",
                    format!(
                        "pub fn ivm_r{round}_f{fid}() -> u64 {{ {} }}\n// ivm_tok_r{round}_f{fid}\n",
                        round * 10_000 + fid
                    )
                    .as_bytes(),
                );
                for (name, oid) in &mut dir_chunks[td] {
                    if *name == target_name {
                        *oid = new_blob;
                    }
                }
                let refs: Vec<(&[u8], &[u8], GitOid)> = dir_chunks[td]
                    .iter()
                    .map(|(n, o)| (b"100644".as_slice(), n.as_bytes(), *o))
                    .collect();
                cur_dir_oids[td] = build_tree(&git_dir, format, &refs);
            }
            let rt = make_root(&cur_dir_oids);
            let parent = *commits.last().unwrap();
            let c = write_commit(
                &git_dir,
                format,
                rt,
                &[parent],
                &format!("round {round} 3-file edit"),
                1_700_000_000 + (round as u64) * 60,
            );
            fs::write(
                git_dir.join(format!("refs/heads/r{round}")),
                format!("{c}\n"),
            )
            .expect("write round ref");
            commits.push(c);
        }

        let req = node.request_context();
        let imp = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &req,
                &git_dir,
                OWNER,
                b"imp-6645",
            ))
            .expect("import 6645 corpus");
        assert!(
            imp.commands
                .iter()
                .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. }))
        );

        // Alternate 3 full 6,645-file lexical builds with 5 incremental 3-file
        // refreshes so median-vs-median comparison is immune to single-sample
        // host disk spikes, and record per-phase timings (diff vs refresh/encode/sync)
        // on every round (`frankengit-2fbv`).
        let mut raw_full_us_samples: Vec<u64> = Vec::with_capacity(3);
        let mut raw_delta_us_samples: Vec<u64> = Vec::with_capacity(SAMPLES);
        let mut phase_rows: Vec<String> = Vec::with_capacity(SAMPLES);
        let mut last_skipped_subtrees = 0_u64;
        let mut last_changed_files = 0_u64;

        let build_req = OperatorDeadline::default()
            .request(&node, BudgetClass::BackgroundController)
            .expect("background controller build request");
        let full_t0 = Instant::now();
        let (_, mut lex_act) = node
            .runtime()
            .block_on(node.build_source_index_local_in(
                &build_req,
                &main_ref,
                None,
                Some(commits[0]),
                None,
                Default::default(),
            ))
            .expect("initial full lexical index on 6645 files");
        raw_full_us_samples.push(u64::try_from(full_t0.elapsed().as_micros()).unwrap_or(u64::MAX));

        for round in 1..=SAMPLES {
            let round_req = node.request_context();
            let prev = commits[round - 1];
            let next = commits[round];
            let adv = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    &round_req,
                    &session(OWNER, format!("ff-6645-r{round}").as_bytes()),
                    &[RefCommand {
                        name: main_ref.clone(),
                        expected_old: ExpectedOld::Exactly(prev),
                        proposed_new: ProposedNew::Update(next),
                        force: false,
                    }],
                    Default::default(),
                ))
                .expect("advance main 6645");
            assert!(matches!(
                adv.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));

            let refresh_req = OperatorDeadline::default()
                .request(&node, BudgetClass::BackgroundController)
                .expect("background controller refresh request");
            let dt0 = Instant::now();
            let ivm = node
                .diff_commits_ivm(
                    &refresh_req,
                    Some(prev),
                    next,
                    TOTAL_FILES as u64,
                    true,
                    &TreeDiffPolicy::default(),
                )
                .expect("diff_commits_ivm 6645");
            let diff_us = u64::try_from(dt0.elapsed().as_micros()).unwrap_or(u64::MAX);
            assert_eq!(ivm.decision.mode, IvmExecutionMode::IncrementalDelta);
            assert_eq!(ivm.delta_outcome.changed_files, 3);
            assert_eq!(ivm.delta_outcome.subtrees_skipped_unchanged, 64);

            let rt0 = Instant::now();
            let (src, next_act, stats, timings) = node
                .runtime()
                .block_on(node.refresh_source_index_with_timings_local_in(
                    &refresh_req,
                    &main_ref,
                    None,
                    Some(next),
                    lex_act.generation_id,
                    Default::default(),
                    LexicalReadLimits::default(),
                ))
                .expect("refresh 6645 lexical");
            let refresh_us = u64::try_from(rt0.elapsed().as_micros()).unwrap_or(u64::MAX);
            let delta_us = u64::try_from(dt0.elapsed().as_micros()).unwrap_or(u64::MAX);
            assert_eq!(src.commit, next);
            assert_eq!(stats.rebuilt_documents, 3);
            assert_eq!(stats.reused_documents, TOTAL_FILES - 3);

            lex_act = next_act;
            last_skipped_subtrees = ivm.delta_outcome.subtrees_skipped_unchanged;
            last_changed_files = ivm.delta_outcome.changed_files;
            raw_delta_us_samples.push(delta_us);
            phase_rows.push(format!(
                "{{\"round\":{round},\"diff_us\":{diff_us},\"load_prior_index_us\":{},\"select_changed_files_us\":{},\"encode_segments_us\":{},\"publish_sync_us\":{},\"refresh_total_us\":{refresh_us},\"total_us\":{delta_us},\"rebuilt_docs\":{},\"reused_docs\":{},\"prev_payload_bytes\":{},\"build_work_bytes\":{}}}",
                timings.load_prior_index_us,
                timings.select_changed_files_us,
                timings.encode_segments_us,
                timings.publish_sync_us,
                stats.rebuilt_documents,
                stats.reused_documents,
                stats.previous_payload_bytes_read,
                stats.build_work_bytes,
            ));

            // Search MUST immediately find the new token and NOT return the retracted token!
            let search_req = node.request_context();
            let new_q = LexicalQuery::new(
                LexicalChannel::Content,
                &[format!("ivm_tok_r{round}_f0").into_bytes()],
                &[],
            )
            .unwrap();
            let new_res = node
                .runtime()
                .block_on(node.search_source_index_local_in(
                    &search_req,
                    &main_ref,
                    None,
                    Some(next),
                    None,
                    None,
                    &new_q,
                    None,
                    LexicalQueryLimits::default(),
                    LexicalReadLimits::default(),
                ))
                .expect("new token search");
            assert_eq!(new_res.results.hits.len(), 1);

            let old_q = LexicalQuery::new(
                LexicalChannel::Content,
                &[format!("ivm_tok_r{}_f0", round - 1).into_bytes()],
                &[],
            )
            .unwrap();
            let old_res = node
                .runtime()
                .block_on(node.search_source_index_local_in(
                    &search_req,
                    &main_ref,
                    None,
                    Some(next),
                    None,
                    None,
                    &old_q,
                    None,
                    LexicalQueryLimits::default(),
                    LexicalReadLimits::default(),
                ))
                .expect("old token search");
            assert!(
                old_res.results.hits.is_empty(),
                "retracted token from round {} must return 0 hits",
                round - 1
            );

            // Alternate full rebuilds after rounds 2 and 4 so we collect 3 interleaved
            // full 6,645-file build samples under the same host load regime.
            if round == 2 || round == 4 {
                let alt_build_req = OperatorDeadline::default()
                    .request(&node, BudgetClass::BackgroundController)
                    .expect("alternating full build request");
                let ft = Instant::now();
                let (_, rebuilt_act) = node
                    .runtime()
                    .block_on(node.build_source_index_local_in(
                        &alt_build_req,
                        &main_ref,
                        None,
                        Some(next),
                        Some(lex_act.generation_id),
                        Default::default(),
                    ))
                    .expect("alternating full 6645 lexical build");
                raw_full_us_samples
                    .push(u64::try_from(ft.elapsed().as_micros()).unwrap_or(u64::MAX));
                lex_act = rebuilt_act;
            }
        }

        let mut sorted_full = raw_full_us_samples.clone();
        sorted_full.sort_unstable();
        let full_median_us = sorted_full[sorted_full.len() / 2];

        let mut sorted_delta = raw_delta_us_samples.clone();
        sorted_delta.sort_unstable();
        let delta_median_us = sorted_delta[sorted_delta.len() / 2];
        let p95_us = sorted_delta[sorted_delta.len() - 1];

        eprintln!(
            "[2fbv][{}] full_us={:?} (median={}us) delta_us={:?} (median={}us, max={}us) phases=[{}]",
            format.as_str(),
            raw_full_us_samples,
            full_median_us,
            raw_delta_us_samples,
            delta_median_us,
            p95_us,
            phase_rows.join(","),
        );
        assert!(
            delta_median_us < full_median_us,
            "[{}] incremental 3-file refresh median ({delta_median_us} us) must beat 6,645-file full rebuild median ({full_median_us} us); raw_full_us={:?}, raw_delta_us={:?}, phases=[{}]",
            format.as_str(),
            raw_full_us_samples,
            raw_delta_us_samples,
            phase_rows.join(","),
        );

        node.shutdown().expect("shutdown 6645 node");
        let full_str: Vec<String> = raw_full_us_samples.iter().map(u64::to_string).collect();
        let samples_str: Vec<String> = raw_delta_us_samples.iter().map(u64::to_string).collect();
        format_rows.push(format!(
            "{{\"hash_algorithm\":{:?},\"ivm_mode\":\"incremental_delta\",\"files_total\":{},\"changed_files\":{},\"subtrees_skipped_unchanged\":{},\"full_rebuild_ms\":{},\"full_median_ms\":{},\"delta_median_ms\":{},\"delta_p95_ms\":{},\"full_rebuild_us\":{},\"full_median_us\":{},\"delta_median_us\":{},\"delta_p95_us\":{},\"raw_full_us_samples\":[{}],\"raw_delta_us_samples\":[{}],\"refresh_phases\":[{}]}}",
            format.as_str(),
            TOTAL_FILES,
            last_changed_files,
            last_skipped_subtrees,
            full_median_us / 1000,
            full_median_us / 1000,
            delta_median_us / 1000,
            p95_us / 1000,
            full_median_us,
            full_median_us,
            delta_median_us,
            p95_us,
            full_str.join(","),
            samples_str.join(","),
            phase_rows.join(","),
        ));
    }

    println!(
        "IVM_6645_BENCH_SUMMARY_JSON={{\"formats\":[{}]}}",
        format_rows.join(",")
    );
}

#[test]
fn sigkill_mid_delta_child_worker() {
    let Ok(db_path) = std::env::var("FGIT_IVM_SIGKILL_CHILD_DB") else {
        return;
    };
    let ready_path = std::env::var("FGIT_IVM_SIGKILL_READY").expect("ready marker path");
    let incarnation = std::env::var("FGIT_IVM_SIGKILL_INC").expect("incarnation");
    let seq: u64 = std::env::var("FGIT_IVM_SIGKILL_SEQ")
        .expect("seq")
        .parse()
        .expect("u64 seq");

    let rt_node = fgit_runtime::boot::RuntimeProfile::deterministic()
        .build()
        .expect("child runtime profile");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("child asupersync runtime");
    let cx = rt_node.request_cx(fgit_runtime::meter::BudgetClass::Request);
    let mut store = IvmProjectionStore::open_file(Path::new(&db_path), "child-sigkill")
        .expect("open child projection db");
    let mut delta = ZSetDelta::new();
    delta
        .insert(
            ForgeRowKey {
                domain: ForgeViewDomain::Issues,
                entity_id: "issue:999999".to_owned(),
                scope_key: "*".to_owned(),
            },
            ForgeRowValue {
                payload_digest: "deadbeef".repeat(8),
                state_tag: "uncommitted_sigkill_row".to_owned(),
                version: 1,
                visibility_principal: String::new(),
                summary: "must roll back on SIGKILL".to_owned(),
            },
        )
        .expect("insert synthetic row");
    let batch = ForgeDeltaBatch {
        seq: ProjectionPosition::new(seq),
        source_incarnation: incarnation,
        authority_head: "aa".repeat(32),
        authority_head_generation: 999,
        delta,
    };

    let _ =
        runtime.block_on(
            store.apply_forge_delta_batch_with_pre_commit_hook(&cx, &batch, || {
                // Write ready marker AFTER staging rows + watermark in the SQLite
                // transaction and IMMEDIATELY BEFORE tx.commit(), then wait for
                // the parent to deliver real OS SIGKILL!
                fs::write(&ready_path, b"ready-before-commit").expect("write ready marker");
                std::thread::sleep(Duration::from_secs(60));
                Ok(())
            }),
        );
}

#[test]
fn checkpoint_rebinds_the_projection_without_inventing_another_batch() {
    use fgit_node::outcome_checkpoint::RepositoryCheckpointLimits;
    use fgit_node::projections::build_canonical_forge_zset;
    use fgit_projection::ivm::FullRebuildTarget;

    let scratch = Scratch::new("ivm-checkpoint");
    let node = open_node(&scratch.0.join("node"), GitHashAlgorithm::Sha256);
    let req = node.request_context();
    let cmd = IssueCommand {
        number: IssueNumber::try_new(1).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "Checkpoint survivor".to_owned(),
            body: "One decision".to_owned(),
            labels: Vec::new(),
        },
    };
    let cx = node.runtime().request_cx(BudgetClass::BackgroundController);
    node.runtime().block_on(async {
        let (_, terminal) = node
            .admit_issue_durable_in(
                &req,
                &session(OWNER, b"checkpoint-issue"),
                &cmd,
                Default::default(),
            )
            .await
            .unwrap();
        assert!(matches!(
            terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let before = node
            .sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES)
            .await
            .unwrap();
        let db = node.ivm_forge_projection_path();
        let store = IvmProjectionStore::open_file(&db, "before").unwrap();
        let prior = store.load_watermark(&cx).await.unwrap().unwrap();
        store.close(&cx).await.unwrap();
        assert!(
            node.checkpoint_repository_in(&req, RepositoryCheckpointLimits::default())
                .await
                .unwrap()
                .published
        );
        let stale = node
            .verify_forge_projections_reconciliation_in(&req)
            .await
            .unwrap();
        let stale_rows = stale.reconciliation.unwrap();
        assert_eq!(stale_rows.stored_digest, stale_rows.canonical_digest);
        assert_ne!(stale_rows.authority_head, stale.canonical_head);
        assert!(
            !stale_rows.matched,
            "equal rows must not certify a stale head"
        );

        let synced = node
            .sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES)
            .await
            .unwrap();
        assert!(synced.report.applied);
        assert_eq!(synced.incremental_batches_scanned, 0);
        assert_eq!(synced.report.tuples_applied, 0);
        assert_eq!(synced.report.watermark_after, before.report.watermark_after);
        assert_eq!(
            synced.report.reconciliation_digest,
            before.report.reconciliation_digest
        );
        assert!(
            node.verify_forge_projections_reconciliation_in(&req)
                .await
                .unwrap()
                .reconciliation
                .unwrap()
                .matched
        );
        let rows = node
            .query_forge_projection_in(&req, ForgeViewDomain::Issues, Some(OWNER), 2)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key.entity_id, "issue:1");
        let replay = node
            .sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES)
            .await
            .unwrap();
        assert!(replay.report.idempotent_replay);

        let mut store = IvmProjectionStore::open_file(&db, "after").unwrap();
        let current = store.load_watermark(&cx).await.unwrap().unwrap();
        assert_eq!(current.authority_head, stale.canonical_head);
        assert!(
            store
                .advance_checkpoint(
                    &cx,
                    &prior,
                    &current.authority_head,
                    current.authority_head_generation
                )
                .await
                .is_err()
        );
        assert_eq!(store.load_watermark(&cx).await.unwrap().unwrap(), current);

        let history = node.snapshot_history_in(&req).await.unwrap();
        let canonical = build_canonical_forge_zset(&history).unwrap();
        store.close(&cx).await.unwrap();
        // Rows are identical. Neither a foreign incarnation nor a generation
        // copied from a different head may authorize reuse. Include a real
        // ancestor with the successor's generation to exercise the delta walk.
        for (incarnation, head, generation) in [
            (
                "foreign",
                &current.authority_head,
                current.authority_head_generation,
            ),
            (
                current.source_incarnation.as_str(),
                &current.authority_head,
                prior.authority_head_generation,
            ),
            (
                current.source_incarnation.as_str(),
                &prior.authority_head,
                current.authority_head_generation,
            ),
        ] {
            let mut image = IvmProjectionStore::open_file(&db, "rebind").unwrap();
            image
                .full_rebuild_from_canonical(
                    &cx,
                    &FullRebuildTarget {
                        source_incarnation: incarnation,
                        authority_head: head,
                        authority_head_generation: generation,
                        target_position: current.last_position.unwrap(),
                        mode: IvmExecutionMode::FullRebuild,
                    },
                    &canonical,
                )
                .await
                .unwrap();
            image.close(&cx).await.unwrap();
            let refusal = node
                .query_forge_projection_in(&req, ForgeViewDomain::Issues, Some(OWNER), 2)
                .await
                .unwrap_err();
            if head == &current.authority_head {
                assert!(matches!(
                    refusal,
                    fgit_projection::ivm::IvmError::CorruptStore(_)
                ));
            } else {
                assert!(matches!(
                    refusal,
                    fgit_projection::ivm::IvmError::Watermark(_)
                ));
            }
            let mismatched = node
                .verify_forge_projections_reconciliation_in(&req)
                .await
                .unwrap()
                .reconciliation
                .unwrap();
            assert_eq!(mismatched.canonical_digest, mismatched.stored_digest);
            assert!(!mismatched.matched);
            let recovered = node
                .sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES)
                .await
                .unwrap();
            assert_eq!(
                recovered.decision.fallback_reason,
                Some(IvmFallbackReason::WatermarkCorruptOrSchemaMismatch)
            );
            assert_eq!(
                node.query_forge_projection_in(&req, ForgeViewDomain::Issues, Some(OWNER), 2)
                    .await
                    .unwrap(),
                rows
            );
        }

        // Exactly 64 bytes, with a codepoint spanning the former [0..2] slice.
        let malformed = format!("aé{}", "0".repeat(61));
        let mut store = IvmProjectionStore::open_file(&db, "malformed").unwrap();
        store
            .full_rebuild_from_canonical(
                &cx,
                &FullRebuildTarget {
                    source_incarnation: &current.source_incarnation,
                    authority_head: &malformed,
                    authority_head_generation: current.authority_head_generation,
                    target_position: current.last_position.unwrap(),
                    mode: IvmExecutionMode::FullRebuild,
                },
                &canonical,
            )
            .await
            .unwrap();
        store.close(&cx).await.unwrap();
        let repaired = node
            .sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES)
            .await
            .unwrap();
        assert_eq!(
            repaired.decision.fallback_reason,
            Some(IvmFallbackReason::WatermarkCorruptOrSchemaMismatch)
        );
        assert!(
            node.verify_forge_projections_reconciliation_in(&req)
                .await
                .unwrap()
                .reconciliation
                .unwrap()
                .matched
        );
    });
}

#[test]
fn sigkill_mid_delta_crash_recovery_corrupt_fallback_delta_budget_and_auth_revocation() {
    let scratch = Scratch::new("faults-sigkill-budget-auth");
    let storage_root = scratch.0.join("node");
    let node = open_node(&storage_root, GitHashAlgorithm::Sha256);
    let req = node.request_context();

    // Seed 8 canonical issues and converge initial projection.
    for n in 1..=8u64 {
        let cmd = IssueCommand {
            number: IssueNumber::try_new(n).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: format!("Fault control issue #{n}"),
                body: format!("Body #{n}"),
                labels: vec!["fault".to_owned()],
            },
        };
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(OWNER, format!("seed-fault-{n}").as_bytes()),
                &cmd,
                Default::default(),
            ))
            .expect("seed issue");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }
    let cold = node
        .runtime()
        .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
        .expect("cold sync");
    let proj_path = node.ivm_forge_projection_path();
    let mut inc_hex = String::with_capacity(64);
    for &b in node.repository_incarnation_id().as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(&mut inc_hex, "{b:02x}");
    }
    let next_seq = cold.report.watermark_after + 1;

    // ------------------------------------------------------------------
    // 1. Real child-process SIGKILL mid-SQLite-delta-apply!
    // ------------------------------------------------------------------
    let ready_marker = scratch.0.join("sigkill.ready");
    let exe = std::env::current_exe().expect("current test exe");
    let mut child = Command::new(exe)
        .args(["--exact", "sigkill_mid_delta_child_worker", "--nocapture"])
        .env("FGIT_IVM_SIGKILL_CHILD_DB", &proj_path)
        .env("FGIT_IVM_SIGKILL_READY", &ready_marker)
        .env("FGIT_IVM_SIGKILL_INC", &inc_hex)
        .env("FGIT_IVM_SIGKILL_SEQ", next_seq.to_string())
        .spawn()
        .expect("spawn sigkill child");

    let wait_start = Instant::now();
    while !ready_marker.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(15),
            "child did not reach pre-commit hook before timeout"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // Deliver real OS SIGKILL mid-transaction!
    child.kill().expect("SIGKILL child");
    let child_status = child.wait().expect("reap killed child");
    assert!(
        !child_status.success(),
        "SIGKILLed child must exit abnormally"
    );

    // Admit issue #9 on canonical authority, then run sync_forge_projections_in:
    // uncommitted synthetic row issue:999999 MUST have rolled back cleanly and
    // projection MUST converge bit-identically with 0 duplicates!
    let cmd9 = IssueCommand {
        number: IssueNumber::try_new(9).unwrap(),
        expected_version: ExpectedVersion::NewStream,
        action: IssueAction::Open {
            title: "Post-SIGKILL issue #9".to_owned(),
            body: "Converges cleanly".to_owned(),
            labels: vec!["post-sigkill".to_owned()],
        },
    };
    let (_, term9) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &session(OWNER, b"post-sigkill-issue-9"),
            &cmd9,
            Default::default(),
        ))
        .expect("admit issue 9");
    assert!(matches!(term9.outcome, DecisionOutcome::Committed { .. }));

    let post_kill = node
        .runtime()
        .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
        .expect("post-SIGKILL sync");
    assert!(post_kill.report.applied);
    let rec_kill = node
        .runtime()
        .block_on(node.verify_forge_projections_reconciliation_in(&req))
        .expect("reconcile post-SIGKILL");
    let rec_kill_rep = rec_kill.reconciliation.expect("reconciliation");
    assert!(rec_kill_rep.matched);
    assert_eq!(rec_kill_rep.per_domain_counts[&ForgeViewDomain::Issues], 9);
    let all_issues = node
        .runtime()
        .block_on(node.query_forge_projection_in(&req, ForgeViewDomain::Issues, Some(OWNER), 64))
        .expect("query issues");
    assert!(!all_issues.iter().any(|r| r.key.entity_id == "issue:999999"));

    // ------------------------------------------------------------------
    // 2. Corrupt SQLite projection bytes -> fail-closed full_rebuild_fallback!
    // ------------------------------------------------------------------
    let neighbor = proj_path.with_extension("fsqlite.operator-copy");
    fs::write(&neighbor, b"unrelated snapshot").unwrap();
    let gate = fs::File::options()
        .read(true)
        .write(true)
        .open(proj_path.with_extension("projection-lock"))
        .unwrap();
    gate.try_lock().unwrap();
    fs::write(
        &proj_path,
        b"NOT-A-VALID-SQLITE-PROJECTION-HEADER-CORRUPT-BYTES",
    )
    .expect("corrupt projection file");
    assert!(
        node.runtime()
            .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
            .is_err()
    );
    assert_eq!(
        fs::read(&proj_path).unwrap(),
        b"NOT-A-VALID-SQLITE-PROJECTION-HEADER-CORRUPT-BYTES"
    );
    gate.unlock().unwrap();
    let recovered = node
        .runtime()
        .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
        .expect("corrupt projection must trigger fail-closed FullRebuildFallback");
    assert_eq!(
        recovered.decision.mode,
        IvmExecutionMode::FullRebuildFallback
    );
    assert_eq!(
        recovered.decision.fallback_reason,
        Some(IvmFallbackReason::WatermarkCorruptOrSchemaMismatch)
    );
    let rec_corrupt = node
        .runtime()
        .block_on(node.verify_forge_projections_reconciliation_in(&req))
        .expect("reconcile after corrupt fallback");
    assert!(rec_corrupt.reconciliation.expect("rec").matched);

    // ------------------------------------------------------------------
    // 3. Missing watermark with stale rows / truncated projection -> FullRebuildFallback!
    // ------------------------------------------------------------------
    // Truncating the SQLite file to 16 bytes simulates partial header/watermark loss.
    fs::write(&proj_path, b"SQLite format 3\0").expect("truncate projection file");
    let wm_recovered = node
        .runtime()
        .block_on(node.sync_forge_projections_in(&req, DEFAULT_MAX_DELTA_TUPLES))
        .expect("missing watermark must trigger fail-closed FullRebuildFallback");
    assert_eq!(
        wm_recovered.decision.mode,
        IvmExecutionMode::FullRebuildFallback
    );
    assert_eq!(
        wm_recovered.decision.fallback_reason,
        Some(IvmFallbackReason::WatermarkCorruptOrSchemaMismatch)
    );
    let rec_wm = node
        .runtime()
        .block_on(node.verify_forge_projections_reconciliation_in(&req))
        .expect("reconcile after missing watermark fallback");
    assert!(rec_wm.reconciliation.expect("rec").matched);
    assert_eq!(fs::read(neighbor).unwrap(), b"unrelated snapshot");

    // ------------------------------------------------------------------
    // 4. Pre-allocation delta-budget ceiling (`|Δ| > max_delta_tuples`)!
    // ------------------------------------------------------------------
    for n in 10..=15u64 {
        let cmd = IssueCommand {
            number: IssueNumber::try_new(n).unwrap(),
            expected_version: ExpectedVersion::NewStream,
            action: IssueAction::Open {
                title: format!("Burst issue #{n}"),
                body: "Triggers delta budget ceiling".to_owned(),
                labels: vec!["burst".to_owned()],
            },
        };
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &session(OWNER, format!("burst-issue-{n}").as_bytes()),
                &cmd,
                Default::default(),
            ))
            .expect("burst issue");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }
    // 6 new issues = 12 tuples > max_delta_tuples(4) -> MUST fail closed to FullRebuildFallback!
    let budget_fb = node
        .runtime()
        .block_on(node.sync_forge_projections_in(&req, 4))
        .expect("budget ceiling fallback");
    assert_eq!(
        budget_fb.decision.mode,
        IvmExecutionMode::FullRebuildFallback
    );
    assert_eq!(
        budget_fb.decision.fallback_reason,
        Some(IvmFallbackReason::DeltaBudgetExceeded)
    );
    let rec_budget = node
        .runtime()
        .block_on(node.verify_forge_projections_reconciliation_in(&req))
        .expect("reconcile after budget fallback");
    assert!(rec_budget.reconciliation.expect("rec").matched);

    // ------------------------------------------------------------------
    // 5. Cross-principal & post-revocation zero-disclosure check!
    // ------------------------------------------------------------------
    let owner_notifs = node
        .runtime()
        .block_on(node.query_forge_projection_in(
            &req,
            ForgeViewDomain::Notifications,
            Some(OWNER),
            64,
        ))
        .expect("owner notifs");
    assert_eq!(owner_notifs.len(), 15);
    let other_notifs = node
        .runtime()
        .block_on(node.query_forge_projection_in(
            &req,
            ForgeViewDomain::Notifications,
            Some(OTHER_USER),
            64,
        ))
        .expect("other notifs");
    assert!(other_notifs.is_empty());

    // Mint & attenuate asymmetric capability, verify pre-revocation, revoke hop1,
    // and assert immediate post-revocation refusal!
    let read_ops = ClassSet::from_classes(&[OperationClass::PublishRefTransaction]);
    let issuer_pk = *DsseEd25519SigningKey::from_seed(ISSUER_SEED)
        .verifying_key()
        .as_bytes();
    let agent_ref = RefName::try_new(b"refs/heads/agent/ivm").unwrap();
    let (root_tok, ek1) = CapabilityToken::mint(
        &ISSUER_SEED,
        EK1_SEED,
        RootCapabilityParams {
            root_token_id: ROOT_CAP_ID,
            tenant_id: *TENANT.as_bytes(),
            repository_id: *REPO.as_bytes(),
            hash_algorithm: GitHashAlgorithm::Sha256,
            not_before_epoch: 1,
            expires_at_epoch: 1_000,
            max_bytes: 65_536,
            allowed_operations_mask: u64::from(read_ops.bits()),
            caveats: vec![ChainCaveat::RefPrefix(b"refs/heads/agent/".to_vec())],
        },
    )
    .expect("mint cap");
    let (worker_tok, ek2, hop1_id) = root_tok
        .attenuate(
            ek1,
            EK2_SEED,
            vec![ChainCaveat::RefPrefix(b"refs/heads/agent/ivm".to_vec())],
        )
        .expect("attenuate cap");
    let submission = worker_tok
        .seal_submission(&ek2, REQ_BINDING, Vec::new())
        .expect("seal cap");
    let ids = submission_revocable_ids(&submission).expect("ids");
    let (_root_before, proof_before) = node
        .runtime()
        .block_on(node.prove_capability_chain_non_revocation_in(&req, &ids))
        .expect("prove pre-revocation");

    let exp_pre = NodeCapabilityAdmissionExpectation {
        trusted_issuer_pubkey: issuer_pk,
        producer_pubkey: None,
        target_ref: Some(&agent_ref),
        requested_quota: ResourceVector::single(Grade::Bytes, 512),
        requested_operations: read_ops,
        logical_now: LogicalTime::new(100),
        request_binding_digest: REQ_BINDING,
        ecc_commitment: None,
        supplied_revocation_proof: Some(&proof_before),
    };
    node.runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req,
            Some(&submission),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &exp_pre,
        ))
        .expect("pre-revocation capability must succeed");

    // Publish canonical revocation -> immediate post-revocation refusal!
    let ev = Digest::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        DigestBytes::try_new(&[0xAB; 32]).unwrap(),
    );
    node.runtime()
        .block_on(node.publish_capability_revocations_durable_in(
            &req,
            OWNER,
            &[revocation_id_to_capability_id(hop1_id)],
            ev,
        ))
        .expect("publish revocation");
    let post_rev = node
        .runtime()
        .block_on(node.verify_attenuated_capability_submission_in(
            &req,
            Some(&submission),
            CapabilityGrantPolicyMode::RequireAsymmetricChain,
            &exp_pre,
        ));
    assert!(
        post_rev.is_err(),
        "post-revocation capability admission MUST fail closed"
    );

    node.shutdown().expect("shutdown faults node");
    println!(
        "IVM_FAULTS_SUMMARY_JSON={{\"sigkill_recovery_outcome\":\"atomic_rollback_and_exact_convergence\",\"corrupt_fallback_verified\":true,\"missing_watermark_fallback_verified\":true,\"delta_budget_ceiling_fallback_verified\":true,\"revoked_capability_submission_refused\":true}}"
    );
}
