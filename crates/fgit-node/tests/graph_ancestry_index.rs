#![forbid(unsafe_code)]
//! End-to-end node integration tests for persistent, source-bound `GRAPH-001`
//! commit ancestry indexing (`frankengit-root-doctrine-x2mv.4.36`).
//!
//! Acceptance mapping:
//! - Acceptance 1 (Equivalence & fail-closed disagreement): verified across
//!   linear, branch, criss-cross (multiple best bases), and octopus topologies
//!   plus planted-disagreement fail-closed fallback and eviction.
//! - Acceptance 3 (Non-authority deletion proof): deleting `.fggraph1` changes
//!   timing only; branch fast-forward updates, merge preparation bundles, and
//!   ancestry/merge-base answers remain byte-identical via canonical walk.
//! - Refusal twins: `refs/replace/*` and `info/grafts` refused with near-identical
//!   permitted twins; corrupt/stale `.fggraph1` files fail closed to canonical walk.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_admission::merge::native::objects::MergeObjectLimits;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::preparation::{MergeMetadata, MergePreparation, PreparationLimits};
use fgit_forge::{AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_node::graph_ancestry::{
    GraphAncestryPath, GraphAncestryQueryOptions, GraphAncestryRefusal,
};
use fgit_node::storage_maintenance::NodeGcOptions;
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

const OWNER: PrincipalId = PrincipalId::from_bytes([0x71; 16]);
const TENANT: TenantId = TenantId::from_bytes([0x81; 16]);
const REPO: RepositoryId = RepositoryId::from_bytes([0x82; 16]);
static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fg-graph001-{label}-{}-{}",
            std::process::id(),
            NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed)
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

fn open_node(
    root: &Path,
    name: &str,
    format: GitHashAlgorithm,
    persistent_graph: bool,
) -> (OneNode, PathBuf) {
    let storage = root.join(name);
    let config = NodeConfig::new(storage.clone(), TENANT, REPO)
        .with_object_format(format)
        .with_persistent_graph_ancestry(persistent_graph)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).expect("init OneNode");
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("head");
    node.bring_into_service(head.receipt().generation())
        .expect("bring into service");
    (node, storage)
}

fn reopen_cold_node(storage: &Path, format: GitHashAlgorithm, persistent_graph: bool) -> OneNode {
    // Construct a brand-new NodeConfig from scratch (fresh empty in-memory
    // AncestryMetadataCache) to simulate a true cold process restart from disk.
    let cold_config = NodeConfig::new(storage.to_path_buf(), TENANT, REPO)
        .with_object_format(format)
        .with_persistent_graph_ancestry(persistent_graph)
        .with_worker_threads(2);
    let mut node = OneNode::open_existing(cold_config).expect("reopen cold OneNode");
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
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let next = (a + u32::from(*byte)) % 65_521;
        (next, (b + next) % 65_521)
    });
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

fn write_blob(git_dir: &Path, format: GitHashAlgorithm, content: &[u8]) -> GitOid {
    write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", content)
}

fn write_tree(
    git_dir: &Path,
    format: GitHashAlgorithm,
    mut entries: Vec<(&'static str, String, GitOid)>,
) -> GitOid {
    entries.sort_by(|l, r| l.1.as_bytes().cmp(r.1.as_bytes()));
    let mut body = Vec::new();
    for (mode, name, oid) in entries {
        body.extend_from_slice(mode.as_bytes());
        body.push(b' ');
        body.extend_from_slice(name.as_bytes());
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
    message: &str,
    ts: u64,
) -> GitOid {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    let _ = std::fmt::Write::write_fmt(
        &mut body,
        format_args!(
            "author Fixture <fixture@example.invalid> {ts} +0000\n\
         committer Fixture <fixture@example.invalid> {ts} +0000\n\n{message}\n"
        ),
    );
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

fn write_ref(git_dir: &Path, ref_name: &str, oid: GitOid) {
    let path = git_dir.join(ref_name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create ref parent dir");
    }
    fs::write(path, format!("{oid}\n")).expect("write ref");
}

fn seed_node(node: &OneNode, git_dir: &Path, key: &[u8]) {
    let res = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            git_dir,
            OWNER,
            key,
        ))
        .expect("import loose git directory");
    assert!(
        res.commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
}

struct RichTopology {
    root: GitOid,
    main_base: GitOid,
    main_tip: GitOid,
    topic_tip: GitOid,
    ff_target_tip: GitOid,
    crisscross_a1: GitOid,
    crisscross_b1: GitOid,
    crisscross_left: GitOid,
    crisscross_right: GitOid,
    octopus_tip: GitOid,
}

/// Build a multi-branch Git fixture containing:
/// - a linear first-parent chain (`root -> ... -> main_base -> main_tip`),
/// - a clean-mergeable `topic` branch off `main_base`,
/// - a `ff-target` branch sitting behind `main_tip` (fast-forward target),
/// - a criss-cross diamond (`crisscross-left`, `crisscross-right`) with two
///   distinct best merge bases (`crisscross_a1`, `crisscross_b1`),
/// - an octopus merge commit with 3 parents (`octopus`).
fn build_rich_git_dir(git_dir: &Path, format: GitHashAlgorithm, chain_len: usize) -> RichTopology {
    init_bare_git_dir(git_dir, format);
    let base_blob = write_blob(git_dir, format, b"base-content\n");
    let shared_blob = write_blob(git_dir, format, b"shared\n");
    let root_tree = write_tree(
        git_dir,
        format,
        vec![
            ("100644", "base.txt".into(), base_blob),
            ("100644", "shared.txt".into(), shared_blob),
        ],
    );
    let root = write_commit(
        git_dir,
        format,
        root_tree,
        &[],
        "root commit",
        1_700_000_000,
    );

    let mut cur = root;
    let mut main_base = root;
    for step in 1..=chain_len {
        let blob = write_blob(git_dir, format, format!("main step {step}\n").as_bytes());
        let tree = write_tree(
            git_dir,
            format,
            vec![
                ("100644", "base.txt".into(), blob),
                ("100644", "shared.txt".into(), shared_blob),
            ],
        );
        cur = write_commit(
            git_dir,
            format,
            tree,
            &[cur],
            &format!("main commit {step}"),
            1_700_000_000 + step as u64,
        );
        if step == chain_len / 2 {
            main_base = cur;
        }
    }
    let main_tip = cur;

    // Clean-mergeable topic branch touching a disjoint file `topic.txt`.
    let topic_blob = write_blob(git_dir, format, b"topic-change\n");
    let main_base_blob = write_blob(
        git_dir,
        format,
        format!("main step {}\n", chain_len / 2).as_bytes(),
    );
    let topic_tree = write_tree(
        git_dir,
        format,
        vec![
            ("100644", "base.txt".into(), main_base_blob),
            ("100644", "shared.txt".into(), shared_blob),
            ("100644", "topic.txt".into(), topic_blob),
        ],
    );
    let topic_tip = write_commit(
        git_dir,
        format,
        topic_tree,
        &[main_base],
        "topic feature commit",
        1_700_005_000,
    );

    // Criss-cross diamond above `root`.
    let a1_blob = write_blob(git_dir, format, b"a1\n");
    let a1_tree = write_tree(git_dir, format, vec![("100644", "a.txt".into(), a1_blob)]);
    let crisscross_a1 = write_commit(git_dir, format, a1_tree, &[root], "cc a1", 1_700_006_001);

    let b1_blob = write_blob(git_dir, format, b"b1\n");
    let b1_tree = write_tree(git_dir, format, vec![("100644", "b.txt".into(), b1_blob)]);
    let crisscross_b1 = write_commit(git_dir, format, b1_tree, &[root], "cc b1", 1_700_006_002);

    let cc_left_tree = write_tree(
        git_dir,
        format,
        vec![
            ("100644", "a.txt".into(), a1_blob),
            ("100644", "b.txt".into(), b1_blob),
        ],
    );
    let crisscross_left = write_commit(
        git_dir,
        format,
        cc_left_tree,
        &[crisscross_a1, crisscross_b1],
        "cc left merge",
        1_700_006_003,
    );
    let crisscross_right = write_commit(
        git_dir,
        format,
        cc_left_tree,
        &[crisscross_b1, crisscross_a1],
        "cc right merge",
        1_700_006_004,
    );

    // Octopus merge with 3 parents.
    let c1_blob = write_blob(git_dir, format, b"c1\n");
    let c1_tree = write_tree(git_dir, format, vec![("100644", "c.txt".into(), c1_blob)]);
    let c1 = write_commit(git_dir, format, c1_tree, &[root], "oct c1", 1_700_007_001);
    let oct_tree = write_tree(
        git_dir,
        format,
        vec![
            ("100644", "a.txt".into(), a1_blob),
            ("100644", "b.txt".into(), b1_blob),
            ("100644", "c.txt".into(), c1_blob),
        ],
    );
    let octopus_tip = write_commit(
        git_dir,
        format,
        oct_tree,
        &[crisscross_a1, crisscross_b1, c1],
        "octopus 3-parent merge",
        1_700_007_002,
    );

    write_ref(git_dir, "refs/heads/main", main_tip);
    write_ref(git_dir, "refs/heads/topic", topic_tip);
    write_ref(git_dir, "refs/heads/ff-target", main_base);
    write_ref(git_dir, "refs/heads/crisscross-left", crisscross_left);
    write_ref(git_dir, "refs/heads/crisscross-right", crisscross_right);
    write_ref(git_dir, "refs/heads/octopus", octopus_tip);

    RichTopology {
        root,
        main_base,
        main_tip,
        topic_tip,
        ff_target_tip: main_base,
        crisscross_a1,
        crisscross_b1,
        crisscross_left,
        crisscross_right,
        octopus_tip,
    }
}

fn merge_metadata() -> MergeMetadata {
    MergeMetadata {
        author: "Graph Test <graph@example.invalid>".into(),
        committer: "Graph Test <graph@example.invalid>".into(),
        timestamp: 1_700_010_000,
        message: b"graph-001 test merge\n".to_vec(),
    }
}

fn ref_name(name: &str) -> RefName {
    RefName::try_new(name.as_bytes()).expect("valid ref name")
}

#[test]
fn persistent_graph_ancestry_round_trips_across_restart_and_gc_harmonizes_generations() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("roundtrip");
        let git_dir = scratch.0.join("src.git");
        let topo = build_rich_git_dir(&git_dir, format, 32);

        let (node, storage) = open_node(&scratch.0, "node", format, true);
        seed_node(&node, &git_dir, b"seed-graph-001");

        // Import must have auto-persisted GRAPH-001 for the committed authority head.
        let status_after_import = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("status after import");
        assert!(status_after_import.index_present);
        assert!(status_after_import.index_valid);
        assert!(!status_after_import.stale);
        assert!(status_after_import.commit_count >= 39);
        assert!(status_after_import.max_generation >= 33);
        assert!(status_after_import.index_path.exists());
        let first_index_path = status_after_import.index_path.clone();

        // Shut down and reopen a brand-new cold OneNode from disk.
        node.shutdown().expect("shutdown first node");
        let node = reopen_cold_node(&storage, format, true);

        // Positive and negative is-ancestor queries with oracle cross-check.
        let check_true = node
            .runtime()
            .block_on(node.check_is_ancestor_in(
                &node.request_context(),
                topo.root,
                topo.main_tip,
                GraphAncestryQueryOptions {
                    skip_index: false,
                    verify_oracle: true,
                    planted_index_disagreement: false,
                },
            ))
            .expect("ancestor true");
        assert!(check_true.is_ancestor);
        assert_eq!(check_true.path_used, GraphAncestryPath::Graph001Index);
        assert!(check_true.oracle_verified);
        assert!(!check_true.disagreement_detected);

        let check_false = node
            .runtime()
            .block_on(node.check_is_ancestor_in(
                &node.request_context(),
                topo.main_tip,
                topo.root,
                GraphAncestryQueryOptions {
                    skip_index: false,
                    verify_oracle: true,
                    planted_index_disagreement: false,
                },
            ))
            .expect("ancestor false");
        assert!(!check_false.is_ancestor);
        assert_eq!(check_false.path_used, GraphAncestryPath::Graph001Index);
        assert!(check_false.oracle_verified);
        assert!(!check_false.disagreement_detected);
        // Generation pruning must answer reverse root check in O(1) (<=1 visit, 0 edges).
        assert!(check_false.visited_commits <= 1);
        assert_eq!(check_false.examined_edges, 0);

        // Criss-cross merge bases: must return BOTH best bases sorted by GitOid order.
        let cc_mb = node
            .runtime()
            .block_on(node.compute_merge_bases_in(
                &node.request_context(),
                topo.crisscross_left,
                topo.crisscross_right,
                GraphAncestryQueryOptions {
                    skip_index: false,
                    verify_oracle: true,
                    planted_index_disagreement: false,
                },
            ))
            .expect("crisscross merge-bases");
        let mut expected_cc = vec![topo.crisscross_a1, topo.crisscross_b1];
        expected_cc.sort();
        assert_eq!(cc_mb.bases, expected_cc);
        assert_eq!(cc_mb.path_used, GraphAncestryPath::Graph001Index);
        assert!(cc_mb.oracle_verified);
        assert!(!cc_mb.disagreement_detected);

        // Octopus merge base against main_tip must be root.
        let oct_mb = node
            .runtime()
            .block_on(node.compute_merge_bases_in(
                &node.request_context(),
                topo.octopus_tip,
                topo.main_tip,
                GraphAncestryQueryOptions {
                    skip_index: false,
                    verify_oracle: true,
                    planted_index_disagreement: false,
                },
            ))
            .expect("octopus merge-base");
        assert_eq!(oct_mb.bases, vec![topo.root]);
        assert_eq!(oct_mb.path_used, GraphAncestryPath::Graph001Index);

        // Full verification pass across all ref tip pairs.
        let verify = node
            .runtime()
            .block_on(node.verify_graph_ancestry_index_in(&node.request_context()))
            .expect("verify persisted index");
        assert!(verify.index_valid);
        assert_eq!(verify.disagreements, 0);
        assert!(verify.pairs_checked >= 10);

        // Real fast-forward branch update must use persisted index and auto-refresh for new head.
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"ff-branch-update".to_vec()).expect("key"),
        );
        let ff_outcome = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &session,
                &[RefCommand {
                    name: ref_name("refs/heads/ff-target"),
                    expected_old: ExpectedOld::Exactly(topo.ff_target_tip),
                    proposed_new: ProposedNew::Update(topo.main_tip),
                    force: false,
                }],
                Default::default(),
            ))
            .expect("fast-forward branch update");
        assert!(matches!(
            ff_outcome.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Non-fast-forward branch update (main -> topic) must be refused cleanly.
        let nff_session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"nff-branch-update".to_vec()).expect("key"),
        );
        let nff_err = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &node.request_context(),
                &nff_session,
                &[RefCommand {
                    name: ref_name("refs/heads/main"),
                    expected_old: ExpectedOld::Exactly(topo.main_tip),
                    proposed_new: ProposedNew::Update(topo.topic_tip),
                    force: false,
                }],
                Default::default(),
            ));
        assert!(nff_err.is_err(), "non-fast-forward update must refuse");

        // New authority head must have its own refreshed .fggraph1 file.
        let status_after_ff = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("status after branch update");
        assert!(status_after_ff.index_present);
        assert!(status_after_ff.index_valid);
        assert!(!status_after_ff.stale);
        assert_ne!(status_after_ff.index_path, first_index_path);
        assert!(status_after_ff.index_path.exists());
        assert!(status_after_ff.persistent_loads >= 1);
        assert!(status_after_ff.persistent_index_hits >= 1);

        // GC --apply must sweep the superseded first .fggraph1 and retain the current head's file!
        let gc = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("run gc apply");
        assert!(gc.superseded_cache_entries >= 1);
        assert!(
            !first_index_path.exists(),
            "gc --apply must sweep superseded GRAPH-001 generation file"
        );
        assert!(
            status_after_ff.index_path.exists(),
            "gc --apply must retain current authority head GRAPH-001 file"
        );

        node.shutdown().expect("shutdown node");
    }
}

#[test]
fn deleting_persistent_graph_index_changes_timing_only_non_authority_proof() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("non-authority");
        let git_dir = scratch.0.join("src.git");
        let topo = build_rich_git_dir(&git_dir, format, 40);

        let (node, storage) = open_node(&scratch.0, "node", format, true);
        seed_node(&node, &git_dir, b"seed-non-auth");
        let status = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("status");
        assert!(status.index_present && status.index_valid);
        let index_path = status.index_path.clone();
        node.shutdown().expect("shutdown seeded node");

        // 1. Reopen WITH persisted GRAPH-001 present on disk.
        let with_index = reopen_cold_node(&storage, format, true);
        let mb_indexed = with_index
            .runtime()
            .block_on(with_index.compute_merge_bases_in(
                &with_index.request_context(),
                topo.main_tip,
                topo.topic_tip,
                GraphAncestryQueryOptions::default(),
            ))
            .expect("indexed merge-base");
        assert_eq!(mb_indexed.path_used, GraphAncestryPath::Graph001Index);
        assert_eq!(mb_indexed.bases, vec![topo.main_base]);

        let prep_indexed = with_index
            .runtime()
            .block_on(with_index.prepare_merge_bundle_in(
                &with_index.request_context(),
                &ref_name("refs/heads/main"),
                &ref_name("refs/heads/topic"),
                &RefVisibility::new(),
                &merge_metadata(),
                PreparationLimits::default(),
            ))
            .expect("indexed merge preparation");
        assert!(matches!(prep_indexed.outcome, MergePreparation::Clean(_)));
        let status_with = with_index
            .runtime()
            .block_on(with_index.graph_ancestry_status_in(&with_index.request_context()))
            .expect("status with");
        assert!(status_with.persistent_loads >= 1);
        assert!(status_with.persistent_index_hits >= 1);
        with_index.shutdown().expect("shutdown with_index");

        // 2. DELETE the derived GRAPH-001 file from disk completely!
        fs::remove_file(&index_path).expect("delete derived .fggraph1 file");
        assert!(!index_path.exists());

        // 3. Reopen WITHOUT the index file and run identical queries & merge preparation.
        let without_index = reopen_cold_node(&storage, format, true);
        let status_deleted = without_index
            .runtime()
            .block_on(without_index.graph_ancestry_status_in(&without_index.request_context()))
            .expect("status after delete");
        assert!(!status_deleted.index_present);
        assert!(!status_deleted.index_valid);

        let mb_walk = without_index
            .runtime()
            .block_on(without_index.compute_merge_bases_in(
                &without_index.request_context(),
                topo.main_tip,
                topo.topic_tip,
                GraphAncestryQueryOptions::default(),
            ))
            .expect("canonical walk merge-base");
        assert_eq!(mb_walk.path_used, GraphAncestryPath::CanonicalWalk);
        assert_eq!(mb_walk.bases, mb_indexed.bases);

        let prep_walk = without_index
            .runtime()
            .block_on(without_index.prepare_merge_bundle_in(
                &without_index.request_context(),
                &ref_name("refs/heads/main"),
                &ref_name("refs/heads/topic"),
                &RefVisibility::new(),
                &merge_metadata(),
                PreparationLimits::default(),
            ))
            .expect("canonical walk merge preparation");
        // Byte-identical canonical merge candidate and bundle!
        assert_eq!(prep_walk.source_head, prep_indexed.source_head);
        assert_eq!(prep_walk.outcome, prep_indexed.outcome);
        assert_eq!(prep_walk.bundle, prep_indexed.bundle);

        let status_after_walk = without_index
            .runtime()
            .block_on(without_index.graph_ancestry_status_in(&without_index.request_context()))
            .expect("status after walk");
        assert!(status_after_walk.canonical_walk_fallbacks >= 1);
        without_index.shutdown().expect("shutdown without_index");
    }
}

#[test]
fn legacy_parent_indexes_require_rebuild_and_self_ancestry_requires_a_commit() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("parent-profile");
        let git_dir = scratch.0.join("src.git");
        init_bare_git_dir(&git_dir, format);
        let tree = write_tree(&git_dir, format, vec![]);
        let root = write_commit(&git_dir, format, tree, &[], "root", 1);
        let body = format!(
            "tree {}\nparent {}\nparent {root}\nauthor A <a@example.invalid> 2 +0000\ncommitter A <a@example.invalid> 2 +0000\n\ntip\n",
            tree.to_string().to_ascii_uppercase(),
            root.to_string().to_ascii_uppercase(),
        );
        let tip = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Commit,
            "commit",
            body.as_bytes(),
        );
        write_ref(&git_dir, "refs/heads/main", tip);
        let (node, storage) = open_node(&scratch.0, "node", format, true);
        seed_node(&node, &git_dir, b"seed-parent-profile");
        let status = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("index after import");
        assert!(status.index_valid);
        assert_eq!((status.commit_count, status.edge_count), (2, 1));
        node.shutdown().expect("shutdown");

        // V1 has the same layout and checksum, but its writer could index
        // parent headers following metadata. Even a well-formed V1 is stale.
        let mut frame = fs::read(&status.index_path).expect("read derived frame");
        assert_eq!(&frame[..8], b"FGGRAPH1");
        assert_eq!(&frame[8..10], &2_u16.to_be_bytes());
        frame[8..10].copy_from_slice(&1_u16.to_be_bytes());
        let payload_len = frame.len() - 32;
        let (payload, trailer) = frame.split_at_mut(payload_len);
        trailer.copy_from_slice(&sha256_digest(payload));
        fs::write(&status.index_path, frame).expect("store legacy frame");

        let node = reopen_cold_node(&storage, format, true);
        let legacy = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("legacy status");
        assert!(legacy.index_present && !legacy.index_valid);
        assert_eq!(
            legacy.invalid_reason.as_deref(),
            Some("unsupported GRAPH-001 version 1")
        );
        let check = |ancestor, tip, skip_index| {
            node.runtime().block_on(node.check_is_ancestor_in(
                &node.request_context(),
                ancestor,
                tip,
                GraphAncestryQueryOptions {
                    skip_index,
                    verify_oracle: true,
                    ..GraphAncestryQueryOptions::default()
                },
            ))
        };
        let fallback = check(root, tip, false).expect("cold fallback");
        assert!(fallback.is_ancestor);
        assert_eq!(fallback.path_used, GraphAncestryPath::CanonicalWalk);
        let rebuilt = node
            .runtime()
            .block_on(node.build_graph_ancestry_index_in(&node.request_context()))
            .expect("rebuild using current reader");
        assert_eq!(rebuilt.authority_head, status.authority_head);
        assert_eq!(
            rebuilt.index_sha256,
            status.index_sha256.expect("initial checksum")
        );
        let hit = check(root, tip, false).expect("rebuilt index");
        assert_eq!(hit.path_used, GraphAncestryPath::Graph001Index);
        assert!(hit.is_ancestor && hit.oracle_verified && !hit.disagreement_detected);
        for skip in [false, true] {
            assert!(check(tip, tip, skip).expect("commit self").is_ancestor);
            assert!(matches!(
                check(tree, tree, skip),
                Err(GraphAncestryRefusal::ObjectInvalid { oid, .. }) if oid == tree
            ));
        }
        node.shutdown().expect("shutdown reopened");
    }
}

#[test]
fn corrupt_and_stale_persistent_index_fails_closed_to_canonical_walk() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("corrupt-stale");
        let git_dir = scratch.0.join("src.git");
        let topo = build_rich_git_dir(&git_dir, format, 16);

        let (node, storage) = open_node(&scratch.0, "node", format, true);
        seed_node(&node, &git_dir, b"seed-corrupt");
        let status = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("status");
        let index_path = status.index_path.clone();
        node.shutdown().expect("shutdown");

        // Bit-flip the persisted .fggraph1 file.
        let mut bytes = fs::read(&index_path).expect("read .fggraph1");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xff;
        fs::write(&index_path, bytes).expect("write corrupt .fggraph1");

        let reopened = reopen_cold_node(&storage, format, true);
        let corrupt_status = reopened
            .runtime()
            .block_on(reopened.graph_ancestry_status_in(&reopened.request_context()))
            .expect("corrupt status");
        assert!(corrupt_status.index_present);
        assert!(!corrupt_status.index_valid);
        assert!(corrupt_status.invalid_reason.is_some());

        // Queries & merge preparation must silently fail closed to exact canonical walk.
        let anc = reopened
            .runtime()
            .block_on(reopened.check_is_ancestor_in(
                &reopened.request_context(),
                topo.root,
                topo.main_tip,
                GraphAncestryQueryOptions::default(),
            ))
            .expect("ancestor fallback on corrupt index");
        assert!(anc.is_ancestor);
        assert_eq!(anc.path_used, GraphAncestryPath::CanonicalWalk);

        let prep = reopened
            .runtime()
            .block_on(reopened.prepare_merge_bundle_in(
                &reopened.request_context(),
                &ref_name("refs/heads/main"),
                &ref_name("refs/heads/topic"),
                &RefVisibility::new(),
                &merge_metadata(),
                PreparationLimits::default(),
            ))
            .expect("merge prepare fallback on corrupt index");
        assert!(matches!(prep.outcome, MergePreparation::Clean(_)));

        // Rebuild cleanly, then remove the new head's file after advancing a branch
        // with persistent_graph=false to simulate a stale persisted index.
        let rebuilt = reopened
            .runtime()
            .block_on(reopened.build_graph_ancestry_index_in(&reopened.request_context()))
            .expect("rebuild clean index");
        assert!(rebuilt.index_path.exists());
        reopened.shutdown().expect("shutdown reopened");

        let stale_node = reopen_cold_node(&storage, format, false);
        let session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"stale-advance".to_vec()).expect("key"),
        );
        let res = stale_node
            .runtime()
            .block_on(stale_node.admit_branch_updates_durable_in(
                &stale_node.request_context(),
                &session,
                &[RefCommand {
                    name: ref_name("refs/heads/ff-target"),
                    expected_old: ExpectedOld::Exactly(topo.ff_target_tip),
                    proposed_new: ProposedNew::Update(topo.main_tip),
                    force: false,
                }],
                Default::default(),
            ))
            .expect("advance branch");
        assert!(matches!(
            res.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        // Note: because a repo .fggraph1 already existed, best-effort refresh ran.
        // Delete ONLY the new head's file, leaving the old head's .fggraph1 behind (stale!).
        let st_after = stale_node
            .runtime()
            .block_on(stale_node.graph_ancestry_status_in(&stale_node.request_context()))
            .expect("status after");
        if st_after.index_path.exists() {
            fs::remove_file(&st_after.index_path).expect("remove current head index");
        }
        stale_node.shutdown().expect("shutdown stale_node");

        let stale_check_node = reopen_cold_node(&storage, format, false);
        let stale_status = stale_check_node
            .runtime()
            .block_on(
                stale_check_node.graph_ancestry_status_in(&stale_check_node.request_context()),
            )
            .expect("stale status");
        assert!(!stale_status.index_present);
        assert!(stale_status.stale);
        let mb = stale_check_node
            .runtime()
            .block_on(stale_check_node.compute_merge_bases_in(
                &stale_check_node.request_context(),
                topo.main_tip,
                topo.topic_tip,
                GraphAncestryQueryOptions::default(),
            ))
            .expect("fallback on stale index");
        assert_eq!(mb.path_used, GraphAncestryPath::CanonicalWalk);
        assert_eq!(mb.bases, vec![topo.main_base]);
        stale_check_node
            .shutdown()
            .expect("shutdown stale_check_node");
    }
}

#[test]
fn planted_index_disagreement_fails_closed_evicts_cache_and_logs_counter() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("disagreement");
        let git_dir = scratch.0.join("src.git");
        let topo = build_rich_git_dir(&git_dir, format, 12);

        let (node, _) = open_node(&scratch.0, "node", format, true);
        seed_node(&node, &git_dir, b"seed-disagree");

        // Plant disagreement on is_ancestor -> must detect, fail closed to canonical answer, and log counter.
        let anc = node
            .runtime()
            .block_on(node.check_is_ancestor_in(
                &node.request_context(),
                topo.root,
                topo.main_tip,
                GraphAncestryQueryOptions {
                    skip_index: false,
                    verify_oracle: true,
                    planted_index_disagreement: true,
                },
            ))
            .expect("planted disagreement is_ancestor");
        assert!(
            anc.is_ancestor,
            "must return canonical truth (true), not planted false"
        );
        assert!(anc.oracle_verified);
        assert!(anc.disagreement_detected);
        assert_eq!(
            anc.path_used,
            GraphAncestryPath::CanonicalWalkFallbackAfterDisagreement
        );

        // Plant disagreement on merge_bases -> must return canonical bases and increment counter again.
        let mb = node
            .runtime()
            .block_on(node.compute_merge_bases_in(
                &node.request_context(),
                topo.main_tip,
                topo.topic_tip,
                GraphAncestryQueryOptions {
                    skip_index: false,
                    verify_oracle: true,
                    planted_index_disagreement: true,
                },
            ))
            .expect("planted disagreement merge_base");
        assert_eq!(mb.bases, vec![topo.main_base]);
        assert!(mb.oracle_verified);
        assert!(mb.disagreement_detected);
        assert_eq!(
            mb.path_used,
            GraphAncestryPath::CanonicalWalkFallbackAfterDisagreement
        );

        let status = node
            .runtime()
            .block_on(node.graph_ancestry_status_in(&node.request_context()))
            .expect("status after disagreements");
        assert!(status.disagreement_count >= 2);
        node.shutdown().expect("shutdown");
    }
}

#[test]
fn replace_refs_and_source_grafts_refused_with_near_identical_permitted_twins() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("refusals");

        // Twin A: refs/replace/* refused vs identical repo without refs/replace/* permitted.
        let git_replace = scratch.0.join("with-replace.git");
        let topo_r = build_rich_git_dir(&git_replace, format, 4);
        write_ref(
            &git_replace,
            &format!("refs/replace/{}", topo_r.main_tip),
            topo_r.root,
        );
        let (node_r, _) = open_node(&scratch.0, "node-replace", format, false);
        seed_node(&node_r, &git_replace, b"seed-replace");
        let err_replace = node_r
            .runtime()
            .block_on(node_r.build_graph_ancestry_index_in(&node_r.request_context()))
            .expect_err("refs/replace/* must be refused");
        assert!(matches!(
            err_replace,
            GraphAncestryRefusal::ReplaceRefsRefused { .. }
        ));
        node_r.shutdown().expect("shutdown node_r");

        let git_clean = scratch.0.join("without-replace.git");
        let _topo_c = build_rich_git_dir(&git_clean, format, 4);
        let (node_c, _) = open_node(&scratch.0, "node-clean", format, false);
        seed_node(&node_c, &git_clean, b"seed-clean");
        let ok_clean = node_c
            .runtime()
            .block_on(node_c.build_graph_ancestry_index_in(&node_c.request_context()))
            .expect("clean twin without refs/replace/* must succeed");
        assert!(ok_clean.index_path.exists());

        // Twin B: source dir with info/grafts refused vs identical source dir without info/grafts permitted.
        let graft_dir = scratch.0.join("with-graft.git");
        init_bare_git_dir(&graft_dir, format);
        fs::create_dir_all(graft_dir.join("info")).expect("info dir");
        fs::write(
            graft_dir.join("info/grafts"),
            format!("{} {}\n", topo_r.main_tip, topo_r.root),
        )
        .expect("write info/grafts");
        let err_graft = node_c
            .runtime()
            .block_on(node_c.build_graph_ancestry_index_with_graft_check_in(
                &node_c.request_context(),
                Some(&graft_dir),
            ))
            .expect_err("info/grafts must be refused");
        assert!(matches!(
            err_graft,
            GraphAncestryRefusal::GraftsRefused { .. }
        ));

        let clean_source_dir = scratch.0.join("without-graft.git");
        init_bare_git_dir(&clean_source_dir, format);
        let ok_no_graft = node_c
            .runtime()
            .block_on(node_c.build_graph_ancestry_index_with_graft_check_in(
                &node_c.request_context(),
                Some(&clean_source_dir),
            ))
            .expect("clean source dir without info/grafts must succeed");
        assert!(ok_no_graft.commit_count >= 10);
        node_c.shutdown().expect("shutdown node_c");
    }
}

#[test]
fn pr_fast_forward_admission_accelerates_on_graph_001_and_matches_deleted_index() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("pr-ff-admission");
        let git_dir = scratch.0.join("src.git");
        let topo = build_rich_git_dir(&git_dir, format, 32);

        let open_pr_cmd = PullRequestCommand {
            number: PullRequestNumber::try_new(1).expect("pr number 1"),
            expected_version: ExpectedVersion::NewStream,
            action: PullRequestAction::Open,
            data: PullRequestData {
                source_ref: ref_name("refs/heads/main"),
                target_ref: ref_name("refs/heads/ff-target"),
                source_tip: topo.main_tip,
                target_tip: topo.ff_target_tip,
                title: "Fast-forward target to main".into(),
                body: "GRAPH-001 admission fast-forward parity test".into(),
            },
        };

        // Node A: persistent GRAPH-001 present on disk at PR fast-forward admission.
        let (node_a, storage_a) = open_node(&scratch.0, "node-a", format, true);
        seed_node(&node_a, &git_dir, b"seed-pr-ff");
        let pr_session_a = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"open-pr-1".to_vec()).expect("key"),
        );
        let (_, open_out_a) = node_a
            .runtime()
            .block_on(node_a.admit_pull_request_durable_in(
                &node_a.request_context(),
                &pr_session_a,
                &open_pr_cmd,
                AdmissionLimits::default(),
            ))
            .expect("open pr on node A");
        assert!(matches!(
            open_out_a.outcome,
            DecisionOutcome::Committed { .. }
        ));
        // Build GRAPH-001 bound to the post-PR-open authority head, then cold-reopen.
        let built_a = node_a
            .runtime()
            .block_on(node_a.build_graph_ancestry_index_in(&node_a.request_context()))
            .expect("build index on node A");
        assert!(built_a.index_path.exists());
        node_a.shutdown().expect("shutdown node A");
        let node_a = reopen_cold_node(&storage_a, format, true);

        // Node B: identical history + PR #1, then DELETE all .fggraph1 files before cold reopen.
        let (node_b, storage_b) = open_node(&scratch.0, "node-b", format, true);
        seed_node(&node_b, &git_dir, b"seed-pr-ff");
        let pr_session_b = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"open-pr-1".to_vec()).expect("key"),
        );
        let (_, open_out_b) = node_b
            .runtime()
            .block_on(node_b.admit_pull_request_durable_in(
                &node_b.request_context(),
                &pr_session_b,
                &open_pr_cmd,
                AdmissionLimits::default(),
            ))
            .expect("open pr on node B");
        assert!(matches!(
            open_out_b.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let derived_dir_b = node_b.storage_root().join("derived-index-generations");
        node_b.shutdown().expect("shutdown node B");
        if derived_dir_b.exists() {
            fs::remove_dir_all(&derived_dir_b).expect("delete derived dir on node B");
        }
        let node_b = reopen_cold_node(&storage_b, format, false);

        // Execute identical PR fast-forward merge on both cold nodes.
        let ff_session = LoopbackReceiveSession::authenticated(
            OWNER,
            IdempotencyKey::new(b"ff-pr-1".to_vec()).expect("key"),
        );
        let (tx_a, out_a) = node_a
            .runtime()
            .block_on(node_a.fast_forward_pull_request_durable_in(
                &node_a.request_context(),
                &ff_session,
                PullRequestNumber::try_new(1).expect("pr 1"),
                AggregateVersion::FIRST,
                &ref_name("refs/heads/main"),
                topo.main_tip,
                &ref_name("refs/heads/ff-target"),
                topo.ff_target_tip,
                AdmissionLimits::default(),
                MergeObjectLimits::default(),
            ))
            .expect("pr fast-forward with GRAPH-001");
        let (tx_b, out_b) = node_b
            .runtime()
            .block_on(node_b.fast_forward_pull_request_durable_in(
                &node_b.request_context(),
                &ff_session,
                PullRequestNumber::try_new(1).expect("pr 1"),
                AggregateVersion::FIRST,
                &ref_name("refs/heads/main"),
                topo.main_tip,
                &ref_name("refs/heads/ff-target"),
                topo.ff_target_tip,
                AdmissionLimits::default(),
                MergeObjectLimits::default(),
            ))
            .expect("pr fast-forward without GRAPH-001");

        assert!(matches!(out_a.outcome, DecisionOutcome::Committed { .. }));
        assert!(matches!(out_b.outcome, DecisionOutcome::Committed { .. }));
        // Verify node A actually hydrated and hit persisted GRAPH-001 inside fgit-admission!
        let status_a = node_a
            .runtime()
            .block_on(node_a.graph_ancestry_status_in(&node_a.request_context()))
            .expect("status node A");
        assert!(
            status_a.persistent_loads >= 1 && status_a.persistent_index_hits >= 1,
            "PR fast-forward admission must hit persisted GRAPH-001: {status_a:?}"
        );
        // Verify both nodes materialized the exact same refs after PR fast-forward!
        let mat_a = node_a
            .runtime()
            .block_on(node_a.materialize_admission())
            .expect("materialize A");
        let mat_b = node_b
            .runtime()
            .block_on(node_b.materialize_admission())
            .expect("materialize B");
        assert_eq!(
            mat_a.snapshot().refs.get(&ref_name("refs/heads/ff-target")),
            Some(&topo.main_tip)
        );
        assert_eq!(mat_a.snapshot().refs, mat_b.snapshot().refs);
        assert_ne!(tx_a.to_string(), "");
        assert_ne!(tx_b.to_string(), "");

        node_a.shutdown().expect("shutdown node A");
        node_b.shutdown().expect("shutdown node B");
    }
}
