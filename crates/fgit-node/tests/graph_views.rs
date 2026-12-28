#![forbid(unsafe_code)]
//! Integration tests for NB-10 typed, position-bound graph intelligence views
//! (`GRAPH-002`, `GRAPH-006..009`) over `OneNode::read_graph_view_in` and live
//! Smart HTTP `GET <route>/api/v1/graph/views/<view>`
//! (`frankengit-fg064-context-routing-6hmx.1`).

#[path = "source_http/support.rs"]
pub mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::aggregate::{AttachmentNumber, IssueNumber, PullRequestNumber, ReleaseNumber};
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::issue::cross_reference::CrossReferenceTarget;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand, OrganisationRole};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::release::{ReleaseAction, ReleaseAssetMeta, ReleaseCommand};
use fgit_forge::event::repository_ownership::{
    RepositoryOwnershipAction, RepositoryOwnershipCommand,
};
use fgit_forge::{AccountNumber, AggregateVersion, ExpectedVersion, OrganisationNumber};
use fgit_node::graph_views::{
    GraphLimits, GraphViewAnalysis, GraphViewKind, GraphViewRefusal, GraphViewReport,
    GraphViewRequest, MIN_RISK_SUPPORT_COMMITS,
};
use fgit_node::storage_maintenance::raptorq_repair::{
    RaptorProtectOptions, RaptorSegmentProfileMode,
};
use fgit_node::{
    CreateAttachmentInput, DeprovisionPrincipalRequest, IdentityAuthorityConfig,
    LoopbackReceiveSession, NodeConfig, OneNode,
};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, DigestAlgorithmId, DigestBytes, GitHashAlgorithm,
    GitOid, InternalObjectId, PrincipalId, RefName, RepositoryAuthorityHeadId, RepositoryId,
    TenantId,
};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

const TENANT_A: TenantId = TenantId::from_bytes([0xA1; 16]);
const TENANT_B: TenantId = TenantId::from_bytes([0xB2; 16]);
const ID_REPO: RepositoryId = RepositoryId::from_bytes([0x90; 16]);
const REPO_MAIN: RepositoryId = RepositoryId::from_bytes([0x51; 16]);

const ADMIN: PrincipalId = PrincipalId::from_bytes([0x01; 16]);
const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0x02; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x03; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x04; 16]);
const OUTSIDER: PrincipalId = PrincipalId::from_bytes([0x05; 16]);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-graph-views-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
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

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).expect("valid idempotency key"),
    )
}

fn synthetic_wrong_head() -> RepositoryAuthorityHeadId {
    let internal = InternalObjectId::new(
        DigestAlgorithmId::try_new(2).expect("SHA-256"),
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[0xEE; 32]).expect("32 bytes"),
    );
    RepositoryAuthorityHeadId::from_internal_object_id(internal).expect("valid head id")
}

fn write_loose_object(
    git_dir: &Path,
    format: GitHashAlgorithm,
    kind: GitObjectKind,
    name: &str,
    body: &[u8],
) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [format!("{name} {}\0", body.len()).as_bytes(), body].concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (ordinal, chunk) in chunks.enumerate() {
        let length = u16::try_from(chunk.len()).expect("u16 chunk");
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
    let text = id.to_string();
    fs::create_dir_all(git_dir.join("objects").join(&text[..2])).expect("obj dir");
    fs::write(
        git_dir.join("objects").join(&text[..2]).join(&text[2..]),
        encoded,
    )
    .expect("write loose object");
    id
}

fn write_tree(git_dir: &Path, format: GitHashAlgorithm, entries: &[(&str, GitOid)]) -> GitOid {
    let mut sorted: Vec<(&str, GitOid)> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut buf = Vec::new();
    for (name, oid) in sorted {
        buf.extend_from_slice(b"100644 ");
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(oid.as_bytes());
    }
    write_loose_object(git_dir, format, GitObjectKind::Tree, "tree", &buf)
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
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {p}\n"));
    }
    body.push_str(
        "author NB10 <nb10@frankengit.invalid> 1700000000 +0000\ncommitter NB10 <nb10@frankengit.invalid> 1700000000 +0000\n\n",
    );
    body.push_str(msg);
    body.push('\n');
    write_loose_object(
        git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        body.as_bytes(),
    )
}

fn write_annotated_tag(
    git_dir: &Path,
    format: GitHashAlgorithm,
    target: GitOid,
    tag_name: &str,
) -> GitOid {
    let body = format!(
        "object {target}\ntype commit\ntag {tag_name}\ntagger NB10 <nb10@frankengit.invalid> 1700000001 +0000\n\nRelease {tag_name}\n"
    );
    write_loose_object(git_dir, format, GitObjectKind::Tag, "tag", body.as_bytes())
}

fn init_serving_node(
    root: &Path,
    tenant: TenantId,
    repo: RepositoryId,
    format: GitHashAlgorithm,
    identity: Option<IdentityAuthorityConfig>,
) -> OneNode {
    fs::create_dir_all(root).expect("create node dir");
    let mut cfg = NodeConfig::new(root.to_path_buf(), tenant, repo)
        .with_object_format(format)
        .with_worker_threads(2);
    if let Some(id_cfg) = identity {
        cfg = cfg.with_identity_authority(id_cfg);
    }
    let (mut node, _) = OneNode::init(cfg).expect("init node");
    let generation = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("auth head")
        .receipt()
        .generation();
    node.bring_into_service(generation).expect("serve");
    node
}

fn seed_multi_commit_repo(
    temp: &Path,
    format: GitHashAlgorithm,
    commit_count: usize,
    include_secret_branch: bool,
) -> (PathBuf, GitOid, Option<GitOid>) {
    let git_dir = temp.join("bare.git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("heads");
    fs::create_dir_all(git_dir.join("refs/tags")).expect("tags");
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

    let mut parent = None;
    let mut tip: Option<GitOid> = None;
    for i in 1..=commit_count {
        let core = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            format!("pub fn core() -> u64 {{ {i} }}\n").as_bytes(),
        );
        let router = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            format!("pub fn router() -> u64 {{ {} }}\n", i * 2).as_bytes(),
        );
        let graph = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            format!("pub fn graph() -> u64 {{ {} }}\n", i * 3).as_bytes(),
        );
        let mut entries = vec![("core.rs", core), ("router.rs", router)];
        if i >= 2 {
            entries.push(("graph.rs", graph));
        }
        let tree = write_tree(&git_dir, format, &entries);
        let c = write_commit(&git_dir, format, tree, parent, &format!("commit {i}"));
        tip = Some(c);
        parent = Some(c);
    }
    let tip = tip.expect("at least one commit");
    fs::write(git_dir.join("refs/heads/main"), format!("{tip}\n")).expect("main ref");
    if commit_count >= 2 {
        let tag_oid = write_annotated_tag(&git_dir, format, tip, "v1.0.0");
        fs::write(git_dir.join("refs/tags/v1.0.0"), format!("{tag_oid}\n")).expect("tag ref");
    }

    let secret_tip = if include_secret_branch {
        let secret_blob = write_loose_object(
            &git_dir,
            format,
            GitObjectKind::Blob,
            "blob",
            b"top-secret-draft-content\n",
        );
        let secret_tree = write_tree(&git_dir, format, &[("secret_leak.txt", secret_blob)]);
        let secret_commit = write_commit(
            &git_dir,
            format,
            secret_tree,
            Some(tip),
            "hidden draft commit",
        );
        fs::write(
            git_dir.join("refs/heads/secret-draft"),
            format!("{secret_commit}\n"),
        )
        .expect("secret ref");
        Some(secret_commit)
    } else {
        None
    };

    (git_dir, tip, secret_tip)
}

/// How long the joins took is a measurement and differs between two reads. Everything else must not.
fn without_measured_time(mut report: GraphViewReport) -> GraphViewReport {
    if let GraphViewAnalysis::AgentCoordination {
        coordination_joins, ..
    } = &mut report.analysis
    {
        coordination_joins.telemetry.elapsed_us = 0;
    }
    report
}

#[test]
fn all_five_typed_graph_views_emit_deterministic_witnesses_for_sha1_and_sha256() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = TempDir::new(match format {
            GitHashAlgorithm::Sha1 => "all5-sha1",
            GitHashAlgorithm::Sha256 => "all5-sha256",
        });
        let node = init_serving_node(&temp.path().join("node"), TENANT_A, REPO_MAIN, format, None);
        let (git_dir, _tip, _secret) = seed_multi_commit_repo(temp.path(), format, 4, false);
        let import_req = node.import_request_context(None);
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &import_req,
                &git_dir,
                ADMIN,
                b"nb10-seed-import",
            ))
            .expect("import seeded repo");
        assert!(!imported.commands.is_empty());

        let req = node.request_context();
        // Seed canonical release with asset for GRAPH-006.
        let release_cmd = ReleaseCommand {
            number: ReleaseNumber::try_new(1).expect("release 1"),
            expected_version: ExpectedVersion::NewStream,
            action: ReleaseAction::Create {
                tag_name: RefName::try_new(b"refs/tags/v1.0.0").expect("tag ref"),
                name: "v1.0.0".to_owned(),
                body: "NB-10 release".to_owned(),
                draft: false,
                prerelease: false,
                assets: vec![ReleaseAssetMeta {
                    name: "fg-linux-amd64.tar.gz".to_owned(),
                    media_type: "application/gzip".to_owned(),
                    byte_length: 4096,
                    sha256: sha256_digest(b"nb10-asset-bytes"),
                }],
            },
        };
        let (_, rel_term) = node
            .runtime()
            .block_on(node.admit_release_durable_in(
                &req,
                &op_session(ADMIN, "nb10-release-1"),
                &release_cmd,
                AdmissionLimits::default(),
            ))
            .expect("admit release");
        assert!(matches!(
            rel_term.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Seed 2 issues with mutual cross-references to form a real deadlock cycle in GRAPH-007.
        for (num, title, key) in [(1, "Task A", "nb10-i1"), (2, "Task B", "nb10-i2")] {
            let cmd = IssueCommand {
                number: IssueNumber::try_new(num).expect("issue num"),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: title.to_owned(),
                    body: "coordination test".to_owned(),
                    labels: vec!["coordination".to_owned()],
                },
            };
            let (_, term) = node
                .runtime()
                .block_on(node.admit_issue_durable_in(
                    &req,
                    &op_session(ALICE, key),
                    &cmd,
                    AdmissionLimits::default(),
                ))
                .expect("open issue");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }
        for (from, to, key) in [(1, 2, "nb10-link-1-2"), (2, 1, "nb10-link-2-1")] {
            let cmd = IssueCommand {
                number: IssueNumber::try_new(from).expect("issue num"),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: IssueAction::AddCrossReference {
                    target: CrossReferenceTarget::Issue(
                        IssueNumber::try_new(to).expect("target issue"),
                    ),
                    note: "depends on".to_owned(),
                },
            };
            let (_, term) = node
                .runtime()
                .block_on(node.admit_issue_durable_in(
                    &req,
                    &op_session(ALICE, key),
                    &cmd,
                    AdmissionLimits::default(),
                ))
                .expect("link issue");
            assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
        }

        // Protect segments with real RaptorQ microsegments AND plant one corrupt `.rq` file.
        let protect = node
            .runtime()
            .block_on(node.protect_raptorq_microsegments_in(
                &req,
                RaptorProtectOptions {
                    segment_profile_mode: RaptorSegmentProfileMode::MicrosegmentOnly,
                    ..RaptorProtectOptions::default()
                },
            ))
            .expect("raptorq protect");
        assert!(protect.objects_protected > 0);
        let rq_dir = temp.path().join("node").join("maintenance").join("raptorq");
        fs::write(
            rq_dir.join(format!("{}.rq", "f".repeat(64))),
            b"corrupt-unverified-raptorq-bundle",
        )
        .expect("plant corrupt bundle");

        // Exercise all 5 registered views + determinism + exact head pin + stale refusal + budget refusal.
        for view in GraphViewKind::ALL {
            let query = GraphViewRequest::new(view, Some(ALICE));
            let r1 = node
                .runtime()
                .block_on(node.read_graph_view_in(&req, &query))
                .expect("read graph view pass 1");
            let r2 = node
                .runtime()
                .block_on(node.read_graph_view_in(&req, &query))
                .expect("read graph view pass 2");
            assert_eq!(
                without_measured_time(r1.clone()),
                without_measured_time(r2.clone()),
                "{view:?} must be strictly deterministic"
            );
            assert_eq!(
                r1.to_json(),
                r2.to_json(),
                "{view:?} JSON must be byte-identical"
            );
            assert!(r1.authority_grant_forbidden);
            assert_eq!(
                r1.advisory_only,
                !matches!(
                    view,
                    GraphViewKind::ObjectClosure | GraphViewKind::DecisionLineage
                )
            );
            assert!(!r1.witnesses.is_empty(), "{view:?} must emit witnesses");

            // Exact head pin succeeds; stale head refuses.
            let pinned =
                node.runtime()
                    .block_on(node.read_graph_view_in(
                        &req,
                        &query.clone().with_expected_head(r1.authority_head),
                    ))
                    .expect("exact expected_head must succeed");
            assert_eq!(pinned.graph_generation_id, r1.graph_generation_id);
            let stale = node
                .runtime()
                .block_on(node.read_graph_view_in(
                    &req,
                    &query.clone().with_expected_head(synthetic_wrong_head()),
                ))
                .expect_err("stale expected_head must refuse");
            assert!(matches!(stale, GraphViewRefusal::StaleAuthorityHead { .. }));

            // View-specific algorithmic assertions.
            match &r1.analysis {
                GraphViewAnalysis::ObjectClosure {
                    visible_ref_roots,
                    reachable_objects,
                    dominator_entries,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::ObjectClosure);
                    assert_eq!(*visible_ref_roots, 2, "refs/heads/main + refs/tags/v1.0.0");
                    assert!(*reachable_objects >= 8);
                    assert!(*dominator_entries > 0);
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "reachability-v1")
                    );
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "dominators-v1"));
                    // Every object node must carry a true verified Git kind, never generic "object".
                    assert!(r1.nodes.iter().all(|n| n.kind != "object"));
                }
                GraphViewAnalysis::DecisionLineage {
                    batches,
                    decisions,
                    committed_rcrs,
                    acyclic,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::DecisionLineage);
                    assert!(*batches >= 1);
                    assert!(*decisions >= 1);
                    assert!(*committed_rcrs >= 1);
                    assert!(*acyclic);
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "reachability-v1")
                    );
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "dominators-v1"));
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "topological-order-v1")
                    );
                }
                GraphViewAnalysis::SymbolImpact {
                    seed_changed_paths,
                    impact_set,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::SymbolImpact);
                    assert!(!seed_changed_paths.is_empty());
                    assert!(!impact_set.is_empty());
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "reachability-v1")
                    );
                }
                GraphViewAnalysis::ReviewOwnership {
                    commits_scanned,
                    reviewer_candidates,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::ReviewOwnership);
                    assert!(*commits_scanned >= 1);
                    assert!(!reviewer_candidates.is_empty());
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "hits-v1"));
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "page-rank-v1"));
                }
                GraphViewAnalysis::BuildProvenance {
                    releases,
                    acyclic,
                    topological_order,
                    critical_path_duration,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::BuildProvenance);
                    assert_eq!(*releases, 1);
                    assert!(*acyclic);
                    assert!(!topological_order.is_empty());
                    assert!(*critical_path_duration >= 4096);
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "scc-v1"));
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "topological-order-v1")
                    );
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "critical-path-v1")
                    );
                }
                GraphViewAnalysis::AgentCoordination {
                    issues,
                    acyclic,
                    deadlock_cycles,
                    bottleneck_betweenness,
                    authority_ranks,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::AgentCoordination);
                    assert_eq!(*issues, 2);
                    assert!(!*acyclic, "mutual issue cross-references must create cycle");
                    assert!(!deadlock_cycles.is_empty());
                    assert!(!bottleneck_betweenness.is_empty());
                    assert!(!authority_ranks.is_empty());
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "scc-v1"));
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "betweenness-centrality-v1")
                    );
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "hits-v1"));
                }
                GraphViewAnalysis::PlacementRepair {
                    verified_manifests,
                    verified_raptorq_bundles,
                    unverified_placements_excluded,
                    minimum_cut_capacity,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::PlacementRepair);
                    assert!(*verified_manifests >= 1);
                    assert!(*verified_raptorq_bundles >= 1);
                    assert_eq!(*unverified_placements_excluded, 1);
                    assert!(minimum_cut_capacity.is_some());
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "articulation-bridges-v1")
                    );
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "minimum-cut-v1"));
                }
                GraphViewAnalysis::ChangeRisk {
                    window_commits,
                    min_support_commits,
                    regime,
                    deterministic_fallback,
                    ranked_paths,
                    betweenness_paths,
                    ..
                } => {
                    assert_eq!(view, GraphViewKind::ChangeRisk);
                    assert_eq!(*window_commits, 4);
                    assert_eq!(*min_support_commits, MIN_RISK_SUPPORT_COMMITS);
                    assert!(!*deterministic_fallback);
                    assert_eq!(*regime, "calibrated_pagerank_betweenness_v1");
                    assert!(ranked_paths.len() >= 3);
                    assert!(betweenness_paths.len() >= 3);
                    assert!(r1.witnesses.iter().any(|w| w.algorithm == "page-rank-v1"));
                    assert!(
                        r1.witnesses
                            .iter()
                            .any(|w| w.algorithm == "betweenness-centrality-v1")
                    );
                }
            }
        }

        // Resource-limit refusal paired with the permitted twin already proven above.
        let tight = node
            .runtime()
            .block_on(
                node.read_graph_view_in(
                    &req,
                    &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(ALICE))
                        .with_limits(GraphLimits { nodes: 1, edges: 1 }),
                ),
            )
            .expect_err("max_nodes=1 must refuse before completing graph allocation");
        assert!(matches!(
            tight,
            GraphViewRefusal::ResourceLimit {
                resource: "graph_nodes",
                ..
            }
        ));

        node.shutdown().expect("shutdown");
    }
}

#[test]
fn graph_009_falls_back_deterministically_below_minimum_support() {
    let temp = TempDir::new("fallback");
    let node = init_serving_node(
        &temp.path().join("node"),
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha1,
        None,
    );
    let (git_dir, _, _) = seed_multi_commit_repo(temp.path(), GitHashAlgorithm::Sha1, 1, false);
    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"nb10-single-commit",
        ))
        .expect("import 1 commit");

    let req = node.request_context();
    let report = node
        .runtime()
        .block_on(node.read_graph_view_in(
            &req,
            &GraphViewRequest::new(GraphViewKind::ChangeRisk, Some(ALICE)),
        ))
        .expect("graph-009 fallback report");
    assert!(report.advisory_only);
    assert!(report.authority_grant_forbidden);
    match report.analysis {
        GraphViewAnalysis::ChangeRisk {
            window_commits,
            min_support_commits,
            regime,
            deterministic_fallback,
            ranked_paths,
            ..
        } => {
            assert_eq!(window_commits, 1);
            assert_eq!(min_support_commits, MIN_RISK_SUPPORT_COMMITS);
            assert!(deterministic_fallback);
            assert_eq!(regime, "deterministic_fallback_insufficient_support");
            assert_eq!(ranked_paths.len(), 2);
        }
        other => panic!("expected ChangeRisk, got {other:?}"),
    }
    node.shutdown().expect("shutdown");
}

#[test]
fn pre_disclosure_authorization_org_membership_and_hidden_ref_filtering() {
    let temp = TempDir::new("auth-hidden");
    let id_root = temp.path().join("identity");
    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO, GitHashAlgorithm::Sha1, None);
    let id_req = id_node.request_context();

    // Create org account `acme`, Alice (Owner), Bob (Member), and assign private REPO_MAIN to `acme`.
    let admit_acct =
        |num: u64, principal: PrincipalId, kind: AccountKind, handle: &str, key: &str| {
            let (_, t) = id_node
                .runtime()
                .block_on(id_node.admit_account_durable_in(
                    &id_req,
                    &op_session(ADMIN, key),
                    &AccountCommand {
                        number: AccountNumber::try_new(num).expect("nonzero"),
                        expected_version: ExpectedVersion::NewStream,
                        action: AccountAction::Create {
                            principal,
                            kind,
                            identity: AccountIdentityKey::OperatorHandle {
                                handle: handle.to_owned(),
                            },
                        },
                    },
                    AdmissionLimits::default(),
                ))
                .expect("create account");
            assert!(matches!(t.outcome, DecisionOutcome::Committed { .. }));
        };
    admit_acct(1, ORG_ACME, AccountKind::Organisation, "acme", "acct-org");
    admit_acct(2, ALICE, AccountKind::Human, "alice", "acct-alice");
    admit_acct(3, BOB, AccountKind::Human, "bob", "acct-bob");
    let carol = PrincipalId::from_bytes([0x06; 16]);
    admit_acct(4, carol, AccountKind::Human, "carol", "acct-carol");

    let (_, t_org) = id_node
        .runtime()
        .block_on(id_node.admit_organisation_durable_in(
            &id_req,
            &op_session(ADMIN, "org-create"),
            &OrganisationCommand {
                number: OrganisationNumber::try_new(1).expect("org 1"),
                expected_version: ExpectedVersion::NewStream,
                action: OrganisationAction::Create {
                    slug: "acme".to_owned(),
                    display_name: "Acme".to_owned(),
                    initial_owners: vec![ADMIN, ALICE],
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("create org");
    assert!(matches!(t_org.outcome, DecisionOutcome::Committed { .. }));

    let (_, t_bob) = id_node
        .runtime()
        .block_on(id_node.admit_organisation_durable_in(
            &id_req,
            &op_session(ALICE, "org-add-bob"),
            &OrganisationCommand {
                number: OrganisationNumber::try_new(1).expect("org 1"),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: OrganisationAction::AddMember {
                    principal: BOB,
                    role: OrganisationRole::Member,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("add bob");
    assert!(matches!(t_bob.outcome, DecisionOutcome::Committed { .. }));

    let (_, t_carol) = id_node
        .runtime()
        .block_on(id_node.admit_organisation_durable_in(
            &id_req,
            &op_session(ALICE, "org-add-carol"),
            &OrganisationCommand {
                number: OrganisationNumber::try_new(1).expect("org 1"),
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: OrganisationAction::AddMember {
                    principal: carol,
                    role: OrganisationRole::Member,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("add carol");
    assert!(matches!(t_carol.outcome, DecisionOutcome::Committed { .. }));

    let (_, t_own) = id_node
        .runtime()
        .block_on(id_node.admit_repository_ownership_durable_in(
            &id_req,
            &op_session(ADMIN, "own-main"),
            &RepositoryOwnershipCommand {
                repository_id: REPO_MAIN,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryOwnershipAction::Assign {
                    owner_account: AccountNumber::try_new(1).expect("acct 1"),
                    owner_principal: ORG_ACME,
                    route: "/acme/main.git".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("assign ownership");
    assert!(matches!(t_own.outcome, DecisionOutcome::Committed { .. }));

    let id_cfg =
        IdentityAuthorityConfig::new(id_root.clone(), TENANT_A, ID_REPO, GitHashAlgorithm::Sha1);
    let repo_root = temp.path().join("repo");
    let node = init_serving_node(
        &repo_root,
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha1,
        Some(id_cfg),
    );
    let (git_dir, main_tip, secret_tip) =
        seed_multi_commit_repo(temp.path(), GitHashAlgorithm::Sha1, 3, true);
    let secret_tip = secret_tip.expect("secret branch tip");
    let secret_oid = secret_tip.to_string();
    let main_oid = main_tip.to_string();
    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"nb10-auth-import",
        ))
        .expect("import repo with secret branch");

    let req = node.request_context();
    // Seed a PR sourced from `refs/heads/secret-draft`, a PR attachment, and an issue
    // cross-referencing that hidden PR, the hidden commit, and the visible `main_tip` commit.
    let (_, pr_term) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &op_session(ALICE, "hidden-pr-open"),
            &PullRequestCommand {
                number: PullRequestNumber::try_new(1).expect("pr 1"),
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/secret-draft").expect("secret ref"),
                    target_ref: RefName::try_new(b"refs/heads/main").expect("main ref"),
                    source_tip: secret_tip,
                    target_tip: main_tip,
                    title: "Secret draft PR".to_owned(),
                    body: "Must not leak when secret-draft is hidden".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open hidden-ref PR");
    assert!(matches!(pr_term.outcome, DecisionOutcome::Committed { .. }));

    let secret_att_bytes = b"confidential-design-payload";
    let _ = node
        .runtime()
        .block_on(node.create_attachment_bytes_in(
            &req,
            &op_session(ALICE, "hidden-pr-attachment"),
            CreateAttachmentInput {
                number: AttachmentNumber::try_new(1).expect("att 1"),
                target: AttachmentTarget::PullRequest(PullRequestNumber::try_new(1).expect("pr 1")),
                filename: "secret-design-doc.pdf".to_owned(),
                media_type: "application/pdf".to_owned(),
                byte_length: secret_att_bytes.len() as u64,
                sha256: sha256_digest(secret_att_bytes),
            },
            secret_att_bytes,
            AdmissionLimits::default(),
        ))
        .expect("create hidden-ref PR attachment");

    let (_, issue_open) = node
        .runtime()
        .block_on(node.admit_issue_durable_in(
            &req,
            &op_session(ALICE, "hidden-xref-issue-open"),
            &IssueCommand {
                number: IssueNumber::try_new(1).expect("issue 1"),
                expected_version: ExpectedVersion::NewStream,
                action: IssueAction::Open {
                    title: "Tracker issue".to_owned(),
                    body: "Cross-references hidden and visible targets".to_owned(),
                    labels: Vec::new(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("open tracker issue");
    assert!(matches!(
        issue_open.outcome,
        DecisionOutcome::Committed { .. }
    ));
    for (ver, target, key) in [
        (
            1_u64,
            CrossReferenceTarget::PullRequest(PullRequestNumber::try_new(1).expect("pr 1")),
            "hidden-xref-pr",
        ),
        (
            2_u64,
            CrossReferenceTarget::Commit(secret_tip),
            "hidden-xref-secret-commit",
        ),
        (
            3_u64,
            CrossReferenceTarget::Commit(main_tip),
            "hidden-xref-main-commit",
        ),
    ] {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ALICE, key),
                &IssueCommand {
                    number: IssueNumber::try_new(1).expect("issue 1"),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(ver).expect("version"),
                    ),
                    action: IssueAction::AddCrossReference {
                        target,
                        note: "linked".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("add issue cross reference");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    // Anonymous and outsider MUST be refused before disclosure across all 8 views.
    for view in GraphViewKind::ALL {
        assert!(matches!(
            node.runtime()
                .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, None))),
            Err(GraphViewRefusal::Unauthorized)
        ));
        assert!(matches!(
            node.runtime().block_on(
                node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(OUTSIDER)))
            ),
            Err(GraphViewRefusal::Unauthorized)
        ));
        // Permitted twin: org member Bob succeeds!
        let ok = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(BOB))))
            .expect("org member must be permitted");
        assert!(ok.authority_grant_forbidden);
    }

    // Hidden ref filtering: hiding `refs/heads/secret-draft` must suppress its name, commit OID,
    // path, PR attachment (`GRAPH-006`), and hidden PR/commit cross-references (`GRAPH-007`),
    // paired with visible twins that DO include them.
    let mut hidden_vis = RefVisibility::new();
    hidden_vis
        .push_rule(b"refs/heads/secret-draft", &WireLimits::default())
        .expect("hide exact ref");

    for view in [
        GraphViewKind::ObjectClosure,
        GraphViewKind::BuildProvenance,
        GraphViewKind::AgentCoordination,
        GraphViewKind::PlacementRepair,
        GraphViewKind::ChangeRisk,
    ] {
        let hidden_report = node
            .runtime()
            .block_on(node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(view, Some(BOB)).with_visibility(hidden_vis.clone()),
            ))
            .expect("hidden view query");
        let hidden_json = hidden_report.to_json();
        assert!(
            !hidden_json.contains("secret-draft")
                && !hidden_json.contains(&secret_oid)
                && !hidden_json.contains("secret_leak.txt")
                && !hidden_json.contains("secret-design-doc.pdf")
                && !hidden_json.contains("\"pr:1\"")
                && !hidden_json.contains("hidden_refs_filtered"),
            "{view:?} leaked hidden ref data or existence oracle: {hidden_json}"
        );

        let visible_report = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(BOB))))
            .expect("visible twin query");
        let visible_json = visible_report.to_json();
        match view {
            GraphViewKind::ObjectClosure | GraphViewKind::PlacementRepair => {
                assert!(
                    visible_json.contains(&secret_oid),
                    "{view:?} visible twin must contain secret commit"
                );
            }
            GraphViewKind::BuildProvenance => {
                assert!(
                    matches!(
                        hidden_report.analysis,
                        GraphViewAnalysis::BuildProvenance { attachments: 0, .. }
                    ),
                    "GRAPH-006 hidden view must suppress hidden-PR attachment count: {:?}",
                    hidden_report.analysis
                );
                assert!(
                    visible_json.contains("secret-design-doc.pdf"),
                    "GRAPH-006 visible twin must contain PR attachment"
                );
                assert!(
                    matches!(
                        visible_report.analysis,
                        GraphViewAnalysis::BuildProvenance { attachments: 1, .. }
                    ),
                    "GRAPH-006 visible twin must count PR attachment: {:?}",
                    visible_report.analysis
                );
            }
            GraphViewKind::AgentCoordination => {
                assert!(
                    hidden_json.contains(&main_oid),
                    "GRAPH-007 hidden view must retain visible main_tip commit cross-reference"
                );
                assert!(
                    visible_json.contains("\"pr:1\"") && visible_json.contains(&secret_oid),
                    "GRAPH-007 visible twin must contain PR #1 and secret commit cross-reference"
                );
            }
            GraphViewKind::ChangeRisk => {
                assert!(
                    visible_json.contains("secret_leak.txt"),
                    "GRAPH-009 visible twin must contain secret path"
                );
            }
            _ => {}
        }
    }

    // Deprovisioning Bob must immediately refuse graph views with Unauthorized.
    let deprov = id_node
        .runtime()
        .block_on(id_node.deprovision_principal_in(
            &id_req,
            &op_session(ADMIN, "deprov-bob"),
            &DeprovisionPrincipalRequest {
                target_principal: BOB,
                reason: "offboarded".to_owned(),
                http_credentials_files: Vec::new(),
                ssh_deploy_keys_files: Vec::new(),
                target_repositories: Vec::new(),
            },
            AdmissionLimits::default(),
        ))
        .expect("deprovision bob");
    assert!(deprov.receipt.containment_failures.is_empty());
    assert!(matches!(
        node.runtime().block_on(node.read_graph_view_in(
            &req,
            &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(BOB))
        )),
        Err(GraphViewRefusal::Unauthorized)
    ));
    // Permitted twin: active owner Alice and active org member Carol still succeed!
    assert!(
        node.runtime()
            .block_on(node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(ALICE))
            ))
            .is_ok()
    );
    assert!(
        node.runtime()
            .block_on(node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(carol))
            ))
            .is_ok()
    );

    // Deleting Carol's account (WITHOUT deprovisioning Carol) must also
    // immediately refuse graph views with Unauthorized, even though Carol
    // remains listed in org.members and the owning org account is still Active.
    let now = 1_700_000_000_u64;
    let (_, carol_close) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &op_session(carol, "close-carol"),
            AccountNumber::try_new(4).expect("acct 4"),
            now,
            now + 60,
            60,
            "close carol account".to_owned(),
            AdmissionLimits::default(),
        ))
        .expect("close carol");
    assert!(matches!(
        carol_close.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, carol_delete) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &op_session(ADMIN, "delete-carol"),
            AccountNumber::try_new(4).expect("acct 4"),
            now + 61,
            fgit_crypto::sha256_digest(b"carol deleted retention root"),
            "delete carol account".to_owned(),
            AdmissionLimits::default(),
        ))
        .expect("delete carol");
    assert!(matches!(
        carol_delete.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert!(matches!(
        node.runtime().block_on(node.read_graph_view_in(
            &req,
            &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(carol))
        )),
        Err(GraphViewRefusal::Unauthorized)
    ));
    // Permitted twin: active owner Alice still succeeds after Carol's deletion.
    assert!(
        node.runtime()
            .block_on(node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(ALICE))
            ))
            .is_ok()
    );

    // Cross-tenant identity authority mismatch must fail closed.
    let bad_cfg = IdentityAuthorityConfig::new(id_root, TENANT_B, ID_REPO, GitHashAlgorithm::Sha1);
    let mut bad_node = OneNode::open_existing(
        NodeConfig::new(repo_root, TENANT_A, REPO_MAIN)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_worker_threads(2)
            .with_identity_authority(bad_cfg),
    )
    .expect("reopen with mismatched tenant identity config");
    let gen_id = bad_node
        .runtime()
        .block_on(bad_node.authenticate_authority_head())
        .expect("auth")
        .receipt()
        .generation();
    bad_node.bring_into_service(gen_id).expect("serve");
    let bad_req = bad_node.request_context();
    assert!(matches!(
        bad_node.runtime().block_on(bad_node.read_graph_view_in(
            &bad_req,
            &GraphViewRequest::new(GraphViewKind::ObjectClosure, Some(ALICE)),
        )),
        Err(GraphViewRefusal::AuthorityUnavailable(_))
    ));

    bad_node.shutdown().expect("shutdown bad node");
    node.shutdown().expect("shutdown repo node");
    id_node.shutdown().expect("shutdown id node");
}

#[test]
fn smart_http_graph_views_endpoint_enforces_auth_head_pin_and_read_only() {
    let root = support::Scratch::new();
    let (node, _tip) = support::fixture(&root, GitHashAlgorithm::Sha1);
    let file = root.0.join("credentials");
    let header = support::credentials(&node, &file);
    support::replace(
        &file,
        &(header + &support::row('a', support::OWNER, "read")),
    );
    let server = support::Server::start(node, &file, 16, true, false);

    let call = |method: &str, path: &str, token: Option<char>| {
        let auth = token.map_or_else(String::new, |t| {
            format!("Authorization: Bearer {}\r\n", t.to_string().repeat(64))
        });
        support::exchange(
            &server.client,
            format!(
                "{method} {}/api/v1/graph/views/{path} HTTP/1.1\r\nHost: local\r\n{auth}\r\n",
                server.client.route
            )
            .as_bytes(),
            true,
        )
    };

    let mut current_head = String::new();
    let mut current_snapshot = String::new();
    for slug in [
        "graph-002",
        "graph-006",
        "graph-007",
        "graph-008",
        "graph-009",
    ] {
        let reply = call("GET", slug, Some('a'));
        support::status(&reply, 200);
        assert!(reply.body.contains("\"authority_grant_forbidden\":true"));
        assert!(
            reply
                .body
                .contains(&format!("\"graph_view_id\":\"{slug}\""))
        );
        assert!(reply.body.contains("\"witnesses\":["));
        if slug == "graph-002" {
            current_head = support::text(&reply.body, "authority_head").to_owned();
            current_snapshot = support::text(&reply.body, "snapshot_token").to_owned();
        }
    }

    // Exact head pins succeed in canonical Display, snapshot_token, and raw 64-hex forms;
    // stale head returns 409 Conflict.
    let ok_pin = call(
        "GET",
        &format!("graph-002?expected_head={current_head}"),
        Some('a'),
    );
    support::status(&ok_pin, 200);
    let ok_snap = call(
        "GET",
        &format!("graph-002?expected_head={current_snapshot}"),
        Some('a'),
    );
    support::status(&ok_snap, 200);
    let raw_hex = current_snapshot.rsplit(':').next().expect("64-hex digest");
    let ok_hex = call(
        "GET",
        &format!("graph-002?expected_head={raw_hex}"),
        Some('a'),
    );
    support::status(&ok_hex, 200);
    let stale_pin = call(
        "GET",
        &format!("graph-002?expected_head={}", "0".repeat(64)),
        Some('a'),
    );
    support::status(&stale_pin, 409);

    // Unknown view -> 404, non-GET -> 405, missing auth -> 401, tight budget -> 413.
    support::status(&call("GET", "graph-999", Some('a')), 404);
    support::status(&call("POST", "graph-002", Some('a')), 405);
    support::status(&call("GET", "graph-002", None), 401);
    support::status(&call("GET", "graph-002?max_nodes=1", Some('a')), 413);
}

#[test]
fn smart_http_graph_views_enforces_sponsored_agent_scope_and_private_repo_sponsor() {
    use fgit_forge::event::agent_credential::{AgentCredentialAction, AgentCredentialCommand};
    use fgit_identity::agent::{
        AgentCredentialGrant, ISSUES_READ, SOURCE_READ, SponsorKind, agent_credential_id,
    };
    use fgit_node::agent_credentials::TOKEN_PREFIX;

    let root = support::Scratch::new();
    let (node, _tip) = support::fixture(&root, GitHashAlgorithm::Sha1);
    let req = node.request_context();

    // Assign canonical ownership to `support::OWNER` so the repository is canonically Private.
    let (_, t_acct) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(support::OWNER, "gv-agent-acct"),
            &AccountCommand {
                number: AccountNumber::try_new(1).expect("acct 1"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: support::OWNER,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "owner".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("create owner account");
    assert!(matches!(t_acct.outcome, DecisionOutcome::Committed { .. }));
    let (_, t_own) = node
        .runtime()
        .block_on(
            node.admit_repository_ownership_durable_in(
                &req,
                &op_session(support::OWNER, "gv-agent-own"),
                &RepositoryOwnershipCommand {
                    repository_id: node.repository_id(),
                    expected_version: ExpectedVersion::NewStream,
                    action: RepositoryOwnershipAction::Assign {
                        owner_account: AccountNumber::try_new(1).expect("acct 1"),
                        owner_principal: support::OWNER,
                        route: std::str::from_utf8(node.git_daemon_repository_path().as_bytes())
                            .expect("utf8 route")
                            .to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ),
        )
        .expect("assign private repo ownership");
    assert!(matches!(t_own.outcome, DecisionOutcome::Committed { .. }));

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let make_agent_token = |tag: char| format!("{TOKEN_PREFIX}{}", tag.to_string().repeat(64));
    let tok_ok = make_agent_token('1');
    let tok_no_scope = make_agent_token('2');
    let tok_outsider = make_agent_token('3');

    for (bearer, sponsor, agent, ops, key) in [
        (
            &tok_ok,
            support::OWNER,
            PrincipalId::from_bytes([0x61; 16]),
            SOURCE_READ,
            "gv-issue-ok",
        ),
        (
            &tok_no_scope,
            support::OWNER,
            PrincipalId::from_bytes([0x62; 16]),
            ISSUES_READ,
            "gv-issue-noscope",
        ),
        (
            &tok_outsider,
            support::FOREIGN,
            PrincipalId::from_bytes([0x63; 16]),
            SOURCE_READ,
            "gv-issue-outsider",
        ),
    ] {
        let id = agent_credential_id(bearer.as_bytes()).expect("valid agent token");
        let (_, term) = node
            .runtime()
            .block_on(node.admit_agent_credential_durable_in(
                &req,
                &op_session(sponsor, key),
                &AgentCredentialCommand {
                    id,
                    expected_version: ExpectedVersion::NewStream,
                    action: AgentCredentialAction::Issue(AgentCredentialGrant {
                        agent,
                        sponsor,
                        sponsor_kind: SponsorKind::Human,
                        tenant: node.tenant_id(),
                        repository: node.repository_id(),
                        incarnation: node.repository_incarnation_id(),
                        issued_at: now.saturating_sub(1),
                        expires_at: now.saturating_add(3600),
                        operations: ops,
                    }),
                },
                AdmissionLimits::default(),
            ))
            .expect("issue agent credential");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    let file = root.0.join("credentials");
    let header = support::credentials(&node, &file);
    support::replace(
        &file,
        &(header + &support::row('a', support::OWNER, "read")),
    );
    let server = support::Server::start(node, &file, 6, true, false);

    let call = |method: &str, path: &str, bearer: Option<&str>| {
        let auth = bearer.map_or_else(String::new, |t| format!("Authorization: Bearer {t}\r\n"));
        support::exchange(
            &server.client,
            format!(
                "{method} {}/api/v1/graph/views/{path} HTTP/1.1\r\nHost: local\r\n{auth}\r\n",
                server.client.route
            )
            .as_bytes(),
            true,
        )
    };

    // 1. Owner-sponsored agent with SOURCE_READ succeeds on Private repo (authorizing via sponsor).
    let ok = call("GET", "graph-002", Some(&tok_ok));
    support::status(&ok, 200);
    assert!(ok.body.contains("\"graph_view_id\":\"graph-002\""));
    assert!(ok.body.contains("\"authority_grant_forbidden\":true"));
    assert!(!ok.body.contains("hidden_refs_filtered"));

    // 2. Non-GET refuses with 405 Method Not Allowed.
    support::status(&call("POST", "graph-002", Some(&tok_ok)), 405);

    // 3. Owner-sponsored agent lacking SOURCE_READ (ISSUES_READ only) refuses with 403 Forbidden.
    support::status(&call("GET", "graph-002", Some(&tok_no_scope)), 403);

    // 4. Outsider-sponsored agent on Private repo refuses with 401 Unauthorized (zero existence oracle).
    support::status(&call("GET", "graph-002", Some(&tok_outsider)), 401);

    // 5. Unauthenticated request on Private repo refuses with 401 Unauthorized.
    support::status(&call("GET", "graph-002", None), 401);

    // 6. Permitted owner static-token twin returns 200 OK.
    let owner_tok = "a".repeat(64);
    support::status(&call("GET", "graph-002", Some(&owner_tok)), 200);
}

#[test]
fn graph_views_enforce_private_access_ownership_precondition_and_collaborator_revocation() {
    use fgit_forge::event::account::{
        AccountAction, AccountCommand, AccountIdentityKey, AccountKind,
    };
    use fgit_forge::event::repository_access::{
        CollaboratorPermission, RepositoryAccessAction, RepositoryAccessCommand,
        RepositoryVisibility,
    };
    use fgit_forge::event::repository_ownership::{
        RepositoryOwnershipAction, RepositoryOwnershipCommand,
    };
    use fgit_types::RefusalCode;

    let temp = TempDir::new("access-private-collab");
    let repo_root = temp.path().join("repo");
    let node = init_serving_node(
        &repo_root,
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha1,
        None,
    );
    let (git_dir, _, _) = seed_multi_commit_repo(temp.path(), GitHashAlgorithm::Sha1, 2, false);
    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"gv-access-only-import",
        ))
        .expect("import git repo");

    // 1. Canonical admission refuses `RepositoryAccess` when no `RepositoryOwnership` exists.
    let req = node.request_context();
    let (_, t_no_owner) = node
        .runtime()
        .block_on(node.admit_repository_access_durable_in(
            &req,
            &op_session(ADMIN, "gv-access-without-owner"),
            &RepositoryAccessCommand {
                repository_id: REPO_MAIN,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::SetVisibility {
                    visibility: RepositoryVisibility::Private,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("access admission without ownership evaluates cleanly");
    assert!(matches!(
        t_no_owner.outcome,
        DecisionOutcome::Refused {
            code: RefusalCode::EvidenceInvalid,
            ..
        }
    ));

    // 2. Admit canonical owner account, ownership, Private visibility, and Read collaborator BOB.
    let (_, t_acct) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "gv-access-owner-acct"),
            &AccountCommand {
                number: AccountNumber::try_new(1).expect("acct 1"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ADMIN,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "gv-private-owner".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("create owner account");
    assert!(matches!(t_acct.outcome, DecisionOutcome::Committed { .. }));

    let (_, t_own) = node
        .runtime()
        .block_on(
            node.admit_repository_ownership_durable_in(
                &req,
                &op_session(ADMIN, "gv-access-own"),
                &RepositoryOwnershipCommand {
                    repository_id: REPO_MAIN,
                    expected_version: ExpectedVersion::NewStream,
                    action: RepositoryOwnershipAction::Assign {
                        owner_account: AccountNumber::try_new(1).expect("acct 1"),
                        owner_principal: ADMIN,
                        route: std::str::from_utf8(node.git_daemon_repository_path().as_bytes())
                            .expect("utf8 route")
                            .to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ),
        )
        .expect("assign ownership");
    assert!(matches!(t_own.outcome, DecisionOutcome::Committed { .. }));

    let (_, t_vis) = node
        .runtime()
        .block_on(node.admit_repository_access_durable_in(
            &req,
            &op_session(ADMIN, "gv-access-set-private"),
            &RepositoryAccessCommand {
                repository_id: REPO_MAIN,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::SetVisibility {
                    visibility: RepositoryVisibility::Private,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("admit private access");
    assert!(matches!(t_vis.outcome, DecisionOutcome::Committed { .. }));

    let (_, t_bob_acct) = node
        .runtime()
        .block_on(node.admit_account_durable_in(
            &req,
            &op_session(ADMIN, "gv-access-bob-acct"),
            &AccountCommand {
                number: AccountNumber::try_new(2).expect("acct 2"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: BOB,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "gv-private-bob".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("create collaborator account");
    assert!(matches!(
        t_bob_acct.outcome,
        DecisionOutcome::Committed { .. }
    ));

    let (_, t_bob) = node
        .runtime()
        .block_on(node.admit_repository_access_durable_in(
            &req,
            &op_session(ADMIN, "gv-access-grant-bob"),
            &RepositoryAccessCommand {
                repository_id: REPO_MAIN,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                    principal: BOB,
                    permission: CollaboratorPermission::Read,
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("grant bob collaborator");
    assert!(matches!(t_bob.outcome, DecisionOutcome::Committed { .. }));

    // 3. Anonymous and outsider fail closed with Unauthorized across all views,
    // while owner ADMIN and explicit Read collaborator BOB succeed.
    for view in GraphViewKind::ALL {
        assert!(
            matches!(
                node.runtime()
                    .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, None))),
                Err(GraphViewRefusal::Unauthorized)
            ),
            "{view:?} must refuse anonymous caller on Private repo"
        );
        assert!(
            matches!(
                node.runtime().block_on(
                    node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(OUTSIDER)))
                ),
                Err(GraphViewRefusal::Unauthorized)
            ),
            "{view:?} must refuse outsider on Private repo"
        );
        let owner_ok = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(ADMIN))))
            .expect("owner permitted twin must succeed");
        assert!(owner_ok.authority_grant_forbidden);
        let ok = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(BOB))))
            .expect("explicit Read collaborator permitted twin must succeed");
        assert!(ok.authority_grant_forbidden);
    }

    // 4. Revoking BOB immediately restores Unauthorized across all views while ADMIN still reads.
    let (_, t_rev) = node
        .runtime()
        .block_on(node.admit_repository_access_durable_in(
            &req,
            &op_session(ADMIN, "gv-access-revoke-bob"),
            &RepositoryAccessCommand {
                repository_id: REPO_MAIN,
                expected_version: ExpectedVersion::Exactly(
                    AggregateVersion::try_new(2).expect("v2"),
                ),
                action: RepositoryAccessAction::RevokeCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("revoke bob collaborator");
    assert!(matches!(t_rev.outcome, DecisionOutcome::Committed { .. }));

    for view in GraphViewKind::ALL {
        assert!(
            matches!(
                node.runtime().block_on(
                    node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(BOB)))
                ),
                Err(GraphViewRefusal::Unauthorized)
            ),
            "{view:?} must refuse revoked collaborator BOB"
        );
        let owner_ok = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &GraphViewRequest::new(view, Some(ADMIN))))
            .expect("owner must still succeed after collaborator revocation");
        assert!(owner_ok.authority_grant_forbidden);
    }

    drop(req);
    node.shutdown().unwrap();
}

#[test]
fn b7_graph_007_projects_real_intent_runs_task_leases_and_effects_with_principal_isolation() {
    use fgit_agent::effect_journal::EffectJournalPosition;
    use fgit_agent::native_tasks::{NativeTaskDefinition, NativeTaskStore};
    use fgit_agent::{AuthorityReadReceipt, LogicalTime, RunId};
    use fgit_node::agent_execution::{
        AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR, AGENT_EXECUTION_ENVELOPE_VERSION_MINOR,
        AgentExecutionEnvelope, EXECUTION_ENVELOPE_FILENAME, ModelHarnessProvenance,
        encode_execution_envelope,
    };
    use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, TxId};

    let tmp = TempDir::new("b7-graph-007");
    let (git_dir, tip_oid, _) =
        seed_multi_commit_repo(&tmp.path, GitHashAlgorithm::Sha256, 2, false);
    let node = init_serving_node(
        &tmp.path.join("node"),
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha256,
        None,
    );
    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"b7-graph007-import",
        ))
        .expect("import repo");
    let req = node.request_context();

    // 1. Unbound GRAPH-007 explicitly reports omissions instead of pretending sources exist.
    let unbound = node
        .runtime()
        .block_on(node.read_graph_view_in(
            &req,
            &GraphViewRequest::new(GraphViewKind::AgentCoordination, None),
        ))
        .expect("unbound GRAPH-007");
    match &unbound.analysis {
        GraphViewAnalysis::AgentCoordination {
            intent_runs,
            task_leases,
            effect_records,
            omissions,
            ..
        } => {
            assert_eq!(*intent_runs, 0);
            assert_eq!(*task_leases, 0);
            assert_eq!(*effect_records, 0);
            assert!(
                omissions
                    .iter()
                    .any(|o| o == "native_task_stores_not_bound")
            );
            assert!(omissions.iter().any(|o| o == "effect_journals_not_bound"));
        }
        other => panic!("unexpected analysis: {other:?}"),
    }

    // 2. Create a real persisted NativeTaskStore (sponsored by ADMIN) and a real
    //    persisted AgentExecutionEnvelope (owned by ADMIN) in private 0700 dirs.
    let auth = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&req))
        .expect("auth head");
    let auth_receipt =
        AuthorityReadReceipt::from_authenticated_head(&auth, LogicalTime::new(10), [0x12; 32])
            .expect("receipt");
    let task_dir = tmp.path.join("task-admin");
    fs::create_dir_all(&task_dir).expect("mkdir task");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&task_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    let def = NativeTaskDefinition::parse(
        br#"{"name":"b7-coordination-task","objective":"Verify GRAPH-007 real task projection","acceptance":"task node appears in GRAPH-007","paths":["src/lib.rs"],"checks":["cargo test"]}"#,
    )
    .expect("parse native task definition");
    let clock = || Ok(LogicalTime::new(20));
    let _task_store = NativeTaskStore::create(&task_dir, &auth_receipt, ADMIN, def, &clock)
        .expect("create native task store");
    drop(_task_store);

    let journal_dir = tmp.path.join("journal-admin");
    fs::create_dir_all(&journal_dir).expect("mkdir journal");
    let env = AgentExecutionEnvelope {
        version_major: AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR,
        version_minor: AGENT_EXECUTION_ENVELOPE_VERSION_MINOR,
        run_id: RunId::new(9001),
        run_commitment: [0xaa; 32],
        tenant_id: TENANT_A,
        repository_id: REPO_MAIN,
        incarnation_id: node.repository_incarnation_id(),
        principal: ADMIN,
        idempotency_key: b"b7-graph007-key".to_vec(),
        target_ref: b"refs/heads/main".to_vec(),
        source_head_hex: auth_receipt.authority_head_id().to_string(),
        source_commit_hex: tip_oid.to_string(),
        candidate_commit_hex: tip_oid.to_string(),
        candidate_tree_hex: tip_oid.to_string(),
        subject_id: [0xbb; 32],
        publication_binding_id: [0xcc; 32],
        effect_id: 4242,
        tx_id: TxId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0xdd; 32]).unwrap(),
        ),
        effect_journal_tail: EffectJournalPosition {
            entries: 3,
            bytes: 512,
            digest: [0xee; 32],
        },
        check_report_sha256: [0x99; 32],
        check_exit_code: 0,
        capability_chain_digest: [0x88; 32],
        provenance: ModelHarnessProvenance::new(None, None, "test-toolchain".to_owned()),
    };
    let encoded = encode_execution_envelope(&env).expect("encode envelope");
    fs::write(journal_dir.join(EXECUTION_ENVELOPE_FILENAME), encoded).expect("write envelope");

    // 3. Bound GRAPH-007 for ADMIN projects real task, IntentRun, and EffectJournal nodes!
    let bound_admin = node
        .runtime()
        .block_on(
            node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::AgentCoordination, Some(ADMIN))
                    .with_agent_task_dirs(vec![task_dir.clone()])
                    .with_agent_journal_dirs(vec![journal_dir.clone()]),
            ),
        )
        .expect("bound GRAPH-007 for ADMIN");
    match &bound_admin.analysis {
        GraphViewAnalysis::AgentCoordination {
            intent_runs,
            effect_records,
            omissions,
            ..
        } => {
            assert_eq!(*intent_runs, 1);
            assert_eq!(*effect_records, 3);
            assert!(omissions.is_empty());
        }
        other => panic!("unexpected analysis: {other:?}"),
    }
    assert!(
        bound_admin
            .nodes
            .iter()
            .any(|n| n.kind == "task" && n.label == "task:b7-coordination-task")
    );
    assert!(
        bound_admin
            .nodes
            .iter()
            .any(|n| n.kind == "intent_run" && n.label == "run:9001")
    );
    assert!(bound_admin.nodes.iter().any(|n| n.kind == "effect"));

    // 4. Pre-traversal principal isolation: distinct non-owner BOB MUST NOT observe
    //    ADMIN's task, IntentRun, or EffectJournal in counts OR nodes!
    let bound_bob = node
        .runtime()
        .block_on(
            node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::AgentCoordination, Some(BOB))
                    .with_agent_task_dirs(vec![task_dir])
                    .with_agent_journal_dirs(vec![journal_dir]),
            ),
        )
        .expect("bound GRAPH-007 for BOB");
    match &bound_bob.analysis {
        GraphViewAnalysis::AgentCoordination {
            intent_runs,
            task_leases,
            effect_records,
            ..
        } => {
            assert_eq!(*intent_runs, 0, "BOB must not observe ADMIN's IntentRun");
            assert_eq!(*task_leases, 0, "BOB must not observe ADMIN's task leases");
            assert_eq!(
                *effect_records, 0,
                "BOB must not observe ADMIN's effect records"
            );
        }
        other => panic!("unexpected analysis: {other:?}"),
    }
    assert!(
        !bound_bob
            .nodes
            .iter()
            .any(|n| n.label.contains("9001") || n.label.contains("b7-coordination-task")),
        "unauthorized coordination entities must never leak into GRAPH-007 nodes"
    );

    drop(req);
    node.shutdown().unwrap();
}
