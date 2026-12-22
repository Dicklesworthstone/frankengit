#![forbid(unsafe_code)]
//! Live `OneNode` SHA-1 & SHA-256 integration tests for Worst-Case Optimal Joins
//! (Leapfrog Triejoin + Provenance Semiring, `frankengit-ltnen`, `A10`):
//!
//! 1. Live `GRAPH-007` 6-way cyclic coordination loop
//!    (`Principal -> Task -> Lease <- IntentRun -> Effect -> Ref <- PR <- Principal`)
//!    and 3-way directed deadlock triangle (`issue:1 -> issue:2 -> issue:3 -> issue:1`):
//!    - bit-for-bit output, tie-break, and why-provenance parity between
//!      `JoinEngineMode::Leapfrog` and `JoinEngineMode::PairwiseReference`
//!      across both SHA-1 and SHA-256 repositories;
//!    - pre-traversal principal authorization exclusion (non-owner `BOB` sees
//!      zero private tasks/leases/runs/effects and identical seek count whether
//!      `ADMIN`'s private directories are bound or absent);
//!    - fail-closed `MAX_LEAPFROG_SEEKS` budget refusal (`GraphViewRefusal::ResourceLimit`);
//!    - `L4` residual `TriePredicateFilter` hook (`query_graph_007_coordination_joins_with_filter_in`).
//! 2. Multi-repo `org_impact` 3-way cyclic dependency triangles and 4-way
//!    diamond fan-in/fan-out hubs:
//!    - bit-for-bit parity between `Leapfrog` and `PairwiseReference` across
//!      SHA-1 and SHA-256 commit/artifact nodes;
//!    - pre-traversal unauthorized-repository exclusion with zero seek and
//!      zero provenance-witness side-channel leakage;
//!    - fail-closed budget refusal and cooperative cancellation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_agent::effect_journal::EffectJournalPosition;
use fgit_agent::native_tasks::{NativeTaskDefinition, NativeTaskStore};
use fgit_agent::{AuthorityReadReceipt, ClassSet, IntentRun, LogicalTime, OperationClass, RunId};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::aggregate::{IssueNumber, PullRequestNumber};
use fgit_forge::event::issue::cross_reference::CrossReferenceTarget;
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::{AggregateVersion, ExpectedVersion};
use fgit_graph::org_impact::{MAX_ORG_IMPACT_EDGES, MAX_ORG_IMPACT_NODES, OrgImpactRefusal};
use fgit_graph::{AllowAllPredicate, ProvenancePolynomial, TriePredicateFilter};
use fgit_node::agent_execution::{
    AGENT_EXECUTION_ENVELOPE_VERSION_MAJOR, AGENT_EXECUTION_ENVELOPE_VERSION_MINOR,
    AgentExecutionEnvelope, EXECUTION_ENVELOPE_FILENAME, ModelHarnessProvenance,
    encode_execution_envelope,
};
use fgit_node::graph_views::{
    GraphViewAnalysis, GraphViewKind, GraphViewRefusal, GraphViewRequest, JoinBudgets,
    JoinEngineMode,
};
use fgit_node::org_impact::{
    BuilderProfileId, GraphAuthorityClass, GraphGenerationId, ImpactEdge, ImpactEdgeKind,
    ImpactEvidenceClass, ImpactNodeKey, LeapfrogRefusal, NodeOrgImpactRefusal,
    OrgAuthorizationView, OrgImpactSnapshot, RepoSnapshotBinding,
    analyze_org_impact_cycles_on_snapshot,
};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_resource::{Grade, ResourceVector};
use fgit_types::{
    CANONICAL_CODEC_VERSION, DecisionOutcome, Digest, DigestAlgorithmId, DigestBytes,
    GitHashAlgorithm, GitOid, HeadGeneration, InternalObjectId, PolicyEpoch, PrincipalId,
    PrincipalSnapshotId, RefName, RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId,
    RepositoryIncarnationId, TenantId, TxId,
};

const TENANT_A: TenantId = TenantId::from_bytes([0xA7; 16]);
const REPO_MAIN: RepositoryId = RepositoryId::from_bytes([0x57; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x01; 16]);
const BOB: PrincipalId = PrincipalId::from_bytes([0x04; 16]);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fgit-ltnen-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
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

fn seed_two_branch_repo(root: &Path, format: GitHashAlgorithm) -> (PathBuf, GitOid, GitOid) {
    let git_dir = root.join("seed.git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    let blob1 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"v1\n");
    let mut tree1_body = Vec::new();
    tree1_body.extend_from_slice(b"100644 lib.rs\0");
    tree1_body.extend_from_slice(blob1.as_bytes());
    let tree1 = write_loose_object(&git_dir, format, GitObjectKind::Tree, "tree", &tree1_body);
    let c1_body = format!(
        "tree {tree1}\nauthor Admin <a@example.com> 1700000001 +0000\ncommitter Admin <a@example.com> 1700000001 +0000\n\ninitial\n"
    );
    let c1 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        c1_body.as_bytes(),
    );

    let blob2 = write_loose_object(&git_dir, format, GitObjectKind::Blob, "blob", b"v2\n");
    let mut tree2_body = Vec::new();
    tree2_body.extend_from_slice(b"100644 lib.rs\0");
    tree2_body.extend_from_slice(blob2.as_bytes());
    let tree2 = write_loose_object(&git_dir, format, GitObjectKind::Tree, "tree", &tree2_body);
    let c2_body = format!(
        "tree {tree2}\nparent {c1}\nauthor Admin <a@example.com> 1700000002 +0000\ncommitter Admin <a@example.com> 1700000002 +0000\n\nfeature\n"
    );
    let c2 = write_loose_object(
        &git_dir,
        format,
        GitObjectKind::Commit,
        "commit",
        c2_body.as_bytes(),
    );
    fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
    let config = match format {
        GitHashAlgorithm::Sha1 => "[core]\n\trepositoryformatversion = 0\n\tbare = true\n",
        GitHashAlgorithm::Sha256 => {
            "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
        }
    };
    fs::write(git_dir.join("config"), config).expect("write config");
    fs::write(git_dir.join("refs/heads/main"), format!("{c1}\n")).expect("write main ref");
    fs::write(git_dir.join("refs/heads/feature"), format!("{c2}\n")).expect("write feature ref");
    (git_dir, c1, c2)
}

fn verify_live_graph_007_parity(format: GitHashAlgorithm) {
    let tmp = TempDir::new(format.as_str());
    let (git_dir, main_tip, feature_tip) = seed_two_branch_repo(&tmp.path, format);
    let (mut node, _) = OneNode::init(
        NodeConfig::new(tmp.path.join("node"), TENANT_A, REPO_MAIN)
            .with_object_format(format)
            .with_worker_threads(2),
    )
    .expect("init fresh node");
    node.bring_into_service(HeadGeneration::FIRST)
        .expect("bring into service");

    let import_req = node.import_request_context(None);
    node.runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            &git_dir,
            ADMIN,
            b"ltnen-import",
        ))
        .expect("import seed repo");

    let req = node.request_context();

    // 1. Open PR #1 by ADMIN targeting refs/heads/main (closes Principal -> PR -> Ref).
    let (_, pr_term) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &req,
            &op_session(ADMIN, "ltnen-pr-1"),
            &PullRequestCommand {
                number: PullRequestNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/feature").unwrap(),
                    target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                    source_tip: feature_tip,
                    target_tip: main_tip,
                    title: "Coordination PR".to_owned(),
                    body: "Closes 6-way cyclic loop".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("admit PR");
    assert!(matches!(pr_term.outcome, DecisionOutcome::Committed { .. }));

    // 2. Open Issues #1, #2, #3 with a directed 3-way deadlock cycle 1 -> 2 -> 3 -> 1.
    for num in 1_u64..=3 {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ADMIN, &format!("ltnen-issue-open-{num}")),
                &IssueCommand {
                    number: IssueNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: format!("Cycle issue {num}"),
                        body: "deadlock triangle".to_owned(),
                        labels: Vec::new(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("open issue");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }
    for (src, dst) in [(1_u64, 2_u64), (2, 3), (3, 1)] {
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &req,
                &op_session(ADMIN, &format!("ltnen-xref-{src}-{dst}")),
                &IssueCommand {
                    number: IssueNumber::try_new(src).unwrap(),
                    expected_version: ExpectedVersion::Exactly(
                        AggregateVersion::try_new(1).unwrap(),
                    ),
                    action: IssueAction::AddCrossReference {
                        target: CrossReferenceTarget::Issue(IssueNumber::try_new(dst).unwrap()),
                        note: "depends on".to_owned(),
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("add cross ref");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));
    }

    // 3. Create a real persisted NativeTaskStore sponsored by ADMIN with an ACTIVE LEASE
    //    held by IntentRun 9001, plus an AgentExecutionEnvelope for IntentRun 9001 targeting
    //    refs/heads/main -> closes the FULL 6-way cyclic coordination loop!
    let auth = node
        .runtime()
        .block_on(node.authenticate_authority_head_in(&req))
        .expect("authenticate head");
    let auth_receipt =
        AuthorityReadReceipt::from_authenticated_head(&auth, LogicalTime::new(10), [0x12; 32])
            .expect("auth receipt");
    let task_dir = tmp.path.join("task-admin");
    fs::create_dir_all(&task_dir).expect("mkdir task");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&task_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
    }
    let def = NativeTaskDefinition::parse(
        br#"{"name":"ltnen-cycle","objective":"Verify 6-way Leapfrog coordination cycle","acceptance":"cycle witnessed","paths":["lib.rs"],"checks":["cargo test"]}"#,
    )
    .expect("parse task def");
    let clock = || Ok(LogicalTime::new(20));
    let mut task_store = NativeTaskStore::create(&task_dir, &auth_receipt, ADMIN, def, &clock)
        .expect("create task store");
    let run = IntentRun::new_authenticated(
        RunId::new(9001),
        auth_receipt.clone(),
        ClassSet::from_classes(&[
            OperationClass::TreeFsWorkspace,
            OperationClass::SubmitEvidence,
            OperationClass::ConsumeBudget,
        ]),
        ResourceVector::from_grades(&[(Grade::Bytes, 16_384), (Grade::CpuMicros, 20_000)]),
        LogicalTime::new(100),
    )
    .expect("intent run");
    let task_gen = *task_store.view().expect("task view").snapshot.generation();
    let approval_digest = Digest::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        DigestBytes::try_new(&sha256_digest(b"explicit operator approval")).unwrap(),
    );
    let claim_req = task_store
        .prepare_claim(&run, &auth, task_gen, approval_digest, LogicalTime::new(80))
        .expect("prepare claim");
    task_store
        .persist_claim(&claim_req, &run)
        .expect("persist active lease");
    drop(task_store);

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
        idempotency_key: b"ltnen-run-9001".to_vec(),
        target_ref: b"refs/heads/main".to_vec(),
        source_head_hex: auth_receipt.authority_head_id().to_string(),
        source_commit_hex: main_tip.to_string(),
        candidate_commit_hex: feature_tip.to_string(),
        candidate_tree_hex: feature_tip.to_string(),
        subject_id: [0xbb; 32],
        publication_binding_id: [0xcc; 32],
        effect_id: 4242,
        tx_id: TxId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0xdd; 32]).unwrap(),
        ),
        effect_journal_tail: EffectJournalPosition {
            entries: 2,
            bytes: 256,
            digest: [0xee; 32],
        },
        check_report_sha256: [0x99; 32],
        check_exit_code: 0,
        capability_chain_digest: [0x88; 32],
        provenance: ModelHarnessProvenance::new(None, None, "ltnen-test".to_owned()),
    };
    fs::write(
        journal_dir.join(EXECUTION_ENVELOPE_FILENAME),
        encode_execution_envelope(&env).expect("encode envelope"),
    )
    .expect("write envelope");

    // 4. Execute GRAPH-007 under Leapfrog vs PairwiseReference for ADMIN (trusted local / owner).
    let base_req = GraphViewRequest::new(GraphViewKind::AgentCoordination, None)
        .with_agent_task_dirs(vec![task_dir.clone()])
        .with_agent_journal_dirs(vec![journal_dir.clone()]);
    let lf_report = node
        .runtime()
        .block_on(node.read_graph_view_in(
            &req,
            &base_req.clone().with_join_engine(JoinEngineMode::Leapfrog),
        ))
        .expect("leapfrog GRAPH-007");
    let pw_report = node
        .runtime()
        .block_on(
            node.read_graph_view_in(
                &req,
                &base_req
                    .clone()
                    .with_join_engine(JoinEngineMode::PairwiseReference),
            ),
        )
        .expect("pairwise GRAPH-007");

    let lf_joins = match &lf_report.analysis {
        GraphViewAnalysis::AgentCoordination {
            coordination_joins, ..
        } => coordination_joins,
        other => panic!("unexpected analysis: {other:?}"),
    };
    let pw_joins = match &pw_report.analysis {
        GraphViewAnalysis::AgentCoordination {
            coordination_joins, ..
        } => coordination_joins,
        other => panic!("unexpected analysis: {other:?}"),
    };

    // Exact output, ordering, tie-break, and why-provenance isomorphism!
    assert_eq!(lf_joins.join_engine, JoinEngineMode::Leapfrog);
    assert_eq!(pw_joins.join_engine, JoinEngineMode::PairwiseReference);
    assert_eq!(
        lf_joins.matches, pw_joins.matches,
        "Leapfrog and PairwiseReference MUST produce identical GRAPH-007 matches & provenance ({format:?})"
    );
    assert!(
        lf_joins
            .matches
            .iter()
            .any(|m| m.pattern == "coordination_cycle_6way" && m.nodes.len() == 7),
        "must witness the full 6-way cyclic coordination loop closing on refs/heads/main"
    );
    assert!(
        lf_joins
            .matches
            .iter()
            .any(|m| m.pattern == "deadlock_triangle_3way" && m.nodes.len() == 3),
        "must witness the 3-way issue deadlock triangle 1->2->3->1"
    );
    for m in &lf_joins.matches {
        assert!(m.provenance.distinct_witness_count() >= 3);
        assert_eq!(
            m.provenance.effective_min_auth_epoch(),
            lf_report.head_generation
        );
    }

    let ndjson = lf_joins.telemetry.to_ndjson();
    assert!(ndjson.contains("\"schema\":\"frankengit.e2e.v1\""));
    assert!(ndjson.contains("\"join_engine\":\"leapfrog\""));
    assert!(ndjson.contains("\"orphans\":[]"));
    assert!(ndjson.contains("\"obligations_outstanding\":0"));
    assert!(lf_report.to_json().contains("\"coordination_joins\""));
    assert!(!lf_report.to_json().contains("\"why_witness\""));
    let detailed = lf_report.to_json_with_join_witnesses();
    assert_eq!(
        detailed.matches("\"why_witness\"").count(),
        lf_joins.matches.len()
    );
    for item in &lf_joins.matches {
        for term in item.provenance.monomials() {
            for id in &term.witness_ids {
                assert!(detailed.contains(&format!("\"{:016x}\"", id.0)));
            }
        }
    }

    // An execution from a prior incarnation can have the same repository,
    // principal, run and target. It must not complete a current lease cycle.
    let old_dir = tmp.path.join("journal-previous-incarnation");
    fs::create_dir_all(&old_dir).unwrap();
    let mut previous = env.clone();
    let mut old_id = [0_u8; 16];
    old_id.copy_from_slice(previous.incarnation_id.as_bytes());
    old_id[0] ^= 1;
    previous.incarnation_id = RepositoryIncarnationId::from_bytes(old_id);
    fs::write(
        old_dir.join(EXECUTION_ENVELOPE_FILENAME),
        encode_execution_envelope(&previous).unwrap(),
    )
    .unwrap();
    let stale_req = base_req.clone().with_agent_journal_dirs(vec![old_dir]);
    let stale = node
        .runtime()
        .block_on(node.read_graph_view_in(&req, &stale_req))
        .expect("ignore unrelated journal");
    let GraphViewAnalysis::AgentCoordination {
        intent_runs,
        effect_records,
        coordination_joins,
        ..
    } = stale.analysis
    else {
        panic!("expected coordination analysis")
    };
    assert_eq!((intent_runs, effect_records), (0, 0));
    assert!(
        coordination_joins
            .matches
            .iter()
            .all(|m| m.pattern != "coordination_cycle_6way")
    );
    assert!(
        coordination_joins
            .matches
            .iter()
            .any(|m| m.pattern == "deadlock_triangle_3way")
    );

    // Both patterns contribute. Each fits alone at total - 1, but the
    // combined report may only be returned at the inclusive total.
    let total = lf_joins.matches.len();
    for mode in [JoinEngineMode::Leapfrog, JoinEngineMode::PairwiseReference] {
        let limited = |max_output_tuples| {
            base_req
                .clone()
                .with_join_engine(mode)
                .with_join_budgets(JoinBudgets {
                    max_output_tuples,
                    ..JoinBudgets::default()
                })
        };
        let err = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &limited(total - 1)))
            .expect_err("coordination cycles and triangles must share the tuple budget");
        assert!(matches!(
            err,
            GraphViewRefusal::ResourceLimit {
                resource: "output_tuples",
                ..
            }
        ));
        let retry = node
            .runtime()
            .block_on(node.read_graph_view_in(&req, &limited(total)))
            .expect("exact coordination limit");
        let GraphViewAnalysis::AgentCoordination {
            coordination_joins, ..
        } = retry.analysis
        else {
            panic!("expected coordination analysis")
        };
        assert_eq!(coordination_joins.matches, lf_joins.matches);
    }

    // 5. Pre-traversal principal isolation: non-owner BOB MUST observe ZERO
    //    coordination_cycle_6way matches AND identical seek count whether ADMIN's
    //    private task/journal dirs are attached or omitted!
    let bob_with_dirs = node
        .runtime()
        .block_on(
            node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::AgentCoordination, Some(BOB))
                    .with_agent_task_dirs(vec![task_dir.clone()])
                    .with_agent_journal_dirs(vec![journal_dir.clone()])
                    .with_join_engine(JoinEngineMode::Leapfrog),
            ),
        )
        .expect("BOB with dirs");
    let bob_without_dirs = node
        .runtime()
        .block_on(
            node.read_graph_view_in(
                &req,
                &GraphViewRequest::new(GraphViewKind::AgentCoordination, Some(BOB))
                    .with_join_engine(JoinEngineMode::Leapfrog),
            ),
        )
        .expect("BOB without dirs");

    let (bob_w, bob_wo) = match (&bob_with_dirs.analysis, &bob_without_dirs.analysis) {
        (
            GraphViewAnalysis::AgentCoordination {
                coordination_joins: w,
                ..
            },
            GraphViewAnalysis::AgentCoordination {
                coordination_joins: wo,
                ..
            },
        ) => (w, wo),
        _ => panic!("expected AgentCoordination"),
    };
    assert!(
        !bob_w
            .matches
            .iter()
            .any(|m| m.pattern == "coordination_cycle_6way"),
        "unauthorized BOB must NEVER see ADMIN's 6-way coordination cycle"
    );
    assert_eq!(bob_w.matches, bob_wo.matches);
    assert_eq!(
        bob_w.telemetry.seeks, bob_wo.telemetry.seeks,
        "pre-traversal auth exclusion must eliminate seek-count side channels"
    );

    // 6. Strict pre-allocation seek budget refusal (fail closed).
    let tight_req = base_req
        .clone()
        .with_join_engine(JoinEngineMode::Leapfrog)
        .with_join_budgets(JoinBudgets {
            max_seeks: 1,
            ..JoinBudgets::default()
        });
    let refused = node
        .runtime()
        .block_on(node.read_graph_view_in(&req, &tight_req))
        .expect_err("tight seek budget must refuse fail-closed");
    assert!(
        matches!(
            refused,
            GraphViewRefusal::ResourceLimit {
                resource: "seeks",
                ..
            }
        ),
        "expected seeks ResourceLimit refusal, got {refused:?}"
    );

    // 7. L4 residual TriePredicateFilter hook (bridge surface for A13 certified predicates).
    struct DenyAllResidual;
    impl TriePredicateFilter for DenyAllResidual {
        fn permits_tuple(&self, _values: &[u32], _provenance: &ProvenancePolynomial) -> bool {
            false
        }
    }
    let filtered = node
        .runtime()
        .block_on(node.query_graph_007_coordination_joins_with_filter_in(
            &req,
            &base_req,
            &DenyAllResidual,
        ))
        .expect("filtered coordination join");
    assert!(filtered.matches.is_empty());

    drop(req);
    node.shutdown().expect("shutdown node");
}

#[test]
fn graph_007_leapfrog_matches_pairwise_oracle_across_sha1_and_sha256() {
    verify_live_graph_007_parity(GitHashAlgorithm::Sha1);
    verify_live_graph_007_parity(GitHashAlgorithm::Sha256);
}

fn synthetic_gen_id(tag: u8) -> GraphGenerationId {
    let internal = InternalObjectId::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        GraphGenerationId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag; 32]).unwrap(),
    );
    GraphGenerationId::from_internal_object_id(internal).unwrap()
}

fn synthetic_head_id(tag: u8) -> RepositoryAuthorityHeadId {
    let internal = InternalObjectId::new(
        DigestAlgorithmId::try_new(2).unwrap(),
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag; 32]).unwrap(),
    );
    RepositoryAuthorityHeadId::from_internal_object_id(internal).unwrap()
}

fn synthetic_commit_oid(format: GitHashAlgorithm, tag: u8) -> GitOid {
    git_object_id(format, GitObjectKind::Commit, &[tag; 16])
}

fn verify_org_impact_cycles_and_diamonds(format: GitHashAlgorithm) {
    let r_a = RepositoryId::from_bytes([0x11; 16]);
    let r_b = RepositoryId::from_bytes([0x22; 16]);
    let r_c = RepositoryId::from_bytes([0x33; 16]);
    let r_d = RepositoryId::from_bytes([0x44; 16]);
    let r_secret = RepositoryId::from_bytes([0x99; 16]);

    let n_a = ImpactNodeKey::SourceCommit {
        repo: r_a,
        oid: synthetic_commit_oid(format, 1),
    };
    let n_b = ImpactNodeKey::SourceCommit {
        repo: r_b,
        oid: synthetic_commit_oid(format, 2),
    };
    let n_c = ImpactNodeKey::SourceCommit {
        repo: r_c,
        oid: synthetic_commit_oid(format, 3),
    };
    let n_d = ImpactNodeKey::SourceCommit {
        repo: r_d,
        oid: synthetic_commit_oid(format, 4),
    };
    let n_s1 = ImpactNodeKey::SourceCommit {
        repo: r_secret,
        oid: synthetic_commit_oid(format, 91),
    };
    let n_s2 = ImpactNodeKey::SourceCommit {
        repo: r_secret,
        oid: synthetic_commit_oid(format, 92),
    };
    let n_s3 = ImpactNodeKey::SourceCommit {
        repo: r_secret,
        oid: synthetic_commit_oid(format, 93),
    };

    let generation = |node: &ImpactNodeKey| {
        let idx = [r_a, r_b, r_c, r_d, r_secret]
            .iter()
            .position(|repo| *repo == node.repository_id())
            .expect("fixture repository");
        synthetic_gen_id(u8::try_from(idx + 1).unwrap())
    };
    let mk_edge = |from: &ImpactNodeKey, to: &ImpactNodeKey, tag: u8| ImpactEdge {
        from: from.clone(),
        to: to.clone(),
        kind: ImpactEdgeKind::DependsOnCommit,
        evidence_class: ImpactEvidenceClass::E1DeterministicDerivation,
        provenance_digest: Digest::new(
            DigestAlgorithmId::try_new(2).unwrap(),
            DigestBytes::try_new(&[tag; 32]).unwrap(),
        ),
        source_generation: generation(from),
        target_generation: generation(to),
    };

    let mut repos = BTreeMap::new();
    for (idx, repo_id) in [r_a, r_b, r_c, r_d, r_secret].into_iter().enumerate() {
        let tag = u8::try_from(idx + 1).unwrap();
        let decision_root = RepositoryCommitId::from_internal_object_id(InternalObjectId::new(
            DigestAlgorithmId::try_new(2).unwrap(),
            RepositoryCommitId::DOMAIN_TAG,
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[tag; 32]).unwrap(),
        ))
        .unwrap();
        repos.insert(
            repo_id,
            RepoSnapshotBinding {
                repository_id: repo_id,
                incarnation_id: RepositoryIncarnationId::from_bytes([tag; 16]),
                hash_algorithm: format,
                head_oid: synthetic_commit_oid(format, tag),
                authority_head_id: synthetic_head_id(tag),
                decision_root,
                graph_generation_id: synthetic_gen_id(tag),
                graph_authority_class: GraphAuthorityClass::DeterministicDerived,
                extraction_profile: BuilderProfileId::try_new(b"ltnen-test-v1").unwrap(),
                force_push_epoch: 1,
                retained_generation: true,
            },
        );
    }

    // Authorized subgraph:
    //   - 3-way cyclic dependency triangle: A -> B -> C -> A
    //   - 4-way diamond fan-out/fan-in: A -> B -> D and A -> C -> D (plus A -> C directly)
    let auth_edges = vec![
        mk_edge(&n_a, &n_b, 10),
        mk_edge(&n_b, &n_c, 11),
        mk_edge(&n_c, &n_a, 12),
        mk_edge(&n_a, &n_c, 13),
        mk_edge(&n_b, &n_d, 14),
        mk_edge(&n_c, &n_d, 15),
    ];
    let mut all_edges = auth_edges.clone();
    // Unauthorized secret triangle & bridge (MUST be stripped BEFORE trie construction!)
    all_edges.extend([
        mk_edge(&n_s1, &n_s2, 90),
        mk_edge(&n_s2, &n_s3, 91),
        mk_edge(&n_s3, &n_s1, 92),
        mk_edge(&n_a, &n_s1, 93),
        mk_edge(&n_s1, &n_d, 94),
    ]);

    let snap_with_secret = OrgImpactSnapshot {
        organization: TENANT_A,
        policy_snapshot: PrincipalSnapshotId::from_internal_object_id(InternalObjectId::new(
            DigestAlgorithmId::try_new(2).unwrap(),
            PrincipalSnapshotId::DOMAIN_TAG,
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x55; 32]).unwrap(),
        ))
        .unwrap(),
        policy_epoch: PolicyEpoch::try_new(7).unwrap(),
        membership_epoch: 1,
        repositories: repos.clone(),
        nodes: vec![
            n_a.clone(),
            n_b.clone(),
            n_c.clone(),
            n_d.clone(),
            n_s1.clone(),
            n_s2.clone(),
            n_s3.clone(),
        ],
        edges: all_edges,
    };

    let mut repos_clean = repos;
    repos_clean.remove(&r_secret);
    let snap_clean = OrgImpactSnapshot {
        repositories: repos_clean,
        nodes: vec![n_a.clone(), n_b.clone(), n_c.clone(), n_d.clone()],
        edges: auth_edges,
        ..snap_with_secret.clone()
    };

    let auth = OrgAuthorizationView {
        principal: BOB,
        policy_snapshot: snap_with_secret.policy_snapshot,
        policy_epoch: PolicyEpoch::try_new(7).unwrap(),
        authorized_repos: BTreeSet::from([r_a, r_b, r_c, r_d]),
    };

    let lf_secret = analyze_org_impact_cycles_on_snapshot(
        &snap_with_secret,
        &auth,
        JoinEngineMode::Leapfrog,
        JoinBudgets::default(),
        &AllowAllPredicate,
        &|| false,
    )
    .expect("leapfrog org_impact");
    let pw_secret = analyze_org_impact_cycles_on_snapshot(
        &snap_with_secret,
        &auth,
        JoinEngineMode::PairwiseReference,
        JoinBudgets::default(),
        &AllowAllPredicate,
        &|| false,
    )
    .expect("pairwise org_impact");
    let lf_clean = analyze_org_impact_cycles_on_snapshot(
        &snap_clean,
        &auth,
        JoinEngineMode::Leapfrog,
        JoinBudgets::default(),
        &AllowAllPredicate,
        &|| false,
    )
    .expect("leapfrog org_impact clean");

    // 1. Bit-for-bit Leapfrog vs PairwiseReference parity.
    assert_eq!(lf_secret.cycles_3way, pw_secret.cycles_3way);
    assert_eq!(lf_secret.diamonds_4way, pw_secret.diamonds_4way);
    assert_eq!(lf_secret.cycles_3way.len(), 1);
    assert_eq!(lf_secret.diamonds_4way.len(), 1);
    for mode in [JoinEngineMode::Leapfrog, JoinEngineMode::PairwiseReference] {
        let run = |max_output_tuples| {
            analyze_org_impact_cycles_on_snapshot(
                &snap_with_secret,
                &auth,
                mode,
                JoinBudgets {
                    max_output_tuples,
                    ..JoinBudgets::default()
                },
                &AllowAllPredicate,
                &|| false,
            )
        };
        assert!(matches!(
            run(1),
            Err(NodeOrgImpactRefusal::JoinRefused(
                LeapfrogRefusal::GraphQueryBudgetExceeded {
                    metric: "output_tuples",
                    observed: 1,
                    limit: 0,
                }
            ))
        ));
        let retry = run(2).expect("one authorized triangle plus one diamond");
        assert_eq!(retry.cycles_3way, lf_clean.cycles_3way);
        assert_eq!(retry.diamonds_4way, lf_clean.diamonds_4way);
    }
    assert_eq!(
        lf_secret.cycles_3way[0]
            .provenance
            .effective_min_auth_epoch(),
        7
    );
    assert_eq!(
        lf_secret.diamonds_4way[0]
            .provenance
            .distinct_witness_count(),
        4
    );

    // 2. Zero seek-count or provenance side-channel from unauthorized repo `r_secret`!
    assert_eq!(lf_secret.cycles_3way, lf_clean.cycles_3way);
    assert_eq!(lf_secret.diamonds_4way, lf_clean.diamonds_4way);
    assert_eq!(lf_secret.telemetry.seeks, lf_clean.telemetry.seeks);
    let analyze = |snapshot: &OrgImpactSnapshot, budgets| {
        analyze_org_impact_cycles_on_snapshot(
            snapshot,
            &auth,
            JoinEngineMode::Leapfrog,
            budgets,
            &AllowAllPredicate,
            &|| false,
        )
    };
    let mut reordered = snap_clean.clone();
    reordered.edges.reverse();
    reordered.edges.extend_from_slice(&snap_clean.edges);
    let dedup = analyze(&reordered, JoinBudgets::default()).expect("reordered duplicates");
    assert_eq!(dedup.cycles_3way, lf_clean.cycles_3way);
    assert_eq!(dedup.diamonds_4way, lf_clean.diamonds_4way);
    assert_eq!(dedup.telemetry.seeks, lf_clean.telemetry.seeks);

    let mut stale = snap_clean.clone();
    stale.policy_epoch = PolicyEpoch::try_new(8).unwrap();
    assert!(matches!(
        analyze(&stale, JoinBudgets::default()),
        Err(NodeOrgImpactRefusal::Engine(
            OrgImpactRefusal::SnapshotInvalidated(_)
        ))
    ));
    let mut mixed = snap_clean.clone();
    mixed.edges[0].target_generation = synthetic_gen_id(99);
    assert!(matches!(
        analyze(&mixed, JoinBudgets::default()),
        Err(NodeOrgImpactRefusal::Engine(
            OrgImpactRefusal::MixedGeneration { .. }
        ))
    ));
    let mut hidden = snap_with_secret.clone();
    hidden.edges.last_mut().unwrap().source_generation = synthetic_gen_id(99);
    let filtered = analyze(&hidden, JoinBudgets::default()).expect("hidden edge is excluded");
    assert_eq!(filtered.telemetry.seeks, lf_clean.telemetry.seeks);
    assert_eq!(filtered.diamonds_4way, lf_clean.diamonds_4way);
    // Authorization alone cannot bring an unbound repository into the view.
    let mut unbound = snap_clean.clone();
    unbound.repositories.remove(&r_d);
    let partial = analyze(&unbound, JoinBudgets::default()).expect("pinned repositories only");
    assert_eq!(partial.cycles_3way, lf_clean.cycles_3way);
    assert!(partial.diamonds_4way.is_empty());
    for c in &lf_secret.cycles_3way {
        assert!(c.nodes.iter().all(|n| n.repository_id() != r_secret));
    }
    for d in &lf_secret.diamonds_4way {
        assert_ne!(d.root.repository_id(), r_secret);
        assert_ne!(d.left.repository_id(), r_secret);
        assert_ne!(d.right.repository_id(), r_secret);
        assert_ne!(d.sink.repository_id(), r_secret);
    }

    // 3. Cooperative cancellation fails closed.
    let cancelled = analyze_org_impact_cycles_on_snapshot(
        &snap_with_secret,
        &auth,
        JoinEngineMode::Leapfrog,
        JoinBudgets::default(),
        &AllowAllPredicate,
        &|| true,
    )
    .expect_err("cancelled must refuse");
    assert!(matches!(
        cancelled,
        NodeOrgImpactRefusal::JoinRefused(LeapfrogRefusal::Cancelled)
    ));

    // 4. Seek budget exhaustion fails closed.
    let budget_err = analyze_org_impact_cycles_on_snapshot(
        &snap_with_secret,
        &auth,
        JoinEngineMode::Leapfrog,
        JoinBudgets {
            max_seeks: 1,
            ..JoinBudgets::default()
        },
        &AllowAllPredicate,
        &|| false,
    )
    .expect_err("tight seek budget must refuse");
    assert!(matches!(
        budget_err,
        NodeOrgImpactRefusal::JoinRefused(LeapfrogRefusal::GraphQueryBudgetExceeded {
            metric: "seeks",
            ..
        })
    ));

    // A star with 10,000 distinct leaves is outside the pinned org graph
    // profile. Refuse before even one seek, then retry at exactly the cap.
    let mut star = snap_clean.clone();
    star.nodes = vec![n_a.clone()];
    star.edges = (0..10_000_u32)
        .map(|index| {
            let leaf = ImpactNodeKey::SourceCommit {
                repo: r_b,
                oid: git_object_id(format, GitObjectKind::Commit, &index.to_be_bytes()),
            };
            mk_edge(&n_a, &leaf, 1)
        })
        .collect();
    let tight = JoinBudgets {
        max_seeks: 1,
        ..JoinBudgets::default()
    };
    assert!(matches!(
        analyze(&star, tight),
        Err(NodeOrgImpactRefusal::Engine(OrgImpactRefusal::ResourceLimit {
            resource: "authorized_nodes",
            observed,
            limit,
        })) if limit == u64::from(MAX_ORG_IMPACT_NODES) && observed == limit + 1
    ));
    star.edges
        .truncate(usize::try_from(MAX_ORG_IMPACT_NODES - 1).unwrap());
    assert!(matches!(
        analyze(&star, tight),
        Err(NodeOrgImpactRefusal::JoinRefused(
            LeapfrogRefusal::GraphQueryBudgetExceeded {
                metric: "seeks",
                ..
            }
        ))
    ));
    let at_limit = analyze(&star, JoinBudgets::default()).expect("admissible star");
    assert!(at_limit.cycles_3way.is_empty());
    assert!(at_limit.diamonds_4way.is_empty());

    // Exercise the independent edge ceiling without exceeding the node cap.
    // Distinct supporting digests on the same endpoints are distinct edges.
    let mut parallel = snap_clean.clone();
    parallel.edges = (0..MAX_ORG_IMPACT_EDGES)
        .map(|index| {
            let mut edge = mk_edge(&n_a, &n_b, 0);
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&index.to_be_bytes());
            edge.provenance_digest = Digest::new(
                DigestAlgorithmId::try_new(2).unwrap(),
                DigestBytes::try_new(&bytes).unwrap(),
            );
            edge
        })
        .collect();
    parallel.edges.push(parallel.edges[0].clone());
    parallel.edges.push(mk_edge(&n_a, &n_s1, 42));
    let (_, admitted) = parallel
        .authorized_relations(&auth)
        .expect("exact edge cap");
    assert_eq!(
        admitted.len(),
        usize::try_from(MAX_ORG_IMPACT_EDGES).unwrap()
    );
    drop(admitted);
    parallel.edges.push(mk_edge(&n_b, &n_c, 42));
    assert!(matches!(
        analyze(&parallel, tight),
        Err(NodeOrgImpactRefusal::Engine(OrgImpactRefusal::ResourceLimit {
            resource: "authorized_edges",
            observed,
            limit,
        })) if limit == u64::from(MAX_ORG_IMPACT_EDGES) && observed == limit + 1
    ));
}

#[test]
fn org_impact_leapfrog_cycles_and_diamonds_match_pairwise_across_sha1_and_sha256() {
    verify_org_impact_cycles_and_diamonds(GitHashAlgorithm::Sha1);
    verify_org_impact_cycles_and_diamonds(GitHashAlgorithm::Sha256);
}
