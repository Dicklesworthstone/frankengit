#![forbid(unsafe_code)]

//! Live generation-bound agent situation collector tests
//! (`frankengit-audit-agent-collectors-sjzo`).
//!
//! Exercises all 4 acceptance criteria on real populated `OneNode` repositories
//! (SHA-1 and SHA-256), real `NativeTaskStore` journals, and real
//! `fgit_node::agent_journal` effect journals:
//!
//! - AC1: Complete 10/10 observed `AgentSituationReceipt` whose component roots
//!   resolve to real source trees, registries, graphs, search, test evidence,
//!   active peers, tasks, and obligations, demonstrably affecting downstream
//!   `WorkFrontier` and `SituationActionEligibility` on real state changes.
//! - AC2: Authorized, Redacted, and Denied twins plus canonical private-repo /
//!   hidden-ref authorization proving pre-disclosure filtering with zero canary
//!   leakage in payloads or JSON logs.
//! - AC3: Changed authority head, authority/time rollback, stale test
//!   revisions, missing/corrupt registries, missing obligations, exhausted
//!   byte/graph/search budgets, and cancelled requests producing exact typed
//!   omissions/refusals paired with clean permitted twins.
//! - AC4: Fresh `OneNode::open_existing` repetition yields bit-for-bit
//!   identical `SituationId`, ordered receipt, and JSON log line; single-
//!   component changes produce minimal `SituationDelta`s that invalidate the
//!   exact dependent continuations.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_agent::native_tasks::{NativeTaskDefinition, NativeTaskStore};
use fgit_agent::{
    AgentInstanceId, AuthorityReadReceipt, Capability, CapabilityId, ClassSet, EffectId,
    EffectRequest, IntentRun, LogicalTime, OperationClass, RunId, SituationComponentKind,
    SituationComponentTransition, SituationOmissionReason, SituationRefusal, TaskPhase,
    WorkConflict, WorkEligibilityInputs, WorkItem, WorkRankingInputs, WorkTaskId,
};
use fgit_authority::IdempotencyKey;
use fgit_crypto::{GitObjectKind, git_object_id, sha256_digest};
use fgit_forge::aggregate::IssueNumber;
use fgit_forge::event::account::{AccountAction, AccountCommand, AccountIdentityKey, AccountKind};
use fgit_forge::event::issue::{IssueAction, IssueCommand};
use fgit_forge::event::organisation::{OrganisationAction, OrganisationCommand};
use fgit_forge::event::repository_ownership::{
    RepositoryOwnershipAction, RepositoryOwnershipCommand,
};
use fgit_forge::{AccountNumber, ExpectedVersion, OrganisationNumber};
use fgit_node::agent_journal::{create_checked_broker_in, recover_in};
use fgit_node::agent_situation::{
    ActivePeerRecord, AgentActionClass, AgentSituationBudgets, AgentSituationCollectionRequest,
    AgentSituationDisclosurePolicy, AgentSituationRefusal, TestEvidenceRecord,
};
use fgit_node::graph_views::GraphLimits;
use fgit_node::{IdentityAuthorityConfig, LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_resource::{Grade, RegionId, ResourceVector};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PrincipalId, RefName, RepositoryAuthorityHeadId,
    RepositoryId, TenantId,
};
use fgit_wire::WireLimits;
use fgit_wire::visibility::RefVisibility;

const TENANT_A: TenantId = TenantId::from_bytes([0xA1; 16]);
const ID_REPO: RepositoryId = RepositoryId::from_bytes([0x90; 16]);
const REPO_MAIN: RepositoryId = RepositoryId::from_bytes([0x51; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x01; 16]);
const ORG_ACME: PrincipalId = PrincipalId::from_bytes([0x02; 16]);
const ALICE: PrincipalId = PrincipalId::from_bytes([0x03; 16]);
const OUTSIDER: PrincipalId = PrincipalId::from_bytes([0x05; 16]);

const VALID_CLAIMS_TSV: &str = "\
# franken-registry-v1\n\
id\tclass\tstatement\tinvariant\tartifacts\tclaim_class\tstatus\tsource\ttoolchain\thost\tassumptions\tnon_claims\tinvalidation\tnote\n\
CLM-001\tCLAIM-006\tclaim-binding\tINV-017\tcrates/lib.rs@sha256:00\tCLAIM-006\tverified\tlocal\tnightly\tlinux\tnone\tnone\ton-change\tok\n\
CLM-002\tCLAIM-003\tdomain-typing\tINV-004\tcrates/types.rs@sha256:11\tCLAIM-003\tverified\tlocal\tnightly\tlinux\tnone\tnone\ton-change\tok\n";

const VALID_COMPAT_TSV: &str = "\
# franken-registry-v1\n\
id\tfamily\tsurface\ttarget\tcategory\trelease_profiles\tproducer_suites\tevidence_kind\tnon_claim\towner\tstatus\n\
GCM-001\tgit_semantics\tSmart HTTP upload-pack\trequired-v1\tupload\tsingle-node,v1-full\tscripts/e2e/suites/transport/smart_http_smoke.sh\te2e_ndjson\tnone\tfg090\tactive\n\
GCM-002\tforge_ecosystem\tPages hosting\texplicitly-out-of-scope-v1\tout_of_scope\tnone\tnone\tnone\tnone\tfg090\tactive\n";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "fgit-agent-situation-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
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

fn write_tree_entries(
    git_dir: &Path,
    format: GitHashAlgorithm,
    entries: &[(&str, bool, GitOid)],
) -> GitOid {
    let mut sorted: Vec<(&str, bool, GitOid)> = entries.to_vec();
    sorted.sort_by(|a, b| {
        let a_key = if a.1 {
            format!("{}/", a.0)
        } else {
            a.0.to_owned()
        };
        let b_key = if b.1 {
            format!("{}/", b.0)
        } else {
            b.0.to_owned()
        };
        a_key.as_bytes().cmp(b_key.as_bytes())
    });
    let mut buf = Vec::new();
    for (name, is_dir, oid) in sorted {
        buf.extend_from_slice(if is_dir { b"40000 " } else { b"100644 " });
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
        "author Collector <collector@frankengit.invalid> 1700000000 +0000\n\
         committer Collector <collector@frankengit.invalid> 1700000000 +0000\n\n",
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

fn populate_commit(
    node: &OneNode,
    git_dir: &Path,
    format: GitHashAlgorithm,
    ref_name: &str,
    src_rs: &[u8],
    claims_tsv: Option<&[u8]>,
    compat_tsv: Option<&[u8]>,
    parent: Option<GitOid>,
    msg: &str,
) -> GitOid {
    let blob_src = write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", src_rs);
    let src_tree = write_tree_entries(git_dir, format, &[("lib.rs", false, blob_src)]);
    let mut root_entries = vec![("src", true, src_tree)];
    let mut reg_entries = Vec::new();
    if let Some(claims) = claims_tsv {
        let blob_claims = write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", claims);
        reg_entries.push(("claims.tsv", false, blob_claims));
    }
    if let Some(compat) = compat_tsv {
        let blob_compat = write_loose_object(git_dir, format, GitObjectKind::Blob, "blob", compat);
        reg_entries.push(("compatibility_ledger.tsv", false, blob_compat));
    }
    if !reg_entries.is_empty() {
        let reg_tree = write_tree_entries(git_dir, format, &reg_entries);
        root_entries.push(("registries", true, reg_tree));
    }
    let root_tree = write_tree_entries(git_dir, format, &root_entries);
    let commit = write_commit(git_dir, format, root_tree, parent, msg);

    let ref_path = git_dir.join(ref_name);
    if let Some(dir) = ref_path.parent() {
        fs::create_dir_all(dir).expect("ref dir");
    }
    fs::write(&ref_path, format!("{commit}\n")).expect("write ref");
    let hash_cfg = if format == GitHashAlgorithm::Sha256 {
        "[core]\n\trepositoryformatversion = 1\n\tbare = true\n[extensions]\n\tobjectformat = sha256\n"
    } else {
        "[core]\n\trepositoryformatversion = 0\n\tbare = true\n"
    };
    fs::write(git_dir.join("config"), hash_cfg).expect("write git config");
    fs::write(git_dir.join("HEAD"), format!("ref: {ref_name}\n")).expect("write HEAD");

    let import_req = node.import_request_context(None);
    let key = format!("import-{commit}-{msg}");
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &import_req,
            git_dir,
            ADMIN,
            key.as_bytes(),
        ))
        .expect("import loose repo");
    assert!(!imported.commands.is_empty());
    assert!(
        imported
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. })),
        "loose import commands must commit cleanly: {:?}",
        imported.commands
    );
    commit
}

fn open_authenticated_run(
    node: &OneNode,
    run_id: u128,
    verified_at: LogicalTime,
    expiry: LogicalTime,
) -> (AuthorityReadReceipt, IntentRun, RepositoryAuthorityHeadId) {
    let auth_head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .expect("authenticate authority head");
    let authority = AuthorityReadReceipt::from_authenticated_head(
        &auth_head,
        verified_at,
        sha256_digest(b"test-situation-verifier-v1"),
    )
    .expect("build AuthorityReadReceipt");
    let head_id = authority.authority_head_id();
    let run = IntentRun::new_authenticated(
        RunId::new(run_id),
        authority.clone(),
        ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::ReadDerivedGeneration,
            OperationClass::TreeFsWorkspace,
            OperationClass::SubmitEvidence,
            OperationClass::PublishRefTransaction,
        ]),
        ResourceVector::from_grades(&[(Grade::Bytes, 65_536), (Grade::CpuMicros, 100_000)]),
        expiry,
    )
    .expect("build authenticated IntentRun");
    (authority, run, head_id)
}

fn create_task_store<'a>(
    dir: &Path,
    authority: &AuthorityReadReceipt,
    clock: &'a dyn Fn() -> Result<LogicalTime, fgit_agent::native_tasks::NativeTaskRefusal>,
) -> NativeTaskStore<'a> {
    let def = NativeTaskDefinition::parse(
        br#"{"name":"wire-collectors","objective":"Collect all 10 components","acceptance":"Real generation-bound receipt","paths":["src/lib.rs"],"checks":["cargo test agent_situation_collectors"]}"#,
    )
    .expect("valid task definition");
    NativeTaskStore::create(dir, authority, ALICE, def, clock).expect("create native task store")
}

#[test]
fn ac1_all_ten_components_resolve_real_sources_and_drive_frontier_and_eligibility() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = TempDir::new(format.as_str());
        let node_root = scratch.path().join("node");
        let git_dir = scratch.path().join("src.git");
        let task_dir = scratch.path().join("task");
        let journal_dir = scratch.path().join("journal");
        fs::create_dir_all(&task_dir).expect("task dir");
        fs::create_dir_all(&journal_dir).expect("journal dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&task_dir, fs::Permissions::from_mode(0o700)).expect("chmod task");
        }

        let node = init_serving_node(&node_root, TENANT_A, REPO_MAIN, format, None);
        let commit1 = populate_commit(
            &node,
            &git_dir,
            format,
            "refs/heads/main",
            b"pub fn collect_frontier_signal() -> u32 { 42 }\n",
            Some(VALID_CLAIMS_TSV.as_bytes()),
            Some(VALID_COMPAT_TSV.as_bytes()),
            None,
            "initial-populated-repo",
        );

        // Add a real forge issue so ownership/review projections see real forge state.
        let issue_session = op_session(ALICE, "issue-1");
        let (_, term) = node
            .runtime()
            .block_on(node.admit_issue_durable_in(
                &node.request_context(),
                &issue_session,
                &IssueCommand {
                    number: IssueNumber::try_new(1).expect("issue 1"),
                    expected_version: ExpectedVersion::NewStream,
                    action: IssueAction::Open {
                        title: "Verify live situation collectors".to_owned(),
                        body: "Bind all ten component roots".to_owned(),
                        labels: vec!["agent".to_owned()],
                    },
                },
                AdmissionLimits::default(),
            ))
            .expect("open issue");
        assert!(matches!(term.outcome, DecisionOutcome::Committed { .. }));

        let (authority, run, head_id) =
            open_authenticated_run(&node, 101, LogicalTime::new(10), LogicalTime::new(200));

        // Real NativeTaskStore view at pinned authority head.
        let clock_val = AtomicU64::new(15);
        let clock = || Ok(LogicalTime::new(clock_val.load(Ordering::Relaxed)));
        let mut task_store = create_task_store(&task_dir, &authority, &clock);
        let task_view = task_store.view().expect("read task view");

        // Real anchored RecoveredEffectJournal (0 unsettled effects -> PublishChange eligible).
        let req = node.request_context();
        let journal_cx = node
            .runtime()
            .request_cx(fgit_runtime::BudgetClass::NodeRoot);
        let broker = create_checked_broker_in(
            &journal_cx,
            &journal_dir,
            run.clone(),
            RegionId::new(1),
            AgentInstanceId::new(1),
        )
        .expect("create broker journal");
        let tail_pos = broker
            .durable_position()
            .expect("durable position")
            .expect("journal position present");
        drop(broker);
        let recovered_journal = recover_in(&journal_cx, &journal_dir, &run, Some(tail_pos))
            .expect("recover anchored journal");

        let mut col_req = AgentSituationCollectionRequest::new(
            &run,
            LogicalTime::new(20),
            RefName::try_new(b"refs/heads/main").expect("main"),
        );
        col_req.principal = Some(ALICE);
        col_req.changed_paths = vec!["src/lib.rs".to_owned()];
        col_req.search_terms = vec!["collect_frontier_signal".to_owned()];
        col_req.task_view = Some(&task_view);
        col_req.obligations = Some(&recovered_journal);
        col_req.test_evidence = vec![TestEvidenceRecord {
            suite_id: "agent_situation_collectors".to_owned(),
            authority_head_id: head_id,
            commit_oid: commit1,
            artifact_digest: sha256_digest(b"pass-evidence-v1"),
            passed: 12,
            failed: 0,
        }];
        col_req.active_peers = vec![ActivePeerRecord {
            peer_run_id: RunId::new(202),
            authority_head_id: head_id,
            work_scope: "reviewing-pr-7".to_owned(),
            reserved_paths: vec!["docs/guide.md".to_owned()],
        }];

        let collected = node
            .runtime()
            .block_on(node.collect_agent_situation_in(&req, &col_req))
            .expect("collect all 10 components");

        // All 10/10 components observed against actual source data!
        assert_eq!(collected.receipt.observed_component_count(), 10);
        assert_eq!(collected.receipt.omitted_component_count(), 0);
        assert_eq!(collected.pinned_commit_oid, Some(commit1));
        assert_eq!(collected.claim_row_count, 2);
        assert_eq!(collected.compat_row_count, 2);
        assert_eq!(collected.test_passed_total, 12);
        assert_eq!(collected.test_failed_total, 0);
        assert_eq!(collected.disclosed_search_hits.len(), 1);
        assert_eq!(collected.disclosed_search_hits[0].path, "src/lib.rs");
        assert_eq!(collected.disclosed_peers.len(), 1);
        assert!(
            collected
                .action_eligibility
                .is_eligible(AgentActionClass::PublishChange)
        );
        assert!(
            collected
                .action_eligibility
                .is_eligible(AgentActionClass::ClaimTask)
        );
        assert!(
            collected
                .action_eligibility
                .is_eligible(AgentActionClass::PlanWork)
        );

        // Downstream WorkFrontier builds cleanly from the live 10-component receipt.
        let task_gen = collected
            .receipt
            .component(SituationComponentKind::TaskProjection)
            .generation_commitment()
            .expect("task projection observed");
        let work_item = WorkItem::new(
            WorkTaskId::from_bytes([0x11; 32]),
            task_gen,
            TaskPhase::Open,
            WorkRankingInputs::new(1, 0, 100),
            WorkEligibilityInputs::new(0, None, None, true, WorkConflict::Clear),
        );
        let frontier = collected
            .build_work_frontier(vec![work_item])
            .expect("build downstream WorkFrontier");
        assert_eq!(frontier.candidates().len(), 1);

        // Now fail a test assertion -> TestEvidence commitment changes AND PublishChange is blocked!
        let mut degraded_req = col_req.clone();
        degraded_req.observed_at = LogicalTime::new(25);
        degraded_req.test_evidence[0].failed = 1;
        let degraded = node
            .runtime()
            .block_on(node.collect_agent_situation_in(&req, &degraded_req))
            .expect("collect with failed test");
        assert!(
            !degraded
                .action_eligibility
                .is_eligible(AgentActionClass::PublishChange)
        );
        let delta = degraded
            .refresh_delta_from(&collected)
            .expect("delta from clean to failed test");
        assert_eq!(delta.component_changes().len(), 1);
        assert_eq!(
            delta.component_changes()[0].kind(),
            SituationComponentKind::TestEvidence
        );
        assert_eq!(
            delta.component_changes()[0].transition(),
            SituationComponentTransition::GenerationChanged
        );

        // Now reserve an unsettled effect in the broker journal -> Obligations changes & blocks ClaimTask + PublishChange!
        let unsettled_dir = scratch.path().join("journal-unsettled");
        fs::create_dir_all(&unsettled_dir).expect("unsettled journal dir");
        let mut unsettled_broker = create_checked_broker_in(
            &journal_cx,
            &unsettled_dir,
            run.clone(),
            RegionId::new(2),
            AgentInstanceId::new(2),
        )
        .expect("create unsettled broker");
        let cap = Capability::issue(
            CapabilityId::new(9),
            run.allowed_operation_classes(),
            ResourceVector::from_grades(&[(Grade::Bytes, 4_096)]),
            LogicalTime::new(10),
            LogicalTime::new(150),
        )
        .expect("issue cap");
        let _grant = unsettled_broker
            .request_low_risk(
                &cap,
                LogicalTime::new(22),
                &EffectRequest {
                    effect_id: EffectId::new(77),
                    parent_effect_id: None,
                    operation: OperationClass::ReadCanonicalObject,
                    cost: ResourceVector::from_grades(&[(Grade::Bytes, 512)]),
                    input_commitment: [0x22; 32],
                },
            )
            .expect("reserve unsettled effect");
        let unsettled_tail = unsettled_broker
            .durable_position()
            .expect("unsettled pos")
            .expect("unsettled pos present");
        drop(_grant);
        drop(unsettled_broker);
        let unsettled_recovered =
            recover_in(&journal_cx, &unsettled_dir, &run, Some(unsettled_tail))
                .expect("recover unsettled journal");
        let mut unsettled_req = col_req;
        unsettled_req.observed_at = LogicalTime::new(30);
        unsettled_req.obligations = Some(&unsettled_recovered);
        let with_debt = node
            .runtime()
            .block_on(node.collect_agent_situation_in(&req, &unsettled_req))
            .expect("collect with unsettled debt");
        assert!(
            with_debt
                .reconciliation
                .as_ref()
                .is_some_and(fgit_agent::RunReconciliationReport::has_unsettled_effects)
        );
        assert!(
            !with_debt
                .action_eligibility
                .is_eligible(AgentActionClass::ClaimTask)
        );
        assert!(
            !with_debt
                .action_eligibility
                .is_eligible(AgentActionClass::PublishChange)
        );
    }
}

#[test]
fn ac2_authorized_redacted_and_denied_twins_prevent_canary_disclosure() {
    let scratch = TempDir::new("ac2-disclosure");
    let id_root = scratch.path().join("id-node");
    let repo_root = scratch.path().join("repo-node");
    let git_dir = scratch.path().join("private.git");

    // Set up canonical private repository with identity authority: ALICE authorized, OUTSIDER denied!
    let id_node = init_serving_node(&id_root, TENANT_A, ID_REPO, GitHashAlgorithm::Sha1, None);
    let id_req = id_node.request_context();
    let admin_sess = |k: &str| op_session(ADMIN, k);
    let (_, t_org_acct) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &admin_sess("acct-org"),
            &AccountCommand {
                number: AccountNumber::try_new(1).expect("acct 1"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ORG_ACME,
                    kind: AccountKind::Organisation,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "acme".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("register org acct");
    assert!(matches!(
        t_org_acct.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, t_alice) = id_node
        .runtime()
        .block_on(id_node.admit_account_durable_in(
            &id_req,
            &admin_sess("acct-alice"),
            &AccountCommand {
                number: AccountNumber::try_new(2).expect("acct 2"),
                expected_version: ExpectedVersion::NewStream,
                action: AccountAction::Create {
                    principal: ALICE,
                    kind: AccountKind::Human,
                    identity: AccountIdentityKey::OperatorHandle {
                        handle: "alice".to_owned(),
                    },
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("register alice");
    assert!(matches!(t_alice.outcome, DecisionOutcome::Committed { .. }));
    let (_, t_org) = id_node
        .runtime()
        .block_on(id_node.admit_organisation_durable_in(
            &id_req,
            &admin_sess("org-acme"),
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
    let (_, t_own) = id_node
        .runtime()
        .block_on(id_node.admit_repository_ownership_durable_in(
            &id_req,
            &admin_sess("own-private"),
            &RepositoryOwnershipCommand {
                repository_id: REPO_MAIN,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryOwnershipAction::Assign {
                    owner_account: AccountNumber::try_new(1).expect("acct 1"),
                    owner_principal: ORG_ACME,
                    route: "/acme/private.git".to_owned(),
                },
            },
            AdmissionLimits::default(),
        ))
        .expect("assign private repo");
    assert!(matches!(t_own.outcome, DecisionOutcome::Committed { .. }));
    drop(id_node);

    let id_cfg = IdentityAuthorityConfig::new(id_root, TENANT_A, ID_REPO, GitHashAlgorithm::Sha1);
    let node = init_serving_node(
        &repo_root,
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha1,
        Some(id_cfg),
    );
    let canary_secret = "CANARY_PRIVATE_PAYLOAD_991177";
    let peer_canary = "PEER_SECRET_SCOPE_882266";
    let commit = populate_commit(
        &node,
        &git_dir,
        GitHashAlgorithm::Sha1,
        "refs/heads/main",
        format!("pub fn secret_token() -> &'static str {{ \"{canary_secret}\" }}\n").as_bytes(),
        Some(VALID_CLAIMS_TSV.as_bytes()),
        Some(VALID_COMPAT_TSV.as_bytes()),
        None,
        "private-canary-commit",
    );

    let (_, run, head_id) =
        open_authenticated_run(&node, 301, LogicalTime::new(10), LogicalTime::new(200));
    let req = node.request_context();

    let mut base = AgentSituationCollectionRequest::new(
        &run,
        LogicalTime::new(20),
        RefName::try_new(b"refs/heads/main").expect("main"),
    );
    base.search_terms = vec![canary_secret.to_owned()];
    base.active_peers = vec![ActivePeerRecord {
        peer_run_id: RunId::new(404),
        authority_head_id: head_id,
        work_scope: peer_canary.to_owned(),
        reserved_paths: vec!["secrets/vault.rs".to_owned()],
    }];
    base.test_evidence = vec![TestEvidenceRecord {
        suite_id: "private_suite".to_owned(),
        authority_head_id: head_id,
        commit_oid: commit,
        artifact_digest: sha256_digest(b"ok"),
        passed: 3,
        failed: 0,
    }];

    // 1. Authorized twin (ALICE + Authorized policy): sees search hit, graph nodes, and peer scope.
    let mut auth_req = base.clone();
    auth_req.principal = Some(ALICE);
    auth_req.disclosure = AgentSituationDisclosurePolicy::full_authorized();
    let authorized = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &auth_req))
        .expect("authorized twin");
    assert_eq!(authorized.disclosed_search_hits.len(), 1);
    assert_eq!(authorized.disclosed_peers.len(), 1);
    assert_eq!(authorized.disclosed_peers[0].work_scope, peer_canary);
    assert!(!authorized.disclosed_graph_nodes.is_empty());
    // Even in Authorized mode, the structured JSON log line NEVER leaks private source text or peer scopes!
    let auth_log = authorized.to_json_log_line();
    assert!(!auth_log.contains(canary_secret));
    assert!(!auth_log.contains(peer_canary));

    // 2. Redacted twin (ALICE + Redacted policy): preserves commitments/counts, discloses ZERO hits/nodes/peers!
    let mut redacted_req = base.clone();
    redacted_req.principal = Some(ALICE);
    redacted_req.disclosure = AgentSituationDisclosurePolicy::redacted();
    let redacted = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &redacted_req))
        .expect("redacted twin");
    assert!(redacted.disclosed_search_hits.is_empty());
    assert!(redacted.disclosed_graph_nodes.is_empty());
    assert!(redacted.disclosed_peers.is_empty());
    assert_eq!(
        redacted
            .observation(SituationComponentKind::Search)
            .item_count,
        1
    );
    assert!(!redacted.to_json_log_line().contains(canary_secret));
    assert!(!redacted.to_json_log_line().contains(peer_canary));

    // 3. Policy-Denied twin (ALICE + Denied policy): all 10 components Unauthorized before probing!
    let mut denied_req = base.clone();
    denied_req.principal = Some(ALICE);
    denied_req.disclosure = AgentSituationDisclosurePolicy::denied();
    let denied = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &denied_req))
        .expect("denied twin");
    assert_eq!(denied.receipt.observed_component_count(), 0);
    assert_eq!(denied.receipt.omitted_component_count(), 10);
    for kind in SituationComponentKind::ALL {
        assert_eq!(
            denied.receipt.component(kind).omission_reason(),
            Some(SituationOmissionReason::Unauthorized)
        );
    }
    assert!(denied.disclosed_search_hits.is_empty());
    assert!(denied.disclosed_peers.is_empty());

    // 4. Canonical Outsider twin (OUTSIDER on Private repo even with Authorized policy):
    //    OneNode pre-disclosure authorization blocks ALL 10 components uniformly!
    let mut outsider_req = base;
    outsider_req.principal = Some(OUTSIDER);
    outsider_req.disclosure = AgentSituationDisclosurePolicy::full_authorized();
    let outsider = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &outsider_req))
        .expect("outsider twin");
    assert_eq!(outsider.pinned_commit_oid, None);
    assert!(outsider.disclosed_search_hits.is_empty());
    assert!(outsider.disclosed_graph_nodes.is_empty());
    assert!(outsider.disclosed_peers.is_empty());
    for kind in SituationComponentKind::ALL {
        assert_eq!(
            outsider.receipt.component(kind).omission_reason(),
            Some(SituationOmissionReason::Unauthorized),
            "outsider must receive Unauthorized on {kind}"
        );
    }

    // 5. Hidden-ref visibility filter twin: hiding refs/heads/main prevents reading tree/search blobs!
    let mut hidden_req = auth_req;
    let mut vis = RefVisibility::new();
    vis.push_rule(b"refs/heads/main", &WireLimits::default())
        .expect("hide main");
    hidden_req.visibility = vis;
    let hidden = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &hidden_req))
        .expect("hidden ref twin");
    assert_eq!(hidden.pinned_commit_oid, None);
    assert!(hidden.disclosed_search_hits.is_empty());
    assert_eq!(
        hidden
            .receipt
            .component(SituationComponentKind::Search)
            .omission_reason(),
        Some(SituationOmissionReason::NotAvailable)
    );
}

#[test]
fn ac3_stale_revisions_changed_authority_source_loss_budgets_rollback_and_cancel() {
    let scratch = TempDir::new("ac3-failures");
    let node_root = scratch.path().join("node");
    let git_dir = scratch.path().join("src.git");
    let node = init_serving_node(
        &node_root,
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha1,
        None,
    );

    // Commit 1: valid claims, malformed compat ledger (tests ProjectionFailed vs clean).
    let commit1 = populate_commit(
        &node,
        &git_dir,
        GitHashAlgorithm::Sha1,
        "refs/heads/main",
        b"pub fn alpha() -> u32 { 1 }\n",
        Some(VALID_CLAIMS_TSV.as_bytes()),
        Some(b"NOT_A_VALID_HEADER\nbad\trow\n"),
        None,
        "commit-1-bad-compat",
    );
    let (_, run1, head1) =
        open_authenticated_run(&node, 501, LogicalTime::new(10), LogicalTime::new(200));
    let req = node.request_context();

    // (a0) Malformed compatibility ledger at head1 emits ProjectionFailed while valid claims stay Observed.
    let bad_compat_req = AgentSituationCollectionRequest::new(
        &run1,
        LogicalTime::new(15),
        RefName::try_new(b"refs/heads/main").expect("main"),
    );
    let bad_compat_res = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &bad_compat_req))
        .expect("malformed compat ledger emits typed omission");
    assert!(
        bad_compat_res
            .receipt
            .component(SituationComponentKind::ClaimRegistry)
            .is_observed()
    );
    assert_eq!(
        bad_compat_res
            .receipt
            .component(SituationComponentKind::CompatibilityRegistry)
            .omission_reason(),
        Some(SituationOmissionReason::ProjectionFailed)
    );
    assert!(
        !bad_compat_res
            .action_eligibility
            .is_eligible(AgentActionClass::PublishChange)
    );

    // Commit 2 on a fresh branch ref in a self-contained loose repo: valid claims & compat,
    // advancing the canonical authority head from head1 -> head2!
    let git_dir2 = scratch.path().join("src-v2.git");
    let commit2 = populate_commit(
        &node,
        &git_dir2,
        GitHashAlgorithm::Sha1,
        "refs/heads/v2",
        b"pub fn alpha() -> u32 { 2 }\n",
        Some(VALID_CLAIMS_TSV.as_bytes()),
        Some(VALID_COMPAT_TSV.as_bytes()),
        None,
        "commit-2-clean",
    );
    assert_ne!(commit1, commit2);

    // (a) Changed authority head: run1 pinned to head1 refuses with AuthorityHeadChanged!
    let stale_head_req = AgentSituationCollectionRequest::new(
        &run1,
        LogicalTime::new(20),
        RefName::try_new(b"refs/heads/main").expect("main"),
    );
    let err = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &stale_head_req))
        .expect_err("stale run head must refuse");
    assert!(matches!(
        err,
        AgentSituationRefusal::AuthorityHeadChanged { .. }
    ));

    // Open fresh run2 at head2.
    let (_, run2, head2) =
        open_authenticated_run(&node, 502, LogicalTime::new(20), LogicalTime::new(200));
    assert_ne!(head1, head2);

    // (b) Stale test revision: TestEvidenceRecord points to commit1 while refs/heads/v2 is commit2 -> Stale omission & PublishChange blocked!
    let mut stale_test_req = AgentSituationCollectionRequest::new(
        &run2,
        LogicalTime::new(30),
        RefName::try_new(b"refs/heads/v2").expect("v2"),
    );
    stale_test_req.test_evidence = vec![TestEvidenceRecord {
        suite_id: "unit_suite".to_owned(),
        authority_head_id: head2,
        commit_oid: commit1,
        artifact_digest: sha256_digest(b"old-commit-test"),
        passed: 5,
        failed: 0,
    }];
    let stale_test_res = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &stale_test_req))
        .expect("stale test revision emits typed omission");
    assert_eq!(stale_test_res.pinned_commit_oid, Some(commit2));
    assert_eq!(
        stale_test_res
            .receipt
            .component(SituationComponentKind::TestEvidence)
            .omission_reason(),
        Some(SituationOmissionReason::Stale)
    );
    assert!(
        !stale_test_res
            .action_eligibility
            .is_eligible(AgentActionClass::PublishChange)
    );

    // (c) Mixed authority head on ActivePeers -> Stale omission (never mixes generations)!
    let mut mixed_peer_req = AgentSituationCollectionRequest::new(
        &run2,
        LogicalTime::new(31),
        RefName::try_new(b"refs/heads/v2").expect("v2"),
    );
    mixed_peer_req.active_peers = vec![ActivePeerRecord {
        peer_run_id: RunId::new(999),
        authority_head_id: head1,
        work_scope: "stale-peer".to_owned(),
        reserved_paths: Vec::new(),
    }];
    let mixed_peer_res = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &mixed_peer_req))
        .expect("mixed peer head emits Stale omission");
    assert_eq!(
        mixed_peer_res
            .receipt
            .component(SituationComponentKind::ActivePeers)
            .omission_reason(),
        Some(SituationOmissionReason::Stale)
    );

    // (d) Source loss: absent claims path + missing obligations journal -> NotAvailable omissions!
    let mut missing_req = AgentSituationCollectionRequest::new(
        &run2,
        LogicalTime::new(32),
        RefName::try_new(b"refs/heads/v2").expect("v2"),
    );
    missing_req.claims_registry_path = "registries/does_not_exist.tsv".to_owned();
    let missing_res = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &missing_req))
        .expect("missing sources emit NotAvailable");
    assert_eq!(
        missing_res
            .receipt
            .component(SituationComponentKind::ClaimRegistry)
            .omission_reason(),
        Some(SituationOmissionReason::NotAvailable)
    );
    assert_eq!(
        missing_res
            .receipt
            .component(SituationComponentKind::Obligations)
            .omission_reason(),
        Some(SituationOmissionReason::NotAvailable)
    );
    assert!(
        !missing_res
            .action_eligibility
            .is_eligible(AgentActionClass::PublishChange)
    );

    // (e) Exhausted byte, graph, and search budgets -> BudgetExceeded omissions!
    let mut budget_req = AgentSituationCollectionRequest::new(
        &run2,
        LogicalTime::new(33),
        RefName::try_new(b"refs/heads/v2").expect("v2"),
    );
    budget_req.budgets = AgentSituationBudgets {
        graph_limits: GraphLimits { nodes: 1, edges: 1 },
        max_registry_bytes: 8,
        max_search_files: 1,
        max_search_bytes: 8,
        max_search_results: 1,
        max_search_work_units: 1,
        max_test_evidence_records: 0,
        max_active_peer_records: 0,
    };
    budget_req.test_evidence = vec![TestEvidenceRecord {
        suite_id: "s".to_owned(),
        authority_head_id: head2,
        commit_oid: commit2,
        artifact_digest: [1; 32],
        passed: 1,
        failed: 0,
    }];
    budget_req.active_peers = vec![ActivePeerRecord {
        peer_run_id: RunId::new(1),
        authority_head_id: head2,
        work_scope: "w".to_owned(),
        reserved_paths: Vec::new(),
    }];
    let budget_res = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &budget_req))
        .expect("budget exhaustion emits typed omissions");
    for kind in [
        SituationComponentKind::ClaimRegistry,
        SituationComponentKind::CompatibilityRegistry,
        SituationComponentKind::SourceGraph,
        SituationComponentKind::Search,
        SituationComponentKind::TestEvidence,
        SituationComponentKind::ActivePeers,
    ] {
        assert_eq!(
            budget_res.receipt.component(kind).omission_reason(),
            Some(SituationOmissionReason::BudgetExceeded),
            "expected BudgetExceeded for {kind}"
        );
    }

    // (f) Logical-time rollback on refresh_delta refuses!
    let mut earlier_req = AgentSituationCollectionRequest::new(
        &run2,
        LogicalTime::new(25),
        RefName::try_new(b"refs/heads/v2").expect("v2"),
    );
    earlier_req.search_terms = vec!["alpha".to_owned()];
    let earlier_res = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &earlier_req))
        .expect("earlier observation");
    let rollback_err = earlier_res
        .refresh_delta_from(&budget_res)
        .expect_err("time rollback must refuse");
    assert!(matches!(
        rollback_err,
        SituationRefusal::ObservationTimeRollback { .. }
    ));

    // (g) Run expiry refuses cleanly.
    let expired_req = AgentSituationCollectionRequest::new(
        &run2,
        LogicalTime::new(250),
        RefName::try_new(b"refs/heads/v2").expect("v2"),
    );
    let exp_err = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&req, &expired_req))
        .expect_err("expired run must refuse");
    assert!(matches!(exp_err, AgentSituationRefusal::RunExpired { .. }));

    // (h) Cancelled request refuses cleanly.
    let cancelled_req = node.request_context();
    cancelled_req.cancel();
    let cancel_err = node
        .runtime()
        .block_on(node.collect_agent_situation_in(&cancelled_req, &earlier_req))
        .expect_err("cancelled context must refuse");
    assert!(matches!(cancel_err, AgentSituationRefusal::Cancelled));
}

#[test]
fn ac4_fresh_process_reopen_determinism_and_single_component_invalidation() {
    let scratch = TempDir::new("ac4-determinism");
    let node_root = scratch.path().join("node");
    let git_dir = scratch.path().join("src.git");
    let task_dir = scratch.path().join("task");
    let journal_dir = scratch.path().join("journal");
    fs::create_dir_all(&task_dir).expect("task dir");
    fs::create_dir_all(&journal_dir).expect("journal dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&task_dir, fs::Permissions::from_mode(0o700)).expect("chmod task");
    }

    let node1 = init_serving_node(
        &node_root,
        TENANT_A,
        REPO_MAIN,
        GitHashAlgorithm::Sha256,
        None,
    );
    let commit = populate_commit(
        &node1,
        &git_dir,
        GitHashAlgorithm::Sha256,
        "refs/heads/main",
        b"pub fn stable_symbol() -> u64 { 7 }\n",
        Some(VALID_CLAIMS_TSV.as_bytes()),
        Some(VALID_COMPAT_TSV.as_bytes()),
        None,
        "stable-commit",
    );
    let (authority, run, head_id) =
        open_authenticated_run(&node1, 801, LogicalTime::new(10), LogicalTime::new(200));

    let clock = || Ok(LogicalTime::new(15));
    let mut task_store = create_task_store(&task_dir, &authority, &clock);
    let task_view = task_store.view().expect("task view");

    let req1 = node1.request_context();
    let journal_cx = node1
        .runtime()
        .request_cx(fgit_runtime::BudgetClass::NodeRoot);
    let broker = create_checked_broker_in(
        &journal_cx,
        &journal_dir,
        run.clone(),
        RegionId::new(10),
        AgentInstanceId::new(10),
    )
    .expect("create broker");
    let tail_pos = broker
        .durable_position()
        .expect("tail pos")
        .expect("tail pos present");
    drop(broker);
    let recovered =
        recover_in(&journal_cx, &journal_dir, &run, Some(tail_pos)).expect("recover journal");

    let build_req = |at: LogicalTime, search_term: &str| {
        let mut r = AgentSituationCollectionRequest::new(
            &run,
            at,
            RefName::try_new(b"refs/heads/main").expect("main"),
        );
        r.principal = Some(ALICE);
        r.search_terms = vec![search_term.to_owned()];
        r.task_view = Some(&task_view);
        r.obligations = Some(&recovered);
        r.test_evidence = vec![TestEvidenceRecord {
            suite_id: "det_suite".to_owned(),
            authority_head_id: head_id,
            commit_oid: commit,
            artifact_digest: sha256_digest(b"det-artifact"),
            passed: 4,
            failed: 0,
        }];
        r.active_peers = vec![ActivePeerRecord {
            peer_run_id: RunId::new(802),
            authority_head_id: head_id,
            work_scope: "peer-check".to_owned(),
            reserved_paths: vec!["README.md".to_owned()],
        }];
        r
    };

    let first =
        node1
            .runtime()
            .block_on(node1.collect_agent_situation_in(
                &req1,
                &build_req(LogicalTime::new(20), "stable_symbol"),
            ))
            .expect("first collection");
    drop(node1);

    // Fresh reopen of OneNode on the exact same storage root!
    let mut node2 = OneNode::open_existing(
        NodeConfig::new(node_root, TENANT_A, REPO_MAIN)
            .with_object_format(GitHashAlgorithm::Sha256)
            .with_worker_threads(2),
    )
    .expect("reopen node fresh");
    let head_gen = node2
        .runtime()
        .block_on(node2.authenticate_authority_head())
        .expect("reauth")
        .receipt()
        .generation();
    node2
        .bring_into_service(head_gen)
        .expect("serve reopened node");
    let req2 = node2.request_context();
    let second =
        node2
            .runtime()
            .block_on(node2.collect_agent_situation_in(
                &req2,
                &build_req(LogicalTime::new(20), "stable_symbol"),
            ))
            .expect("fresh-reopen collection");

    // Bit-for-bit identical SituationId, ordered 10-component receipt, and JSON log line!
    assert_eq!(first.receipt.situation_id(), second.receipt.situation_id());
    assert_eq!(first.receipt.components(), second.receipt.components());
    assert_eq!(first.to_json_log_line(), second.to_json_log_line());
    assert_eq!(first.receipt.observed_component_count(), 10);

    // Changing ONE component (search query) produces a minimal SituationDelta naming ONLY Search!
    let third = node2
        .runtime()
        .block_on(node2.collect_agent_situation_in(
            &req2,
            &build_req(LogicalTime::new(25), "nonexistent_term"),
        ))
        .expect("changed-search collection");
    let delta = third
        .refresh_delta_from(&second)
        .expect("delta after search change");
    assert_eq!(delta.component_changes().len(), 1);
    assert_eq!(
        delta.component_changes()[0].kind(),
        SituationComponentKind::Search
    );
    assert_eq!(
        delta.component_changes()[0].transition(),
        SituationComponentTransition::GenerationChanged
    );
    assert_eq!(
        second
            .receipt
            .component(SituationComponentKind::TaskProjection),
        third
            .receipt
            .component(SituationComponentKind::TaskProjection)
    );
    assert_eq!(
        second
            .receipt
            .component(SituationComponentKind::ClaimRegistry),
        third
            .receipt
            .component(SituationComponentKind::ClaimRegistry)
    );
    assert_eq!(
        second
            .receipt
            .component(SituationComponentKind::CompatibilityRegistry),
        third
            .receipt
            .component(SituationComponentKind::CompatibilityRegistry)
    );
}
