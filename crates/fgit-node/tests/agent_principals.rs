#![forbid(unsafe_code)]
//! End-to-end persisted-node verification for first-class agent principals
//! (frankengit-root-doctrine-x2mv.4.34):
//! - AC1: Scoped agent credential for repo R + `refs/heads/agent/*` creates/publishes
//!   branches and opens PRs there; refused on `refs/heads/main` (both source publish
//!   and PR open) and refused on a second repository R2.
//! - AC2: Human-approval protection on agent-authored PRs refuses agent-only approvals
//!   (including pre-declaration reviews) and admits a human reviewer approval;
//!   `PrincipalKind::Agent` ref-policy rules distinguish agent writes by ref.
//! - AC3: Concurrent in-flight writes racing against credential revocation resolve to
//!   exactly one deterministic terminal decision, recoverable by original idempotency
//!   key across restart; next request after revocation is immediately refused.
//! - AC4: Every committed and refused agent write preserves exact agent + sponsor
//!   provenance in canonical principal snapshots.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{SystemTime, UNIX_EPOCH};

use fgit_admission::evidence::AdmissionAuthentication;
use fgit_admission::merge::native::NativeMergeMethod;
use fgit_authority::key_recovery::RequestRecovery;
use fgit_authority::{IdempotencyKey, OutcomeLookup, TerminalOutcome};
use fgit_forge::event::NativeMerge;
use fgit_forge::event::protection::{
    AllowedMergeMethods, ApprovalSurvivalRule, ProtectedBranch, ProtectionCommand,
    ReviewProtection, compile_ref_policy,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, ReviewCommand, ReviewDecision, ReviewSubject,
};
use fgit_forge::preparation::{MergeCommitStyle, MergeMetadata, MergePreparation, MergeProfile};
use fgit_forge::{AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_identity::agent::{
    AgentCredentialAction, AgentCredentialCommand, AgentCredentialGrant, AgentCredentialId,
    OUTCOMES_READ, PULLS_READ, PULLS_WRITE, SOURCE_BRANCH_CREATE, SOURCE_CANDIDATES,
    SOURCE_PUBLISH, SourcePublicationScope, SponsorKind, agent_credential_id,
};
use fgit_node::agent_credentials::AgentRequest;
use fgit_node::{LoopbackReceiveSession, NodeConfig, NodeReceiveTransportRefusal, OneNode};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PolicyEpoch, PrincipalId, RefName,
    RefusalCode, RepositoryId, TenantId, TxId,
};
use fgit_wire::visibility::RefVisibility;

static NEXT: AtomicU64 = AtomicU64::new(0);

const INITIAL_PATCH: &[u8] = b"diff --git a/src/hello.txt b/src/hello.txt\nnew file mode 100644\n--- /dev/null\n+++ b/src/hello.txt\n@@ -0,0 +1 @@\n+v0\n";
const EDIT_PATCH: &[u8] =
    b"diff --git a/src/hello.txt b/src/hello.txt\n--- a/src/hello.txt\n+++ b/src/hello.txt\n@@ -1 +1 @@\n-v0\n+v1\n";

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fgit-agent-principals-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const fn actor(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16])
}

const fn tenant() -> TenantId {
    TenantId::from_bytes([0xd1; 16])
}

const fn repo(n: u8) -> RepositoryId {
    RepositoryId::from_bytes([n; 16])
}

fn ref_name(name: &str) -> RefName {
    RefName::try_new(name.as_bytes()).unwrap()
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn bearer(ch: char) -> String {
    format!(
        "fgagent_{}",
        std::iter::repeat_n(ch, 64).collect::<String>()
    )
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn operator(who: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        who,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn init_node(
    root: &Path,
    name: &str,
    repository: RepositoryId,
    format: GitHashAlgorithm,
) -> OneNode {
    let config = NodeConfig::new(root.join(name), tenant(), repository)
        .with_object_format(format)
        .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config).unwrap();
    node.bring_into_service(HeadGeneration::FIRST).unwrap();
    node
}

fn reopen_node(
    root: &Path,
    name: &str,
    repository: RepositoryId,
    format: GitHashAlgorithm,
) -> OneNode {
    let config = NodeConfig::new(root.join(name), tenant(), repository)
        .with_object_format(format)
        .with_worker_threads(2);
    let mut node = OneNode::open_existing(config).unwrap();
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
    node
}

fn metadata(message: &[u8]) -> MergeMetadata {
    MergeMetadata {
        author: "Agent <agent@example.invalid>".into(),
        committer: "Agent <agent@example.invalid>".into(),
        timestamp: 10,
        message: message.to_vec(),
    }
}

fn seed_main(node: &OneNode, sponsor: PrincipalId) -> GitOid {
    let main = ref_name("refs/heads/main");
    let req = node.command_request_context(None);
    let (_, plan, bundle) = node
        .runtime()
        .block_on(node.prepare_trusted_initial_patch_in(
            &req,
            &main,
            INITIAL_PATCH,
            &metadata(b"initial\n"),
            Default::default(),
            None,
        ))
        .unwrap();
    let res = node
        .runtime()
        .block_on(node.apply_initial_patch_bundle_durable_in(
            &req,
            &operator(sponsor, "seed-main"),
            &main,
            plan.commit,
            bundle.bytes(),
            Default::default(),
        ))
        .unwrap();
    assert!(matches!(
        res.commands[0].terminal.outcome,
        DecisionOutcome::Committed { .. }
    ));
    plan.commit
}

fn issue_agent(
    node: &OneNode,
    sponsor: PrincipalId,
    agent: PrincipalId,
    token: &str,
    operations: u32,
    ref_prefix: Option<&[u8]>,
    paths: &[&[u8]],
    key: &str,
) -> AgentCredentialId {
    let id = agent_credential_id(token.as_bytes()).unwrap();
    let now = now_secs();
    let grant = AgentCredentialGrant {
        agent,
        sponsor,
        sponsor_kind: SponsorKind::Human,
        tenant: tenant(),
        repository: node.repository_id(),
        incarnation: node.repository_incarnation_id(),
        issued_at: now.saturating_sub(5),
        expires_at: now + 3600,
        operations,
    };
    let scope = ref_prefix.map(|prefix| {
        SourcePublicationScope::new(
            &format!("prefix:{}", hex_bytes(prefix)),
            paths.iter().map(|p| p.to_vec()).collect(),
        )
        .unwrap()
    });
    let cmd = AgentCredentialCommand {
        id,
        expected_version: ExpectedVersion::NewStream,
        action: AgentCredentialAction::issuance(grant, scope),
    };
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_agent_credential_durable_in(
            &node.request_context(),
            &operator(sponsor, key),
            &cmd,
            Default::default(),
        ))
        .unwrap();
    assert!(
        matches!(outcome.outcome, DecisionOutcome::Committed { .. }),
        "issue failed: {outcome:?}"
    );
    id
}

fn revoke_agent(node: &OneNode, sponsor: PrincipalId, id: AgentCredentialId, key: &str) {
    let state = node
        .runtime()
        .block_on(node.read_agent_credential_in(&node.request_context(), id))
        .unwrap()
        .unwrap();
    let cmd = AgentCredentialCommand {
        id,
        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
        action: AgentCredentialAction::revocation(state.grant, state.source_scope),
    };
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_agent_credential_durable_in(
            &node.request_context(),
            &operator(sponsor, key),
            &cmd,
            Default::default(),
        ))
        .unwrap();
    assert!(
        matches!(outcome.outcome, DecisionOutcome::Committed { .. }),
        "revoke failed: {outcome:?}"
    );
}

fn auth(
    node: &OneNode,
    token: &str,
    key: &str,
    operation: u32,
) -> Result<AgentRequest, NodeReceiveTransportRefusal> {
    node.runtime().block_on(node.authenticate_agent_request_in(
        &node.request_context(),
        token.as_bytes(),
        &IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
        operation,
        fgit_crypto::sha256_digest(key.as_bytes()),
        64 * 1024,
        64 * 1024,
    ))
}

fn assert_agent_provenance(
    node: &OneNode,
    agent: PrincipalId,
    sponsor: PrincipalId,
    cred_id: AgentCredentialId,
    key: &str,
    expect_committed: bool,
) -> (TxId, TerminalOutcome) {
    let session = operator(agent, key);
    let req = node.request_context();
    let report = node
        .runtime()
        .block_on(node.recover_transaction_in(&req, &session))
        .unwrap();
    let RequestRecovery::Recovered(ref rec) = report else {
        panic!("expected recovered transaction for {key}, got {report:?}");
    };
    let OutcomeLookup::Decided(terminal) = rec.outcome() else {
        panic!("expected decided outcome for {key}");
    };
    if expect_committed {
        assert!(
            matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
            "expected committed for {key}, got {terminal:?}"
        );
    } else {
        assert!(
            matches!(terminal.outcome, DecisionOutcome::Refused { .. }),
            "expected refused for {key}, got {terminal:?}"
        );
    }
    let snapshot = node
        .runtime()
        .block_on(node.recover_transaction_principal_in(&req, &session, &report))
        .unwrap()
        .expect("principal snapshot must be recorded");
    assert_eq!(snapshot.principal_id(), agent);
    let prov = snapshot
        .agent_provenance()
        .expect("agent provenance must be recorded");
    assert_eq!(prov.agent(), agent);
    assert_eq!(prov.sponsor(), sponsor);
    assert_eq!(prov.sponsor_kind(), SponsorKind::Human);
    assert_eq!(prov.credential_id(), cred_id);
    (rec.tx_id(), terminal)
}

#[test]
fn ac1_ac4_scoped_agent_pushes_and_opens_pr_under_prefix_and_refuses_main_and_other_repo() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("ac1-scope");
        let sponsor = actor(1);
        let agent = actor(2);
        let r1 = init_node(&scratch.0, "repo1", repo(0xe1), format);
        let r2 = init_node(&scratch.0, "repo2", repo(0xe2), format);
        let base = seed_main(&r1, sponsor);
        let _base_r2 = seed_main(&r2, sponsor);

        let token = bearer('1');
        let ops = SOURCE_BRANCH_CREATE
            | SOURCE_CANDIDATES
            | SOURCE_PUBLISH
            | PULLS_READ
            | PULLS_WRITE
            | OUTCOMES_READ;
        let cred_id = issue_agent(
            &r1,
            sponsor,
            agent,
            &token,
            ops,
            Some(b"refs/heads/agent/"),
            &[b"src"],
            "issue-r1-agent",
        );

        let main = ref_name("refs/heads/main");
        let task_ref = ref_name("refs/heads/agent/task-1");

        // Permitted twin 1: create refs/heads/agent/task-1 on R1.
        let run_create = auth(&r1, &token, "ac1-create-task", SOURCE_BRANCH_CREATE).unwrap();
        let creation = run_create.source_branch_creation(&r1).unwrap();
        let created = r1
            .runtime()
            .block_on(r1.create_agent_branch_in(
                &run_create.context(&r1),
                &creation,
                &task_ref,
                base,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            created.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Permitted twin 2: publish source commit onto refs/heads/agent/task-1.
        let cand_task = r1
            .runtime()
            .block_on(r1.prepare_trusted_patch_in(
                &r1.command_request_context(None),
                &task_ref,
                base,
                [2; 16],
                EDIT_PATCH,
                &metadata(b"agent edit on task branch\n"),
                Default::default(),
            ))
            .unwrap();
        let run_pub = auth(&r1, &token, "ac1-publish-task", SOURCE_PUBLISH).unwrap();
        let pub_req = run_pub.source_publication(&r1).unwrap();
        let published = r1
            .runtime()
            .block_on(r1.apply_agent_workspace_bundle_in(
                &run_pub.context(&r1),
                &pub_req,
                &task_ref,
                base,
                cand_task.candidate_commit,
                cand_task.bundle_bytes(),
            ))
            .unwrap();
        assert!(matches!(
            published.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Permitted twin 3: open PR #1 from refs/heads/agent/task-1 -> refs/heads/main.
        let run_pr = auth(&r1, &token, "ac1-open-pr-task", PULLS_WRITE).unwrap();
        let (_, pr_ok) = r1
            .runtime()
            .block_on(r1.admit_pull_request_durable_in(
                &run_pr.context(&r1),
                &run_pr.authenticated_session(),
                &PullRequestCommand {
                    number: PullRequestNumber::FIRST,
                    expected_version: ExpectedVersion::NewStream,
                    action: PullRequestAction::Open,
                    data: PullRequestData {
                        source_ref: task_ref.clone(),
                        target_ref: main.clone(),
                        source_tip: cand_task.candidate_commit,
                        target_tip: base,
                        title: "Agent task PR".into(),
                        body: "Scoped agent contribution".into(),
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(pr_ok.outcome, DecisionOutcome::Committed { .. }));

        // Forbidden twin 1: push/publish onto refs/heads/main refused with CapabilityScopeViolation.
        let cand_main = r1
            .runtime()
            .block_on(r1.prepare_trusted_patch_in(
                &r1.command_request_context(None),
                &main,
                base,
                [2; 16],
                EDIT_PATCH,
                &metadata(b"forbidden main edit\n"),
                Default::default(),
            ))
            .unwrap();
        let run_main_pub = auth(&r1, &token, "ac1-forbid-main-pub", SOURCE_PUBLISH).unwrap();
        let pub_main = run_main_pub.source_publication(&r1).unwrap();
        let denied_main_pub = r1
            .runtime()
            .block_on(r1.apply_agent_workspace_bundle_in(
                &run_main_pub.context(&r1),
                &pub_main,
                &main,
                base,
                cand_main.candidate_commit,
                cand_main.bundle_bytes(),
            ))
            .unwrap();
        assert!(matches!(
            denied_main_pub.commands[0].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::CapabilityScopeViolation,
                ..
            }
        ));

        // Forbidden twin 2: open PR with source_ref = refs/heads/main refused with CapabilityScopeViolation.
        let run_main_pr = auth(&r1, &token, "ac1-forbid-main-pr", PULLS_WRITE).unwrap();
        let (_, denied_main_pr) = r1
            .runtime()
            .block_on(r1.admit_pull_request_durable_in(
                &run_main_pr.context(&r1),
                &run_main_pr.authenticated_session(),
                &PullRequestCommand {
                    number: PullRequestNumber::try_new(2).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: PullRequestAction::Open,
                    data: PullRequestData {
                        source_ref: main.clone(),
                        target_ref: task_ref.clone(),
                        source_tip: base,
                        target_tip: cand_task.candidate_commit,
                        title: "Forbidden PR from main".into(),
                        body: "Outside refs/heads/agent/".into(),
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            denied_main_pr.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::CapabilityScopeViolation,
                ..
            }
        ));

        // Forbidden twin 3: same credential presented to repository R2 is refused (Unauthenticated).
        assert!(matches!(
            auth(&r2, &token, "ac1-forbid-r2-pub", SOURCE_PUBLISH),
            Err(NodeReceiveTransportRefusal::Unauthenticated)
        ));
        assert!(matches!(
            auth(&r2, &token, "ac1-forbid-r2-pr", PULLS_WRITE),
            Err(NodeReceiveTransportRefusal::Unauthenticated)
        ));

        // AC4: reopen R1 from disk and verify exact agent + sponsor provenance on every write.
        r1.shutdown().unwrap();
        r2.shutdown().unwrap();
        let r1 = reopen_node(&scratch.0, "repo1", repo(0xe1), format);
        for (key, expect_committed) in [
            ("ac1-create-task", true),
            ("ac1-publish-task", true),
            ("ac1-open-pr-task", true),
            ("ac1-forbid-main-pub", false),
            ("ac1-forbid-main-pr", false),
        ] {
            assert_agent_provenance(&r1, agent, sponsor, cred_id, key, expect_committed);
        }
        r1.shutdown().unwrap();
    }
}

#[test]
fn ac2_agent_authored_pr_requires_human_approval_and_enforces_principal_kind_ref_policy() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("ac2-human-gate");
        let sponsor = actor(1);
        let agent_author = actor(2);
        let agent_reviewer = actor(3);
        let human_reviewer = actor(4);
        let merge_submitter = actor(5);

        let node = init_node(&scratch.0, "repo", repo(0xe3), format);
        let base = seed_main(&node, sponsor);
        let main = ref_name("refs/heads/main");
        let task_ref = ref_name("refs/heads/agent/pr-work");

        // Install protection on main requiring 1 approval from [agent_reviewer, human_reviewer].
        let (_, prot_out) = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &node.request_context(),
                &operator(sponsor, "ac2-protect-main"),
                &ProtectionCommand {
                    expected_version: ExpectedVersion::NewStream,
                    expected_epoch: PolicyEpoch::FIRST,
                    protection: ReviewProtection {
                        administrators: vec![sponsor],
                        branches: vec![ProtectedBranch {
                            name: main.clone(),
                            reviewers: vec![agent_reviewer, human_reviewer],
                            required_approvals: 1,
                            required_checks: Vec::new(),
                            required_candidate_checks: Vec::new(),
                            require_merge_queue: false,
                            path_reviews: Vec::new(),
                            allowed_merge_methods: AllowedMergeMethods::ALL,
                            approval_survival: ApprovalSurvivalRule::ExactCandidate,
                            require_authenticated_reviewers: false,
                        }],
                        ref_policy: None,
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            prot_out.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let epoch = PolicyEpoch::FIRST.next().unwrap();

        // Issue credential for agent_author; create branch, publish commit, open PR #1.
        let tok_author = bearer('2');
        issue_agent(
            &node,
            sponsor,
            agent_author,
            &tok_author,
            SOURCE_BRANCH_CREATE | SOURCE_CANDIDATES | SOURCE_PUBLISH | PULLS_WRITE,
            Some(b"refs/heads/agent/"),
            &[b"src"],
            "ac2-issue-author",
        );
        let run_c = auth(&node, &tok_author, "ac2-create", SOURCE_BRANCH_CREATE).unwrap();
        let c_req = run_c.source_branch_creation(&node).unwrap();
        node.runtime()
            .block_on(node.create_agent_branch_in(
                &run_c.context(&node),
                &c_req,
                &task_ref,
                base,
                Default::default(),
            ))
            .unwrap();
        let cand = node
            .runtime()
            .block_on(node.prepare_trusted_patch_in(
                &node.command_request_context(None),
                &task_ref,
                base,
                [2; 16],
                EDIT_PATCH,
                &metadata(b"agent PR commit\n"),
                Default::default(),
            ))
            .unwrap();
        let run_p = auth(&node, &tok_author, "ac2-pub", SOURCE_PUBLISH).unwrap();
        let p_req = run_p.source_publication(&node).unwrap();
        node.runtime()
            .block_on(node.apply_agent_workspace_bundle_in(
                &run_p.context(&node),
                &p_req,
                &task_ref,
                base,
                cand.candidate_commit,
                cand.bundle_bytes(),
            ))
            .unwrap();
        let run_pr = auth(&node, &tok_author, "ac2-open-pr", PULLS_WRITE).unwrap();
        let (_, opened) = node
            .runtime()
            .block_on(node.admit_pull_request_durable_in(
                &run_pr.context(&node),
                &run_pr.authenticated_session(),
                &PullRequestCommand {
                    number: PullRequestNumber::FIRST,
                    expected_version: ExpectedVersion::NewStream,
                    action: PullRequestAction::Open,
                    data: PullRequestData {
                        source_ref: task_ref.clone(),
                        target_ref: main.clone(),
                        source_tip: cand.candidate_commit,
                        target_tip: base,
                        title: "Agent-authored PR".into(),
                        body: "Requires human approval".into(),
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(opened.outcome, DecisionOutcome::Committed { .. }));

        // Prepare native squash candidate for PR #1.
        let prepared = node
            .runtime()
            .block_on(node.prepare_merge_bundle_with_options_in(
                &node.request_context(),
                &main,
                &task_ref,
                &RefVisibility::new(),
                &metadata(b"squash agent PR\n"),
                Default::default(),
                MergeProfile::PathMergeV1,
                MergeCommitStyle::Squash,
            ))
            .unwrap();
        let MergePreparation::Clean(plan) = prepared.outcome else {
            panic!("expected clean squash merge plan");
        };
        let merge_bundle = prepared.bundle.unwrap();
        let native_merge = NativeMerge {
            source_ref: task_ref.clone(),
            source_tip: plan.source,
            base_tip: plan.base,
            target_ref: main.clone(),
            target_tip_before: plan.target,
            merge_commit: plan.commit,
        };
        let review_cmd = |decision: ReviewDecision| CandidateReviewCommand {
            review: ReviewCommand {
                expected_version: ExpectedVersion::NewStream,
                subject: ReviewSubject {
                    pull_request: PullRequestNumber::FIRST,
                    pull_request_version: AggregateVersion::FIRST,
                    source_ref: task_ref.clone(),
                    target_ref: main.clone(),
                    source_tip: plan.source,
                    target_tip: plan.target,
                    policy_epoch: epoch,
                },
                decision,
                reason: "Review".into(),
            },
            candidate: CandidateBinding {
                merge_base: plan.base,
                commit: plan.commit,
            },
        };

        // Even if `agent_reviewer` approves BEFORE being declared an agent...
        let (_, pre_rev) = node
            .runtime()
            .block_on(node.admit_candidate_review_durable_in(
                &node.request_context(),
                &operator(agent_reviewer, "ac2-pre-agent-approve"),
                &review_cmd(ReviewDecision::Approve),
                Some(&merge_bundle),
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(pre_rev.outcome, DecisionOutcome::Committed { .. }));

        // ...once `agent_reviewer` is declared an agent credential, its approval cannot satisfy the gate!
        issue_agent(
            &node,
            sponsor,
            agent_reviewer,
            &bearer('3'),
            PULLS_READ,
            None,
            &[],
            "ac2-declare-agent-reviewer",
        );
        // Attempting a new review directly as a declared agent is also refused.
        let (_, agent_rev_denied) = node
            .runtime()
            .block_on(node.admit_candidate_review_durable_in(
                &node.request_context(),
                &operator(agent_author, "ac2-agent-author-review-denied"),
                &review_cmd(ReviewDecision::Approve),
                Some(&merge_bundle),
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            agent_rev_denied.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::CapabilityScopeViolation,
                ..
            }
        ));

        // Forbidden twin: merging with ONLY the declared agent's approval MUST be refused!
        let (_, merge_denied) = node
            .runtime()
            .block_on(node.apply_merge_bundle_with_method_durable_in(
                &node.request_context(),
                merge_submitter,
                b"ac2-merge-agent-only-denied",
                PullRequestNumber::FIRST,
                ExpectedVersion::Exactly(AggregateVersion::FIRST),
                &native_merge,
                &merge_bundle,
                NativeMergeMethod::Squash,
            ))
            .unwrap();
        assert!(
            matches!(
                merge_denied.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ProtectedRefTransitionDenied,
                    ..
                }
            ),
            "expected agent-only merge refusal, got {merge_denied:?}"
        );

        // Permitted twin: one human approval lets the agent-authored PR merge!
        let (_, human_rev) = node
            .runtime()
            .block_on(node.admit_candidate_review_durable_in(
                &node.request_context(),
                &operator(human_reviewer, "ac2-human-approve"),
                &review_cmd(ReviewDecision::Approve),
                Some(&merge_bundle),
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            human_rev.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let (_, merge_ok) = node
            .runtime()
            .block_on(node.apply_merge_bundle_with_method_durable_in(
                &node.request_context(),
                merge_submitter,
                b"ac2-merge-human-approved",
                PullRequestNumber::FIRST,
                ExpectedVersion::Exactly(AggregateVersion::FIRST),
                &native_merge,
                &merge_bundle,
                NativeMergeMethod::Squash,
            ))
            .unwrap();
        assert!(
            matches!(merge_ok.outcome, DecisionOutcome::Committed { .. }),
            "expected human-approved merge commit, got {merge_ok:?}"
        );
        node.shutdown().unwrap();

        // Part 2: Verify PrincipalKind::Agent ref-policy (ReferencePrincipalKindV1) on a real persisted node!
        let policy_node = init_node(&scratch.0, "policy-repo", repo(0xe4), format);
        let p_base = seed_main(&policy_node, sponsor);
        let policy_src = r#"policy agent_ref_gate {
            rule allow_agent_prefix {
                when actor.kind == agent and ref.name matches "refs/heads/agent/**"
                then allow
            }
            default deny "agents may write only refs/heads/agent/**"
        }"#;
        let compiled = compile_ref_policy(policy_src).unwrap();
        let (_, p_set) = policy_node
            .runtime()
            .block_on(policy_node.admit_review_protection_durable_in(
                &policy_node.request_context(),
                &operator(sponsor, "ac2-install-principal-kind-policy"),
                &ProtectionCommand {
                    expected_version: ExpectedVersion::NewStream,
                    expected_epoch: PolicyEpoch::FIRST,
                    protection: ReviewProtection {
                        administrators: vec![sponsor],
                        branches: Vec::new(),
                        ref_policy: Some(compiled),
                    },
                },
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(p_set.outcome, DecisionOutcome::Committed { .. }));

        // Broad credential scope (`refs/heads/`) so ONLY `actor.kind == agent` policy enforces separation!
        let broad_tok = bearer('4');
        issue_agent(
            &policy_node,
            sponsor,
            agent_author,
            &broad_tok,
            SOURCE_BRANCH_CREATE | SOURCE_PUBLISH,
            Some(b"refs/heads/"),
            &[b"src"],
            "ac2-issue-broad-agent",
        );

        // Permitted by PrincipalKind::Agent policy: creating refs/heads/agent/policy-ok.
        let allowed_ref = ref_name("refs/heads/agent/policy-ok");
        let run_allow = auth(
            &policy_node,
            &broad_tok,
            "ac2-pk-allow",
            SOURCE_BRANCH_CREATE,
        )
        .unwrap();
        let req_allow = run_allow.source_branch_creation(&policy_node).unwrap();
        let pk_ok = policy_node
            .runtime()
            .block_on(policy_node.create_agent_branch_in(
                &run_allow.context(&policy_node),
                &req_allow,
                &allowed_ref,
                p_base,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            pk_ok.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));

        // Forbidden by PrincipalKind::Agent policy: publishing onto refs/heads/main.
        let cand_p = policy_node
            .runtime()
            .block_on(policy_node.prepare_trusted_patch_in(
                &policy_node.command_request_context(None),
                &main,
                p_base,
                [2; 16],
                EDIT_PATCH,
                &metadata(b"blocked by actor.kind == agent policy\n"),
                Default::default(),
            ))
            .unwrap();
        let run_deny = auth(&policy_node, &broad_tok, "ac2-pk-deny-main", SOURCE_PUBLISH).unwrap();
        let req_deny = run_deny.source_publication(&policy_node).unwrap();
        let pk_denied = policy_node
            .runtime()
            .block_on(policy_node.apply_agent_workspace_bundle_in(
                &run_deny.context(&policy_node),
                &req_deny,
                &main,
                p_base,
                cand_p.candidate_commit,
                cand_p.bundle_bytes(),
            ))
            .unwrap();
        assert!(matches!(
            pk_denied.commands[0].terminal.outcome,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ));
        policy_node.shutdown().unwrap();
    }
}

#[test]
fn ac3_concurrent_revocation_and_inflight_writes_resolve_to_single_terminal_decision() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("ac3-concurrent-revoke");
        let sponsor = actor(1);
        let agent = actor(2);
        let node = Arc::new(init_node(&scratch.0, "race-repo", repo(0xe5), format));
        let base = seed_main(&node, sponsor);

        let main = ref_name("refs/heads/main");
        // Seed one existing agent branch so odd rounds can race `admit_pull_request_durable_in`
        // directly against concurrent revocation, while even rounds race `create_agent_branch_in`.
        let shared_agent_branch = ref_name("refs/heads/agent/shared-pr-src");
        let setup_tok = bearer('f');
        let setup_id = issue_agent(
            &node,
            sponsor,
            agent,
            &setup_tok,
            SOURCE_BRANCH_CREATE | OUTCOMES_READ,
            Some(b"refs/heads/agent/"),
            &[b"src"],
            "race-setup-issue",
        );
        let setup_run = auth(&node, &setup_tok, "race-setup-branch", SOURCE_BRANCH_CREATE).unwrap();
        let setup_req = setup_run.source_branch_creation(&node).unwrap();
        let setup_res = node
            .runtime()
            .block_on(node.create_agent_branch_in(
                &setup_run.context(&node),
                &setup_req,
                &shared_agent_branch,
                base,
                Default::default(),
            ))
            .unwrap();
        assert!(matches!(
            setup_res.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        revoke_agent(&node, sponsor, setup_id, "race-setup-revoke");

        let mut committed_count = 0usize;
        let mut refused_count = 0usize;

        for round in 0..8usize {
            let token = format!("fgagent_{:064x}", round + 1);
            let branch = ref_name(&format!("refs/heads/agent/race-{round}"));
            let cred_id = issue_agent(
                &node,
                sponsor,
                agent,
                &token,
                SOURCE_BRANCH_CREATE | PULLS_WRITE | OUTCOMES_READ,
                Some(b"refs/heads/agent/"),
                &[b"src"],
                &format!("race-issue-{round}"),
            );

            let write_key = format!("race-inflight-{round}");
            let revoke_key = format!("race-revoke-{round}");
            let is_pr_round = round % 2 == 1;
            let op = if is_pr_round {
                PULLS_WRITE
            } else {
                SOURCE_BRANCH_CREATE
            };

            // Authenticate the in-flight request BEFORE the race begins.
            let inflight = auth(&node, &token, &write_key, op).unwrap();
            let barrier = Arc::new(Barrier::new(2));

            let n1 = Arc::clone(&node);
            let b1 = Arc::clone(&barrier);
            let branch_for_writer = branch.clone();
            let pr_source = shared_agent_branch.clone();
            let pr_target = main.clone();
            let pr_num = u64::try_from(round + 1).unwrap();
            let writer_thread = std::thread::spawn(move || {
                if is_pr_round {
                    let cmd = PullRequestCommand {
                        number: PullRequestNumber::try_new(pr_num).unwrap(),
                        expected_version: ExpectedVersion::NewStream,
                        action: PullRequestAction::Open,
                        data: PullRequestData {
                            source_ref: pr_source,
                            target_ref: pr_target,
                            source_tip: base,
                            target_tip: base,
                            title: format!("Race PR {pr_num}"),
                            body: "Concurrent revocation race".into(),
                        },
                    };
                    b1.wait();
                    let (_, outcome) = n1
                        .runtime()
                        .block_on(n1.admit_pull_request_durable_in(
                            &inflight.context(&n1),
                            &inflight.authenticated_session(),
                            &cmd,
                            Default::default(),
                        ))
                        .unwrap();
                    (inflight, outcome, Some(cmd))
                } else {
                    let creation = inflight.source_branch_creation(&n1).unwrap();
                    b1.wait();
                    let res = n1
                        .runtime()
                        .block_on(n1.create_agent_branch_in(
                            &inflight.context(&n1),
                            &creation,
                            &branch_for_writer,
                            base,
                            Default::default(),
                        ))
                        .unwrap();
                    assert_eq!(res.commands.len(), 1);
                    (inflight, res.commands[0].terminal, None)
                }
            });

            let n2 = Arc::clone(&node);
            let b2 = Arc::clone(&barrier);
            let revoker_thread = std::thread::spawn(move || {
                b2.wait();
                revoke_agent(&n2, sponsor, cred_id, &revoke_key);
            });

            let (inflight, terminal, pr_cmd) = writer_thread.join().unwrap();
            revoker_thread.join().unwrap();

            let was_committed = match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    committed_count += 1;
                    true
                }
                DecisionOutcome::Refused {
                    code: RefusalCode::CapabilityScopeViolation,
                    ..
                } => {
                    refused_count += 1;
                    false
                }
                other => panic!("unexpected race outcome in round {round}: {other:?}"),
            };

            // Replaying the identical in-flight request MUST return the exact same single decision!
            if let Some(cmd) = pr_cmd {
                let (_, replay_outcome) = node
                    .runtime()
                    .block_on(node.admit_pull_request_durable_in(
                        &inflight.context(&node),
                        &inflight.authenticated_session(),
                        &cmd,
                        Default::default(),
                    ))
                    .unwrap();
                assert_eq!(replay_outcome, terminal);
            } else {
                let replay_creation = inflight.source_branch_creation(&node).unwrap();
                let replay = node
                    .runtime()
                    .block_on(node.create_agent_branch_in(
                        &inflight.context(&node),
                        &replay_creation,
                        &branch,
                        base,
                        Default::default(),
                    ))
                    .unwrap();
                assert_eq!(replay.commands[0].terminal, terminal);
            }

            // Immediate next request with the revoked credential MUST fail authentication!
            assert!(matches!(
                auth(&node, &token, &format!("after-revoke-{round}"), op),
                Err(NodeReceiveTransportRefusal::Unauthenticated)
            ));

            // Canonical recovery MUST observe the exact same single terminal decision + sponsor provenance.
            let (_, recovered) =
                assert_agent_provenance(&node, agent, sponsor, cred_id, &write_key, was_committed);
            assert_eq!(recovered, terminal);
            let prov = node
                .runtime()
                .block_on(
                    node.recover_transaction_principal_in(
                        &node.request_context(),
                        &operator(agent, &write_key),
                        &node
                            .runtime()
                            .block_on(node.recover_transaction_in(
                                &node.request_context(),
                                &operator(agent, &write_key),
                            ))
                            .unwrap(),
                    ),
                )
                .unwrap()
                .unwrap();
            assert!(matches!(
                prov.authentication(),
                Some(AdmissionAuthentication::AgentCredential(_))
            ));
        }

        assert_eq!(committed_count + refused_count, 8);
        Arc::try_unwrap(node).ok().unwrap().shutdown().unwrap();

        // Reopen from disk and confirm all 8 race decisions remain single, durable, and provenance-intact.
        let reopened = reopen_node(&scratch.0, "race-repo", repo(0xe5), format);
        for round in 0..8usize {
            let write_key = format!("race-inflight-{round}");
            let session = operator(agent, &write_key);
            let req = reopened.request_context();
            let report = reopened
                .runtime()
                .block_on(reopened.recover_transaction_in(&req, &session))
                .unwrap();
            let RequestRecovery::Recovered(rec) = &report else {
                panic!("lost decision after reopen in round {round}");
            };
            assert!(matches!(rec.outcome(), OutcomeLookup::Decided(_)));
            let snap = reopened
                .runtime()
                .block_on(reopened.recover_transaction_principal_in(&req, &session, &report))
                .unwrap()
                .unwrap();
            assert_eq!(snap.agent_provenance().unwrap().sponsor(), sponsor);
        }
        reopened.shutdown().unwrap();
    }
}
