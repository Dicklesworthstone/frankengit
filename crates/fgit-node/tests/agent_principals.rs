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

#[test]
fn split_identity_authority_enforces_private_access_collaborator_revocation_and_account_lifecycle()
{
    use fgit_admission::{AdmissionError, AdmissionLimits};
    use fgit_crypto::sha256_digest;
    use fgit_forge::aggregate::AccountNumber;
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
    use fgit_identity::agent::{ISSUES_READ, ISSUES_WRITE};
    use fgit_node::IdentityAuthorityConfig;

    let scratch = Scratch::new("split-id-access-lifecycle");
    let admin = actor(0x90);
    let alice = actor(0x91);
    let carol = actor(0x92);
    let bob = actor(0x93);
    let agent_alice = actor(0xa1);
    let agent_carol = actor(0xa2);
    let agent_bob = actor(0xa3);
    let id_repo = repo(0x9a);
    let target_repo = repo(0x9b);

    let id_root = scratch.0.join("identity");
    let repo_root = scratch.0.join("target-repo");
    let id_node = init_node(&scratch.0, "identity", id_repo, GitHashAlgorithm::Sha1);
    let id_req = id_node.request_context();
    let limits = AdmissionLimits::default();

    // Create canonical accounts in shared identity_authority: Alice (1), Carol (2), Bob (3).
    for (num, principal, handle) in [
        (1_u64, alice, "alice"),
        (2, carol, "carol"),
        (3, bob, "bob"),
    ] {
        let (_, out) = id_node
            .runtime()
            .block_on(id_node.admit_account_durable_in(
                &id_req,
                &operator(admin, &format!("create-acct-{num}")),
                &AccountCommand {
                    number: AccountNumber::try_new(num).unwrap(),
                    expected_version: ExpectedVersion::NewStream,
                    action: AccountAction::Create {
                        principal,
                        kind: AccountKind::Human,
                        identity: AccountIdentityKey::OperatorHandle {
                            handle: handle.to_owned(),
                        },
                    },
                },
                limits,
            ))
            .expect("create canonical account");
        assert!(matches!(out.outcome, DecisionOutcome::Committed { .. }));
    }

    // Assign private ownership of target_repo to Alice and grant Carol write access in id_node ONLY.
    let (_, own_out) = id_node
        .runtime()
        .block_on(id_node.admit_repository_ownership_durable_in(
            &id_req,
            &operator(admin, "assign-target-owner"),
            &RepositoryOwnershipCommand {
                repository_id: target_repo,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryOwnershipAction::Assign {
                    owner_account: AccountNumber::FIRST,
                    owner_principal: alice,
                    route: "alice/private-agent-repo.git".to_owned(),
                },
            },
            limits,
        ))
        .expect("assign ownership");
    assert!(matches!(own_out.outcome, DecisionOutcome::Committed { .. }));
    let (_, vis_out) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &operator(alice, "set-private"),
            &RepositoryAccessCommand {
                repository_id: target_repo,
                expected_version: ExpectedVersion::NewStream,
                action: RepositoryAccessAction::SetVisibility {
                    visibility: RepositoryVisibility::Private,
                },
            },
            limits,
        ))
        .expect("set private visibility");
    assert!(matches!(vis_out.outcome, DecisionOutcome::Committed { .. }));
    let (_, grant_out) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &operator(alice, "grant-carol-write"),
            &RepositoryAccessCommand {
                repository_id: target_repo,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                    principal: carol,
                    permission: CollaboratorPermission::Write,
                },
            },
            limits,
        ))
        .expect("grant carol write");
    assert!(matches!(
        grant_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // Initialize target_repo with shared identity_authority (NO local ownership/access on repo_node!).
    let id_cfg =
        IdentityAuthorityConfig::new(id_root.clone(), tenant(), id_repo, GitHashAlgorithm::Sha1);
    let repo_cfg = NodeConfig::new(repo_root.clone(), tenant(), target_repo)
        .with_object_format(GitHashAlgorithm::Sha1)
        .with_worker_threads(2)
        .with_identity_authority(id_cfg);
    let (mut repo_node, _) = OneNode::init(repo_cfg).expect("init target repo");
    repo_node
        .bring_into_service(HeadGeneration::FIRST)
        .expect("serve target repo");

    let tok_alice = bearer('a');
    let tok_carol = bearer('c');
    let tok_bob = bearer('b');
    let ops = ISSUES_READ | ISSUES_WRITE;
    let _ = issue_agent(
        &repo_node,
        alice,
        agent_alice,
        &tok_alice,
        ops,
        None,
        &[],
        "iss-alice",
    );
    let _ = issue_agent(
        &repo_node,
        carol,
        agent_carol,
        &tok_carol,
        ops,
        None,
        &[],
        "iss-carol",
    );
    let _ = issue_agent(
        &repo_node,
        bob,
        agent_bob,
        &tok_bob,
        ops,
        None,
        &[],
        "iss-bob",
    );

    // 1. Outsider Bob MUST fail Unauthenticated via split identity_authority (not Uncontrolled!).
    assert!(matches!(
        auth(&repo_node, &tok_bob, "bob-outsider-read", ISSUES_READ),
        Err(NodeReceiveTransportRefusal::Unauthenticated)
    ));
    assert!(matches!(
        auth(&repo_node, &tok_bob, "bob-outsider-write", ISSUES_WRITE),
        Err(NodeReceiveTransportRefusal::Unauthenticated)
    ));
    // Permitted twins: owner Alice and write collaborator Carol succeed on read and write.
    auth(&repo_node, &tok_alice, "alice-read-1", ISSUES_READ).expect("alice read");
    auth(&repo_node, &tok_alice, "alice-write-1", ISSUES_WRITE).expect("alice write");
    auth(&repo_node, &tok_carol, "carol-read-1", ISSUES_READ).expect("carol read");
    auth(&repo_node, &tok_carol, "carol-write-1", ISSUES_WRITE).expect("carol write");

    // 2. Live collaborator revocation in identity_authority immediately blocks Carol's agent.
    let (_, rev_out) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &operator(alice, "revoke-carol"),
            &RepositoryAccessCommand {
                repository_id: target_repo,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                action: RepositoryAccessAction::RevokeCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                },
            },
            limits,
        ))
        .expect("revoke carol");
    assert!(matches!(rev_out.outcome, DecisionOutcome::Committed { .. }));
    assert!(matches!(
        auth(&repo_node, &tok_carol, "carol-revoked-read", ISSUES_READ),
        Err(NodeReceiveTransportRefusal::Unauthenticated)
    ));
    // Re-grant Carol Read-only: Read succeeds, Write fails CapabilityScopeViolation.
    let (_, grant_ro_out) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &operator(alice, "grant-carol-read"),
            &RepositoryAccessCommand {
                repository_id: target_repo,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                    principal: carol,
                    permission: CollaboratorPermission::Read,
                },
            },
            limits,
        ))
        .expect("grant carol read");
    assert!(matches!(
        grant_ro_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    auth(&repo_node, &tok_carol, "carol-ro-read", ISSUES_READ).expect("carol read-only read");
    assert!(matches!(
        auth(&repo_node, &tok_carol, "carol-ro-write", ISSUES_WRITE),
        Err(NodeReceiveTransportRefusal::Admission(err))
            if matches!(
                err.as_ref(),
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::CapabilityScopeViolation)
            )
    ));

    // Re-grant Carol Write for lifecycle enforcement tests.
    let (_, grant_w2_out) = id_node
        .runtime()
        .block_on(id_node.admit_repository_access_durable_in(
            &id_req,
            &operator(alice, "grant-carol-write-2"),
            &RepositoryAccessCommand {
                repository_id: target_repo,
                expected_version: ExpectedVersion::Exactly(AggregateVersion::try_new(4).unwrap()),
                action: RepositoryAccessAction::GrantCollaborator {
                    account: AccountNumber::try_new(2).unwrap(),
                    principal: carol,
                    permission: CollaboratorPermission::Write,
                },
            },
            limits,
        ))
        .expect("re-grant carol write");
    assert!(matches!(
        grant_w2_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // 3. Sponsor ReadOnly blocks Carol's writes while permitting reads and owner Alice's writes.
    let now = now_secs();
    let (_, carol_ro_out) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &id_req,
            &operator(admin, "carol-account-ro"),
            AccountNumber::try_new(2).unwrap(),
            now,
            "sponsor read-only".to_owned(),
            limits,
        ))
        .expect("set carol read-only");
    assert!(matches!(
        carol_ro_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    auth(&repo_node, &tok_carol, "carol-acct-ro-read", ISSUES_READ)
        .expect("read-only sponsor still reads");
    assert!(matches!(
        auth(&repo_node, &tok_carol, "carol-acct-ro-write", ISSUES_WRITE),
        Err(NodeReceiveTransportRefusal::Admission(err))
            if matches!(
                err.as_ref(),
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::CapabilityScopeViolation)
            )
    ));
    auth(&repo_node, &tok_alice, "alice-active-write", ISSUES_WRITE)
        .expect("active owner twin still writes");

    // 4. Owner ReadOnly blocks owner Alice's writes while permitting reads.
    let (_, alice_ro_out) = id_node
        .runtime()
        .block_on(id_node.set_account_read_only_in(
            &id_req,
            &operator(admin, "alice-account-ro"),
            AccountNumber::FIRST,
            now,
            "owner read-only".to_owned(),
            limits,
        ))
        .expect("set alice read-only");
    assert!(matches!(
        alice_ro_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    auth(&repo_node, &tok_alice, "alice-acct-ro-read", ISSUES_READ)
        .expect("read-only owner still reads");
    assert!(matches!(
        auth(&repo_node, &tok_alice, "alice-acct-ro-write", ISSUES_WRITE),
        Err(NodeReceiveTransportRefusal::Admission(err))
            if matches!(
                err.as_ref(),
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::CapabilityScopeViolation)
            )
    ));
    // Restore Alice to Active.
    let (_, alice_act_out) = id_node
        .runtime()
        .block_on(id_node.restore_account_active_in(
            &id_req,
            &operator(admin, "alice-restore-active"),
            AccountNumber::FIRST,
            now + 1,
            "owner restored".to_owned(),
            limits,
        ))
        .expect("restore alice active");
    assert!(matches!(
        alice_act_out.outcome,
        DecisionOutcome::Committed { .. }
    ));

    // 5. Deleted sponsor account blocks BOTH authenticate_agent_request_in AND inspect_agent_sponsor_in.
    let (_, carol_close_out) = id_node
        .runtime()
        .block_on(id_node.request_account_close_in(
            &id_req,
            &operator(carol, "carol-close"),
            AccountNumber::try_new(2).unwrap(),
            now + 2,
            now + 60,
            58,
            "carol closing".to_owned(),
            limits,
        ))
        .expect("begin carol close");
    assert!(matches!(
        carol_close_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    let (_, carol_del_out) = id_node
        .runtime()
        .block_on(id_node.commit_account_deletion_in(
            &id_req,
            &operator(admin, "carol-delete"),
            AccountNumber::try_new(2).unwrap(),
            now + 61,
            sha256_digest(b"carol deleted retention root"),
            "carol deleted".to_owned(),
            limits,
        ))
        .expect("delete carol account");
    assert!(matches!(
        carol_del_out.outcome,
        DecisionOutcome::Committed { .. }
    ));
    assert!(matches!(
        auth(&repo_node, &tok_carol, "carol-deleted-read", ISSUES_READ),
        Err(NodeReceiveTransportRefusal::Unauthenticated)
    ));
    assert!(matches!(
        repo_node.runtime().block_on(
            repo_node.inspect_agent_sponsor_in(&repo_node.request_context(), tok_carol.as_bytes())
        ),
        Err(NodeReceiveTransportRefusal::Unauthenticated)
    ));
    // Permitted twin: active owner Alice still authenticates AND inspects sponsor cleanly!
    assert_eq!(
        repo_node
            .runtime()
            .block_on(
                repo_node
                    .inspect_agent_sponsor_in(&repo_node.request_context(), tok_alice.as_bytes())
            )
            .expect("active owner sponsor inspection"),
        alice
    );
    auth(
        &repo_node,
        &tok_alice,
        "alice-after-carol-del",
        ISSUES_WRITE,
    )
    .expect("active owner twin still writes after carol deletion");

    // 6. Cross-tenant identity_authority mismatch fails closed with DurabilityProfileUnavailable.
    let bad_tenant = TenantId::from_bytes([0xee; 16]);
    let bad_id_cfg =
        IdentityAuthorityConfig::new(id_root, bad_tenant, id_repo, GitHashAlgorithm::Sha1);
    let mut bad_repo = OneNode::open_existing(
        NodeConfig::new(repo_root, tenant(), target_repo)
            .with_object_format(GitHashAlgorithm::Sha1)
            .with_worker_threads(2)
            .with_identity_authority(bad_id_cfg),
    )
    .expect("reopen with mismatched tenant identity config");
    let gen_id = bad_repo
        .runtime()
        .block_on(bad_repo.authenticate_authority_head())
        .expect("auth head")
        .receipt()
        .generation();
    bad_repo.bring_into_service(gen_id).expect("serve bad repo");
    assert!(matches!(
        auth(&bad_repo, &tok_alice, "bad-tenant-read", ISSUES_READ),
        Err(NodeReceiveTransportRefusal::Admission(err))
            if matches!(
                err.as_ref(),
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::DurabilityProfileUnavailable)
            )
    ));

    bad_repo.shutdown().expect("shutdown bad repo");
    repo_node.shutdown().expect("shutdown target repo");
    id_node.shutdown().expect("shutdown identity node");
}
