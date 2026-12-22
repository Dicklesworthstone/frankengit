#![forbid(unsafe_code)]
#![cfg(target_os = "linux")]

//! Two-node real integration tests for portable foreign evidence exchange
//! (`frankengit-root-doctrine-x2mv.4.68`, plan §34.8).
//!
//! Proves end-to-end across two real `OneNode` repositories:
//! - AC1: a real signed pack exported from an upstream FrankenGit node is
//!   imported into a downstream node and TIGHTENS a protected-branch requirement;
//! - AC2: forged packs, untrusted/revoked origins, downgraded claim classes,
//!   missing/corrupt artifacts, equivocating successors, and attempts to satisfy
//!   a local required check are each refused with a typed reason, paired with a
//!   near-identical permitted twin.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::AdmissionLimits;
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand};
use fgit_claim::ClaimRank;
use fgit_crypto::{
    DetachedSignature, GitObjectKind, IdentityDomain, KeyEpoch, KeyLifecycle, RootSecret,
    git_object_id,
};
use fgit_evidence::ReplayCompleteness;
use fgit_exchange::{OriginDescriptor, OriginSigner, OriginSigningKey, TrustDomain};
use fgit_forge::ExpectedVersion;
use fgit_forge::event::evidence_exchange::{
    BranchForeignEvidenceRequirement, EvidenceExchangePolicy, EvidenceExchangePolicyCommand,
    ForeignEvidenceRuleKind, SignerMaxRank,
};
use fgit_forge::event::protection::{
    ProtectedBranch, ProtectionCommand, RequiredWorkflowCheck, ReviewProtection,
};
use fgit_forge::event::workflow_check::{WorkflowCheckConclusion, WorkflowCheckRecord};
use fgit_node::{
    EvidenceExchangeNodeRefusal, ExportEvidencePackRequest, ImportForeignEvidenceRequest,
    LoopbackReceiveSession, NodeConfig, OneNode, PortableEvidencePack, UpstreamEvidenceSource,
    derive_origin_signing_key,
};
use fgit_runner::coordinator::CheckRunStatus;
use fgit_runner::workflow::WorkflowLimits;
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, PolicyEpoch, PrincipalId, RefName, RefusalCode,
    RepositoryId, TenantId,
};

const TENANT: TenantId = TenantId::from_bytes([0x41; 16]);
const UPSTREAM_REPO: RepositoryId = RepositoryId::from_bytes([0x42; 16]);
const DOWNSTREAM_REPO: RepositoryId = RepositoryId::from_bytes([0x43; 16]);
const ADMIN: PrincipalId = PrincipalId::from_bytes([0x11; 16]);
const UPSTREAM_CI: PrincipalId = PrincipalId::from_bytes([0x22; 16]);
const LOCAL_CI: PrincipalId = PrincipalId::from_bytes([0x33; 16]);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let mut base = std::env::temp_dir();
        if base.ancestors().any(|a| a.join(".git").exists()) {
            base = PathBuf::from("/tmp");
        }
        let path = base.join(format!("fgit-evex-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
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

fn branch(name: &str) -> RefName {
    RefName::try_new(format!("refs/heads/{name}").as_bytes()).unwrap()
}

fn op_session(principal: PrincipalId, key: &str) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(
        principal,
        IdempotencyKey::new(key.as_bytes().to_vec()).unwrap(),
    )
}

fn write_loose_object(root: &Path, kind: GitObjectKind, label: &str, body: &[u8]) -> GitOid {
    let id = git_object_id(GitHashAlgorithm::Sha1, kind, body);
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

fn write_commit_to_loose(
    loose_root: &Path,
    blob_bytes: &[u8],
    workflow_job: Option<&str>,
    commit_msg: &str,
    ref_name: &str,
    parent: Option<GitOid>,
) -> GitOid {
    let blob = write_loose_object(loose_root, GitObjectKind::Blob, "blob", blob_bytes);
    let mut tree_body = Vec::new();
    tree_body.extend_from_slice(b"100644 README.md\0");
    tree_body.extend_from_slice(blob.as_bytes());
    if let Some(job_name) = workflow_job {
        let workflow_bytes = format!(
            "name: checks\non: push\njobs:\n  {job_name}:\n    runs-on: fgit-trusted-local\n    steps:\n      - run: printf 'check:{job_name}:ok\\n'\n"
        );
        let wf_blob = write_loose_object(
            loose_root,
            GitObjectKind::Blob,
            "blob",
            workflow_bytes.as_bytes(),
        );
        // Canonical Git tree order: "README.md" (0x52) < "workflow.yml" (0x77).
        tree_body.extend_from_slice(b"100644 workflow.yml\0");
        tree_body.extend_from_slice(wf_blob.as_bytes());
    }
    let tree = write_loose_object(loose_root, GitObjectKind::Tree, "tree", &tree_body);
    let parent_line = parent.map_or_else(String::new, |p| format!("parent {p}\n"));
    let commit_body = format!(
        "tree {tree}\n{parent_line}author Dev <dev@example.invalid> 1700000000 +0000\ncommitter Dev <dev@example.invalid> 1700000000 +0000\n\n{commit_msg}\n"
    )
    .into_bytes();
    let commit = write_loose_object(loose_root, GitObjectKind::Commit, "commit", &commit_body);
    let ref_path = loose_root.join(ref_name);
    if let Some(p) = ref_path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    fs::write(&ref_path, format!("{commit}\n")).unwrap();
    commit
}

fn seed_commit_on_ref(
    node: &OneNode,
    principal: PrincipalId,
    key: &str,
    blob_bytes: &[u8],
    workflow_job: Option<&str>,
    commit_msg: &str,
    ref_name: &str,
) -> GitOid {
    let loose = TempDir::new("loose-evex");
    fs::create_dir_all(loose.path().join("refs/heads")).unwrap();
    fs::write(loose.path().join("HEAD"), format!("ref: {ref_name}\n")).unwrap();
    fs::write(
        loose.path().join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let commit = write_commit_to_loose(
        loose.path(),
        blob_bytes,
        workflow_job,
        commit_msg,
        ref_name,
        None,
    );
    let req = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            loose.path(),
            principal,
            key.as_bytes(),
        ))
        .unwrap();
    assert!(
        imported
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. })),
        "seed import must commit: {:?}",
        imported.commands
    );
    commit
}

fn seed_two_branch_commits(node: &OneNode, principal: PrincipalId, key: &str) -> (GitOid, GitOid) {
    let loose = TempDir::new("loose-evex-two");
    fs::create_dir_all(loose.path().join("refs/heads")).unwrap();
    fs::write(loose.path().join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        loose.path().join("config"),
        "[core]\nrepositoryformatversion = 0\nbare = true\n",
    )
    .unwrap();
    let base = write_commit_to_loose(
        loose.path(),
        b"consumer v1\n",
        None,
        "base commit",
        "refs/heads/main",
        None,
    );
    let cand = write_commit_to_loose(
        loose.path(),
        b"consumer v2 bump dep-core 1.2.3\n",
        Some("local-ci"),
        "bump dep-core to 1.2.3",
        "refs/heads/ci-candidate",
        Some(base),
    );
    let req = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &req,
            loose.path(),
            principal,
            key.as_bytes(),
        ))
        .unwrap();
    assert!(
        imported
            .commands
            .iter()
            .all(|c| matches!(c.terminal.outcome, DecisionOutcome::Committed { .. })),
        "two-branch seed import must commit: {:?}",
        imported.commands
    );
    (base, cand)
}

fn init_node(path: &Path, repo: RepositoryId) -> OneNode {
    let (mut node, _) = OneNode::init(NodeConfig::new(path.to_path_buf(), TENANT, repo)).unwrap();
    node.bring_into_service_at_current_head().unwrap();
    node
}

fn execute_trusted_workflow_check(
    node: &OneNode,
    runs_dir: &Path,
    source_ref: &RefName,
    source_commit: GitOid,
    nonce: [u8; 16],
) -> WorkflowCheckRecord {
    fs::create_dir_all(runs_dir).unwrap();
    fs::set_permissions(runs_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let req = node.request_context();
    let run = node
        .runtime()
        .block_on(node.run_trusted_workflow_in(
            &req,
            source_ref,
            b"workflow.yml",
            nonce,
            runs_dir,
            &[b"workflow.yml".to_vec()],
            (None, Some(source_commit)),
            WorkflowLimits {
                total_output_bytes: 8192,
                ..Default::default()
            },
        ))
        .unwrap();
    let mut journal = run.open_check_journal(None, &|| true).unwrap();
    let history = journal
        .read_history(None, None, 128, 1024 * 1024, &|| true)
        .unwrap();
    for entry in history.entries() {
        for (index, fact) in entry.batch().facts().iter().enumerate() {
            if fact.status == CheckRunStatus::Completed {
                let evidence = journal
                    .read_evidence(fact.receipt_commitment.unwrap())
                    .unwrap();
                let record = OneNode::workflow_check_record_from_batch(
                    source_ref.clone(),
                    entry.batch(),
                    index,
                    &evidence,
                    &|| true,
                )
                .unwrap();
                assert_eq!(record.conclusion, WorkflowCheckConclusion::Success);
                return record;
            }
        }
    }
    panic!("real trusted workflow execution must produce a completed check record");
}

fn admit_workflow_check(
    node: &OneNode,
    actor: PrincipalId,
    key: &str,
    record: &WorkflowCheckRecord,
) {
    let req = node.request_context();
    let (_, out) = node
        .runtime()
        .block_on(node.admit_trusted_workflow_check_in(
            &req,
            &op_session(actor, key),
            record,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(
        matches!(out.outcome, DecisionOutcome::Committed { .. }),
        "workflow check must commit: {out:?}"
    );
}

fn install_branch_protection(node: &OneNode, required_check: RequiredWorkflowCheck, key: &str) {
    let req = node.request_context();
    let cmd = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: PolicyEpoch::FIRST,
        protection: ReviewProtection {
            administrators: vec![ADMIN],
            branches: vec![ProtectedBranch {
                name: branch("main"),
                reviewers: Vec::new(),
                required_approvals: 0,
                required_checks: vec![required_check],
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: Vec::new(),
                allowed_merge_methods: Default::default(),
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            }],
            ref_policy: None,
        },
    };
    let (_, out) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &req,
            &op_session(ADMIN, key),
            &cmd,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(
        matches!(out.outcome, DecisionOutcome::Committed { .. }),
        "protection must commit: {out:?}"
    );
}

fn try_advance_main(node: &OneNode, old: GitOid, new: GitOid, key: &str) -> DecisionOutcome {
    let req = node.request_context();
    let res = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &req,
            &op_session(ADMIN, key),
            &[RefCommand {
                name: branch("main"),
                expected_old: ExpectedOld::Exactly(old),
                proposed_new: ProposedNew::Update(new),
                force: false,
            }],
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(res.commands.len(), 1);
    res.commands[0].terminal.outcome
}

fn setup_two_nodes(
    dir: &TempDir,
) -> (
    OneNode,
    OneNode,
    GitOid,
    GitOid,
    GitOid,
    WorkflowCheckRecord,
    RootSecret,
    OriginDescriptor,
) {
    let up_path = dir.path().join("upstream");
    let down_path = dir.path().join("downstream");
    fs::create_dir_all(&up_path).unwrap();
    fs::create_dir_all(&down_path).unwrap();

    let upstream = init_node(&up_path, UPSTREAM_REPO);
    let downstream = init_node(&down_path, DOWNSTREAM_REPO);

    // Upstream node commits a release commit and executes a real trusted workflow check.
    let up_commit = seed_commit_on_ref(
        &upstream,
        ADMIN,
        "up-seed-1",
        b"dep-core v1.2.3\n",
        Some("dep-tests"),
        "release v1.2.3",
        "refs/heads/main",
    );
    let up_runs = dir.path().join("up-runs");
    let up_check =
        execute_trusted_workflow_check(&upstream, &up_runs, &branch("main"), up_commit, [0x11; 16]);
    admit_workflow_check(&upstream, UPSTREAM_CI, "up-check-1", &up_check);

    // Downstream node seeds main and ci-candidate branches together from one self-contained
    // loose directory, executes local-ci to learn its canonical graph_root (WITHOUT admitting
    // it yet so AC2c can prove non-bypass before local admission), and protects main with
    // RequiredWorkflowCheck.
    let (down_base, down_cand) = seed_two_branch_commits(&downstream, ADMIN, "down-seed-both");
    let down_runs = dir.path().join("down-runs");
    let local_check = execute_trusted_workflow_check(
        &downstream,
        &down_runs,
        &branch("ci-candidate"),
        down_cand,
        [0x22; 16],
    );
    install_branch_protection(
        &downstream,
        RequiredWorkflowCheck {
            source_ref: branch("ci-candidate"),
            publisher: LOCAL_CI,
            graph_root: local_check.graph_root,
            job: "local-ci".into(),
        },
        "down-prot-1",
    );

    let root_secret = RootSecret::from_bytes([0x7a; 32]);
    let (_, key_entry) = derive_origin_signing_key(&root_secret, KeyEpoch::FIRST, "dep-origin-k1");
    let origin = OriginDescriptor::new(
        TrustDomain::parse("upstream.example").unwrap(),
        OriginSigner::parse("dep-release-bot").unwrap(),
        vec![key_entry],
    )
    .unwrap();

    (
        upstream,
        downstream,
        up_commit,
        down_base,
        down_cand,
        local_check,
        root_secret,
        origin,
    )
}

fn dependency_kind(upstream: &OneNode, up_commit: GitOid) -> ForeignEvidenceRuleKind {
    ForeignEvidenceRuleKind::Dependency {
        repository_incarnation: upstream.repository_incarnation_id(),
        object_format: GitHashAlgorithm::Sha1,
        commit_id: up_commit,
    }
}

fn signer_cap(origin: &OriginDescriptor, max_claim_rank: ClaimRank) -> Vec<SignerMaxRank> {
    vec![SignerMaxRank {
        trust_domain: origin.trust_domain().clone(),
        origin_signer: origin.signer().clone(),
        max_claim_rank,
    }]
}

#[test]
fn ac1_real_upstream_node_pack_tightens_protected_branch_and_permits_after_import() {
    let dir = TempDir::new("ac1-tighten");
    let artifact_dir = dir.path().join("artifacts");
    let (upstream, downstream, up_commit, down_base, down_cand, local_check, _root_secret, origin) =
        setup_two_nodes(&dir);

    // Local required check passes on downstream ci-candidate.
    admit_workflow_check(&downstream, LOCAL_CI, "down-local-ci-pass", &local_check);

    // Install canonical EvidenceExchangePolicy adding an upstream tightening requirement on main.
    let foreign_req = BranchForeignEvidenceRequirement {
        branch: branch("main"),
        trust_domain: origin.trust_domain().clone(),
        origin_signer: origin.signer().clone(),
        claim_id: "dep-core@1.2.3/tests".into(),
        claim_scope: "release/v1.2.3".into(),
        min_claim_rank: ClaimRank::Proof,
        min_replay_completeness: ReplayCompleteness::Replayable,
        kind: dependency_kind(&upstream, up_commit),
        max_age_secs: None,
    };
    let policy = EvidenceExchangePolicy {
        trusted_origins: vec![origin.clone()],
        permitted_replay_grades: vec![ReplayCompleteness::Replayable],
        branch_requirements: vec![foreign_req],
        signer_max_ranks: signer_cap(&origin, ClaimRank::Proof),
        max_age_secs: None,
    };
    let req = downstream.request_context();
    let (_, pol_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-1"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::NewStream,
                policy,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(pol_out.outcome, DecisionOutcome::Committed { .. }));

    // BEFORE importing upstream pack: advancing main MUST REFUSE even though local-ci is green!
    let refused = try_advance_main(&downstream, down_base, down_cand, "push-before-import");
    assert!(
        matches!(
            refused,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ),
        "protected branch must refuse before required upstream pack is imported; got {refused:?}"
    );

    // Export real signed evidence pack from upstream FrankenGit node's canonical workflow check.
    let up_req = upstream.request_context();
    let exported = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();
    assert!(exported.artifact_bytes > 0);

    // Roundtrip the portable pack through its canonical bytes (just like CLI file transfer).
    let wire_bytes = exported.pack.encode().unwrap();
    let decoded_pack = PortableEvidencePack::decode(&wire_bytes).unwrap();

    // Import into downstream node.
    let receipt = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-import-1"),
            &ImportForeignEvidenceRequest {
                pack: decoded_pack,
                artifact_dir: Some(artifact_dir),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(receipt.verified_artifact_count, 1);
    assert!(receipt.verified_bytes > exported.artifact_bytes);
    assert_eq!(receipt.added_tightening_requirements_satisfied, 1);
    assert_eq!(receipt.total_tightening_requirements_satisfied, 1);
    assert_eq!(receipt.local_checks_satisfied, 0);

    // Reopen downstream node from disk to verify canonical durability across restart.
    drop(req);
    drop(up_req);
    downstream.shutdown().unwrap();
    upstream.shutdown().unwrap();
    let mut reopened = OneNode::open_existing(NodeConfig::new(
        dir.path().join("downstream"),
        TENANT,
        DOWNSTREAM_REPO,
    ))
    .unwrap();
    reopened.bring_into_service_at_current_head().unwrap();
    let r_req = reopened.request_context();
    assert!(
        reopened
            .runtime()
            .block_on(reopened.read_evidence_exchange_policy_in(&r_req))
            .unwrap()
            .is_some()
    );
    assert_eq!(
        reopened
            .runtime()
            .block_on(reopened.list_imported_foreign_evidence_in(&r_req))
            .unwrap()
            .len(),
        1
    );

    // PERMITTED TWIN: after importing upstream pack, exact same protected-branch update COMMITS!
    let admitted = try_advance_main(&reopened, down_base, down_cand, "push-after-import");
    assert!(
        matches!(admitted, DecisionOutcome::Committed { .. }),
        "protected branch must admit once BOTH local check and upstream pack are present; got {admitted:?}"
    );
    drop(r_req);
    reopened.shutdown().unwrap();
}

#[test]
fn ac2a_forged_pack_and_untrusted_or_revoked_origin_refused_with_permitted_twin() {
    let dir = TempDir::new("ac2a-forged");
    let artifact_dir = dir.path().join("artifacts");
    let (upstream, downstream, up_commit, down_base, down_cand, local_check, _, origin) =
        setup_two_nodes(&dir);

    admit_workflow_check(&downstream, LOCAL_CI, "down-local-ci-pass", &local_check);

    let foreign_req = BranchForeignEvidenceRequirement {
        branch: branch("main"),
        trust_domain: origin.trust_domain().clone(),
        origin_signer: origin.signer().clone(),
        claim_id: "dep-core@1.2.3/tests".into(),
        claim_scope: "release/v1.2.3".into(),
        min_claim_rank: ClaimRank::Proof,
        min_replay_completeness: ReplayCompleteness::Replayable,
        kind: dependency_kind(&upstream, up_commit),
        max_age_secs: None,
    };
    let req = downstream.request_context();
    let (_, pol_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-1"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::NewStream,
                policy: EvidenceExchangePolicy {
                    trusted_origins: vec![origin.clone()],
                    permitted_replay_grades: vec![ReplayCompleteness::Replayable],
                    branch_requirements: vec![foreign_req.clone()],
                    signer_max_ranks: signer_cap(&origin, ClaimRank::Proof),
                    max_age_secs: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(pol_out.outcome, DecisionOutcome::Committed { .. }));

    let up_req = upstream.request_context();
    let valid_export = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();

    // 1. Forged signature (1 bit flipped) -> REFUSED with typed signature_invalid!
    let mut forged_sig_bytes = *valid_export.pack.signature.signature();
    forged_sig_bytes[0] ^= 0x01;
    let forged_sig = DetachedSignature::from_parts(
        valid_export.pack.signature.scheme(),
        valid_export.pack.signature.purpose(),
        valid_export.pack.signature.epoch(),
        *valid_export.pack.signature.key_commitment(),
        *valid_export
            .pack
            .signature
            .declared_verifying_key()
            .as_bytes(),
        forged_sig_bytes,
    );
    let forged_pack = PortableEvidencePack {
        bundle_frame: valid_export.pack.bundle_frame.clone(),
        signature: forged_sig,
    };
    let err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-forged-sig"),
            &ImportForeignEvidenceRequest {
                pack: forged_pack,
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(err.refusal_cause(), "signature_invalid", "{err}");

    // 2. Wrong signing key (untrusted key material for same origin name) -> REFUSED!
    let rogue_export = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0xee; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: None,
            },
        ))
        .unwrap();
    let rogue_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-rogue-key"),
            &ImportForeignEvidenceRequest {
                pack: rogue_export.pack,
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        rogue_err.refusal_cause(),
        "origin_history_mismatch",
        "{rogue_err}"
    );

    // 3. Untrusted origin domain -> REFUSED!
    let untrusted_export = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: TrustDomain::parse("evil.example").unwrap(),
                origin_signer: OriginSigner::parse("spoof-bot").unwrap(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: None,
            },
        ))
        .unwrap();
    let untrusted_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-untrusted-origin"),
            &ImportForeignEvidenceRequest {
                pack: untrusted_export.pack,
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        untrusted_err.refusal_cause(),
        "origin_untrusted",
        "{untrusted_err}"
    );

    // 4. Permitted twin: unmodified valid pack commits!
    downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-valid-twin"),
            &ImportForeignEvidenceRequest {
                pack: valid_export.pack,
                artifact_dir: Some(artifact_dir),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();

    // 5. Revoke epoch 1 in canonical policy -> previously-imported pack is IMMEDIATELY
    // disqualified on protected-branch admission!
    let old_key = origin.key_history()[0];
    let revoked_origin = OriginDescriptor::new(
        origin.trust_domain().clone(),
        origin.signer().clone(),
        vec![OriginSigningKey::new(
            old_key.epoch(),
            KeyLifecycle::Revoked,
            old_key.commitment(),
            old_key.verifying_key(),
        )],
    )
    .unwrap();
    let snap = downstream
        .runtime()
        .block_on(downstream.read_evidence_exchange_policy_in(&req))
        .unwrap()
        .unwrap();
    let (_, rev_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-revoke"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::Exactly(snap.version),
                policy: EvidenceExchangePolicy {
                    trusted_origins: vec![revoked_origin],
                    permitted_replay_grades: vec![ReplayCompleteness::Replayable],
                    branch_requirements: vec![foreign_req.clone()],
                    signer_max_ranks: signer_cap(&origin, ClaimRank::Proof),
                    max_age_secs: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(rev_out.outcome, DecisionOutcome::Committed { .. }));
    let rev_push = try_advance_main(&downstream, down_base, down_cand, "push-after-key-revoke");
    assert!(
        matches!(
            rev_push,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ),
        "revoking foreign signing epoch must immediately invalidate prior imported evidence; got {rev_push:?}"
    );

    // 6. Retiring epoch 1 (with new active epoch 2) preserves historical verification -> PERMITTED!
    let (_, epoch2_entry) = derive_origin_signing_key(
        &RootSecret::from_bytes([0x7a; 32]),
        KeyEpoch::new(2).unwrap(),
        "dep-origin-k2",
    );
    let rotated_origin = OriginDescriptor::new(
        origin.trust_domain().clone(),
        origin.signer().clone(),
        vec![
            OriginSigningKey::new(
                old_key.epoch(),
                KeyLifecycle::Retired,
                old_key.commitment(),
                old_key.verifying_key(),
            ),
            epoch2_entry,
        ],
    )
    .unwrap();
    let snap2 = downstream
        .runtime()
        .block_on(downstream.read_evidence_exchange_policy_in(&req))
        .unwrap()
        .unwrap();
    let (_, rot_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-rotate"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::Exactly(snap2.version),
                policy: EvidenceExchangePolicy {
                    trusted_origins: vec![rotated_origin],
                    permitted_replay_grades: vec![ReplayCompleteness::Replayable],
                    branch_requirements: vec![foreign_req],
                    signer_max_ranks: signer_cap(&origin, ClaimRank::Proof),
                    max_age_secs: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(rot_out.outcome, DecisionOutcome::Committed { .. }));
    let rot_push = try_advance_main(&downstream, down_base, down_cand, "push-after-key-rotate");
    assert!(
        matches!(rot_push, DecisionOutcome::Committed { .. }),
        "retired historical epoch must remain verifiable; got {rot_push:?}"
    );

    drop(req);
    drop(up_req);
    downstream.shutdown().unwrap();
    upstream.shutdown().unwrap();
}

#[test]
fn ac2b_downgraded_claim_class_and_missing_or_corrupt_artifact_refused_with_permitted_twin() {
    let dir = TempDir::new("ac2b-downgrade");
    let artifact_dir = dir.path().join("artifacts");
    let (upstream, downstream, up_commit, down_base, down_cand, local_check, _, origin) =
        setup_two_nodes(&dir);

    admit_workflow_check(&downstream, LOCAL_CI, "down-local-ci-pass", &local_check);

    let foreign_req = BranchForeignEvidenceRequirement {
        branch: branch("main"),
        trust_domain: origin.trust_domain().clone(),
        origin_signer: origin.signer().clone(),
        claim_id: "dep-core@1.2.3/tests".into(),
        claim_scope: "release/v1.2.3".into(),
        min_claim_rank: ClaimRank::Proof,
        min_replay_completeness: ReplayCompleteness::Replayable,
        kind: dependency_kind(&upstream, up_commit),
        max_age_secs: None,
    };
    let req = downstream.request_context();
    let (_, pol_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-1"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::NewStream,
                policy: EvidenceExchangePolicy {
                    trusted_origins: vec![origin.clone()],
                    permitted_replay_grades: vec![
                        ReplayCompleteness::Replayable,
                        ReplayCompleteness::VerifiableIfSupplied,
                    ],
                    branch_requirements: vec![foreign_req],
                    signer_max_ranks: signer_cap(&origin, ClaimRank::Proof),
                    max_age_secs: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(pol_out.outcome, DecisionOutcome::Committed { .. }));

    // 1. Export a validly signed BENCHMARK pack (weaker than required Proof).
    let up_req = upstream.request_context();
    let weak_export = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                claim_rank: ClaimRank::Benchmark,
                evidence_rank: ClaimRank::Benchmark,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();

    // 1a. Refused at import when --min-claim-rank proof is set!
    let rank_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-weak-import"),
            &ImportForeignEvidenceRequest {
                pack: weak_export.pack.clone(),
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(rank_err.refusal_cause(), "claim_rank_downgraded");

    // 1b. Even if imported without an import-time min_claim_rank, the Benchmark pack
    // MUST NOT satisfy the protected branch's Proof requirement (claims never upgrade)!
    let weak_receipt = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-weak-record"),
            &ImportForeignEvidenceRequest {
                pack: weak_export.pack.clone(),
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: None,
                min_replay_completeness: None,
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(weak_receipt.added_tightening_requirements_satisfied, 0);
    let weak_push = try_advance_main(&downstream, down_base, down_cand, "push-weak-claim");
    assert!(
        matches!(
            weak_push,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ),
        "downgraded Benchmark claim must not satisfy Proof branch requirement; got {weak_push:?}"
    );

    // 1c. Tampering the signed exchange bundle's declared claim-rank label (re-signed
    // by a compromised origin trying to upgrade Benchmark -> Proof on the wire) -> REFUSED!
    let mut forged_label_frame = weak_export.pack.bundle_frame;
    // ExchangeEntry ends with [claim_rank: u8, evidence_rank: u8, replay: u8].
    // Upgrade the declared claim_rank byte from 0 (Benchmark) to 4 (Proof) and re-sign.
    let len = forged_label_frame.len();
    assert_eq!(forged_label_frame[len - 3], 0);
    forged_label_frame[len - 3] = 4;
    let (signing_key, _) = derive_origin_signing_key(
        &RootSecret::from_bytes([0x7a; 32]),
        KeyEpoch::FIRST,
        "dep-origin-k1",
    );
    let resigned = signing_key.sign(
        IdentityDomain::SignedEnvelope,
        <fgit_exchange::ExchangeBundleBody as fgit_codec::CanonicalBody>::schema_id(),
        &forged_label_frame,
    );
    let label_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-tampered-label"),
            &ImportForeignEvidenceRequest {
                pack: PortableEvidencePack {
                    bundle_frame: forged_label_frame,
                    signature: resigned,
                },
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: None,
                min_replay_completeness: None,
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        label_err.refusal_cause(),
        "claim_rank_label_mismatch",
        "{label_err}"
    );

    // 2. Export a qualifying Proof + Replayable pack, test missing & corrupt artifacts!
    let proof_export = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.2.3/tests".into(),
                claim_scope: "release/v1.2.3".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();

    // 2a. Missing artifact dir degrades Replayable -> VerifiableIfSupplied -> REFUSED!
    let missing_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-missing-art"),
            &ImportForeignEvidenceRequest {
                pack: proof_export.pack.clone(),
                artifact_dir: None,
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        missing_err.refusal_cause(),
        "replay_completeness_insufficient"
    );

    // 2b. Corrupt artifact file -> REFUSED with artifact_commitment_mismatch!
    let bad_art_dir = dir.path().join("bad-artifacts");
    fs::create_dir_all(&bad_art_dir).unwrap();
    let fname = proof_export
        .artifact_location
        .strip_prefix("artifact:")
        .unwrap();
    fs::write(bad_art_dir.join(fname), b"tampered artifact bytes").unwrap();
    let corrupt_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-corrupt-art"),
            &ImportForeignEvidenceRequest {
                pack: proof_export.pack.clone(),
                artifact_dir: Some(bad_art_dir),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(corrupt_err.refusal_cause(), "artifact_commitment_mismatch");

    // 3. Permitted twin: Proof + real verified artifact commits and admits protected push!
    let ok_receipt = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-proof-ok"),
            &ImportForeignEvidenceRequest {
                pack: proof_export.pack,
                artifact_dir: Some(artifact_dir),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(ok_receipt.added_tightening_requirements_satisfied, 1);
    let ok_push = try_advance_main(&downstream, down_base, down_cand, "push-proof-ok");
    assert!(matches!(ok_push, DecisionOutcome::Committed { .. }));

    drop(req);
    drop(up_req);
    downstream.shutdown().unwrap();
    upstream.shutdown().unwrap();
}

#[test]
fn ac2c_foreign_pack_cannot_satisfy_local_required_check_with_permitted_twin() {
    let dir = TempDir::new("ac2c-no-bypass");
    let artifact_dir = dir.path().join("artifacts");
    let (upstream, downstream, up_commit, down_base, down_cand, local_check, _, origin) =
        setup_two_nodes(&dir);

    // Note: DO NOT record local-ci yet!
    let req = downstream.request_context();
    let foreign_req = BranchForeignEvidenceRequirement {
        branch: branch("main"),
        trust_domain: origin.trust_domain().clone(),
        origin_signer: origin.signer().clone(),
        // Deliberately name the claim_id identically to the local required check job!
        claim_id: "local-ci".into(),
        claim_scope: "refs/heads/main".into(),
        min_claim_rank: ClaimRank::Invariant,
        min_replay_completeness: ReplayCompleteness::Replayable,
        kind: dependency_kind(&upstream, up_commit),
        max_age_secs: None,
    };
    let (_, pol_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-1"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::NewStream,
                policy: EvidenceExchangePolicy {
                    trusted_origins: vec![origin.clone()],
                    permitted_replay_grades: vec![ReplayCompleteness::Replayable],
                    branch_requirements: vec![foreign_req],
                    signer_max_ranks: signer_cap(&origin, ClaimRank::Invariant),
                    max_age_secs: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(pol_out.outcome, DecisionOutcome::Committed { .. }));

    let up_req = upstream.request_context();
    let exported = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "local-ci".into(),
                claim_scope: "refs/heads/main".into(),
                claim_rank: ClaimRank::Invariant,
                evidence_rank: ClaimRank::Invariant,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();

    // 1. Explicit attempt to satisfy local check "local-ci" -> REFUSED!
    let bypass_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-bypass-attempt"),
            &ImportForeignEvidenceRequest {
                pack: exported.pack.clone(),
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Invariant),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: Some("local-ci".into()),
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(
        bypass_err.refusal_cause(),
        "foreign_evidence_cannot_satisfy_local_check"
    );
    assert!(matches!(
        bypass_err,
        EvidenceExchangeNodeRefusal::CannotSatisfyLocalCheck { .. }
    ));

    // 2. Import the pack legitimately as tightening-only: succeeds with local_checks_satisfied == 0,
    //    AND protected-branch push MUST STILL REFUSE because local-ci has NOT passed locally!
    let receipt = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-tighten-only"),
            &ImportForeignEvidenceRequest {
                pack: exported.pack,
                artifact_dir: Some(artifact_dir),
                min_claim_rank: Some(ClaimRank::Invariant),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(receipt.local_checks_satisfied, 0);
    assert_eq!(receipt.added_tightening_requirements_satisfied, 1);

    let still_refused = try_advance_main(
        &downstream,
        down_base,
        down_cand,
        "push-without-local-check",
    );
    assert!(
        matches!(
            still_refused,
            DecisionOutcome::Refused {
                code: RefusalCode::ProtectedRefTransitionDenied,
                ..
            }
        ),
        "foreign pack (even Invariant + matching job name) must NEVER satisfy local required check; got {still_refused:?}"
    );

    // 3. Permitted twin: admit local-ci -> NOW both local check AND foreign tightening pass!
    admit_workflow_check(
        &downstream,
        LOCAL_CI,
        "down-local-ci-now-green",
        &local_check,
    );
    let admitted = try_advance_main(&downstream, down_base, down_cand, "push-with-both-checks");
    assert!(
        matches!(admitted, DecisionOutcome::Committed { .. }),
        "protected branch must admit once BOTH local check and foreign tightening pass; got {admitted:?}"
    );

    drop(req);
    drop(up_req);
    downstream.shutdown().unwrap();
    upstream.shutdown().unwrap();
}

#[test]
fn equivocation_across_separate_imports_is_refused_and_idempotent_replay_is_safe() {
    let dir = TempDir::new("equivocation");
    let artifact_dir = dir.path().join("artifacts");
    let (upstream, downstream, _, _, _, _, _, origin) = setup_two_nodes(&dir);

    let req = downstream.request_context();
    let (_, pol_out) = downstream
        .runtime()
        .block_on(downstream.admit_evidence_exchange_policy_durable_in(
            &req,
            &op_session(ADMIN, "evex-pol-1"),
            &EvidenceExchangePolicyCommand {
                expected_version: ExpectedVersion::NewStream,
                policy: EvidenceExchangePolicy {
                    trusted_origins: vec![origin.clone()],
                    permitted_replay_grades: vec![ReplayCompleteness::Replayable],
                    branch_requirements: Vec::new(),
                    signer_max_ranks: signer_cap(&origin, ClaimRank::Proof),
                    max_age_secs: None,
                },
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(matches!(pol_out.outcome, DecisionOutcome::Committed { .. }));

    let up_req = upstream.request_context();
    let base_export = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.0/tests".into(),
                claim_scope: "release/v1.0".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: None,
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();

    // Two distinct signed successors naming the SAME `supersedes = Some(base_export.evidence_id)`.
    let succ_a = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.1-a/tests".into(),
                claim_scope: "release/v1.1".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: Some(base_export.evidence_id),
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();
    let succ_b = upstream
        .runtime()
        .block_on(upstream.export_evidence_pack_in(
            &up_req,
            &ExportEvidencePackRequest {
                trust_domain: origin.trust_domain().clone(),
                origin_signer: origin.signer().clone(),
                key_epoch: KeyEpoch::FIRST,
                root_secret: RootSecret::from_bytes([0x7a; 32]),
                key_scope: "dep-origin-k1".into(),
                claim_id: "dep-core@1.1-b/tests".into(),
                claim_scope: "release/v1.1".into(),
                claim_rank: ClaimRank::Proof,
                evidence_rank: ClaimRank::Proof,
                replay_completeness: ReplayCompleteness::Replayable,
                source: UpstreamEvidenceSource::BranchWorkflowCheck {
                    source_ref: branch("main"),
                    job: "dep-tests".into(),
                },
                supersedes: Some(base_export.evidence_id),
                artifact_out_dir: Some(artifact_dir.clone()),
            },
        ))
        .unwrap();

    // First successor commits, and replaying with the same idempotency key returns the same TxId.
    let r1 = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-succ-a"),
            &ImportForeignEvidenceRequest {
                pack: succ_a.pack.clone(),
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    // Same pack + same idempotency key is an idempotent retry returning the exact same TxId!
    let r1_retry = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-succ-a"),
            &ImportForeignEvidenceRequest {
                pack: succ_a.pack.clone(),
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert_eq!(r1_retry.tx_id, r1.tx_id);
    assert_eq!(r1_retry.authority_head, r1.authority_head);

    // Same pack + NEW idempotency key is refused cleanly as duplicate!
    let dup_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-succ-a-again"),
            &ImportForeignEvidenceRequest {
                pack: succ_a.pack,
                artifact_dir: Some(artifact_dir.clone()),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(dup_err.refusal_cause(), "duplicate_foreign_evidence");

    // Second conflicting successor for the same predecessor -> REFUSED as equivocation!
    let eq_err = downstream
        .runtime()
        .block_on(downstream.import_foreign_evidence_durable_in(
            &req,
            &op_session(ADMIN, "evex-succ-b"),
            &ImportForeignEvidenceRequest {
                pack: succ_b.pack,
                artifact_dir: Some(artifact_dir),
                min_claim_rank: Some(ClaimRank::Proof),
                min_replay_completeness: Some(ReplayCompleteness::Replayable),
                satisfy_local_check: None,
            },
            AdmissionLimits::default(),
        ))
        .unwrap_err();
    assert_eq!(eq_err.refusal_cause(), "equivocation_conflict_detected");
    assert_eq!(r1.local_checks_satisfied, 0);

    drop(req);
    drop(up_req);
    downstream.shutdown().unwrap();
    upstream.shutdown().unwrap();
}
