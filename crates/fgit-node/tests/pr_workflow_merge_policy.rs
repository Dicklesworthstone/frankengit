#![forbid(unsafe_code)]
//! End-to-end verification of per-branch merge strategy restrictions
//! (`AllowedMergeMethods`) and diff-unchanged approval survival
//! (`ApprovalSurvivalRule::UnchangedDiff`) against a real persisted node in
//! both SHA-1 and SHA-256 object formats.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::merge::native::{NativeMergeIntent, NativeMergeMethod};
use fgit_authority::{ExpectedOld, IdempotencyKey, ProposedNew, RefCommand, TerminalOutcome};
use fgit_crypto::{GitObjectKind, git_object_id};
use fgit_forge::event::NativeMerge;
use fgit_forge::event::protection::{
    AllowedMergeMethods, ApprovalSurvivalRule, ProtectedBranch, ProtectionCommand, ReviewProtection,
};
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_forge::event::review::{
    CandidateBinding, CandidateReviewCommand, ReviewCommand, ReviewDecision, ReviewSubject,
};
use fgit_forge::preparation::{MergeCommitStyle, MergeMetadata, MergePreparation, MergeProfile};
use fgit_forge::{AggregateVersion, ExpectedVersion, PullRequestNumber};
use fgit_node::{LoopbackReceiveSession, NodeConfig, OneNode};
use fgit_pack::{
    CanonicalObjectSource, CanonicalPackObject, PackLimits, PackPlanner, PackWriteError,
    PackWriteProfile, PackWriter,
};
use fgit_types::{
    DecisionOutcome, GitHashAlgorithm, GitOid, HeadGeneration, PolicyEpoch, PrincipalId, RefName,
    RefusalCode, RepositoryId, TenantId,
};
use fgit_wire::visibility::RefVisibility;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);
impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "fgit-pr-workflow-{label}-{}-{}",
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

fn session(who: u8, key: &[u8]) -> LoopbackReceiveSession {
    LoopbackReceiveSession::authenticated(actor(who), IdempotencyKey::new(key.to_vec()).unwrap())
}

fn ref_name(name: &str) -> RefName {
    RefName::try_new(name.as_bytes()).unwrap()
}

fn config(root: &Path, format: GitHashAlgorithm) -> NodeConfig {
    NodeConfig::new(
        root.join("node"),
        TenantId::from_bytes([0xc1; 16]),
        RepositoryId::from_bytes([0xc2; 16]),
    )
    .with_object_format(format)
    .with_worker_threads(2)
}

fn loose(root: &Path, format: GitHashAlgorithm, kind: GitObjectKind, body: &[u8]) -> GitOid {
    let id = git_object_id(format, kind, body);
    let raw = [
        format!("{} {}\0", kind.label(), body.len()).as_bytes(),
        body,
    ]
    .concat();
    let length = u16::try_from(raw.len()).unwrap();
    let mut zlib = vec![0x78, 0x01, 0x01];
    zlib.extend(length.to_le_bytes());
    zlib.extend((!length).to_le_bytes());
    zlib.extend(&raw);
    let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65_521;
        (a, (b + a) % 65_521)
    });
    zlib.extend(((b << 16) | a).to_be_bytes());
    let name = id.to_string();
    let directory = root.join("objects").join(&name[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(&name[2..]), zlib).unwrap();
    id
}

fn commit(tree: GitOid, parents: &[GitOid], message: &str) -> Vec<u8> {
    let mut body = format!("tree {tree}\n");
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    body.push_str("author Fixture <test@example.invalid> 1 +0000\ncommitter Fixture <test@example.invalid> 1 +0000\n\n");
    body.push_str(message);
    body.into_bytes()
}

fn tree_entries(entries: &[(&str, GitOid)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, blob) in entries {
        out.extend_from_slice(format!("100644 {name}\0").as_bytes());
        out.extend_from_slice(blob.as_bytes());
    }
    out
}

fn committed(outcome: &TerminalOutcome) {
    assert!(
        matches!(outcome.outcome, DecisionOutcome::Committed { .. }),
        "expected Committed, got {outcome:?}"
    );
}

fn refused(outcome: &TerminalOutcome, expected: RefusalCode) {
    assert!(
        matches!(
            outcome.outcome,
            DecisionOutcome::Refused { code, .. } if code == expected
        ),
        "expected Refused({expected:?}), got {outcome:?}"
    );
}

fn init_bare_source(root: &Path, format: GitHashAlgorithm) -> PathBuf {
    let path = root.join("source");
    fs::create_dir_all(path.join("refs/heads")).unwrap();
    fs::write(path.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(
        path.join("config"),
        match format {
            GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
            GitHashAlgorithm::Sha256 => {
                "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
            }
        },
    )
    .unwrap();
    path
}

struct PreparedCandidate {
    merge: NativeMerge,
    bundle: Vec<u8>,
}

fn prepare_candidate(
    node: &OneNode,
    target_ref: &RefName,
    source_ref: &RefName,
    style: MergeCommitStyle,
    message: &[u8],
) -> PreparedCandidate {
    let metadata = MergeMetadata {
        author: "Author <author@example.test>".into(),
        committer: "Committer <committer@example.test>".into(),
        timestamp: 1_700_000_000,
        message: message.to_vec(),
    };
    let request = node.request_context();
    let prepared = node
        .runtime()
        .block_on(node.prepare_merge_bundle_with_options_in(
            &request,
            target_ref,
            source_ref,
            &RefVisibility::new(),
            &metadata,
            Default::default(),
            MergeProfile::PathMergeV1,
            style,
        ))
        .unwrap();
    let MergePreparation::Clean(plan) = prepared.outcome else {
        panic!("expected clean merge preparation");
    };
    PreparedCandidate {
        merge: NativeMerge {
            source_ref: source_ref.clone(),
            source_tip: plan.source,
            base_tip: plan.base,
            target_ref: target_ref.clone(),
            target_tip_before: plan.target,
            merge_commit: plan.commit,
        },
        bundle: prepared.bundle.unwrap(),
    }
}

fn open_pr(
    node: &OneNode,
    number: u64,
    source_ref: &RefName,
    target_ref: &RefName,
    source_tip: GitOid,
    target_tip: GitOid,
    title: &str,
    key: &[u8],
) -> PullRequestData {
    let data = PullRequestData {
        source_ref: source_ref.clone(),
        target_ref: target_ref.clone(),
        source_tip,
        target_tip,
        title: title.into(),
        body: "Integration fixture PR".into(),
    };
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &request,
            &session(1, key),
            &PullRequestCommand {
                number: PullRequestNumber::try_new(number).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: data.clone(),
            },
            Default::default(),
        ))
        .unwrap();
    committed(&outcome);
    data
}

fn transition_pr(
    node: &OneNode,
    number: u64,
    expected_version: u64,
    action: PullRequestAction,
    data: &PullRequestData,
    key: &[u8],
) {
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_pull_request_durable_in(
            &request,
            &session(1, key),
            &PullRequestCommand {
                number: PullRequestNumber::try_new(number).unwrap(),
                expected_version: ExpectedVersion::Exactly(
                    AggregateVersion::try_new(expected_version).unwrap(),
                ),
                action,
                data: data.clone(),
            },
            Default::default(),
        ))
        .unwrap();
    committed(&outcome);
}

fn install_protection(
    node: &OneNode,
    expected_version: ExpectedVersion,
    expected_epoch: PolicyEpoch,
    branch: ProtectedBranch,
    key: &[u8],
) -> PolicyEpoch {
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_review_protection_durable_in(
            &request,
            &session(1, key),
            &ProtectionCommand {
                expected_version,
                expected_epoch,
                protection: ReviewProtection {
                    ref_policy: None,
                    administrators: vec![actor(1)],
                    branches: vec![branch],
                },
            },
            Default::default(),
        ))
        .unwrap();
    committed(&outcome);
    expected_epoch.next().unwrap()
}

fn vote_candidate(
    node: &OneNode,
    reviewer: u8,
    pr_number: u64,
    pr_version: u64,
    review_expected: ExpectedVersion,
    candidate: &PreparedCandidate,
    epoch: PolicyEpoch,
    decision: ReviewDecision,
    key: &[u8],
) {
    let command = CandidateReviewCommand {
        review: ReviewCommand {
            expected_version: review_expected,
            subject: ReviewSubject {
                pull_request: PullRequestNumber::try_new(pr_number).unwrap(),
                pull_request_version: AggregateVersion::try_new(pr_version).unwrap(),
                source_ref: candidate.merge.source_ref.clone(),
                target_ref: candidate.merge.target_ref.clone(),
                source_tip: candidate.merge.source_tip,
                target_tip: candidate.merge.target_tip_before,
                policy_epoch: epoch,
            },
            decision,
            reason: "Reviewed candidate".into(),
        },
        candidate: CandidateBinding {
            merge_base: candidate.merge.base_tip,
            commit: candidate.merge.merge_commit,
        },
    };
    let bundle = (decision != ReviewDecision::Withdraw).then_some(candidate.bundle.as_slice());
    let request = node.request_context();
    let (_, outcome) = node
        .runtime()
        .block_on(node.admit_candidate_review_durable_in(
            &request,
            &session(reviewer, key),
            &command,
            bundle,
            Default::default(),
        ))
        .unwrap();
    committed(&outcome);
}

#[test]
fn allowed_merge_methods_forbids_disallowed_strategies_and_admits_permitted_twins() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Case 1: MERGE_COMMIT only -> refuses squash, fast-forward, and direct push; admits merge-commit.
        {
            let scratch = Scratch::new("methods-merge-only");
            let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();
            let src = init_bare_source(&scratch.0, format);
            let a0 = loose(&src, format, GitObjectKind::Blob, b"a0\n");
            let b0 = loose(&src, format, GitObjectKind::Blob, b"b0\n");
            let a1 = loose(&src, format, GitObjectKind::Blob, b"a1\n");
            let b1 = loose(&src, format, GitObjectKind::Blob, b"b1\n");
            let b2 = loose(&src, format, GitObjectKind::Blob, b"b2\n");
            let base_tree = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a0), ("b.txt", b0)]),
            );
            let main_tree = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a1), ("b.txt", b0)]),
            );
            let div_tree = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a0), ("b.txt", b1)]),
            );
            let ff_tree = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a1), ("b.txt", b2)]),
            );
            let base = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(base_tree, &[], "base\n"),
            );
            let main_tip = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(main_tree, &[base], "main\n"),
            );
            let div_tip = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(div_tree, &[base], "div\n"),
            );
            let ff_tip = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(ff_tree, &[main_tip], "ff\n"),
            );
            fs::write(src.join("refs/heads/main"), format!("{main_tip}\n")).unwrap();
            fs::write(src.join("refs/heads/topic-div"), format!("{div_tip}\n")).unwrap();
            fs::write(src.join("refs/heads/topic-ff"), format!("{ff_tip}\n")).unwrap();
            let req = node.request_context();
            let imported = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &req,
                    &src,
                    actor(1),
                    b"import-methods-1",
                ))
                .unwrap();
            for cmd in &imported.commands {
                committed(&cmd.terminal);
            }
            let main = ref_name("refs/heads/main");
            let topic_div = ref_name("refs/heads/topic-div");
            let topic_ff = ref_name("refs/heads/topic-ff");
            open_pr(
                &node,
                1,
                &topic_div,
                &main,
                div_tip,
                main_tip,
                "div PR",
                b"open-div",
            );
            open_pr(
                &node, 2, &topic_ff, &main, ff_tip, main_tip, "ff PR", b"open-ff",
            );

            install_protection(
                &node,
                ExpectedVersion::NewStream,
                PolicyEpoch::FIRST,
                ProtectedBranch {
                    name: main.clone(),
                    reviewers: Vec::new(),
                    required_approvals: 0,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    path_reviews: Vec::new(),
                    allowed_merge_methods: AllowedMergeMethods::try_from_bits(
                        AllowedMergeMethods::MERGE_COMMIT,
                    )
                    .unwrap(),
                    approval_survival: ApprovalSurvivalRule::ExactCandidate,
                    require_authenticated_reviewers: false,
                },
                b"protect-merge-only",
            );

            // Forbidden: squash merge on PR #1.
            let squash_cand = prepare_candidate(
                &node,
                &main,
                &topic_div,
                MergeCommitStyle::Squash,
                b"squash\n",
            );
            let (_, squash_out) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"deny-squash",
                    PullRequestNumber::FIRST,
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    &squash_cand.merge,
                    &squash_cand.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            refused(&squash_out, RefusalCode::ProtectedRefTransitionDenied);

            // Forbidden: fast-forward on PR #2.
            let ff_intent = NativeMergeIntent::fast_forward_only(
                PullRequestNumber::try_new(2).unwrap(),
                AggregateVersion::FIRST,
                topic_ff.clone(),
                ff_tip,
                main.clone(),
                main_tip,
            )
            .unwrap();
            let ff_out = node
                .runtime()
                .block_on(node.admit_native_merge_durable_in(
                    &req,
                    &session(2, b"deny-ff"),
                    &ff_intent,
                    Default::default(),
                    Default::default(),
                ))
                .unwrap();
            refused(&ff_out, RefusalCode::ProtectedRefTransitionDenied);

            // Forbidden: direct push onto strategy-restricted main.
            let direct = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    &req,
                    &session(1, b"deny-direct"),
                    &[RefCommand {
                        name: main.clone(),
                        expected_old: ExpectedOld::Exactly(main_tip),
                        proposed_new: ProposedNew::Update(ff_tip),
                        force: false,
                    }],
                    Default::default(),
                ))
                .unwrap();
            refused(
                &direct.commands[0].terminal,
                RefusalCode::ProtectedRefTransitionDenied,
            );

            // Permitted twin: two-parent merge commit on PR #1 succeeds!
            let merge_cand = prepare_candidate(
                &node,
                &main,
                &topic_div,
                MergeCommitStyle::TwoParent,
                b"merge\n",
            );
            let (_, merge_out) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"allow-merge",
                    PullRequestNumber::FIRST,
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    &merge_cand.merge,
                    &merge_cand.bundle,
                    NativeMergeMethod::MergeCommit,
                ))
                .unwrap();
            committed(&merge_out);
            node.shutdown().unwrap();
        }

        // Case 2: FAST_FORWARD_ONLY -> refuses squash, admits fast-forward twin.
        {
            let scratch = Scratch::new("methods-ff-only");
            let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();
            let src = init_bare_source(&scratch.0, format);
            let a0 = loose(&src, format, GitObjectKind::Blob, b"a0\n");
            let a1 = loose(&src, format, GitObjectKind::Blob, b"a1\n");
            let t0 = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a0)]),
            );
            let t1 = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a1)]),
            );
            let main_tip = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t0, &[], "base\n"),
            );
            let ff_tip = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t1, &[main_tip], "ff\n"),
            );
            fs::write(src.join("refs/heads/main"), format!("{main_tip}\n")).unwrap();
            fs::write(src.join("refs/heads/topic-ff"), format!("{ff_tip}\n")).unwrap();
            let req = node.request_context();
            let imported = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &req,
                    &src,
                    actor(1),
                    b"import-methods-2",
                ))
                .unwrap();
            for cmd in &imported.commands {
                committed(&cmd.terminal);
            }
            let main = ref_name("refs/heads/main");
            let topic_ff = ref_name("refs/heads/topic-ff");
            open_pr(
                &node, 1, &topic_ff, &main, ff_tip, main_tip, "ff PR", b"open-ff",
            );

            install_protection(
                &node,
                ExpectedVersion::NewStream,
                PolicyEpoch::FIRST,
                ProtectedBranch {
                    name: main.clone(),
                    reviewers: Vec::new(),
                    required_approvals: 0,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    path_reviews: Vec::new(),
                    allowed_merge_methods: AllowedMergeMethods::try_from_bits(
                        AllowedMergeMethods::FAST_FORWARD_ONLY,
                    )
                    .unwrap(),
                    approval_survival: ApprovalSurvivalRule::ExactCandidate,
                    require_authenticated_reviewers: false,
                },
                b"protect-ff-only",
            );

            // Forbidden: squash merge.
            let squash_cand = prepare_candidate(
                &node,
                &main,
                &topic_ff,
                MergeCommitStyle::Squash,
                b"squash\n",
            );
            let (_, squash_out) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"deny-squash-on-ff-only",
                    PullRequestNumber::FIRST,
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    &squash_cand.merge,
                    &squash_cand.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            refused(&squash_out, RefusalCode::ProtectedRefTransitionDenied);

            // Permitted twin: fast-forward succeeds.
            let ff_intent = NativeMergeIntent::fast_forward_only(
                PullRequestNumber::FIRST,
                AggregateVersion::FIRST,
                topic_ff.clone(),
                ff_tip,
                main.clone(),
                main_tip,
            )
            .unwrap();
            let ff_out = node
                .runtime()
                .block_on(node.admit_native_merge_durable_in(
                    &req,
                    &session(2, b"allow-ff-only"),
                    &ff_intent,
                    Default::default(),
                    Default::default(),
                ))
                .unwrap();
            committed(&ff_out);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn unchanged_diff_approval_survival_admits_disjoint_moves_and_refuses_changed_diff_withdrawal_epoch_and_exact_default()
 {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Part 1: UnchangedDiff enabled on main.
        {
            let scratch = Scratch::new("survival-unchanged");
            let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();
            let src = init_bare_source(&scratch.0, format);
            let a0 = loose(&src, format, GitObjectKind::Blob, b"a0\n");
            let b0 = loose(&src, format, GitObjectKind::Blob, b"b0\n");
            let c0 = loose(&src, format, GitObjectKind::Blob, b"c0\n");
            let d0 = loose(&src, format, GitObjectKind::Blob, b"d0\n");
            let e0 = loose(&src, format, GitObjectKind::Blob, b"e0\n");
            let a1 = loose(&src, format, GitObjectKind::Blob, b"a1\n");
            let b1 = loose(&src, format, GitObjectKind::Blob, b"b1\n");
            let c1 = loose(&src, format, GitObjectKind::Blob, b"c1\n");
            let c2 = loose(&src, format, GitObjectKind::Blob, b"c2\n");
            let d1 = loose(&src, format, GitObjectKind::Blob, b"d1\n");
            let e1 = loose(&src, format, GitObjectKind::Blob, b"e1\n");

            let t_base = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a0),
                    ("b.txt", b0),
                    ("c.txt", c0),
                    ("d.txt", d0),
                    ("e.txt", e0),
                ]),
            );
            let t_a = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a1),
                    ("b.txt", b0),
                    ("c.txt", c0),
                    ("d.txt", d0),
                    ("e.txt", e0),
                ]),
            );
            let t_b = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a0),
                    ("b.txt", b1),
                    ("c.txt", c0),
                    ("d.txt", d0),
                    ("e.txt", e0),
                ]),
            );
            let t_c1 = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a0),
                    ("b.txt", b0),
                    ("c.txt", c1),
                    ("d.txt", d0),
                    ("e.txt", e0),
                ]),
            );
            let t_c2 = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a0),
                    ("b.txt", b0),
                    ("c.txt", c2),
                    ("d.txt", d0),
                    ("e.txt", e0),
                ]),
            );
            let t_d = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a0),
                    ("b.txt", b0),
                    ("c.txt", c0),
                    ("d.txt", d1),
                    ("e.txt", e0),
                ]),
            );
            let t_e = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[
                    ("a.txt", a0),
                    ("b.txt", b0),
                    ("c.txt", c0),
                    ("d.txt", d0),
                    ("e.txt", e1),
                ]),
            );

            let m0 = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_base, &[], "base\n"),
            );
            let ca = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_a, &[m0], "pr a\n"),
            );
            let cb = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_b, &[m0], "pr b\n"),
            );
            let cc1 = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_c1, &[m0], "pr c1\n"),
            );
            let cc2 = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_c2, &[cc1], "pr c2\n"),
            );
            let cd = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_d, &[m0], "pr d\n"),
            );
            let ce = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_e, &[m0], "pr e\n"),
            );

            for (branch, oid) in [
                ("main", m0),
                ("topic-a", ca),
                ("topic-b", cb),
                ("topic-c", cc1),
                ("topic-c-next", cc2),
                ("topic-d", cd),
                ("topic-e", ce),
            ] {
                fs::write(src.join("refs/heads").join(branch), format!("{oid}\n")).unwrap();
            }
            let req = node.request_context();
            let imported = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &req,
                    &src,
                    actor(1),
                    b"import-survival",
                ))
                .unwrap();
            for cmd in &imported.commands {
                committed(&cmd.terminal);
            }

            let main = ref_name("refs/heads/main");
            let topic_a = ref_name("refs/heads/topic-a");
            let topic_b = ref_name("refs/heads/topic-b");
            let topic_c = ref_name("refs/heads/topic-c");
            let topic_d = ref_name("refs/heads/topic-d");
            let topic_e = ref_name("refs/heads/topic-e");

            let epoch = install_protection(
                &node,
                ExpectedVersion::NewStream,
                PolicyEpoch::FIRST,
                ProtectedBranch {
                    name: main.clone(),
                    reviewers: vec![actor(3)],
                    required_approvals: 1,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    path_reviews: Vec::new(),
                    allowed_merge_methods: AllowedMergeMethods::ALL,
                    approval_survival: ApprovalSurvivalRule::UnchangedDiff,
                    require_authenticated_reviewers: false,
                },
                b"protect-survival",
            );

            open_pr(&node, 1, &topic_a, &main, ca, m0, "PR A", b"open-a");
            let mut pr_b = open_pr(&node, 2, &topic_b, &main, cb, m0, "PR B", b"open-b");
            let mut pr_c = open_pr(&node, 3, &topic_c, &main, cc1, m0, "PR C", b"open-c");
            let mut pr_d = open_pr(&node, 4, &topic_d, &main, cd, m0, "PR D", b"open-d");
            let mut pr_e = open_pr(&node, 5, &topic_e, &main, ce, m0, "PR E", b"open-e");

            // Approve PRs #1..#5 against M0 at PR version 1.
            let cand_a = prepare_candidate(
                &node,
                &main,
                &topic_a,
                MergeCommitStyle::Squash,
                b"squash A\n",
            );
            let cand_b_old = prepare_candidate(
                &node,
                &main,
                &topic_b,
                MergeCommitStyle::Squash,
                b"squash B\n",
            );
            let cand_c_old = prepare_candidate(
                &node,
                &main,
                &topic_c,
                MergeCommitStyle::Squash,
                b"squash C1\n",
            );
            let cand_d_old = prepare_candidate(
                &node,
                &main,
                &topic_d,
                MergeCommitStyle::Squash,
                b"squash D\n",
            );
            let cand_e_old = prepare_candidate(
                &node,
                &main,
                &topic_e,
                MergeCommitStyle::Squash,
                b"squash E\n",
            );

            vote_candidate(
                &node,
                3,
                1,
                1,
                ExpectedVersion::NewStream,
                &cand_a,
                epoch,
                ReviewDecision::Approve,
                b"approve-a",
            );
            vote_candidate(
                &node,
                3,
                2,
                1,
                ExpectedVersion::NewStream,
                &cand_b_old,
                epoch,
                ReviewDecision::Approve,
                b"approve-b",
            );
            vote_candidate(
                &node,
                3,
                3,
                1,
                ExpectedVersion::NewStream,
                &cand_c_old,
                epoch,
                ReviewDecision::Approve,
                b"approve-c",
            );
            vote_candidate(
                &node,
                3,
                4,
                1,
                ExpectedVersion::NewStream,
                &cand_d_old,
                epoch,
                ReviewDecision::Approve,
                b"approve-d",
            );
            vote_candidate(
                &node,
                3,
                5,
                1,
                ExpectedVersion::NewStream,
                &cand_e_old,
                epoch,
                ReviewDecision::Approve,
                b"approve-e",
            );

            // Reviewer withdraws PR #4's approval before target advances.
            vote_candidate(
                &node,
                3,
                4,
                1,
                ExpectedVersion::Exactly(AggregateVersion::FIRST),
                &cand_d_old,
                epoch,
                ReviewDecision::Withdraw,
                b"withdraw-d",
            );

            // Merge PR #1 -> advances main from M0 to M1.
            let (_, merged_a) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"merge-a",
                    PullRequestNumber::FIRST,
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    &cand_a.merge,
                    &cand_a.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            committed(&merged_a);
            let m1 = cand_a.merge.merge_commit;

            // Restart persisted node from disk to prove policy + review votes survive restart.
            node.shutdown().unwrap();
            let mut node = OneNode::open_existing(config(&scratch.0, format)).unwrap();
            let head = node
                .runtime()
                .block_on(node.authenticate_authority_head())
                .unwrap();
            node.bring_into_service(head.receipt().generation())
                .unwrap();
            let req = node.request_context();

            // A) PR #2 has UNCHANGED diff against M1 -> sync PR #2 to M1 and merge WITHOUT re-approval!
            pr_b.target_tip = m1;
            transition_pr(&node, 2, 1, PullRequestAction::Update, &pr_b, b"sync-b-m1");
            let cand_b_new = prepare_candidate(
                &node,
                &main,
                &topic_b,
                MergeCommitStyle::Squash,
                b"squash B on M1\n",
            );
            let (_, merged_b) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"merge-b-survived",
                    PullRequestNumber::try_new(2).unwrap(),
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                    &cand_b_new.merge,
                    &cand_b_new.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            committed(&merged_b);
            let m2 = cand_b_new.merge.merge_commit;

            // B) PR #3 pushes new commit changing c.txt (c1 -> c2): diff CHANGED -> REFUSED without re-approval!
            let moved_c = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    &req,
                    &session(1, b"push-c2"),
                    &[RefCommand {
                        name: topic_c.clone(),
                        expected_old: ExpectedOld::Exactly(cc1),
                        proposed_new: ProposedNew::Update(cc2),
                        force: false,
                    }],
                    Default::default(),
                ))
                .unwrap();
            committed(&moved_c.commands[0].terminal);
            pr_c.source_tip = cc2;
            pr_c.target_tip = m2;
            transition_pr(&node, 3, 1, PullRequestAction::Update, &pr_c, b"sync-c2-m2");
            let cand_c_new = prepare_candidate(
                &node,
                &main,
                &topic_c,
                MergeCommitStyle::Squash,
                b"squash C2\n",
            );
            let (_, denied_c) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"deny-c-changed-diff",
                    PullRequestNumber::try_new(3).unwrap(),
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                    &cand_c_new.merge,
                    &cand_c_new.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            refused(&denied_c, RefusalCode::EvidenceStale);

            // Re-approving PR #3's new diff lets it merge!
            vote_candidate(
                &node,
                3,
                3,
                2,
                ExpectedVersion::Exactly(AggregateVersion::FIRST),
                &cand_c_new,
                epoch,
                ReviewDecision::Approve,
                b"reapprove-c2",
            );
            let (_, merged_c) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"merge-c-reapproved",
                    PullRequestNumber::try_new(3).unwrap(),
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                    &cand_c_new.merge,
                    &cand_c_new.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            committed(&merged_c);
            let m3 = cand_c_new.merge.merge_commit;

            // C) PR #4 has unchanged diff, but its approval was WITHDRAWN -> REFUSED!
            pr_d.target_tip = m3;
            transition_pr(&node, 4, 1, PullRequestAction::Update, &pr_d, b"sync-d-m3");
            let cand_d_new = prepare_candidate(
                &node,
                &main,
                &topic_d,
                MergeCommitStyle::Squash,
                b"squash D\n",
            );
            let (_, denied_d) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"deny-d-withdrawn",
                    PullRequestNumber::try_new(4).unwrap(),
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                    &cand_d_new.merge,
                    &cand_d_new.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            refused(&denied_d, RefusalCode::EvidenceStale);

            // D) Policy epoch bump invalidates PR #5's earlier-epoch approval even with unchanged diff!
            install_protection(
                &node,
                ExpectedVersion::Exactly(AggregateVersion::FIRST),
                epoch,
                ProtectedBranch {
                    name: main.clone(),
                    reviewers: vec![actor(3)],
                    required_approvals: 1,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    path_reviews: Vec::new(),
                    allowed_merge_methods: AllowedMergeMethods::ALL,
                    approval_survival: ApprovalSurvivalRule::UnchangedDiff,
                    require_authenticated_reviewers: false,
                },
                b"bump-policy-epoch",
            );
            pr_e.target_tip = m3;
            transition_pr(&node, 5, 1, PullRequestAction::Update, &pr_e, b"sync-e-m3");
            let cand_e_new = prepare_candidate(
                &node,
                &main,
                &topic_e,
                MergeCommitStyle::Squash,
                b"squash E\n",
            );
            let (_, denied_e) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"deny-e-old-epoch",
                    PullRequestNumber::try_new(5).unwrap(),
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                    &cand_e_new.merge,
                    &cand_e_new.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            refused(&denied_e, RefusalCode::EvidenceStale);
            node.shutdown().unwrap();
        }

        // Part 2: Default ExactCandidate twin refuses PR #2 after PR #1 advances main.
        {
            let scratch = Scratch::new("survival-exact-default");
            let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
            node.bring_into_service(HeadGeneration::FIRST).unwrap();
            let src = init_bare_source(&scratch.0, format);
            let a0 = loose(&src, format, GitObjectKind::Blob, b"a0\n");
            let b0 = loose(&src, format, GitObjectKind::Blob, b"b0\n");
            let a1 = loose(&src, format, GitObjectKind::Blob, b"a1\n");
            let b1 = loose(&src, format, GitObjectKind::Blob, b"b1\n");
            let t_base = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a0), ("b.txt", b0)]),
            );
            let t_a = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a1), ("b.txt", b0)]),
            );
            let t_b = loose(
                &src,
                format,
                GitObjectKind::Tree,
                &tree_entries(&[("a.txt", a0), ("b.txt", b1)]),
            );
            let m0 = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_base, &[], "base\n"),
            );
            let ca = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_a, &[m0], "pr a\n"),
            );
            let cb = loose(
                &src,
                format,
                GitObjectKind::Commit,
                &commit(t_b, &[m0], "pr b\n"),
            );
            for (branch, oid) in [("main", m0), ("topic-a", ca), ("topic-b", cb)] {
                fs::write(src.join("refs/heads").join(branch), format!("{oid}\n")).unwrap();
            }
            let req = node.request_context();
            let imported = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &req,
                    &src,
                    actor(1),
                    b"import-exact",
                ))
                .unwrap();
            for cmd in &imported.commands {
                committed(&cmd.terminal);
            }
            let main = ref_name("refs/heads/main");
            let topic_a = ref_name("refs/heads/topic-a");
            let topic_b = ref_name("refs/heads/topic-b");
            let epoch = install_protection(
                &node,
                ExpectedVersion::NewStream,
                PolicyEpoch::FIRST,
                ProtectedBranch {
                    name: main.clone(),
                    reviewers: vec![actor(3)],
                    required_approvals: 1,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: false,
                    path_reviews: Vec::new(),
                    allowed_merge_methods: AllowedMergeMethods::ALL,
                    approval_survival: ApprovalSurvivalRule::ExactCandidate,
                    require_authenticated_reviewers: false,
                },
                b"protect-exact",
            );
            open_pr(&node, 1, &topic_a, &main, ca, m0, "PR A", b"open-a");
            let mut pr_b = open_pr(&node, 2, &topic_b, &main, cb, m0, "PR B", b"open-b");
            let cand_a = prepare_candidate(
                &node,
                &main,
                &topic_a,
                MergeCommitStyle::Squash,
                b"squash A\n",
            );
            let cand_b_old = prepare_candidate(
                &node,
                &main,
                &topic_b,
                MergeCommitStyle::Squash,
                b"squash B\n",
            );
            vote_candidate(
                &node,
                3,
                1,
                1,
                ExpectedVersion::NewStream,
                &cand_a,
                epoch,
                ReviewDecision::Approve,
                b"approve-a",
            );
            vote_candidate(
                &node,
                3,
                2,
                1,
                ExpectedVersion::NewStream,
                &cand_b_old,
                epoch,
                ReviewDecision::Approve,
                b"approve-b",
            );
            let (_, merged_a) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"merge-a",
                    PullRequestNumber::FIRST,
                    ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    &cand_a.merge,
                    &cand_a.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            committed(&merged_a);
            pr_b.target_tip = cand_a.merge.merge_commit;
            transition_pr(&node, 2, 1, PullRequestAction::Update, &pr_b, b"sync-b");
            let cand_b_new = prepare_candidate(
                &node,
                &main,
                &topic_b,
                MergeCommitStyle::Squash,
                b"squash B on M1\n",
            );
            let (_, denied_b) = node
                .runtime()
                .block_on(node.apply_merge_bundle_with_method_durable_in(
                    &req,
                    actor(2),
                    b"deny-b-exact-default",
                    PullRequestNumber::try_new(2).unwrap(),
                    ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                    &cand_b_new.merge,
                    &cand_b_new.bundle,
                    NativeMergeMethod::Squash,
                ))
                .unwrap();
            refused(&denied_b, RefusalCode::EvidenceStale);
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn unchanged_diff_blocks_history_smuggling_on_fast_forward_and_merge_commit_while_admitting_clean_rebase()
 {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("survival-history-smuggling");
        let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let src = init_bare_source(&scratch.0, format);
        let a0 = loose(&src, format, GitObjectKind::Blob, b"a0\n");
        let a1 = loose(&src, format, GitObjectKind::Blob, b"a1\n");
        let b0 = loose(&src, format, GitObjectKind::Blob, b"b0\n");
        let b1 = loose(&src, format, GitObjectKind::Blob, b"b1\n");
        let secret = loose(&src, format, GitObjectKind::Blob, b"SMUGGLED_SECRET\n");

        let t_base = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a0), ("b.txt", b0)]),
        );
        let t_a = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a1), ("b.txt", b0)]),
        );
        let t_b_on_m0 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a0), ("b.txt", b1)]),
        );
        let t_b_on_m1 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a1), ("b.txt", b1)]),
        );
        let t_smuggle_on_m1 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a1), ("b.txt", b0), ("secret.txt", secret)]),
        );
        let t_smuggle_on_m0 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a0), ("b.txt", b0), ("secret.txt", secret)]),
        );

        let m0 = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_base, &[], "base\n"),
        );
        let m1 = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_a, &[m0], "main advances a.txt\n"),
        );
        let cb_orig = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_b_on_m0, &[m0], "clean 1-commit PR B\n"),
        );
        // Clean 1-commit rebase onto M1 (same step delta as M0 -> cb_orig).
        let cb_clean_rebased = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_b_on_m1, &[m1], "clean rebased 1-commit PR B\n"),
        );
        // Adversarial 2-commit branch on M1: adds secret.txt in X, deletes it & sets b1 in Y.
        // Net delta (M1 -> Y) equals { b.txt: b0 -> b1 }, identical to approved M0 -> cb_orig!
        let smuggle_ff_x = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_smuggle_on_m1, &[m1], "smuggle secret\n"),
        );
        let smuggle_ff_y = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_b_on_m1, &[smuggle_ff_x], "hide secret and apply b1\n"),
        );
        // Adversarial 2-commit branch on M0 for a two-parent MergeCommit onto M1.
        let smuggle_mc_x = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_smuggle_on_m0, &[m0], "smuggle secret on m0\n"),
        );
        let smuggle_mc_y = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t_b_on_m0, &[smuggle_mc_x], "hide secret on m0\n"),
        );

        for (branch, oid) in [
            ("main", m0),
            ("next-main", m1),
            ("topic-b", cb_orig),
            ("stage-clean", cb_clean_rebased),
            ("stage-smuggle-ff", smuggle_ff_y),
            ("stage-smuggle-mc", smuggle_mc_y),
        ] {
            fs::write(src.join("refs/heads").join(branch), format!("{oid}\n")).unwrap();
        }
        let req = node.request_context();
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &req,
                &src,
                actor(1),
                b"import-smuggle",
            ))
            .unwrap();
        for cmd in &imported.commands {
            committed(&cmd.terminal);
        }

        let main = ref_name("refs/heads/main");
        let topic_b = ref_name("refs/heads/topic-b");
        let epoch = install_protection(
            &node,
            ExpectedVersion::NewStream,
            PolicyEpoch::FIRST,
            ProtectedBranch {
                name: main.clone(),
                reviewers: vec![actor(3)],
                required_approvals: 1,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: Vec::new(),
                allowed_merge_methods: AllowedMergeMethods::ALL,
                approval_survival: ApprovalSurvivalRule::UnchangedDiff,
                require_authenticated_reviewers: false,
            },
            b"protect-smuggle",
        );

        // Open PR #1 (topic-b -> main) at M0 and approve it with Reviewer 3.
        let mut pr_b = open_pr(&node, 1, &topic_b, &main, cb_orig, m0, "PR B", b"open-b");
        let cand_b_orig = prepare_candidate(
            &node,
            &main,
            &topic_b,
            MergeCommitStyle::TwoParent,
            b"merge B on M0\n",
        );
        vote_candidate(
            &node,
            3,
            1,
            1,
            ExpectedVersion::NewStream,
            &cand_b_orig,
            epoch,
            ReviewDecision::Approve,
            b"approve-b-orig",
        );

        // Advance main to M1 via an approved PR #2 (next-main -> main).
        let next_main = ref_name("refs/heads/next-main");
        open_pr(
            &node,
            2,
            &next_main,
            &main,
            m1,
            m0,
            "Advance main",
            b"open-m1",
        );
        let ff_m1 = NativeMergeIntent::fast_forward_only(
            PullRequestNumber::try_new(2).unwrap(),
            AggregateVersion::FIRST,
            next_main.clone(),
            m1,
            main.clone(),
            m0,
        )
        .unwrap();
        let cand_m1 = PreparedCandidate {
            merge: ff_m1.merge().unwrap().clone(),
            bundle: Vec::new(),
        };
        let review_m1 = CandidateReviewCommand {
            review: ReviewCommand {
                expected_version: ExpectedVersion::NewStream,
                subject: ReviewSubject {
                    pull_request: PullRequestNumber::try_new(2).unwrap(),
                    pull_request_version: AggregateVersion::FIRST,
                    source_ref: next_main,
                    target_ref: main.clone(),
                    source_tip: m1,
                    target_tip: m0,
                    policy_epoch: epoch,
                },
                decision: ReviewDecision::Approve,
                reason: "approve m1".into(),
            },
            candidate: CandidateBinding {
                merge_base: cand_m1.merge.base_tip,
                commit: cand_m1.merge.merge_commit,
            },
        };
        struct SourceCommit(CanonicalPackObject);
        impl CanonicalObjectSource for SourceCommit {
            fn load(&self, id: &GitOid) -> Result<CanonicalPackObject, PackWriteError> {
                if *id == self.0.id() {
                    Ok(self.0.clone())
                } else {
                    Err(PackWriteError::MissingCanonicalObject(*id))
                }
            }
        }
        let m1_body = node.read_git_object(m1).unwrap().payload().to_vec();
        let m1_source = SourceCommit(CanonicalPackObject::new(
            m1,
            fgit_git_object::ObjectType::Commit,
            m1_body,
            Vec::new(),
            0,
            0,
        ));
        let pack_limits = PackLimits::default();
        let pack_plan = PackPlanner::new(
            m1.algorithm(),
            PackWriteProfile::COMPRESSED_NO_DELTA_V1,
            pack_limits.clone(),
        )
        .plan_selected(&m1_source, &[m1], &mut || true)
        .unwrap();
        let (m1_pack, _) = PackWriter::new(pack_limits)
            .write(&pack_plan, &mut || true)
            .unwrap();
        let mut m1_bundle = format!(
            "# v3 git bundle\n@object-format={}\n-{} target\n{} refs/heads/main\n\n",
            m1.algorithm().as_str(),
            m0,
            m1
        )
        .into_bytes();
        m1_bundle.extend(m1_pack);
        let (_, rev_m1_out) = node
            .runtime()
            .block_on(node.admit_candidate_review_durable_in(
                &req,
                &session(3, b"approve-m1"),
                &review_m1,
                Some(&m1_bundle),
                Default::default(),
            ))
            .unwrap();
        committed(&rev_m1_out);
        let merged_m1 = node
            .runtime()
            .block_on(node.admit_native_merge_durable_in(
                &req,
                &session(2, b"ff-m1"),
                &ff_m1,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        committed(&merged_m1);

        let force_move_branch = |node: &OneNode,
                                 req: &fgit_node::NodeRequestContext,
                                 branch: &RefName,
                                 old: GitOid,
                                 new: GitOid,
                                 label: &str| {
            let del = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    req,
                    &session(1, format!("del-{label}").as_bytes()),
                    &[RefCommand {
                        name: branch.clone(),
                        expected_old: ExpectedOld::Exactly(old),
                        proposed_new: ProposedNew::Delete,
                        force: false,
                    }],
                    Default::default(),
                ))
                .unwrap();
            committed(&del.commands[0].terminal);
            let add = node
                .runtime()
                .block_on(node.admit_branch_updates_durable_in(
                    req,
                    &session(1, format!("add-{label}").as_bytes()),
                    &[RefCommand {
                        name: branch.clone(),
                        expected_old: ExpectedOld::Absent,
                        proposed_new: ProposedNew::Update(new),
                        force: false,
                    }],
                    Default::default(),
                ))
                .unwrap();
            committed(&add.commands[0].terminal);
        };

        // Forbidden attack 1: force-push topic-b to smuggle_ff_y (M1 -> X -> Y) and try FastForwardOnly.
        force_move_branch(&node, &req, &topic_b, cb_orig, smuggle_ff_y, "smuggle-ff");
        pr_b.source_tip = smuggle_ff_y;
        pr_b.target_tip = m1;
        transition_pr(
            &node,
            1,
            1,
            PullRequestAction::Update,
            &pr_b,
            b"sync-smuggle-ff",
        );
        let attack_ff = NativeMergeIntent::fast_forward_only(
            PullRequestNumber::FIRST,
            AggregateVersion::try_new(2).unwrap(),
            topic_b.clone(),
            smuggle_ff_y,
            main.clone(),
            m1,
        )
        .unwrap();
        let denied_ff = node
            .runtime()
            .block_on(node.admit_native_merge_durable_in(
                &req,
                &session(2, b"deny-smuggle-ff"),
                &attack_ff,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        refused(&denied_ff, RefusalCode::EvidenceStale);

        // Forbidden attack 2: force-push topic-b to smuggle_mc_y (M0 -> X -> Y) and try MergeCommit.
        force_move_branch(
            &node,
            &req,
            &topic_b,
            smuggle_ff_y,
            smuggle_mc_y,
            "smuggle-mc",
        );
        pr_b.source_tip = smuggle_mc_y;
        pr_b.target_tip = m1;
        transition_pr(
            &node,
            1,
            2,
            PullRequestAction::Update,
            &pr_b,
            b"sync-smuggle-mc",
        );
        let cand_smuggle_mc = prepare_candidate(
            &node,
            &main,
            &topic_b,
            MergeCommitStyle::TwoParent,
            b"merge smuggled branch\n",
        );
        let (_, denied_mc) = node
            .runtime()
            .block_on(node.apply_merge_bundle_with_method_durable_in(
                &req,
                actor(2),
                b"deny-smuggle-mc",
                PullRequestNumber::FIRST,
                ExpectedVersion::Exactly(AggregateVersion::try_new(3).unwrap()),
                &cand_smuggle_mc.merge,
                &cand_smuggle_mc.bundle,
                NativeMergeMethod::MergeCommit,
            ))
            .unwrap();
        refused(&denied_mc, RefusalCode::EvidenceStale);

        // Permitted twin: clean 1-commit rebase onto M1 (M1 -> cb_clean_rebased) succeeds via FastForwardOnly!
        force_move_branch(
            &node,
            &req,
            &topic_b,
            smuggle_mc_y,
            cb_clean_rebased,
            "clean-rebase",
        );
        pr_b.source_tip = cb_clean_rebased;
        pr_b.target_tip = m1;
        transition_pr(
            &node,
            1,
            3,
            PullRequestAction::Update,
            &pr_b,
            b"sync-clean-rebase",
        );
        let clean_ff = NativeMergeIntent::fast_forward_only(
            PullRequestNumber::FIRST,
            AggregateVersion::try_new(4).unwrap(),
            topic_b,
            cb_clean_rebased,
            main,
            m1,
        )
        .unwrap();
        let allowed_ff = node
            .runtime()
            .block_on(node.admit_native_merge_durable_in(
                &req,
                &session(2, b"allow-clean-ff"),
                &clean_ff,
                Default::default(),
                Default::default(),
            ))
            .unwrap();
        committed(&allowed_ff);
        node.shutdown().unwrap();
    }
}

#[test]
fn unchanged_diff_stale_reviewer_cannot_block_exact_candidate_quorum() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new("survival-quorum-exact");
        let (mut node, _) = OneNode::init(config(&scratch.0, format)).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let src = init_bare_source(&scratch.0, format);
        let a0 = loose(&src, format, GitObjectKind::Blob, b"a0\n");
        let b1 = loose(&src, format, GitObjectKind::Blob, b"b1\n");
        let b2 = loose(&src, format, GitObjectKind::Blob, b"b2\n");
        let t0 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a0)]),
        );
        let t1 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a0), ("b.txt", b1)]),
        );
        let t2 = loose(
            &src,
            format,
            GitObjectKind::Tree,
            &tree_entries(&[("a.txt", a0), ("b.txt", b2)]),
        );
        let m0 = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t0, &[], "base\n"),
        );
        let c1 = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t1, &[m0], "v1\n"),
        );
        let c2 = loose(
            &src,
            format,
            GitObjectKind::Commit,
            &commit(t2, &[c1], "v2\n"),
        );
        for (branch, oid) in [("main", m0), ("topic", c1), ("stage-c2", c2)] {
            fs::write(src.join("refs/heads").join(branch), format!("{oid}\n")).unwrap();
        }
        let req = node.request_context();
        let imported = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &req,
                &src,
                actor(1),
                b"import-quorum",
            ))
            .unwrap();
        for cmd in &imported.commands {
            committed(&cmd.terminal);
        }
        let main = ref_name("refs/heads/main");
        let topic = ref_name("refs/heads/topic");
        // 1-of-2 reviewer quorum with UnchangedDiff enabled.
        let epoch = install_protection(
            &node,
            ExpectedVersion::NewStream,
            PolicyEpoch::FIRST,
            ProtectedBranch {
                name: main.clone(),
                reviewers: vec![actor(3), actor(4)],
                required_approvals: 1,
                required_checks: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: false,
                path_reviews: Vec::new(),
                allowed_merge_methods: AllowedMergeMethods::ALL,
                approval_survival: ApprovalSurvivalRule::UnchangedDiff,
                require_authenticated_reviewers: false,
            },
            b"protect-quorum",
        );

        let mut pr = open_pr(&node, 1, &topic, &main, c1, m0, "PR quorum", b"open-q");
        let cand_v1 = prepare_candidate(&node, &main, &topic, MergeCommitStyle::Squash, b"v1\n");
        // Reviewer 3 approves v1.
        vote_candidate(
            &node,
            3,
            1,
            1,
            ExpectedVersion::NewStream,
            &cand_v1,
            epoch,
            ReviewDecision::Approve,
            b"r3-v1",
        );

        // PR updates to c2 (diff changed), so Reviewer 3's v1 vote is stale.
        let moved = node
            .runtime()
            .block_on(node.admit_branch_updates_durable_in(
                &req,
                &session(1, b"push-c2"),
                &[RefCommand {
                    name: topic.clone(),
                    expected_old: ExpectedOld::Exactly(c1),
                    proposed_new: ProposedNew::Update(c2),
                    force: false,
                }],
                Default::default(),
            ))
            .unwrap();
        committed(&moved.commands[0].terminal);
        pr.source_tip = c2;
        transition_pr(&node, 1, 1, PullRequestAction::Update, &pr, b"sync-c2");
        let cand_v2 = prepare_candidate(&node, &main, &topic, MergeCommitStyle::Squash, b"v2\n");

        // Before Reviewer 4 approves, merge is refused (Reviewer 3's v1 vote does not survive).
        let (_, denied) = node
            .runtime()
            .block_on(node.apply_merge_bundle_with_method_durable_in(
                &req,
                actor(2),
                b"deny-before-r4",
                PullRequestNumber::FIRST,
                ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                &cand_v2.merge,
                &cand_v2.bundle,
                NativeMergeMethod::Squash,
            ))
            .unwrap();
        refused(&denied, RefusalCode::ProtectedRefTransitionDenied);

        // Reviewer 4 approves exact current candidate v2 -> 1-of-2 quorum MUST succeed!
        vote_candidate(
            &node,
            4,
            1,
            2,
            ExpectedVersion::NewStream,
            &cand_v2,
            epoch,
            ReviewDecision::Approve,
            b"r4-v2",
        );
        let (_, allowed) = node
            .runtime()
            .block_on(node.apply_merge_bundle_with_method_durable_in(
                &req,
                actor(2),
                b"allow-after-r4",
                PullRequestNumber::FIRST,
                ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap()),
                &cand_v2.merge,
                &cand_v2.bundle,
                NativeMergeMethod::Squash,
            ))
            .unwrap();
        committed(&allowed);
        node.shutdown().unwrap();
    }
}
