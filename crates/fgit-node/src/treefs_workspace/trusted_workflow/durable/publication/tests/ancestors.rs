//! Real retained execution, verified source ancestry and canonical publication.
//! The explicit historical profile never changes automatic watch semantics.
use super::*;
use crate::{BundleRefMapping, LocalGitFetchUpdatePolicy};
use fgit_admission::merge::native::protection::publish_hidden_ref_policy_async;
use fgit_authority::{ExpectedOld, ProposedNew, RefCommand, RequestRejection, SealFailure};
use fgit_codec::HiddenRefPolicyBody;
use fgit_forge::ExpectedVersion;
use fgit_forge::event::protection::{
    ProtectedBranch, ProtectionCommand, RequiredWorkflowCheck, ReviewProtection,
};

const ANCESTOR: WorkflowCheckSourcePolicy = WorkflowCheckSourcePolicy::ReachableBranchAncestor;

fn submit(
    node: &OneNode,
    record: &WorkflowCheckRecord,
    key: &[u8],
    policy: WorkflowCheckSourcePolicy,
) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
    node.runtime()
        .block_on(node.admit_trusted_workflow_check_with_source_policy_in(
            &node.request_context(),
            &session(key),
            record,
            policy,
            Default::default(),
        ))
}

fn committed(terminal: &TerminalOutcome) {
    assert!(
        matches!(terminal.outcome, DecisionOutcome::Committed { .. }),
        "{terminal:?}"
    );
}

fn refused(terminal: &TerminalOutcome, expected: RefusalCode) {
    assert!(
        matches!(terminal.outcome, DecisionOutcome::Refused { code, .. } if code == expected),
        "expected {expected:?}: {terminal:?}"
    );
}

fn key_reuse(result: Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal>) {
    let Err(NodeReceiveTransportRefusal::Admission(error)) = result else {
        panic!("changing the sealed source policy must reject the original key")
    };
    let AdmissionError::Seal(error) = *error else {
        panic!("policy substitution must be a pre-seal error: {error:?}")
    };
    assert!(matches!(*error, SealFailure::Rejected(ref rejection)
        if matches!(**rejection, RequestRejection::IdempotencyKeyReuse { .. })));
}

fn update(
    node: &OneNode,
    reference: RefName,
    old: ExpectedOld,
    new: ProposedNew,
    key: &[u8],
) -> TerminalOutcome {
    let result = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session(key),
            &[RefCommand {
                name: reference,
                expected_old: old,
                proposed_new: new,
                force: false,
            }],
            Default::default(),
        ))
        .unwrap();
    assert_eq!(result.commands.len(), 1);
    result.commands[0].terminal
}

fn move_main(node: &OneNode, old: GitOid, new: GitOid, key: &[u8]) {
    committed(&update(
        node,
        source_ref(),
        ExpectedOld::Exactly(old),
        ProposedNew::Update(new),
        key,
    ));
}

fn rewrite_main(node: &OneNode, temp: &Temp, old: GitOid, new: GitOid, key: &[u8]) {
    let source = temp.0.join("source");
    let fixture_ref = RefName::try_new(b"refs/heads/rewrite-fixture").unwrap();
    fs::write(
        source.join("refs/heads/rewrite-fixture"),
        format!("{new}\n"),
    )
    .unwrap();
    let result = node
        .runtime()
        .block_on(node.fetch_loose_git_directory_with_policy_durable_in(
            &node.request_context(),
            &source,
            publisher(),
            key,
            &[BundleRefMapping {
                source: fixture_ref,
                destination: source_ref(),
                expected_old: Some(old),
            }],
            LocalGitFetchUpdatePolicy::AllowRewrites,
            None,
        ))
        .unwrap();
    assert_eq!(result.commands.len(), 1);
    committed(&result.commands[0].terminal);
}

/// Create and import actual native objects. Multi-block stored DEFLATE permits
/// an oversized commit fixture without depending on an external Git engine.
fn stage(
    node: &OneNode,
    temp: &Temp,
    run: &TrustedWorkflowRun,
    label: &str,
    parents: &[GitOid],
    message: &str,
) -> GitOid {
    let root = temp.0.join("source");
    let mut body = format!("tree {}\n", run.source_tree);
    for parent in parents {
        let _ = std::fmt::Write::write_fmt(&mut body, format_args!("parent {parent}\n"));
    }
    body.push_str("author Fixture <fixture@example.invalid> 2 +0000\ncommitter Fixture <fixture@example.invalid> 2 +0000\n\n");
    body.push_str(message);
    let format = run.source_commit.algorithm();
    let id = git_object_id(format, GitObjectKind::Commit, body.as_bytes());
    let raw = [
        format!("commit {}\0", body.len()).as_bytes(),
        body.as_bytes(),
    ]
    .concat();
    let mut encoded = vec![0x78, 0x01];
    let chunks = raw.chunks(usize::from(u16::MAX));
    let count = chunks.len();
    for (index, chunk) in chunks.enumerate() {
        encoded.push(u8::from(index + 1 == count));
        let length = u16::try_from(chunk.len()).unwrap();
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
    let directory = root.join("objects").join(&hex[..2]);
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join(&hex[2..]), encoded).unwrap();
    // Only this private source fixture's refs change. The real node changes
    // exclusively through its ordinary import and branch admission APIs.
    for entry in fs::read_dir(root.join("refs/heads")).unwrap() {
        fs::remove_file(entry.unwrap().path()).unwrap();
    }
    fs::write(root.join(format!("refs/heads/{label}")), format!("{id}\n")).unwrap();
    fs::write(root.join("HEAD"), format!("ref: refs/heads/{label}\n")).unwrap();
    let imported = node
        .runtime()
        .block_on(node.import_loose_git_directory_durable_in(
            &node.request_context(),
            &root,
            publisher(),
            label.as_bytes(),
        ))
        .unwrap();
    assert!(!imported.commands.is_empty());
    for command in imported.commands {
        committed(&command.terminal);
    }
    id
}

#[test]
fn ancestor_observation_survives_reopen_and_preserves_original_seals_and_refusals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let (node, config, run) = run_fixture(&temp, format, false);
        let record = submitted_record(&run);
        let next = stage(
            &node,
            &temp,
            &run,
            "next",
            &[run.source_commit],
            "descendant",
        );
        move_main(&node, run.source_commit, next, b"advance-main");
        let old = publish(&node, &record, b"strict-old-source");
        refused(&old.1, RefusalCode::TargetRefMoved);
        let before = materialize(&node);
        key_reuse(submit(&node, &record, b"strict-old-source", ANCESTOR));
        assert_eq!(materialize(&node).basis().id(), before.basis().id());
        let journal = fs::read(run.run_directory.join("check-proposals.journal")).unwrap();
        let published = submit(&node, &record, b"historical-source", ANCESTOR).unwrap();
        committed(&published.1);
        let after = materialize(&node);
        assert_eq!(after.snapshot().refs, before.snapshot().refs);
        assert_eq!(
            after.basis().body().ref_root,
            before.basis().body().ref_root
        );
        assert_eq!(
            after.basis().body().retention_root,
            before.basis().body().retention_root
        );
        assert_eq!(
            after.basis().body().policy_epoch,
            before.basis().body().policy_epoch
        );
        assert_ne!(
            after.basis().body().forge_position_root,
            before.basis().body().forge_position_root
        );
        assert_ne!(
            after.basis().body().outbox_root,
            before.basis().body().outbox_root
        );
        let event = record.proposed_event(publisher(), format).unwrap();
        let fgit_forge::AggregateId::WorkflowCheck(id) = event.aggregate else {
            panic!("check")
        };
        let observed = node
            .runtime()
            .block_on(workflow_checks::read_at(
                &node.authority,
                node.request_context().authority(),
                after.basis(),
                id,
                &|| false,
            ))
            .unwrap()
            .unwrap();
        assert_eq!(observed.record, record);
        assert_eq!(observed.actor, publisher());
        assert_eq!(observed.record.conclusion, WorkflowCheckConclusion::Success);
        key_reuse(submit(
            &node,
            &record,
            b"historical-source",
            WorkflowCheckSourcePolicy::CurrentTip,
        ));
        assert_eq!(materialize(&node).basis().id(), after.basis().id());
        assert_eq!(publish(&node, &record, b"strict-old-source"), old);
        let duplicate = submit(&node, &record, b"duplicate-job", ANCESTOR).unwrap();
        refused(&duplicate.1, RefusalCode::EvidenceStale);
        assert_eq!(
            materialize(&node).basis().body().outbox_root,
            after.basis().body().outbox_root
        );
        assert_eq!(
            fs::read(run.run_directory.join("check-proposals.journal")).unwrap(),
            journal
        );

        // A later destructive branch movement cannot rewrite original committed
        // or refused outcomes, even though a fresh ancestry proof would fail.
        let unrelated = stage(&node, &temp, &run, "unrelated", &[], "other history");
        rewrite_main(&node, &temp, next, unrelated, b"replace-main");
        node.shutdown().unwrap();
        let mut reopened = OneNode::open_existing(config).unwrap();
        serve(&mut reopened);
        let head = materialize(&reopened).basis().id();
        assert_eq!(
            submit(&reopened, &record, b"historical-source", ANCESTOR).unwrap(),
            published
        );
        assert_eq!(publish(&reopened, &record, b"strict-old-source"), old);
        assert_eq!(materialize(&reopened).basis().id(), head);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn historical_subject_must_remain_reachable_from_the_reporting_branch() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let (node, _, run) = run_fixture(&temp, format, false);
        let record = submitted_record(&run);
        let unrelated = stage(&node, &temp, &run, "unrelated", &[], "unrelated source");
        let mut other = record.clone();
        other.source_ref = RefName::try_new(b"refs/heads/unrelated").unwrap();
        refused(
            &submit(&node, &other, b"unrelated-reporting-branch", ANCESTOR)
                .unwrap()
                .1,
            RefusalCode::TargetRefMoved,
        );
        // The source remains admitted, including through another visible ref,
        // but a force push removes its parent path from the reporting branch.
        committed(&update(
            &node,
            RefName::try_new(b"refs/heads/retained").unwrap(),
            ExpectedOld::Absent,
            ProposedNew::Update(run.source_commit),
            b"retain-source",
        ));
        rewrite_main(&node, &temp, run.source_commit, unrelated, b"force-away");
        refused(
            &submit(&node, &record, b"force-pushed-away", ANCESTOR)
                .unwrap()
                .1,
            RefusalCode::TargetRefMoved,
        );
        let absent = RefName::try_new(b"refs/heads/absent").unwrap();
        other.source_ref = absent;
        refused(
            &submit(&node, &other, b"absent-reporting-branch", ANCESTOR)
                .unwrap()
                .1,
            RefusalCode::TargetRefMoved,
        );
        let descendant = stage(
            &node,
            &temp,
            &run,
            "descendant",
            &[run.source_commit],
            "reachable again",
        );
        rewrite_main(&node, &temp, unrelated, descendant, b"restore-source-path");
        committed(
            &submit(&node, &record, b"reachable-report", ANCESTOR)
                .unwrap()
                .1,
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn historical_publication_preserves_hidden_ref_policy_and_exact_evidence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let (node, _, run) = run_fixture(&temp, format, false);
        let record = submitted_record(&run);
        let next = stage(
            &node,
            &temp,
            &run,
            "next",
            &[run.source_commit],
            "descendant",
        );
        move_main(&node, run.source_commit, next, b"advance");
        let mut forged = record.clone();
        forged.job.push_str("-forged");
        refused(
            &submit(&node, &forged, b"forged-evidence", ANCESTOR)
                .unwrap()
                .1,
            RefusalCode::EvidenceInvalid,
        );
        committed(
            &submit(&node, &record, b"original-evidence", ANCESTOR)
                .unwrap()
                .1,
        );
        let request = node.request_context();
        node.runtime()
            .block_on(publish_hidden_ref_policy_async(
                &node.authority,
                request.authority(),
                &node.head_key,
                node.tenant_id,
                Some(&HiddenRefPolicyBody {
                    rules: vec![source_ref().as_bytes().to_vec()],
                }),
                fgit_codec::harness::tx_id(),
            ))
            .unwrap();
        let before = materialize(&node);
        // Visibility precedes stream freshness, including for an already
        // published observation with an otherwise valid original execution.
        refused(
            &submit(&node, &record, b"hidden-historical", ANCESTOR)
                .unwrap()
                .1,
            RefusalCode::HiddenRefUnauthorized,
        );
        refused(
            &publish(&node, &record, b"hidden-current").1,
            RefusalCode::HiddenRefUnauthorized,
        );
        let after = materialize(&node);
        assert_eq!(
            after.basis().body().forge_position_root,
            before.basis().body().forge_position_root
        );
        assert_eq!(
            after.basis().body().outbox_root,
            before.basis().body().outbox_root
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn ancestry_budget_and_cancellation_leave_the_original_request_retryable() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let (node, _, run) = run_fixture(&temp, format, false);
        let record = submitted_record(&run);
        let cancelled = node.request_context();
        cancelled.cancel();
        let before = materialize(&node).basis().id();
        assert!(
            node.runtime()
                .block_on(node.admit_trusted_workflow_check_with_source_policy_in(
                    &cancelled,
                    &session(b"cancelled-check"),
                    &record,
                    ANCESTOR,
                    Default::default(),
                ))
                .is_err()
        );
        assert_eq!(materialize(&node).basis().id(), before);

        let oversized = stage(
            &node,
            &temp,
            &run,
            "oversized",
            &[run.source_commit],
            &"x".repeat(65_536),
        );
        move_main(&node, run.source_commit, oversized, b"large-descendant");
        let before = materialize(&node).basis().id();
        let error = submit(&node, &record, b"cancelled-check", ANCESTOR).unwrap_err();
        assert!(
            matches!(error, NodeReceiveTransportRefusal::Admission(ref error)
            if matches!(**error, AdmissionError::AsyncProjectionUnavailable(RefusalCode::ResourceBudgetExceeded))),
            "{error:?}"
        );
        assert_eq!(
            materialize(&node).basis().id(),
            before,
            "an incomplete ancestry proof cannot publish a decision or observation"
        );
        rewrite_main(
            &node,
            &temp,
            oversized,
            run.source_commit,
            b"restore-small-source",
        );
        // Same key and policy remain valid after unavailable evidence; neither
        // cancellation nor resource exhaustion was converted into non-commit.
        committed(
            &submit(&node, &record, b"cancelled-check", ANCESTOR)
                .unwrap()
                .1,
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn historical_success_cannot_satisfy_required_checks_for_a_newer_commit() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let temp = Temp::new();
        let (node, _, run) = run_fixture(&temp, format, false);
        let record = submitted_record(&run);
        let next = stage(&node, &temp, &run, "next", &[run.source_commit], "new code");
        move_main(&node, run.source_commit, next, b"advance");
        committed(
            &submit(&node, &record, b"historical-success", ANCESTOR)
                .unwrap()
                .1,
        );
        let target = RefName::try_new(b"refs/heads/release").unwrap();
        committed(&update(
            &node,
            target.clone(),
            ExpectedOld::Absent,
            ProposedNew::Update(run.source_commit),
            b"create-release",
        ));
        let state = node
            .runtime()
            .block_on(node.read_review_protection_in(&node.request_context()))
            .unwrap();
        let command = ProtectionCommand {
            expected_version: ExpectedVersion::NewStream,
            expected_epoch: state.policy_epoch,
            protection: ReviewProtection {
                ref_policy: None,
                administrators: vec![publisher()],
                branches: vec![ProtectedBranch {
                    name: target.clone(),
                    reviewers: Vec::new(),
                    required_approvals: 0,
                    require_merge_queue: false,
                    path_reviews: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    required_checks: vec![RequiredWorkflowCheck {
                        source_ref: source_ref(),
                        publisher: publisher(),
                        graph_root: record.graph_root,
                        job: record.job.clone(),
                    }],
                    allowed_merge_methods: Default::default(),
                    approval_survival: Default::default(),
                    require_authenticated_reviewers: false,
                }],
            },
        };
        let (_, installed) = node
            .runtime()
            .block_on(node.admit_review_protection_durable_in(
                &node.request_context(),
                &session(b"install-check-gate"),
                &command,
                Default::default(),
            ))
            .unwrap();
        committed(&installed);
        refused(
            &update(
                &node,
                target.clone(),
                ExpectedOld::Exactly(run.source_commit),
                ProposedNew::Update(next),
                b"old-check-cannot-land",
            ),
            RefusalCode::ProtectedRefTransitionDenied,
        );
        let current = node
            .runtime()
            .block_on(node.run_trusted_workflow_in(
                &node.request_context(),
                &source_ref(),
                b"workflow.yml",
                [2; 16],
                &temp.0,
                &[b"workflow.yml".to_vec()],
                (None, Some(next)),
                WorkflowLimits {
                    total_output_bytes: 8192,
                    ..Default::default()
                },
            ))
            .unwrap();
        assert!(current.succeeded());
        let current_record = submitted_record(&current);
        assert_eq!(current_record.graph_root, record.graph_root);
        assert_eq!(current_record.job, record.job);
        committed(&publish(&node, &current_record, b"current-success").1);
        committed(&update(
            &node,
            target.clone(),
            ExpectedOld::Exactly(run.source_commit),
            ProposedNew::Update(next),
            b"current-check-can-land",
        ));
        assert_eq!(materialize(&node).snapshot().refs.get(&target), Some(&next));
        node.shutdown().unwrap();
    }
}
