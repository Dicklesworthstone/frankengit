//! Complete linear rebase through the exact queue-head publication protocol.
//! Reuses actual two-commit native histories, private bundles and durable authority.
use super::*;
use fgit_admission::merge::native::queue::{
    QueueCandidateLandingCommand, QueueRebaseLandingCommand, QueueSquashLandingCommand,
};
use fgit_forge::QueueNumber;
use fgit_forge::event::protection::RequiredCandidateWorkflowCheck;
use fgit_forge::event::queue::QueueAction;
use fgit_forge::merge_queue::{
    DequeueReason, MergeQueueSnapshot, QueueCommand, QueueCommandAction,
};

fn enqueue(f: &Fixture) {
    let command = QueueCommand {
        number: QueueNumber::FIRST,
        target_ref: target_ref(),
        expected_version: ExpectedVersion::NewStream,
        action: QueueCommandAction::Enqueue {
            pull_request: PullRequestNumber::FIRST,
            source_ref: source_ref(),
            head_tip: f.source,
            expected_target_tip: f.target,
            expected_pull_request_version: AggregateVersion::FIRST,
            priority: 0,
        },
    };
    let (_, outcome) = f
        .node
        .runtime()
        .block_on(f.node.admit_queue_durable_in(
            &f.node.request_context(),
            &session(2, b"enqueue-rebase"),
            &command,
            Default::default(),
        ))
        .unwrap();
    committed(&outcome);
}

fn queued(node: &OneNode) -> MergeQueueSnapshot {
    node.runtime()
        .block_on(node.read_queue_in(
            &node.request_context(),
            &RefVisibility::new(),
            QueueNumber::FIRST,
            None,
        ))
        .unwrap()
        .queue
        .unwrap()
}

fn offer(candidate: &Candidate, epoch: PolicyEpoch) -> QueueRebaseLandingCommand {
    QueueRebaseLandingCommand {
        number: QueueNumber::FIRST,
        expected_version: AggregateVersion::FIRST,
        expected_policy_epoch: epoch,
        pull_request: PullRequestNumber::FIRST,
        expected_pull_request_version: AggregateVersion::FIRST,
        merge: candidate.merge.clone(),
    }
}

fn publish(
    node: &OneNode,
    command: &QueueRebaseLandingCommand,
    bundle: &[u8],
    key: &[u8],
) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
    node.runtime().block_on(node.receive_queue_rebase_bundle_in(
        &node.request_context(),
        &session(2, key),
        command,
        bundle,
        Default::default(),
    ))
}

#[test]
fn queue_head_rebase_lands_complete_series_and_recovers_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let f = fixture(&scratch.0, format, 0);
        let epoch = protect(&f.node, true);
        enqueue(&f);
        let candidate = prepare(&f, epoch);
        let command = offer(&candidate, epoch);
        let inspected = f
            .node
            .runtime()
            .block_on(f.node.inspect_pull_request_rebase_bundle_in(
                &f.node.request_context(),
                &subject(&f, epoch),
                f.base,
                candidate.plan.commit,
                &candidate.bundle,
                &RefVisibility::new(),
                None,
                &Default::default(),
            ))
            .unwrap();
        assert_eq!(inspected.commits.len(), 2);
        assert_eq!(inspected.commits[0].parent, f.target);
        assert_eq!(inspected.commits[1].parent, inspected.commits[0].id);
        assert_eq!(inspected.commits[1].id, command.merge.merge_commit);
        assert_eq!(queued(&f.node).version, AggregateVersion::FIRST);
        let before = snapshot(&f.node);
        let original = publish(&f.node, &command, &candidate.bundle, b"queue-rebase").unwrap();
        committed(&original.1);
        let after = snapshot(&f.node);
        assert_eq!(
            after.basis().generation().get(),
            before.basis().generation().get() + 1
        );
        let mut expected_refs = before.snapshot().refs.clone();
        expected_refs.insert(target_ref(), candidate.plan.commit);
        assert_eq!(after.snapshot().refs, expected_refs);
        assert_eq!(after.snapshot().refs[&source_ref()], f.source);
        assert_eq!(
            after.snapshot().outbox.len(),
            before.snapshot().outbox.len() + 1
        );
        assert_eq!(
            f.node
                .read_git_object(candidate.plan.tree)
                .unwrap()
                .payload(),
            f.expected_tree
        );
        for commit in &inspected.commits {
            assert_eq!(
                f.node.read_git_object(commit.id).unwrap().payload(),
                commit.body
            );
        }
        let queue = queued(&f.node);
        assert_eq!(queue.version.get(), 3);
        assert!(queue.is_empty());
        assert!(queue.active_batch.is_none());
        let history = f
            .node
            .runtime()
            .block_on(f.node.snapshot_history_in(&f.node.request_context()))
            .unwrap();
        let decision = history.last().unwrap();
        assert_eq!(decision.batch.decisions.len(), 1);
        assert_eq!(decision.batch.committed_rcrs.len(), 1);
        assert_eq!(decision.batch.committed_rcrs[0].tx_id, original.0);
        assert_eq!(decision.forge_events.len(), 3);
        assert_eq!(
            decision
                .forge_events
                .iter()
                .map(|event| event.version.get())
                .collect::<Vec<_>>(),
            [2, 2, 3],
        );
        assert_eq!(
            decision.forge_events[1].payload,
            ForgeEventPayload::MergeCommittedNative(command.merge.clone()),
        );
        let ForgeEventPayload::MergeQueueChangedNative(formed) = &decision.forge_events[0].payload
        else {
            panic!("queue formation must precede the PR merge");
        };
        let ForgeEventPayload::MergeQueueChangedNative(landed) = &decision.forge_events[2].payload
        else {
            panic!("queue completion must share the PR merge decision");
        };
        let QueueAction::BatchFormed { batch_id, entries } = &formed.action else {
            panic!("missing queue formation");
        };
        assert_eq!(entries, &[PullRequestNumber::FIRST]);
        assert!(matches!(
            &landed.action,
            QueueAction::BatchLanded { batch_id: end, entries: completed, target_tip }
                if end == batch_id && completed == entries && *target_tip == candidate.plan.commit
        ));
        assert_eq!(
            publish(&f.node, &command, &[], b"queue-rebase").unwrap(),
            original
        );
        assert_eq!(snapshot(&f.node).basis(), after.basis());
        f.node.shutdown().unwrap();
        let mut reopened = OneNode::open_existing(config(&scratch.0, format)).unwrap();
        // Recovery precedes service, queue/head freshness and bundle intake.
        assert_eq!(
            publish(&reopened, &command, &[], b"queue-rebase").unwrap(),
            original
        );
        let mut changed = command.clone();
        changed.expected_version = AggregateVersion::try_new(3).unwrap();
        assert!(publish(&reopened, &changed, &[], b"queue-rebase").is_err());
        reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
        assert_eq!(snapshot(&reopened).basis(), after.basis());
        assert!(queued(&reopened).is_empty());
        reopened.shutdown().unwrap();
    }
}

#[test]
fn queue_rebase_rejects_non_linear_series_method_substitution_and_cancelled_intake() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let f = fixture(&scratch.0, format, 0);
        enqueue(&f);
        let candidate = prepare(&f, PolicyEpoch::FIRST);
        let command = offer(&candidate, PolicyEpoch::FIRST);
        let (malformed_id, malformed) = nonlinear_bundle(&f, &candidate);
        let mut bad = command.clone();
        bad.merge.merge_commit = malformed_id;
        let before = snapshot(&f.node);
        let before_queue = queued(&f.node);
        // Omitting an old bundle is useful only for a previously decided key.
        // A new attempt must not seal or publish without complete intake.
        assert!(publish(&f.node, &command, &[], b"queue-empty-then-cancelled").is_err());
        assert_eq!(snapshot(&f.node).basis(), before.basis());
        assert_eq!(queued(&f.node), before_queue);
        assert_unplaced(&f, &candidate);
        let denied = publish(&f.node, &bad, &malformed, b"queue-nonlinear").unwrap();
        refused(&denied.1, RefusalCode::EvidenceInvalid);
        unchanged_effects(&before, &snapshot(&f.node));
        assert_eq!(queued(&f.node), before_queue);
        assert!(f.node.read_git_object(malformed_id).is_err());
        assert_unplaced(&f, &candidate);
        assert_eq!(
            publish(&f.node, &bad, &[], b"queue-nonlinear").unwrap(),
            denied
        );

        let squash = QueueSquashLandingCommand {
            number: command.number,
            expected_version: command.expected_version,
            expected_policy_epoch: command.expected_policy_epoch,
            pull_request: command.pull_request,
            expected_pull_request_version: command.expected_pull_request_version,
            merge: command.merge.clone(),
        };
        let wrong = f
            .node
            .runtime()
            .block_on(f.node.receive_queue_squash_bundle_in(
                &f.node.request_context(),
                &session(2, b"queue-method"),
                &squash,
                &candidate.bundle,
                Default::default(),
            ))
            .unwrap();
        refused(&wrong.1, RefusalCode::EvidenceInvalid);
        let two_parent = QueueCandidateLandingCommand {
            number: command.number,
            expected_version: command.expected_version,
            expected_policy_epoch: command.expected_policy_epoch,
            pull_request: command.pull_request,
            expected_pull_request_version: command.expected_pull_request_version,
            merge: command.merge.clone(),
        };
        let wrong = f
            .node
            .runtime()
            .block_on(f.node.land_queue_head_bundle_durable_in(
                &f.node.request_context(),
                &session(2, b"queue-two-parent"),
                &two_parent,
                &candidate.bundle,
                Default::default(),
            ))
            .unwrap();
        refused(&wrong.1, RefusalCode::EvidenceInvalid);
        let settled = snapshot(&f.node);
        assert!(publish(&f.node, &command, &candidate.bundle, b"queue-method").is_err());
        assert!(publish(&f.node, &command, &candidate.bundle, b"queue-two-parent").is_err());
        assert!(publish(&f.node, &command, &candidate.bundle, b"queue-nonlinear").is_err());
        assert_eq!(snapshot(&f.node).basis(), settled.basis());
        assert_eq!(queued(&f.node), before_queue);
        assert_unplaced(&f, &candidate);

        let request = f.node.request_context();
        request.cancel();
        assert!(
            f.node
                .runtime()
                .block_on(f.node.receive_queue_rebase_bundle_in(
                    &request,
                    &session(2, b"queue-empty-then-cancelled"),
                    &command,
                    &candidate.bundle,
                    Default::default(),
                ))
                .is_err()
        );
        assert!(
            f.node
                .runtime()
                .block_on(f.node.receive_queue_rebase_bundle_in(
                    &f.node.request_context(),
                    &LoopbackReceiveSession::anonymous(),
                    &command,
                    &candidate.bundle,
                    Default::default(),
                ))
                .is_err()
        );
        assert_eq!(snapshot(&f.node).basis(), settled.basis());
        assert_unplaced(&f, &candidate);
        committed(
            &publish(
                &f.node,
                &command,
                &candidate.bundle,
                b"queue-empty-then-cancelled",
            )
            .unwrap()
            .1,
        );
        f.node.shutdown().unwrap();
    }
}

#[test]
fn queue_rebase_rechecks_queue_pr_policy_source_and_target_without_partial_publication() {
    for movement in 0..5 {
        let scratch = Scratch::new();
        let f = fixture(&scratch.0, GitHashAlgorithm::Sha256, 0);
        enqueue(&f);
        let candidate = prepare(&f, PolicyEpoch::FIRST);
        let command = offer(&candidate, PolicyEpoch::FIRST);
        match movement {
            0 => {
                let withdrawal = QueueCommand {
                    number: QueueNumber::FIRST,
                    target_ref: target_ref(),
                    expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    action: QueueCommandAction::Dequeue {
                        pull_request: PullRequestNumber::FIRST,
                        reason: DequeueReason::Withdrawn,
                    },
                };
                let (_, result) = f
                    .node
                    .runtime()
                    .block_on(f.node.admit_queue_durable_in(
                        &f.node.request_context(),
                        &session(2, b"withdraw-queued-pr"),
                        &withdrawal,
                        Default::default(),
                    ))
                    .unwrap();
                committed(&result);
            }
            1 => {
                let mut data = f.data.clone();
                data.title = "Changed after rebase preparation".into();
                let update = PullRequestCommand {
                    number: PullRequestNumber::FIRST,
                    expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                    action: PullRequestAction::Update,
                    data,
                };
                let (_, result) = f
                    .node
                    .runtime()
                    .block_on(f.node.admit_pull_request_durable_in(
                        &f.node.request_context(),
                        &session(1, b"update-pr"),
                        &update,
                        Default::default(),
                    ))
                    .unwrap();
                committed(&result);
            }
            2 => {
                protect(&f.node, true);
            }
            _ => {
                let (name, old, new) = if movement == 3 {
                    (source_ref(), f.source, f.next_source)
                } else {
                    (target_ref(), f.target, f.next_target)
                };
                let result = f
                    .node
                    .runtime()
                    .block_on(f.node.admit_branch_updates_durable_in(
                        &f.node.request_context(),
                        &session(1, b"advance-branch"),
                        &[RefCommand {
                            name,
                            expected_old: ExpectedOld::Exactly(old),
                            proposed_new: ProposedNew::Update(new),
                            force: false,
                        }],
                        Default::default(),
                    ))
                    .unwrap();
                committed(&result.commands[0].terminal);
            }
        }
        let before = snapshot(&f.node);
        let before_queue = queued(&f.node);
        let denied = publish(&f.node, &command, &candidate.bundle, b"stale-queue-rebase").unwrap();
        refused(
            &denied.1,
            if movement < 3 {
                RefusalCode::EvidenceStale
            } else {
                RefusalCode::TargetRefMoved
            },
        );
        unchanged_effects(&before, &snapshot(&f.node));
        assert_eq!(queued(&f.node), before_queue);
        assert_unplaced(&f, &candidate);
        let settled = snapshot(&f.node);
        assert_eq!(
            publish(&f.node, &command, &[], b"stale-queue-rebase").unwrap(),
            denied
        );
        assert_eq!(snapshot(&f.node).basis(), settled.basis());
        f.node.shutdown().unwrap();
    }
}

#[test]
fn queue_rebase_protects_intermediate_paths_and_requires_the_complete_series_review() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let f = fixture(&scratch.0, format, 0);
        let protection = ProtectionCommand {
            expected_version: ExpectedVersion::NewStream,
            expected_epoch: PolicyEpoch::FIRST,
            protection: ReviewProtection {
                administrators: vec![actor(1)],
                ref_policy: None,
                branches: vec![ProtectedBranch {
                    name: target_ref(),
                    reviewers: Vec::new(),
                    required_approvals: 0,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    require_merge_queue: true,
                    path_reviews: vec![PathReviewRule {
                        path: b"zz-private".to_vec(),
                        scope: PathReviewScope::Exact,
                        reviewers: vec![actor(3)],
                        required_approvals: 1,
                    }],
                    allowed_merge_methods: Default::default(),
                    approval_survival: Default::default(),
                    require_authenticated_reviewers: false,
                }],
            },
        };
        let (_, installed) = f
            .node
            .runtime()
            .block_on(f.node.admit_review_protection_durable_in(
                &f.node.request_context(),
                &session(1, b"protect-transient-path"),
                &protection,
                Default::default(),
            ))
            .unwrap();
        committed(&installed);
        let epoch = PolicyEpoch::FIRST.next().unwrap();
        enqueue(&f);
        let mut candidate = prepare(&f, epoch);
        let transient = add_transient_path(&f, &mut candidate);
        let command = offer(&candidate, epoch);
        let inspected = f
            .node
            .runtime()
            .block_on(f.node.inspect_pull_request_rebase_bundle_in(
                &f.node.request_context(),
                &subject(&f, epoch),
                f.base,
                candidate.plan.commit,
                &candidate.bundle,
                &RefVisibility::new(),
                None,
                &Default::default(),
            ))
            .unwrap();
        assert!(
            inspected.comparisons[0]
                .entries
                .iter()
                .all(|entry| entry.path != b"zz-private")
        );
        assert!(inspected.comparisons[1..].iter().all(|comparison| {
            comparison
                .entries
                .iter()
                .any(|entry| entry.path == b"zz-private")
        }));
        assert_eq!(
            candidate.plan.tree,
            git_object_id(format, GitObjectKind::Tree, &f.expected_tree)
        );
        let before = snapshot(&f.node);
        let original_queue = queued(&f.node);
        let rejected = publish(
            &f.node,
            &command,
            &candidate.bundle,
            b"transient-unreviewed",
        )
        .unwrap();
        refused(&rejected.1, RefusalCode::EvidenceMissing);
        unchanged_effects(&before, &snapshot(&f.node));
        assert_eq!(queued(&f.node), original_queue);
        assert_unplaced(&f, &candidate);
        assert!(f.node.read_git_object(transient).is_err());
        vote(
            &f.node,
            &review(&f, &candidate, epoch),
            Some(&candidate.bundle),
            b"review-transient-series",
        );
        assert_eq!(
            publish(
                &f.node,
                &command,
                &candidate.bundle,
                b"transient-unreviewed"
            )
            .unwrap(),
            rejected
        );
        committed(
            &publish(&f.node, &command, &candidate.bundle, b"transient-reviewed")
                .unwrap()
                .1,
        );
        assert_eq!(
            f.node.read_git_object(transient).unwrap().payload(),
            b"temporary privileged content\n"
        );
        assert_eq!(
            f.node
                .read_git_object(candidate.plan.tree)
                .unwrap()
                .payload(),
            f.expected_tree
        );
        assert_eq!(snapshot(&f.node).snapshot().refs[&source_ref()], f.source);
        assert!(queued(&f.node).is_empty());
        f.node.shutdown().unwrap();
    }
}

#[test]
fn queue_rebase_requires_exact_candidate_checks_and_preserves_missing_check_refusal() {
    let scratch = Scratch::new();
    let f = fixture(&scratch.0, GitHashAlgorithm::Sha256, 0);
    let protection = ProtectionCommand {
        expected_version: ExpectedVersion::NewStream,
        expected_epoch: PolicyEpoch::FIRST,
        protection: ReviewProtection {
            administrators: vec![actor(1)],
            ref_policy: None,
            branches: vec![ProtectedBranch {
                name: target_ref(),
                require_merge_queue: true,
                path_reviews: Vec::new(),
                reviewers: Vec::new(),
                required_approvals: 0,
                required_checks: Vec::new(),
                required_candidate_checks: vec![RequiredCandidateWorkflowCheck {
                    publisher: actor(2),
                    graph_root: [0x85; 32],
                    job: "test".into(),
                }],
                allowed_merge_methods: Default::default(),
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            }],
        },
    };
    let (_, installed) = f
        .node
        .runtime()
        .block_on(f.node.admit_review_protection_durable_in(
            &f.node.request_context(),
            &session(1, b"require-rebase-check"),
            &protection,
            Default::default(),
        ))
        .unwrap();
    committed(&installed);
    let epoch = PolicyEpoch::FIRST.next().unwrap();
    enqueue(&f);
    let candidate = prepare(&f, epoch);
    let command = offer(&candidate, epoch);
    let before = snapshot(&f.node);
    let original_queue = queued(&f.node);
    let denied = publish(
        &f.node,
        &command,
        &candidate.bundle,
        b"missing-rebase-check",
    )
    .unwrap();
    refused(&denied.1, RefusalCode::ProtectedRefTransitionDenied);
    unchanged_effects(&before, &snapshot(&f.node));
    assert_eq!(queued(&f.node), original_queue);
    assert_unplaced(&f, &candidate);
    let after = snapshot(&f.node);
    assert_eq!(
        publish(&f.node, &command, &[], b"missing-rebase-check").unwrap(),
        denied
    );
    assert_eq!(snapshot(&f.node).basis(), after.basis());
    f.node.shutdown().unwrap();
}
