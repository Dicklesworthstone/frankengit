//! Exact queue-head squash through actual native objects and durable authority.
use super::*;
use fgit_admission::merge::native::NativeMergeMethod;
use fgit_admission::merge::native::queue::QueueSquashLandingCommand;
use fgit_forge::event::protection::RequiredCandidateWorkflowCheck;

fn prepare(
    node: &OneNode,
    subject: &ReviewSubject,
    queue_version: u64,
    profile: MergeProfile,
) -> Result<PreparedQueueHeadBundle, NodeWorkspaceRefusal> {
    node.runtime()
        .block_on(node.prepare_queue_head_bundle_with_options_in(
            &node.request_context(),
            QueueNumber::FIRST,
            version(queue_version),
            subject,
            &RefVisibility::new(),
            &metadata(),
            PreparationLimits::default(),
            profile,
            MergeCommitStyle::Squash,
        ))
}

fn offer(prepared: &PreparedQueueHeadBundle) -> QueueSquashLandingCommand {
    let MergePreparation::Clean(plan) = &prepared.outcome else {
        panic!("expected a clean native squash candidate");
    };
    assert_eq!(plan.style, MergeCommitStyle::Squash);
    QueueSquashLandingCommand {
        number: prepared.number,
        expected_version: prepared.expected_version,
        expected_policy_epoch: prepared.subject.policy_epoch,
        pull_request: prepared.subject.pull_request,
        expected_pull_request_version: prepared.subject.pull_request_version,
        merge: CandidateBinding {
            merge_base: plan.base,
            commit: plan.commit,
        }
        .merge(&prepared.subject),
    }
}

fn publish(
    node: &OneNode,
    command: &QueueSquashLandingCommand,
    bundle: &[u8],
    key: &str,
) -> Result<(TxId, TerminalOutcome), NodeWorkspaceRefusal> {
    node.runtime().block_on(node.receive_queue_squash_bundle_in(
        &node.request_context(),
        &session(key),
        command,
        bundle,
        AdmissionLimits::default(),
    ))
}

fn refused(
    node: &OneNode,
    command: &QueueSquashLandingCommand,
    bundle: &[u8],
    key: &str,
    expected: RefusalCode,
) -> (TxId, TerminalOutcome) {
    let before = snapshot(node);
    let queued = read(node, 1, None).queue;
    let result = publish(node, command, bundle, key).unwrap();
    assert!(
        matches!(result.1.outcome, DecisionOutcome::Refused { code, .. } if code == expected),
        "expected {expected:?}: {result:?}"
    );
    unchanged_publication(&before, &snapshot(node));
    assert_eq!(read(node, 1, None).queue, queued);
    result
}

#[test]
fn squash_readiness_waits_without_sealing_and_preserves_the_exact_method() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, pulls, _, _) = fixture(format, false);
        let reviewer = PrincipalId::from_bytes([0xa5; 16]);
        let mut rule = super::super::protection::queue_only(pulls[0].data.target_ref.clone());
        rule.required_approvals = 1;
        rule.reviewers = vec![reviewer];
        protect(&node, vec![rule], "squash-readiness-review-policy");
        let prepared = prepare(
            &node,
            &subject(&node, &pulls[0]),
            1,
            MergeProfile::PathMergeV1,
        )
        .unwrap();
        let offered = offer(&prepared);
        super::readiness::publish_candidate_to_ci(&node, &prepared);
        let inspect = || {
            node.runtime()
                .block_on(node.inspect_queue_head_squash_in(
                    &node.request_context(),
                    &session("squash-readiness-landing"),
                    &offered,
                ))
                .unwrap()
        };
        let before = snapshot(&node);
        let waiting = inspect();
        assert_eq!(waiting.refusal, Some(RefusalCode::EvidenceMissing));
        assert_eq!(inspect(), waiting);
        assert_eq!(snapshot(&node).basis(), before.basis());
        super::readiness::assert_unsubmitted(&node, waiting.tx_id);

        let approval = CandidateReviewCommand {
            review: ReviewCommand {
                expected_version: ExpectedVersion::NewStream,
                subject: prepared.subject.clone(),
                decision: ReviewDecision::Approve,
                reason: "Independent review of the exact stored squash candidate".into(),
            },
            candidate: CandidateBinding {
                merge_base: offered.merge.base_tip,
                commit: offered.merge.merge_commit,
            },
        };
        accepted(
            node.runtime()
                .block_on(node.admit_candidate_review_durable_in(
                    &node.request_context(),
                    &LoopbackReceiveSession::authenticated(
                        reviewer,
                        IdempotencyKey::new(b"squash-readiness-approve".to_vec()).unwrap(),
                    ),
                    &approval,
                    prepared.bundle.as_deref(),
                    AdmissionLimits::default(),
                )),
        );
        let before = snapshot(&node);
        let ready = inspect();
        assert_eq!(ready.refusal, None);
        assert_eq!(ready.tx_id, waiting.tx_id);
        assert_ne!(ready.basis, waiting.basis);
        assert_eq!(snapshot(&node).basis(), before.basis());
        super::readiness::assert_unsubmitted(&node, ready.tx_id);

        let wrong_method = QueueCandidateLandingCommand {
            number: offered.number,
            expected_version: offered.expected_version,
            expected_policy_epoch: offered.expected_policy_epoch,
            pull_request: offered.pull_request,
            expected_pull_request_version: offered.expected_pull_request_version,
            merge: offered.merge.clone(),
        };
        let wrong = node
            .runtime()
            .block_on(node.inspect_queue_head_candidate_in(
                &node.request_context(),
                &session("squash-readiness-landing"),
                &wrong_method,
            ))
            .unwrap();
        assert_eq!(wrong.refusal, Some(RefusalCode::EvidenceInvalid));
        assert_ne!(wrong.tx_id, ready.tx_id);
        super::readiness::assert_unsubmitted(&node, wrong.tx_id);

        let cancelled = node.request_context();
        cancelled.authority().cancel();
        assert!(
            node.runtime()
                .block_on(node.inspect_queue_head_squash_in(
                    &cancelled,
                    &session("squash-readiness-landing"),
                    &offered,
                ))
                .is_err()
        );
        assert_eq!(snapshot(&node).basis(), before.basis());
        super::readiness::assert_unsubmitted(&node, ready.tx_id);
        let landed = committed(
            publish(
                &node,
                &offered,
                prepared.bundle.as_deref().unwrap(),
                "squash-readiness-landing",
            )
            .unwrap(),
        );
        assert_eq!(landed.0, ready.tx_id);
        assert_eq!(
            snapshot(&node).snapshot().refs[&offered.merge.target_ref],
            offered.merge.merge_commit
        );
        assert!(read(&node, 1, None).queue.unwrap().is_empty());
        node.shutdown().unwrap();
    }
}

#[test]
fn squash_queue_head_preserves_both_trees_and_lands_as_one_recoverable_decision() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (scratch, node, pulls, base, _) = fixture(format, false);
        accepted(apply(&node, &enqueue(1, 1, &pulls[1], 0), "queue-second"));
        protect(
            &node,
            vec![super::super::protection::queue_only(
                pulls[0].data.target_ref.clone(),
            )],
            "squash-requires-queue",
        );
        let before = snapshot(&node);
        let selected = subject(&node, &pulls[0]);
        let prepared = prepare(&node, &selected, 2, MergeProfile::PathMergeV1).unwrap();
        let repeated = prepare(&node, &selected, 2, MergeProfile::PathMergeV1).unwrap();
        assert_eq!(prepared.source_head, before.basis().id());
        assert_eq!(prepared.subject, selected);
        assert_eq!(prepared.outcome, repeated.outcome);
        assert_eq!(prepared.bundle, repeated.bundle);
        assert_eq!(snapshot(&node).basis(), before.basis());
        let offered = offer(&prepared);
        assert_eq!(offered.merge.base_tip, base);
        assert_ne!(offered.merge.merge_commit, offered.merge.source_tip);
        assert_ne!(offered.merge.merge_commit, offered.merge.target_tip_before);
        assert!(node.read_git_object(offered.merge.merge_commit).is_err());
        let ordinary = node
            .runtime()
            .block_on(node.apply_merge_bundle_with_method_durable_in(
                &node.request_context(),
                actor(),
                b"squash-plain-bypass",
                offered.pull_request,
                ExpectedVersion::Exactly(offered.expected_pull_request_version),
                &offered.merge,
                prepared.bundle.as_deref().unwrap(),
                NativeMergeMethod::Squash,
            ))
            .unwrap();
        assert!(
            matches!(
                ordinary.1.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ProtectedRefTransitionDenied,
                    ..
                }
            ),
            "{ordinary:?}"
        );
        unchanged_publication(&before, &snapshot(&node));
        assert!(node.read_git_object(offered.merge.merge_commit).is_err());
        let pinned = read(&node, 1, None);
        let original = committed(
            publish(
                &node,
                &offered,
                prepared.bundle.as_deref().unwrap(),
                "land-divergent",
            )
            .unwrap(),
        );
        let after = snapshot(&node);
        let mut expected_refs = before.snapshot().refs.clone();
        expected_refs.insert(offered.merge.target_ref.clone(), offered.merge.merge_commit);
        assert_eq!(after.snapshot().refs, expected_refs);
        assert_eq!(
            after.snapshot().outbox.len(),
            before.snapshot().outbox.len() + 1
        );
        let MergePreparation::Clean(plan) = &prepared.outcome else {
            unreachable!();
        };
        for object in &plan.objects {
            assert_eq!(
                node.read_git_object(object.id).unwrap().payload(),
                object.body.as_slice()
            );
            assert!(
                after
                    .selected_closure()
                    .closure()
                    .objects()
                    .contains(&object.id)
            );
        }
        let commit = node.read_git_object(plan.commit).unwrap();
        let body = std::str::from_utf8(commit.payload()).unwrap();
        assert!(body.starts_with(&format!(
            "tree {}\nparent {}\n",
            plan.tree, offered.merge.target_tip_before
        )));
        assert_eq!(
            body.lines()
                .filter(|line| line.starts_with("parent "))
                .count(),
            1
        );
        let tree = node.read_git_object(plan.tree).unwrap();
        for path in [b"base.txt\0".as_slice(), b"source.txt\0", b"target.txt\0"] {
            assert!(
                tree.payload()
                    .windows(path.len())
                    .any(|window| window == path)
            );
        }
        let queue = read(&node, 1, None).queue.unwrap();
        assert_eq!(queue.version, version(4));
        assert_eq!(queue.deterministic_order(), vec![pulls[1].number]);
        assert!(queue.active_batch.is_none());
        assert_eq!(read(&node, 1, Some(pinned.source_head)), pinned);
        let history = node
            .runtime()
            .block_on(node.snapshot_history_in(&node.request_context()))
            .unwrap();
        let decision = history.last().unwrap();
        assert_eq!(decision.batch.decisions.len(), 1);
        assert_eq!(decision.batch.committed_rcrs.len(), 1);
        assert_eq!(decision.forge_events.len(), 3);
        assert_eq!(decision.forge_events[0].version, version(3));
        assert_eq!(decision.forge_events[1].version, version(2));
        assert_eq!(decision.forge_events[2].version, version(4));
        assert_eq!(
            decision.forge_events[1].payload,
            ForgeEventPayload::MergeCommittedNative(offered.merge.clone())
        );
        let head = after.basis().id();
        node.shutdown().unwrap();
        let mut reopened = OneNode::open_existing(scratch.config(format)).unwrap();
        // The original terminal result does not need service or candidate bytes.
        assert_eq!(
            publish(&reopened, &offered, b"lost bundle", "land-divergent").unwrap(),
            original
        );
        let mut changed = offered.clone();
        changed.expected_version = version(5);
        assert!(publish(&reopened, &changed, b"", "land-divergent").is_err());
        reopened.bring_into_service(HeadGeneration::FIRST).unwrap();
        assert_eq!(snapshot(&reopened).basis().id(), head);
        assert_eq!(read(&reopened, 1, Some(pinned.source_head)), pinned);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn squash_landing_preserves_queue_pr_policy_and_live_target_guards() {
    let (_scratch, node, pulls, _, advanced) = fixture(GitHashAlgorithm::Sha256, false);
    let prepared = prepare(
        &node,
        &subject(&node, &pulls[0]),
        1,
        MergeProfile::PathMergeV1,
    )
    .unwrap();
    let mut offered = offer(&prepared);
    let original_command = offered.clone();
    let bytes = prepared.bundle.unwrap();
    accepted(apply(&node, &enqueue(1, 1, &pulls[1], 0), "queue-second"));
    let stale_queue = refused(
        &node,
        &offered,
        &bytes,
        "stale-queue",
        RefusalCode::EvidenceStale,
    );
    offered.expected_version = version(2);
    let mut wrong_head = offered.clone();
    wrong_head.pull_request = pulls[1].number;
    wrong_head.merge.source_ref = pulls[1].data.source_ref.clone();
    refused(
        &node,
        &wrong_head,
        &bytes,
        "non-head",
        RefusalCode::ProtectedRefTransitionDenied,
    );
    let mut changed = pulls[0].clone();
    changed.expected_version = ExpectedVersion::Exactly(AggregateVersion::FIRST);
    changed.action = PullRequestAction::Update;
    changed.data.title = "Updated exact PR observation".into();
    apply_pull(&node, &changed, "update-pr");
    refused(
        &node,
        &offered,
        &bytes,
        "stale-pr",
        RefusalCode::EvidenceStale,
    );
    offered.expected_pull_request_version = version(2);
    let epoch = protect(&node, Vec::new(), "new-policy");
    refused(
        &node,
        &offered,
        &bytes,
        "stale-policy",
        RefusalCode::EvidenceStale,
    );
    offered.expected_policy_epoch = epoch;
    let changed = node
        .runtime()
        .block_on(node.admit_branch_updates_durable_in(
            &node.request_context(),
            &session("move-target"),
            &[RefCommand {
                name: offered.merge.target_ref.clone(),
                expected_old: ExpectedOld::Exactly(offered.merge.target_tip_before),
                proposed_new: ProposedNew::Update(advanced),
                force: false,
            }],
            AdmissionLimits::default(),
        ))
        .unwrap();
    for result in changed.commands {
        committed((result.tx_id, result.terminal));
    }
    refused(
        &node,
        &offered,
        &bytes,
        "target-moved",
        RefusalCode::TargetRefMoved,
    );
    assert_eq!(
        publish(&node, &original_command, b"", "stale-queue").unwrap(),
        stale_queue
    );
    node.shutdown().unwrap();
}

#[test]
fn malformed_unauthenticated_and_cancelled_squashes_never_escape_private_quarantine() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, pulls, _, _) = fixture(format, false);
        let prepared = prepare(
            &node,
            &subject(&node, &pulls[0]),
            1,
            MergeProfile::PathMergeV1,
        )
        .unwrap();
        let offered = offer(&prepared);
        let bytes = prepared.bundle.unwrap();
        let mut corrupt = bytes.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        let before = snapshot(&node);
        assert!(publish(&node, &offered, &corrupt, "malformed").is_err());
        assert!(
            node.runtime()
                .block_on(node.receive_queue_squash_bundle_in(
                    &node.request_context(),
                    &LoopbackReceiveSession::anonymous(),
                    &offered,
                    &bytes,
                    AdmissionLimits::default(),
                ))
                .is_err()
        );
        let request = node.request_context();
        request.authority().cancel();
        assert!(
            node.runtime()
                .block_on(node.receive_queue_squash_bundle_in(
                    &request,
                    &session("cancelled"),
                    &offered,
                    &bytes,
                    AdmissionLimits::default(),
                ))
                .is_err()
        );
        assert_eq!(snapshot(&node).basis(), before.basis());
        assert!(node.read_git_object(offered.merge.merge_commit).is_err());
        assert_eq!(
            fs::read_dir(node.storage_root().join("staging"))
                .unwrap()
                .count(),
            0
        );
        committed(publish(&node, &offered, &bytes, "permitted-twin").unwrap());
        node.shutdown().unwrap();
    }
}

#[test]
fn squash_landing_requires_an_approval_for_the_actual_prepared_candidate() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, pulls, _, _) = fixture(format, false);
        let reviewer = PrincipalId::from_bytes([0xa4; 16]);
        protect(
            &node,
            vec![ProtectedBranch {
                path_reviews: Vec::new(),
                required_candidate_checks: Vec::new(),
                require_merge_queue: true,
                name: pulls[0].data.target_ref.clone(),
                required_approvals: 1,
                reviewers: vec![reviewer],
                required_checks: Vec::new(),
                allowed_merge_methods: Default::default(),
                approval_survival: Default::default(),
                require_authenticated_reviewers: false,
            }],
            "candidate-review-policy",
        );
        let prepared = prepare(
            &node,
            &subject(&node, &pulls[0]),
            1,
            MergeProfile::PathMergeV1,
        )
        .unwrap();
        let offered = offer(&prepared);
        let bytes = prepared.bundle.unwrap();
        let missing = refused(
            &node,
            &offered,
            &bytes,
            "candidate-missing-review",
            RefusalCode::EvidenceMissing,
        );
        let approved = CandidateReviewCommand {
            review: ReviewCommand {
                expected_version: ExpectedVersion::NewStream,
                subject: prepared.subject,
                decision: ReviewDecision::Approve,
                reason: "Inspected the exact one-parent squash candidate bundle".into(),
            },
            candidate: CandidateBinding {
                merge_base: offered.merge.base_tip,
                commit: offered.merge.merge_commit,
            },
        };
        let reviewer_session = LoopbackReceiveSession::authenticated(
            reviewer,
            IdempotencyKey::new(b"approve-queue-candidate".to_vec()).unwrap(),
        );
        accepted(
            node.runtime()
                .block_on(node.admit_candidate_review_durable_in(
                    &node.request_context(),
                    &reviewer_session,
                    &approved,
                    Some(&bytes),
                    AdmissionLimits::default(),
                )),
        );
        assert_eq!(
            publish(&node, &offered, b"", "candidate-missing-review").unwrap(),
            missing,
            "later approval cannot rewrite the original terminal refusal"
        );
        committed(publish(&node, &offered, &bytes, "candidate-reviewed-land").unwrap());
        assert_eq!(
            snapshot(&node).snapshot().refs[&offered.merge.target_ref],
            offered.merge.merge_commit
        );
        assert!(read(&node, 1, None).queue.unwrap().is_empty());
        node.shutdown().unwrap();
    }
}

#[test]
fn conflicted_squash_returns_no_publishable_candidate_or_canonical_side_effect() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (_scratch, node, pulls, base, _) = fixture(format, true);
        let before = snapshot(&node);
        let prepared = prepare(
            &node,
            &subject(&node, &pulls[0]),
            1,
            MergeProfile::PathMergeV1,
        )
        .unwrap();
        let MergePreparation::Conflicted {
            base: observed,
            conflicts,
            ..
        } = prepared.outcome
        else {
            panic!("conflicting edits must not manufacture a merge result");
        };
        assert_eq!(observed, base);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, b"base.txt");
        assert!(prepared.bundle.is_none());
        assert_eq!(snapshot(&node).basis(), before.basis());
        node.shutdown().unwrap();
    }
}

#[test]
fn native_parent_shape_and_sealed_method_cannot_be_substituted_in_either_direction() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for use_squash in [false, true] {
            let (_scratch, node, pulls, _, _) = fixture(format, false);
            let selected = subject(&node, &pulls[0]);
            let prepared = if use_squash {
                prepare(&node, &selected, 1, MergeProfile::PathMergeV1)
            } else {
                super::prepare(&node, &selected, 1, MergeProfile::PathMergeV1)
            }
            .unwrap();
            let MergePreparation::Clean(plan) = &prepared.outcome else {
                panic!("expected a clean candidate");
            };
            let merge = CandidateBinding {
                merge_base: plan.base,
                commit: plan.commit,
            }
            .merge(&prepared.subject);
            let two_parent = QueueCandidateLandingCommand {
                number: prepared.number,
                expected_version: prepared.expected_version,
                expected_policy_epoch: prepared.subject.policy_epoch,
                pull_request: prepared.subject.pull_request,
                expected_pull_request_version: prepared.subject.pull_request_version,
                merge: merge.clone(),
            };
            let squash = QueueSquashLandingCommand {
                number: prepared.number,
                expected_version: prepared.expected_version,
                expected_policy_epoch: prepared.subject.policy_epoch,
                pull_request: prepared.subject.pull_request,
                expected_pull_request_version: prepared.subject.pull_request_version,
                merge,
            };
            let bundle = prepared.bundle.as_deref().unwrap();
            if use_squash {
                super::refused(
                    &node,
                    &two_parent,
                    bundle,
                    "wrong-method",
                    RefusalCode::EvidenceInvalid,
                );
                let refused_at = snapshot(&node);
                assert!(publish(&node, &squash, bundle, "wrong-method").is_err());
                assert_eq!(snapshot(&node).basis(), refused_at.basis());
                assert!(node.read_git_object(squash.merge.merge_commit).is_err());
                committed(publish(&node, &squash, bundle, "correct-method").unwrap());
            } else {
                refused(
                    &node,
                    &squash,
                    bundle,
                    "wrong-method",
                    RefusalCode::EvidenceInvalid,
                );
                let refused_at = snapshot(&node);
                assert!(super::publish(&node, &two_parent, bundle, "wrong-method").is_err());
                assert_eq!(snapshot(&node).basis(), refused_at.basis());
                assert!(node.read_git_object(two_parent.merge.merge_commit).is_err());
                committed(super::publish(&node, &two_parent, bundle, "correct-method").unwrap());
            }
            assert_eq!(
                snapshot(&node).snapshot().refs[&squash.merge.target_ref],
                squash.merge.merge_commit
            );
            assert!(read(&node, 1, None).queue.unwrap().is_empty());
            node.shutdown().unwrap();
        }
    }
}

#[test]
fn squash_required_candidate_checks_refuse_missing_evidence_and_preserve_the_decision() {
    let (_scratch, node, pulls, _, _) = fixture(GitHashAlgorithm::Sha256, false);
    let mut rule = super::super::protection::queue_only(pulls[0].data.target_ref.clone());
    rule.required_candidate_checks = vec![RequiredCandidateWorkflowCheck {
        publisher: actor(),
        graph_root: [0x84; 32],
        job: "test".into(),
    }];
    protect(&node, vec![rule], "squash-check-policy");
    let prepared = prepare(
        &node,
        &subject(&node, &pulls[0]),
        1,
        MergeProfile::PathMergeV1,
    )
    .unwrap();
    let mut offered = offer(&prepared);
    let bundle = prepared.bundle.as_deref().unwrap();
    let original_command = offered.clone();
    let denied = refused(
        &node,
        &offered,
        bundle,
        "squash-missing-check",
        RefusalCode::ProtectedRefTransitionDenied,
    );
    assert!(node.read_git_object(offered.merge.merge_commit).is_err());
    offered.expected_policy_epoch = protect(
        &node,
        vec![super::super::protection::queue_only(
            offered.merge.target_ref.clone(),
        )],
        "squash-remove-required-check",
    );
    assert_eq!(
        publish(&node, &original_command, b"", "squash-missing-check").unwrap(),
        denied
    );
    committed(publish(&node, &offered, bundle, "squash-under-new-policy").unwrap());
    node.shutdown().unwrap();
}

#[test]
fn squash_preparation_honors_limits_and_exact_rename_profile_without_publishing() {
    let (_scratch, node, pulls, _, _) = fixture(GitHashAlgorithm::Sha256, false);
    let selected = subject(&node, &pulls[0]);
    let before = snapshot(&node);
    assert!(
        node.runtime()
            .block_on(node.prepare_queue_head_bundle_with_options_in(
                &node.request_context(),
                QueueNumber::FIRST,
                version(1),
                &selected,
                &RefVisibility::new(),
                &metadata(),
                PreparationLimits {
                    max_output_bytes: 1,
                    ..Default::default()
                },
                MergeProfile::ExactRenamesV1,
                MergeCommitStyle::Squash,
            ))
            .is_err()
    );
    let prepared = prepare(&node, &selected, 1, MergeProfile::ExactRenamesV1).unwrap();
    let offered = offer(&prepared);
    assert!(node.read_git_object(offered.merge.merge_commit).is_err());
    assert_eq!(snapshot(&node).basis(), before.basis());
    node.shutdown().unwrap();
}
