//! Real native objects, file-backed authority and current-policy admission.
use super::*;
use fgit_authority::{ExpectedOld, ProposedNew, RefCommand};
use fgit_forge::event::protection::{ProtectedBranch, ProtectionCommand, ReviewProtection};
use fgit_forge::event::review::DismissReviewCommand;

#[path = "dismissal_races.rs"]
mod races;

fn install_policy(
    f: &mut Fixture,
    administrators: &[u8],
    reviewers: &[u8],
    required_approvals: u16,
    who: u8,
    key: &str,
) {
    let request = f.node.request_context();
    let current = f
        .node
        .runtime()
        .block_on(f.node.read_review_protection_in(&request))
        .unwrap();
    let command = ProtectionCommand {
        expected_version: current
            .version()
            .map(ExpectedVersion::Exactly)
            .unwrap_or(ExpectedVersion::NewStream),
        expected_epoch: current.policy_epoch,
        protection: ReviewProtection {
            ref_policy: None,
            administrators: administrators.iter().copied().map(actor).collect(),
            branches: if reviewers.is_empty() {
                Vec::new()
            } else {
                vec![ProtectedBranch {
                    name: target(),
                    reviewers: reviewers.iter().copied().map(actor).collect(),
                    required_approvals,
                    required_checks: Vec::new(),
                    required_candidate_checks: Vec::new(),
                    path_reviews: Vec::new(),
                    require_merge_queue: false,
                    allowed_merge_methods: Default::default(),
                    approval_survival: Default::default(),
                    require_authenticated_reviewers: false,
                }]
            },
        },
    };
    committed(
        &f.node
            .runtime()
            .block_on(f.node.admit_review_protection_durable_in(
                &request,
                &session(who, key),
                &command,
                AdmissionLimits::default(),
            ))
            .unwrap(),
    );
    f.command.review.subject.policy_epoch = snapshot(&f.node).basis().body().policy_epoch;
}

fn dismissal_command(f: &Fixture, reviewer: u8) -> DismissReviewCommand {
    DismissReviewCommand {
        expected_version: AggregateVersion::FIRST,
        reviewer: actor(reviewer),
        subject: f.command.review.subject.clone(),
        candidate: Some(f.command.candidate),
        policy_epoch: snapshot(&f.node).basis().body().policy_epoch,
        reason: "Dismiss the exact superseded review after administrator inspection".into(),
    }
}

fn dismiss(
    node: &OneNode,
    command: &DismissReviewCommand,
    administrator: u8,
    key: &str,
) -> Result<(TxId, TerminalOutcome), NodeReceiveTransportRefusal> {
    let request = node.request_context();
    node.runtime()
        .block_on(node.admit_review_dismissal_durable_in(
            &request,
            &session(administrator, key),
            command,
            AdmissionLimits::default(),
        ))
}

fn refused(result: &(TxId, TerminalOutcome), code: RefusalCode) {
    assert!(
        matches!(result.1.outcome, DecisionOutcome::Refused { code: actual, .. } if actual == code),
        "{result:?}"
    );
}

#[test]
fn administrator_dismissal_removes_approval_and_a_new_reviewer_vote_restores_it_after_restart() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut f = fixture(&scratch, format);
        install_policy(&mut f, &[1], &[3], 1, 1, "install");
        committed(&vote(&f.node, &f.command, Some(&f.bundle), 3, "approve").unwrap());
        let original = page(&f.node, None, 100, None).unwrap();
        let command = dismissal_command(&f, 3);
        let before = snapshot(&f.node);
        refused(
            &dismiss(&f.node, &command, 4, "not-administrator").unwrap(),
            RefusalCode::ProtectedRefTransitionDenied,
        );
        assert_eq!(
            page(&f.node, None, 100, None).unwrap().reviews,
            original.reviews
        );
        let accepted = committed(&dismiss(&f.node, &command, 1, "dismiss").unwrap());
        code_unchanged(&before, &snapshot(&f.node));
        assert!(f.node.read_git_object(f.command.candidate.commit).is_err());
        let rows = page(&f.node, None, 100, None).unwrap();
        assert_eq!(rows.reviews[0].version.get(), 2);
        assert_eq!(rows.reviews[0].event.reviewer, actor(3));
        assert_eq!(rows.reviews[0].event.actor(), actor(1));
        assert_eq!(rows.reviews[0].event.subject, command.subject);
        assert_eq!(rows.reviews[0].event.candidate, command.candidate);
        assert_eq!(rows.reviews[0].freshness, ReviewFreshness::Dismissed);
        assert_eq!(
            page(&f.node, None, 100, Some(original.source_head)).unwrap(),
            original
        );
        refused(
            &publish(
                &f.node,
                &f.command,
                &f.bundle,
                &[actor(3)],
                "dismissed-merge",
            )
            .unwrap(),
            RefusalCode::ProtectedRefTransitionDenied,
        );
        let after = snapshot(&f.node);
        assert_eq!(dismiss(&f.node, &command, 1, "dismiss").unwrap(), accepted);
        assert_eq!(snapshot(&f.node).basis(), after.basis());
        let mut changed = command.clone();
        changed.reason.push_str(" changed semantics");
        assert!(dismiss(&f.node, &changed, 1, "dismiss").is_err());
        assert_eq!(snapshot(&f.node).basis(), after.basis());
        f.node.shutdown().unwrap();
        let mut node = OneNode::open_existing(scratch.config(format)).unwrap();
        assert_eq!(dismiss(&node, &command, 1, "dismiss").unwrap(), accepted);
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let mut renewed = f.command.clone();
        renewed.review.expected_version =
            ExpectedVersion::Exactly(AggregateVersion::try_new(2).unwrap());
        committed(&vote(&node, &renewed, Some(&f.bundle), 3, "renew").unwrap());
        assert_eq!(
            page(&node, None, 100, None).unwrap().reviews[0].freshness,
            ReviewFreshness::Current
        );
        // Historical recovery never re-dismisses the newly recorded approval.
        let renewed_head = snapshot(&node);
        assert_eq!(dismiss(&node, &command, 1, "dismiss").unwrap(), accepted);
        assert_eq!(snapshot(&node).basis(), renewed_head.basis());
        committed(&publish(&node, &renewed, &f.bundle, &[actor(3)], "renewed-merge").unwrap());
        node.shutdown().unwrap();
    }
}

#[test]
fn dismissal_requires_installed_current_administration_and_exact_active_predecessor() {
    let scratch = Scratch::new();
    let mut f = fixture(&scratch, GitHashAlgorithm::Sha256);
    committed(&vote(&f.node, &f.command, Some(&f.bundle), 3, "approve").unwrap());
    let old = dismissal_command(&f, 3);
    refused(
        &dismiss(&f.node, &old, 1, "no-installed-policy").unwrap(),
        RefusalCode::ProtectedRefTransitionDenied,
    );
    install_policy(&mut f, &[1], &[], 0, 1, "install");
    // Old review epoch and current authorization epoch remain distinct.
    let mut exact = old.clone();
    exact.policy_epoch = snapshot(&f.node).basis().body().policy_epoch;
    for fault in ["epoch", "version", "reviewer", "subject", "candidate"] {
        let mut changed = exact.clone();
        match fault {
            "epoch" => changed.policy_epoch = old.policy_epoch,
            "version" => changed.expected_version = AggregateVersion::try_new(2).unwrap(),
            "reviewer" => changed.reviewer = actor(4),
            // A different, well-formed subject: the recorded review names another tip.
            "subject" => {
                let tip = changed.subject.source_tip;
                changed.subject.source_tip =
                    GitOid::from_hex(tip.algorithm(), &"7".repeat(tip.as_bytes().len() * 2))
                        .unwrap();
            }
            "candidate" => changed.candidate = None,
            _ => unreachable!(),
        }
        refused(
            &dismiss(&f.node, &changed, 1, fault).unwrap(),
            RefusalCode::EvidenceStale,
        );
        assert_eq!(
            page(&f.node, None, 100, None).unwrap().reviews[0].version,
            AggregateVersion::FIRST
        );
    }
    // A subject whose source tip equals its target is malformed rather than stale: the
    // command is rejected before admission and the review is untouched.
    let mut malformed = exact.clone();
    malformed.subject.source_tip = malformed.subject.target_tip;
    let rejected = dismiss(&f.node, &malformed, 1, "malformed-subject");
    assert!(
        matches!(
            &rejected,
            Err(NodeReceiveTransportRefusal::Admission(error))
                if matches!(
                    error.as_ref(),
                    AdmissionError::AsyncProjectionUnavailable(RefusalCode::EvidenceInvalid)
                )
        ),
        "{rejected:?}",
    );
    assert_eq!(
        page(&f.node, None, 100, None).unwrap().reviews[0].version,
        AggregateVersion::FIRST
    );
    committed(&dismiss(&f.node, &exact, 1, "exact-admin").unwrap());
    exact.expected_version = AggregateVersion::try_new(2).unwrap();
    refused(
        &dismiss(&f.node, &exact, 1, "already-dismissed").unwrap(),
        RefusalCode::EvidenceStale,
    );
    f.node.shutdown().unwrap();
}

#[test]
fn stale_closed_review_can_be_dismissed_after_source_deletion_and_recovered_after_admin_rotation() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let mut f = fixture(&scratch, format);
        committed(
            &vote(
                &f.node,
                &f.command,
                Some(&f.bundle),
                3,
                "approve-before-policy",
            )
            .unwrap(),
        );
        let mut old = dismissal_command(&f, 3);
        install_policy(&mut f, &[1], &[], 0, 1, "install");
        old.policy_epoch = snapshot(&f.node).basis().body().policy_epoch;
        let request = f.node.request_context();
        committed(
            &f.node
                .runtime()
                .block_on(f.node.admit_pull_request_durable_in(
                    &request,
                    &session(1, "close"),
                    &PullRequestCommand {
                        number: PullRequestNumber::FIRST,
                        expected_version: ExpectedVersion::Exactly(AggregateVersion::FIRST),
                        action: PullRequestAction::Close,
                        data: f.data.clone(),
                    },
                    AdmissionLimits::default(),
                ))
                .unwrap(),
        );
        let deleted = f
            .node
            .runtime()
            .block_on(f.node.admit_branch_updates_durable_in(
                &request,
                &session(1, "delete-old-source"),
                &[RefCommand {
                    name: incoming(),
                    expected_old: ExpectedOld::Exactly(f.data.source_tip),
                    proposed_new: ProposedNew::Delete,
                    force: false,
                }],
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            deleted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        let before = snapshot(&f.node);
        assert!(!before.snapshot().refs.contains_key(&incoming()));
        let accepted = committed(&dismiss(&f.node, &old, 1, "dismiss-closed").unwrap());
        code_unchanged(&before, &snapshot(&f.node));
        assert_eq!(
            page(&f.node, None, 100, None).unwrap().reviews[0].freshness,
            ReviewFreshness::Dismissed
        );
        install_policy(&mut f, &[9], &[], 0, 1, "rotate-admin");
        let after = snapshot(&f.node);
        assert_eq!(
            dismiss(&f.node, &old, 1, "dismiss-closed").unwrap(),
            accepted
        );
        assert_eq!(snapshot(&f.node).basis(), after.basis());
        let mut current = old.clone();
        current.policy_epoch = after.basis().body().policy_epoch;
        refused(
            &dismiss(&f.node, &current, 1, "revoked-admin").unwrap(),
            RefusalCode::ProtectedRefTransitionDenied,
        );
        f.node.shutdown().unwrap();
    }
}

#[test]
fn cancelled_dismissal_leaves_the_original_review_and_live_same_key_retry_commits() {
    let scratch = Scratch::new();
    let mut f = fixture(&scratch, GitHashAlgorithm::Sha1);
    install_policy(&mut f, &[1], &[], 0, 1, "install");
    committed(&vote(&f.node, &f.command, Some(&f.bundle), 3, "approve").unwrap());
    let command = dismissal_command(&f, 3);
    let before = snapshot(&f.node);
    let request = f.node.request_context();
    request.authority().cancel();
    assert!(
        f.node
            .runtime()
            .block_on(f.node.admit_review_dismissal_durable_in(
                &request,
                &session(1, "cancelled-dismissal"),
                &command,
                AdmissionLimits::default(),
            ))
            .is_err()
    );
    assert_eq!(snapshot(&f.node).basis(), before.basis());
    assert_eq!(
        page(&f.node, None, 100, None).unwrap().reviews[0].freshness,
        ReviewFreshness::Current
    );
    committed(&dismiss(&f.node, &command, 1, "cancelled-dismissal").unwrap());
    f.node.shutdown().unwrap();
}

#[test]
fn dismissed_review_contributes_zero_but_does_not_veto_an_independent_sufficient_quorum() {
    let scratch = Scratch::new();
    let mut f = fixture(&scratch, GitHashAlgorithm::Sha256);
    install_policy(&mut f, &[1], &[3, 4, 5], 2, 1, "install-two-of-three");
    for reviewer in [3, 4] {
        committed(
            &vote(
                &f.node,
                &f.command,
                Some(&f.bundle),
                reviewer,
                &format!("approve-{reviewer}"),
            )
            .unwrap(),
        );
    }
    let command = dismissal_command(&f, 3);
    committed(&dismiss(&f.node, &command, 1, "dismiss-three").unwrap());
    let request = f.node.request_context();
    let merge = |key: &[u8]| {
        f.node
            .runtime()
            .block_on(f.node.apply_merge_bundle_durable_in(
                &request,
                actor(2),
                key,
                f.command.review.subject.pull_request,
                ExpectedVersion::Exactly(f.command.review.subject.pull_request_version),
                &f.command.candidate.merge(&f.command.review.subject),
                &f.bundle,
            ))
            .unwrap()
    };
    refused(
        &merge(b"insufficient-after-dismissal"),
        RefusalCode::ProtectedRefTransitionDenied,
    );
    committed(&vote(&f.node, &f.command, Some(&f.bundle), 5, "approve-five").unwrap());
    // Explicit named reviewers still cannot be weakened by repository quorum.
    refused(
        &publish(
            &f.node,
            &f.command,
            &f.bundle,
            &[actor(3)],
            "named-dismissed-reviewer",
        )
        .unwrap(),
        RefusalCode::ProtectedRefTransitionDenied,
    );
    committed(&merge(b"independent-two-of-three"));
    f.node.shutdown().unwrap();
}
