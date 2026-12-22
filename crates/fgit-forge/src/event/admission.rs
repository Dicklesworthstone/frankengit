//! Map a submitted forge command profile to its canonical admission rule.
//! Classification controls planning only; seal verification and the current
//! lifecycle, authorization and resource predicates still decide admission.

use super::{ForgeEvent, ForgeEventPayload, discussion::DiscussionAction, issue::IssueAction};
use fgit_calm::forge_admission_rule;
pub use fgit_calm::{ForgeAdmissionRule, ForgeOperation, ForgeReplanPolicy};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgeCommandProfile {
    ExactVersion,
    AppendIssueCommentV1,
    AddIssueAssigneesV1,
    AddIssueLabelsV1,
    AddPullRequestLabelsV1,
    AppendPullRequestCommentV1,
    AppendDiscussionCommentV1,
    /// Unrecognized semantics never gain append eligibility.
    Unknown,
}

#[must_use]
pub const fn classify_event(
    event: &ForgeEvent,
    profile: ForgeCommandProfile,
) -> ForgeAdmissionRule {
    let operation = match profile {
        ForgeCommandProfile::AppendIssueCommentV1 => match &event.payload {
            ForgeEventPayload::IssueChangedNative(change)
                if matches!(change.action, IssueAction::Comment { .. }) =>
            {
                ForgeOperation::IssueAppendComment
            }
            _ => ForgeOperation::Unknown,
        },
        ForgeCommandProfile::AddIssueAssigneesV1 => match (&event.aggregate, &event.payload) {
            (crate::AggregateId::Issue(_), ForgeEventPayload::IssueChangedNative(change))
                if matches!(change.action, IssueAction::Assign { .. }) =>
            {
                ForgeOperation::IssueAddAssignees
            }
            _ => ForgeOperation::Unknown,
        },
        ForgeCommandProfile::AddIssueLabelsV1 => match (&event.aggregate, &event.payload) {
            (crate::AggregateId::Issue(_), ForgeEventPayload::IssueChangedNative(change))
                if matches!(change.action, IssueAction::AddLabels { .. }) =>
            {
                ForgeOperation::IssueAddLabels
            }
            _ => ForgeOperation::Unknown,
        },
        ForgeCommandProfile::AddPullRequestLabelsV1 => match (&event.aggregate, &event.payload) {
            (
                crate::AggregateId::PullRequestLabels(_),
                ForgeEventPayload::PullRequestLabelsAddedNative(_),
            ) => ForgeOperation::PullRequestAddLabels,
            _ => ForgeOperation::Unknown,
        },
        ForgeCommandProfile::AppendPullRequestCommentV1 => {
            match (&event.aggregate, &event.payload) {
                (
                    crate::AggregateId::PullRequestConversation(_),
                    ForgeEventPayload::PullRequestCommentedNative(_),
                ) => ForgeOperation::PullRequestAppendComment,
                _ => ForgeOperation::Unknown,
            }
        }
        ForgeCommandProfile::AppendDiscussionCommentV1 => {
            match (&event.aggregate, &event.payload) {
                (
                    crate::AggregateId::Discussion(_),
                    ForgeEventPayload::DiscussionChangedNative(change),
                ) if matches!(change.action, DiscussionAction::Comment { .. }) => {
                    ForgeOperation::DiscussionAppendComment
                }
                _ => ForgeOperation::Unknown,
            }
        }
        ForgeCommandProfile::Unknown => ForgeOperation::Unknown,
        ForgeCommandProfile::ExactVersion => match &event.payload {
            ForgeEventPayload::AgentCredentialChangedNative(_) => {
                ForgeOperation::AgentCredentialChange
            }
            ForgeEventPayload::PlaneChannelSequenceAdvancedNative(_) => {
                ForgeOperation::PlaneChannelAdvance
            }
            ForgeEventPayload::PullRequestOpened { .. } => ForgeOperation::PullRequestOpen,
            ForgeEventPayload::PullRequestHeadAdvanced { .. } => {
                ForgeOperation::PullRequestHeadAdvance
            }
            ForgeEventPayload::MergeCommitted { .. } => ForgeOperation::PullRequestMerge,
            ForgeEventPayload::PullRequestClosed { .. } => ForgeOperation::PullRequestClose,
            ForgeEventPayload::MergeCommittedNative(_) => ForgeOperation::NativeMerge,
            ForgeEventPayload::PullRequestChangedNative(_) => {
                ForgeOperation::NativePullRequestChange
            }
            ForgeEventPayload::PullRequestReviewedNative(_) => ForgeOperation::ReviewDecision,
            ForgeEventPayload::IssueChangedNative(change) => match &change.action {
                IssueAction::Open { .. } => ForgeOperation::IssueOpen,
                IssueAction::Edit(_) => ForgeOperation::IssueEdit,
                IssueAction::Close => ForgeOperation::IssueClose,
                IssueAction::Reopen => ForgeOperation::IssueReopen,
                IssueAction::Comment { .. } => ForgeOperation::IssueExactComment,
                IssueAction::Assign { .. } => ForgeOperation::IssueAssign,
                IssueAction::Unassign { .. } => ForgeOperation::IssueUnassign,
                IssueAction::Lock => ForgeOperation::IssueLock,
                IssueAction::Unlock => ForgeOperation::IssueUnlock,
                IssueAction::SetMilestone { .. } => ForgeOperation::IssueSetMilestone,
                IssueAction::ClearMilestone => ForgeOperation::IssueClearMilestone,
                IssueAction::AddLabels { .. } => ForgeOperation::IssueExactAddLabels,
                IssueAction::AddCrossReference { .. }
                | IssueAction::RemoveCrossReference { .. } => ForgeOperation::IssueEdit,
                IssueAction::CommentAnchored { .. } => ForgeOperation::IssueExactComment,
            },
            ForgeEventPayload::MilestoneChangedNative(_) => ForgeOperation::MilestoneChange,
            ForgeEventPayload::ReleaseChangedNative(_) => ForgeOperation::ReleaseChange,
            ForgeEventPayload::AttachmentChangedNative(_) => ForgeOperation::AttachmentChange,
            ForgeEventPayload::PrincipalTokenChangedNative(_) => {
                ForgeOperation::PrincipalTokenChange
            }
            ForgeEventPayload::DeployKeyChangedNative(_) => ForgeOperation::DeployKeyChange,
            ForgeEventPayload::OrganisationChangedNative(_) => ForgeOperation::OrganisationChange,
            ForgeEventPayload::TeamChangedNative(_) => ForgeOperation::TeamChange,
            ForgeEventPayload::AccountChangedNative(_) => ForgeOperation::AccountChange,
            ForgeEventPayload::RepositoryOwnershipChangedNative(_) => {
                ForgeOperation::RepositoryOwnershipChange
            }
            ForgeEventPayload::RepositoryAccessChangedNative(_) => {
                ForgeOperation::RepositoryAccessChange
            }
            ForgeEventPayload::ExternalSubjectLinkChangedNative(_) => {
                ForgeOperation::ExternalSubjectLinkChange
            }
            ForgeEventPayload::PrincipalLifecycleChangedNative(_) => {
                ForgeOperation::PrincipalLifecycleChange
            }
            ForgeEventPayload::EvidenceExchangePolicyChangedNative(_) => {
                ForgeOperation::EvidenceExchangePolicyChange
            }
            ForgeEventPayload::ForeignEvidenceImportedNative(_) => {
                ForgeOperation::ForeignEvidenceImport
            }
            ForgeEventPayload::VerifierKeyChangedNative(_) => ForgeOperation::VerifierKeyChange,
            ForgeEventPayload::AutonomousMergePolicyChangedNative(_) => {
                ForgeOperation::AutonomousMergePolicyChange
            }
            ForgeEventPayload::DiscussionChangedNative(_) => ForgeOperation::DiscussionChange,
            ForgeEventPayload::NotificationPreferenceChangedNative(_) => {
                ForgeOperation::NotificationPreferenceChange
            }
            ForgeEventPayload::ReviewProtectionChanged(_) => ForgeOperation::ReviewProtection,
            ForgeEventPayload::MergeQueueChangedNative(_) => ForgeOperation::MergeQueueChange,
            ForgeEventPayload::WorkflowCheckObservedNative(_)
            | ForgeEventPayload::CandidateWorkflowCheckObservedNative(_) => {
                ForgeOperation::WorkflowCheck
            }
            ForgeEventPayload::PullRequestCommentedNative(_) => ForgeOperation::PullRequestComment,
            ForgeEventPayload::PullRequestLabelsChangedNative(_)
            | ForgeEventPayload::PullRequestLabelsAddedNative(_) => {
                ForgeOperation::PullRequestLabelsChange
            }
        },
    };
    forge_admission_rule(operation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::issue::{IssueCommand, IssueEdit};
    use crate::{AggregateVersion, ExpectedVersion, IssueNumber};
    use fgit_types::PrincipalId;

    #[test]
    fn pr_label_addition_requires_its_exact_profile_aggregate_and_required_kind() {
        use crate::event::pull_request_labels::{
            PullRequestLabelsCommand, PullRequestLabelsIntent,
        };
        use crate::{AggregateId, PullRequestNumber};
        use fgit_calm::CoordinationClass;
        let intent = PullRequestLabelsIntent {
            number: PullRequestNumber::FIRST,
            labels: vec!["triage".into()],
        };
        let actor = PrincipalId::from_bytes([7; 16]);
        let event = intent.commitment_event(actor).unwrap();
        let rule = classify_event(&event, ForgeCommandProfile::AddPullRequestLabelsV1);
        assert_eq!(rule.replan, ForgeReplanPolicy::RevalidateAppend);
        assert_eq!(rule.coordination, CoordinationClass::HeadCasRequired);
        for profile in [
            ForgeCommandProfile::ExactVersion,
            ForgeCommandProfile::Unknown,
            ForgeCommandProfile::AppendIssueCommentV1,
            ForgeCommandProfile::AddIssueAssigneesV1,
            ForgeCommandProfile::AddIssueLabelsV1,
            ForgeCommandProfile::AppendPullRequestCommentV1,
            ForgeCommandProfile::AppendDiscussionCommentV1,
        ] {
            assert_eq!(
                classify_event(&event, profile).replan,
                ForgeReplanPolicy::PreservePreconditions
            );
        }
        let strict = PullRequestLabelsCommand {
            number: intent.number,
            expected_version: ExpectedVersion::NewStream,
            labels: intent.labels,
        }
        .proposed_event(actor)
        .unwrap();
        assert_eq!(
            classify_event(&strict, ForgeCommandProfile::AddPullRequestLabelsV1).replan,
            ForgeReplanPolicy::PreservePreconditions,
        );
        for aggregate in [
            AggregateId::PullRequest(PullRequestNumber::FIRST),
            AggregateId::PullRequestConversation(PullRequestNumber::FIRST),
            AggregateId::Issue(IssueNumber::FIRST),
        ] {
            let mut wrong = event.clone();
            wrong.aggregate = aggregate;
            assert_eq!(
                classify_event(&wrong, ForgeCommandProfile::AddPullRequestLabelsV1).replan,
                ForgeReplanPolicy::PreservePreconditions,
            );
        }
    }

    #[test]
    fn only_an_explicit_additive_profile_can_replan_its_matching_action() {
        for action in [
            IssueAction::Open {
                title: "issue".into(),
                body: String::new(),
                labels: vec![],
            },
            IssueAction::Edit(IssueEdit {
                title: Some("new title".into()),
                ..Default::default()
            }),
            IssueAction::Close,
            IssueAction::Reopen,
            IssueAction::Comment {
                body: "append text".into(),
            },
            IssueAction::Assign {
                assignees: vec![PrincipalId::from_bytes([2; 16])],
            },
            IssueAction::Unassign {
                assignees: vec![PrincipalId::from_bytes([2; 16])],
            },
            IssueAction::Lock,
            IssueAction::Unlock,
            IssueAction::SetMilestone {
                milestone: crate::MilestoneNumber::FIRST,
                expected_milestone_version: AggregateVersion::FIRST,
            },
            IssueAction::ClearMilestone,
            IssueAction::AddLabels {
                labels: vec!["triage".into()],
            },
        ] {
            let is_comment = matches!(action, IssueAction::Comment { .. });
            let is_assign = matches!(action, IssueAction::Assign { .. });
            let is_add_labels = matches!(action, IssueAction::AddLabels { .. });
            let expected_version = if matches!(action, IssueAction::Open { .. }) {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::FIRST)
            };
            let event = IssueCommand {
                number: IssueNumber::try_new(1).unwrap(),
                expected_version,
                action,
            }
            .proposed_event(PrincipalId::from_bytes([1; 16]))
            .unwrap();
            for profile in [
                ForgeCommandProfile::ExactVersion,
                ForgeCommandProfile::Unknown,
                ForgeCommandProfile::AppendPullRequestCommentV1,
                ForgeCommandProfile::AppendDiscussionCommentV1,
            ] {
                assert_eq!(
                    classify_event(&event, profile).replan,
                    ForgeReplanPolicy::PreservePreconditions
                );
            }
            assert_eq!(
                classify_event(&event, ForgeCommandProfile::AppendIssueCommentV1).replan,
                if is_comment {
                    ForgeReplanPolicy::RevalidateAppend
                } else {
                    ForgeReplanPolicy::PreservePreconditions
                }
            );
            assert_eq!(
                classify_event(&event, ForgeCommandProfile::AddIssueAssigneesV1).replan,
                if is_assign {
                    ForgeReplanPolicy::RevalidateAppend
                } else {
                    ForgeReplanPolicy::PreservePreconditions
                }
            );
            assert_eq!(
                classify_event(&event, ForgeCommandProfile::AddIssueLabelsV1).replan,
                if is_add_labels {
                    ForgeReplanPolicy::RevalidateAppend
                } else {
                    ForgeReplanPolicy::PreservePreconditions
                }
            );
        }
    }

    #[test]
    fn pr_append_eligibility_requires_its_own_profile_and_conversation_aggregate() {
        use crate::event::pull_request_comment::PullRequestAppendCommentCommand;
        use crate::{AggregateId, PullRequestNumber};
        use fgit_calm::CoordinationClass;

        let event = PullRequestAppendCommentCommand {
            number: PullRequestNumber::FIRST,
            body: "Independent contribution".into(),
            anchor: None,
        }
        .commitment_event(PrincipalId::from_bytes([7; 16]))
        .unwrap();
        let rule = classify_event(&event, ForgeCommandProfile::AppendPullRequestCommentV1);
        assert_eq!(rule.replan, ForgeReplanPolicy::RevalidateAppend);
        assert_eq!(rule.coordination, CoordinationClass::HeadCasRequired);
        for profile in [
            ForgeCommandProfile::ExactVersion,
            ForgeCommandProfile::Unknown,
            ForgeCommandProfile::AppendIssueCommentV1,
            ForgeCommandProfile::AddIssueAssigneesV1,
            ForgeCommandProfile::AddIssueLabelsV1,
            ForgeCommandProfile::AppendDiscussionCommentV1,
        ] {
            assert_eq!(
                classify_event(&event, profile).replan,
                ForgeReplanPolicy::PreservePreconditions
            );
        }
        for aggregate in [
            AggregateId::PullRequest(PullRequestNumber::FIRST),
            AggregateId::Issue(IssueNumber::FIRST),
            AggregateId::ReviewProtection,
        ] {
            let mut wrong = event.clone();
            wrong.aggregate = aggregate;
            assert_eq!(
                classify_event(&wrong, ForgeCommandProfile::AppendPullRequestCommentV1).replan,
                ForgeReplanPolicy::PreservePreconditions
            );
        }
    }

    #[test]
    fn assignee_addition_eligibility_requires_an_issue_aggregate() {
        use crate::event::issue::IssueAssigneesIntent;
        use crate::{AggregateId, PullRequestNumber};

        let event = IssueAssigneesIntent {
            number: IssueNumber::FIRST,
            assignees: vec![PrincipalId::from_bytes([2; 16])],
        }
        .commitment_event(PrincipalId::from_bytes([1; 16]))
        .unwrap();
        for aggregate in [
            AggregateId::PullRequest(PullRequestNumber::FIRST),
            AggregateId::PullRequestConversation(PullRequestNumber::FIRST),
            AggregateId::ReviewProtection,
        ] {
            let mut wrong = event.clone();
            wrong.aggregate = aggregate;
            assert_eq!(
                classify_event(&wrong, ForgeCommandProfile::AddIssueAssigneesV1).replan,
                ForgeReplanPolicy::PreservePreconditions
            );
        }
    }

    #[test]
    fn label_addition_eligibility_requires_the_matching_issue_profile_and_aggregate() {
        use crate::event::issue::IssueLabelsIntent;
        use crate::{AggregateId, PullRequestNumber};
        let event = IssueLabelsIntent {
            number: IssueNumber::FIRST,
            labels: vec!["triage".into()],
        }
        .commitment_event(PrincipalId::from_bytes([7; 16]))
        .unwrap();
        for profile in [
            ForgeCommandProfile::ExactVersion,
            ForgeCommandProfile::Unknown,
            ForgeCommandProfile::AppendIssueCommentV1,
            ForgeCommandProfile::AddIssueAssigneesV1,
            ForgeCommandProfile::AppendPullRequestCommentV1,
            ForgeCommandProfile::AppendDiscussionCommentV1,
        ] {
            assert_eq!(
                classify_event(&event, profile).replan,
                ForgeReplanPolicy::PreservePreconditions
            );
        }
        for aggregate in [
            AggregateId::PullRequest(PullRequestNumber::FIRST),
            AggregateId::PullRequestConversation(PullRequestNumber::FIRST),
            AggregateId::ReviewProtection,
        ] {
            let mut wrong = event.clone();
            wrong.aggregate = aggregate;
            assert_eq!(
                classify_event(&wrong, ForgeCommandProfile::AddIssueLabelsV1).replan,
                ForgeReplanPolicy::PreservePreconditions
            );
        }
    }

    #[test]
    fn discussion_append_requires_its_own_profile_aggregate_and_comment_action() {
        use crate::event::discussion::{DiscussionCommand, DiscussionEdit};
        use crate::{AggregateId, DiscussionNumber, PullRequestNumber};
        use fgit_calm::CoordinationClass;

        for action in [
            DiscussionAction::Open {
                title: "Design discussion".into(),
                body: String::new(),
            },
            DiscussionAction::Edit(DiscussionEdit {
                title: Some("Revised title".into()),
                body: None,
            }),
            DiscussionAction::Comment {
                body: "An independent reply".into(),
            },
            DiscussionAction::Close,
            DiscussionAction::Reopen,
            DiscussionAction::Lock,
            DiscussionAction::Unlock,
        ] {
            let is_comment = matches!(action, DiscussionAction::Comment { .. });
            let expected_version = if matches!(action, DiscussionAction::Open { .. }) {
                ExpectedVersion::NewStream
            } else {
                ExpectedVersion::Exactly(AggregateVersion::FIRST)
            };
            let event = DiscussionCommand {
                number: DiscussionNumber::FIRST,
                expected_version,
                action,
            }
            .proposed_event(PrincipalId::from_bytes([3; 16]))
            .unwrap();
            let rule = classify_event(&event, ForgeCommandProfile::AppendDiscussionCommentV1);
            assert_eq!(rule.coordination, CoordinationClass::HeadCasRequired);
            assert_eq!(
                rule.replan,
                if is_comment {
                    ForgeReplanPolicy::RevalidateAppend
                } else {
                    ForgeReplanPolicy::PreservePreconditions
                }
            );
            for profile in [
                ForgeCommandProfile::ExactVersion,
                ForgeCommandProfile::Unknown,
                ForgeCommandProfile::AppendIssueCommentV1,
                ForgeCommandProfile::AddIssueAssigneesV1,
                ForgeCommandProfile::AddIssueLabelsV1,
                ForgeCommandProfile::AppendPullRequestCommentV1,
            ] {
                assert_eq!(
                    classify_event(&event, profile).replan,
                    ForgeReplanPolicy::PreservePreconditions
                );
            }
            for aggregate in [
                AggregateId::Issue(IssueNumber::FIRST),
                AggregateId::PullRequestConversation(PullRequestNumber::FIRST),
                AggregateId::ReviewProtection,
            ] {
                let mut wrong = event.clone();
                wrong.aggregate = aggregate;
                assert_eq!(
                    classify_event(&wrong, ForgeCommandProfile::AppendDiscussionCommentV1).replan,
                    ForgeReplanPolicy::PreservePreconditions
                );
            }
        }
    }

    #[test]
    fn every_non_additive_payload_variant_and_unknown_profile_preserve_preconditions() {
        use crate::event::milestone::{MilestoneAction, MilestoneCommand};
        use crate::event::protection::{NativeProtectionEvent, ReviewProtection};
        use crate::event::pull_request::{
            NativePullRequestEvent, PullRequestAction, PullRequestData,
        };
        use crate::event::pull_request_labels::PullRequestLabelsCommand;
        use crate::event::queue::{NativeQueueEvent, QueueAction};
        use crate::event::review::{
            CandidateBinding, NativeReviewEvent, ReviewDecision, ReviewSubject,
        };
        use crate::event::workflow_check::candidate::{
            CandidateWorkflowCheckRecord, NativeCandidateWorkflowCheck,
        };
        use crate::event::workflow_check::{
            NativeWorkflowCheck, WorkflowCheckConclusion, WorkflowCheckRecord,
        };
        use crate::event::{NativeMerge, PullRequestNumber};
        use crate::{AggregateId, MilestoneNumber, QueueNumber};
        use fgit_calm::CoordinationClass;
        use fgit_types::{
            Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PolicyEpoch, RefName,
        };

        let actor = PrincipalId::from_bytes([9; 16]);
        let digest = |b: u8| {
            Digest::new(
                DigestAlgorithmId::try_new(2).unwrap(),
                DigestBytes::try_new(&[b; 32]).unwrap(),
            )
        };
        let oid = |b: u8| {
            GitOid::from_hex(GitHashAlgorithm::Sha1, &format!("{b:02x}").repeat(20)).unwrap()
        };
        let src = RefName::try_new(b"refs/heads/feature").unwrap();
        let dst = RefName::try_new(b"refs/heads/main").unwrap();
        let subject = ReviewSubject {
            pull_request: PullRequestNumber::FIRST,
            pull_request_version: AggregateVersion::FIRST,
            source_ref: src.clone(),
            target_ref: dst.clone(),
            source_tip: oid(1),
            target_tip: oid(2),
            policy_epoch: PolicyEpoch::try_new(1).unwrap(),
        };
        let candidate = CandidateBinding {
            merge_base: oid(2),
            commit: oid(3),
        };
        let check_record = WorkflowCheckRecord {
            source_ref: dst.clone(),
            source_commit: oid(3),
            run_id: [4; 32],
            attempt_id: [5; 32],
            graph_root: [6; 32],
            job: "build".to_owned(),
            conclusion: WorkflowCheckConclusion::Success,
            evidence: b"ok".to_vec(),
        };

        let strict_events = vec![
            ForgeEvent {
                aggregate: AggregateId::PullRequest(PullRequestNumber::FIRST),
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::PullRequestOpened {
                    source_ref: b"refs/heads/feature".to_vec(),
                    target_ref: b"refs/heads/main".to_vec(),
                    source_tip: digest(1),
                    target_tip: digest(2),
                },
            },
            ForgeEvent {
                aggregate: AggregateId::PullRequest(PullRequestNumber::FIRST),
                version: AggregateVersion::try_new(2).unwrap(),
                payload: ForgeEventPayload::PullRequestHeadAdvanced {
                    source_tip: digest(3),
                },
            },
            ForgeEvent {
                aggregate: AggregateId::PullRequest(PullRequestNumber::FIRST),
                version: AggregateVersion::try_new(3).unwrap(),
                payload: ForgeEventPayload::MergeCommitted {
                    merge_commit: digest(4),
                    target_ref: b"refs/heads/main".to_vec(),
                    target_tip_before: digest(2),
                    target_tip_after: digest(4),
                },
            },
            ForgeEvent {
                aggregate: AggregateId::PullRequest(PullRequestNumber::FIRST),
                version: AggregateVersion::try_new(4).unwrap(),
                payload: ForgeEventPayload::PullRequestClosed { withdrawn: false },
            },
            ForgeEvent {
                aggregate: AggregateId::PullRequest(PullRequestNumber::FIRST),
                version: AggregateVersion::try_new(5).unwrap(),
                payload: ForgeEventPayload::MergeCommittedNative(NativeMerge {
                    source_ref: src.clone(),
                    source_tip: oid(1),
                    base_tip: oid(2),
                    target_ref: dst.clone(),
                    target_tip_before: oid(2),
                    merge_commit: oid(3),
                }),
            },
            ForgeEvent {
                aggregate: AggregateId::PullRequest(PullRequestNumber::FIRST),
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::PullRequestChangedNative(NativePullRequestEvent {
                    action: PullRequestAction::Open,
                    actor,
                    data: PullRequestData {
                        source_ref: src.clone(),
                        target_ref: dst.clone(),
                        source_tip: oid(1),
                        target_tip: oid(2),
                        title: "PR".to_owned(),
                        body: String::new(),
                    },
                }),
            },
            ForgeEvent {
                aggregate: AggregateId::PullRequestReview {
                    pull_request: PullRequestNumber::FIRST,
                    reviewer: actor,
                },
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::PullRequestReviewedNative(NativeReviewEvent {
                    reviewer: actor,
                    subject: subject.clone(),
                    decision: ReviewDecision::Approve,
                    candidate: Some(candidate),
                    reason: "lgtm".to_owned(),
                    authentication: None,
                }),
            },
            MilestoneCommand {
                number: MilestoneNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                action: MilestoneAction::Open {
                    title: "v1".to_owned(),
                    body: String::new(),
                    due_at: None,
                },
            }
            .proposed_event(actor)
            .unwrap(),
            ForgeEvent {
                aggregate: AggregateId::ReviewProtection,
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::ReviewProtectionChanged(NativeProtectionEvent {
                    actor,
                    expected_epoch: PolicyEpoch::try_new(1).unwrap(),
                    protection: ReviewProtection {
                        administrators: vec![actor],
                        branches: Vec::new(),
                        ref_policy: None,
                    },
                }),
            },
            ForgeEvent {
                aggregate: AggregateId::MergeQueue(QueueNumber::FIRST),
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::MergeQueueChangedNative(NativeQueueEvent {
                    queue_number: QueueNumber::FIRST,
                    target_ref: dst,
                    action: QueueAction::Enqueue {
                        pull_request: PullRequestNumber::FIRST,
                        source_ref: src,
                        head_tip: oid(1),
                        enqueued_by: actor,
                        priority: 1,
                    },
                }),
            },
            ForgeEvent {
                aggregate: AggregateId::WorkflowCheck(
                    NativeWorkflowCheck {
                        actor,
                        record: check_record.clone(),
                    }
                    .id(),
                ),
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::WorkflowCheckObservedNative(NativeWorkflowCheck {
                    actor,
                    record: check_record.clone(),
                }),
            },
            ForgeEvent {
                aggregate: AggregateId::WorkflowCheck(
                    NativeWorkflowCheck {
                        actor,
                        record: check_record.clone(),
                    }
                    .id(),
                ),
                version: AggregateVersion::FIRST,
                payload: ForgeEventPayload::CandidateWorkflowCheckObservedNative(
                    NativeCandidateWorkflowCheck {
                        actor,
                        record: CandidateWorkflowCheckRecord {
                            subject,
                            candidate,
                            bundle_sha256: [7; 32],
                            check: check_record,
                        },
                    },
                ),
            },
            PullRequestLabelsCommand {
                number: PullRequestNumber::FIRST,
                expected_version: ExpectedVersion::NewStream,
                labels: vec!["bug".to_owned()],
            }
            .proposed_event(actor)
            .unwrap(),
        ];

        let all_profiles = [
            ForgeCommandProfile::ExactVersion,
            ForgeCommandProfile::AppendIssueCommentV1,
            ForgeCommandProfile::AddIssueAssigneesV1,
            ForgeCommandProfile::AddIssueLabelsV1,
            ForgeCommandProfile::AddPullRequestLabelsV1,
            ForgeCommandProfile::AppendPullRequestCommentV1,
            ForgeCommandProfile::AppendDiscussionCommentV1,
            ForgeCommandProfile::Unknown,
        ];

        for event in &strict_events {
            for profile in all_profiles {
                let rule = classify_event(event, profile);
                assert_eq!(rule.coordination, CoordinationClass::HeadCasRequired);
                assert_eq!(
                    rule.replan,
                    ForgeReplanPolicy::PreservePreconditions,
                    "strict event kind {} must preserve preconditions under {profile:?}",
                    event.payload.kind()
                );
            }
        }
    }
}
