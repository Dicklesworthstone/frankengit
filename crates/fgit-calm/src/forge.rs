//! Canonical forge publication and bounded revalidation policy.
//!
//! Adding content, assignees or labels keyed by a sealed transaction can preserve its
//! meaning across a changed issue, discussion or PR conversation frontier. Canonical sequencing,
//! current permissions, resource limits and terminal outcomes still require
//! the repository head CAS.
//! Retry eligibility never grants authority or turns the head into a CRDT.

use crate::CoordinationClass;

/// Semantic operations, distinguished before canonical events are prepared.
/// An exact-version comment and an append intent deliberately differ here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgeOperation {
    PullRequestOpen,
    PullRequestHeadAdvance,
    PullRequestMerge,
    PullRequestClose,
    NativeMerge,
    NativePullRequestChange,
    ReviewDecision,
    IssueOpen,
    IssueEdit,
    IssueClose,
    IssueReopen,
    IssueExactComment,
    IssueAppendComment,
    IssueAssign,
    IssueAddAssignees,
    IssueExactAddLabels,
    IssueAddLabels,
    IssueUnassign,
    IssueLock,
    IssueUnlock,
    IssueSetMilestone,
    IssueClearMilestone,
    MilestoneChange,
    DiscussionChange,
    DiscussionAppendComment,
    AgentCredentialChange,
    PlaneChannelAdvance,
    ReleaseChange,
    AttachmentChange,
    PrincipalTokenChange,
    DeployKeyChange,
    OrganisationChange,
    TeamChange,
    AccountChange,
    RepositoryOwnershipChange,
    RepositoryAccessChange,
    ExternalSubjectLinkChange,
    PrincipalLifecycleChange,
    EvidenceExchangePolicyChange,
    ForeignEvidenceImport,
    VerifierKeyChange,
    AutonomousMergePolicyChange,
    NotificationPreferenceChange,
    ReviewProtection,
    MergeQueueChange,
    WorkflowCheck,
    PullRequestComment,
    PullRequestAppendComment,
    PullRequestLabelsChange,
    PullRequestAddLabels,
    Unknown,
}

/// Which parts of a request may be planned again after observing a new basis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgeReplanPolicy {
    /// The caller's original predecessor and other preconditions remain exact.
    PreservePreconditions,
    /// Re-evaluate current state and stamp an addition's new canonical position.
    /// The subject, actor, content or added set, source anchor, profile and
    /// transaction identity remain fixed.
    RevalidateAppend,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgeAdmissionRule {
    pub coordination: CoordinationClass,
    pub replan: ForgeReplanPolicy,
}

/// The single semantic table for canonical forge replan eligibility.
///
/// Explicit comment append and issue/PR set addition profiles have
/// version-independent intents. A PR source anchor retains its exact metadata basis.
/// Legacy comments, replacement sets, edits, reviews and unknown operations
/// preserve their submitted preconditions. Every row retains head-CAS authority,
/// including additive intents (CALM-013's sequencing/permission boundary).
#[must_use]
pub const fn forge_admission_rule(operation: ForgeOperation) -> ForgeAdmissionRule {
    let replan = match operation {
        ForgeOperation::IssueAppendComment
        | ForgeOperation::IssueAddAssignees
        | ForgeOperation::IssueAddLabels
        | ForgeOperation::DiscussionAppendComment
        | ForgeOperation::PullRequestAppendComment
        | ForgeOperation::PullRequestAddLabels => ForgeReplanPolicy::RevalidateAppend,
        ForgeOperation::PullRequestOpen
        | ForgeOperation::PullRequestHeadAdvance
        | ForgeOperation::PullRequestMerge
        | ForgeOperation::PullRequestClose
        | ForgeOperation::NativeMerge
        | ForgeOperation::NativePullRequestChange
        | ForgeOperation::ReviewDecision
        | ForgeOperation::IssueOpen
        | ForgeOperation::IssueEdit
        | ForgeOperation::IssueClose
        | ForgeOperation::IssueReopen
        | ForgeOperation::IssueExactComment
        | ForgeOperation::IssueAssign
        | ForgeOperation::IssueExactAddLabels
        | ForgeOperation::IssueUnassign
        | ForgeOperation::IssueLock
        | ForgeOperation::IssueUnlock
        | ForgeOperation::IssueSetMilestone
        | ForgeOperation::IssueClearMilestone
        | ForgeOperation::MilestoneChange
        | ForgeOperation::DiscussionChange
        | ForgeOperation::AgentCredentialChange
        | ForgeOperation::PlaneChannelAdvance
        | ForgeOperation::ReleaseChange
        | ForgeOperation::AttachmentChange
        | ForgeOperation::PrincipalTokenChange
        | ForgeOperation::DeployKeyChange
        | ForgeOperation::OrganisationChange
        | ForgeOperation::TeamChange
        | ForgeOperation::AccountChange
        | ForgeOperation::RepositoryOwnershipChange
        | ForgeOperation::RepositoryAccessChange
        | ForgeOperation::ExternalSubjectLinkChange
        | ForgeOperation::PrincipalLifecycleChange
        | ForgeOperation::EvidenceExchangePolicyChange
        | ForgeOperation::ForeignEvidenceImport
        | ForgeOperation::VerifierKeyChange
        | ForgeOperation::AutonomousMergePolicyChange
        | ForgeOperation::NotificationPreferenceChange
        | ForgeOperation::ReviewProtection
        | ForgeOperation::MergeQueueChange
        | ForgeOperation::WorkflowCheck
        | ForgeOperation::PullRequestComment
        | ForgeOperation::PullRequestLabelsChange
        | ForgeOperation::Unknown => ForgeReplanPolicy::PreservePreconditions,
    };
    ForgeAdmissionRule {
        coordination: CoordinationClass::HeadCasRequired,
        replan,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_strict_and_unknown_operation_preserves_its_original_preconditions() {
        for operation in [
            ForgeOperation::PullRequestOpen,
            ForgeOperation::PullRequestHeadAdvance,
            ForgeOperation::PullRequestMerge,
            ForgeOperation::PullRequestClose,
            ForgeOperation::NativeMerge,
            ForgeOperation::NativePullRequestChange,
            ForgeOperation::ReviewDecision,
            ForgeOperation::IssueOpen,
            ForgeOperation::IssueEdit,
            ForgeOperation::IssueClose,
            ForgeOperation::IssueReopen,
            ForgeOperation::IssueExactComment,
            ForgeOperation::IssueAssign,
            ForgeOperation::IssueExactAddLabels,
            ForgeOperation::IssueUnassign,
            ForgeOperation::IssueLock,
            ForgeOperation::IssueUnlock,
            ForgeOperation::IssueSetMilestone,
            ForgeOperation::IssueClearMilestone,
            ForgeOperation::MilestoneChange,
            ForgeOperation::DiscussionChange,
            ForgeOperation::AgentCredentialChange,
            ForgeOperation::PlaneChannelAdvance,
            ForgeOperation::ReleaseChange,
            ForgeOperation::AttachmentChange,
            ForgeOperation::PrincipalTokenChange,
            ForgeOperation::DeployKeyChange,
            ForgeOperation::OrganisationChange,
            ForgeOperation::TeamChange,
            ForgeOperation::AccountChange,
            ForgeOperation::RepositoryOwnershipChange,
            ForgeOperation::RepositoryAccessChange,
            ForgeOperation::ExternalSubjectLinkChange,
            ForgeOperation::PrincipalLifecycleChange,
            ForgeOperation::EvidenceExchangePolicyChange,
            ForgeOperation::ForeignEvidenceImport,
            ForgeOperation::VerifierKeyChange,
            ForgeOperation::AutonomousMergePolicyChange,
            ForgeOperation::NotificationPreferenceChange,
            ForgeOperation::ReviewProtection,
            ForgeOperation::MergeQueueChange,
            ForgeOperation::WorkflowCheck,
            ForgeOperation::PullRequestComment,
            ForgeOperation::PullRequestLabelsChange,
            ForgeOperation::Unknown,
        ] {
            let rule = forge_admission_rule(operation);
            assert_eq!(
                rule.replan,
                ForgeReplanPolicy::PreservePreconditions,
                "{operation:?}"
            );
            assert_eq!(rule.coordination, CoordinationClass::HeadCasRequired);
        }
    }

    #[test]
    fn additive_intent_may_replan_but_never_publish_without_authority() {
        for operation in [
            ForgeOperation::IssueAppendComment,
            ForgeOperation::IssueAddAssignees,
            ForgeOperation::IssueAddLabels,
            ForgeOperation::DiscussionAppendComment,
            ForgeOperation::PullRequestAppendComment,
            ForgeOperation::PullRequestAddLabels,
        ] {
            let rule = forge_admission_rule(operation);
            assert_eq!(rule.replan, ForgeReplanPolicy::RevalidateAppend);
            assert_eq!(rule.coordination, CoordinationClass::HeadCasRequired);
            assert!(!rule.coordination.is_coordination_free());
        }
    }
}
