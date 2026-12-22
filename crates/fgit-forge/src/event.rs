//! Canonical forge events. Tags 1 through 6 retain their exact historical
//! encoding; tag 7 carries whole-tree native review decisions. Older readers
//! refuse the new required kind rather than misreading its authority claims.

use fgit_codec::attest::{BodyIdentity, body_id};
use fgit_codec::wire::CanonicalBody;
use fgit_codec::{CodecRefusal, Decoder, Encoder};
use fgit_types::{Digest, DomainTag, ForgeEventId, GitOid, RefName, SchemaFamily};

use crate::ForgeRefusal;
use crate::aggregate::{
    AGGREGATE_KIND_ISSUE, AGGREGATE_KIND_MERGE_QUEUE, AGGREGATE_KIND_ORGANISATION,
    AGGREGATE_KIND_PULL_REQUEST_REVIEW, AGGREGATE_KIND_TEAM, AggregateId, AggregateVersion,
    IssueNumber, OrganisationNumber, PullRequestNumber, QueueNumber, TeamNumber,
};

pub mod account;
pub mod admission;
pub mod agent_credential;
pub mod attachment;
pub mod autonomous_merge_policy;
pub mod deploy_key;
pub mod discussion;
pub mod evidence_exchange;
pub mod evolution;
pub mod external_subject_link;
pub mod issue;
pub mod milestone;
pub mod notification;
pub mod organisation;
pub mod plane_channel;
pub mod principal_lifecycle;
pub mod principal_token;
pub mod protection;
pub mod pull_request;
pub mod pull_request_comment;
pub mod pull_request_labels;
pub mod queue;
pub mod release;
pub mod repository_access;
pub mod repository_ownership;
pub mod review;
pub mod team;
pub mod verifier_key;
pub mod workflow_check;
use issue::{IssueAction, NativeIssueEvent};
use pull_request::{NativePullRequestEvent, PullRequestAction};
use queue::NativeQueueEvent;
use review::NativeReviewEvent;

const KIND_OPENED: u32 = 1;
const KIND_HEAD_ADVANCED: u32 = 2;
const KIND_MERGE_COMMITTED: u32 = 3;
const KIND_CLOSED: u32 = 4;
const KIND_NATIVE_MERGE_COMMITTED: u32 = 5;
const KIND_NATIVE_PULL_REQUEST_CHANGED: u32 = 6;
const KIND_NATIVE_PULL_REQUEST_REVIEWED: u32 = 7;
const KIND_NATIVE_ISSUE_CHANGED: u32 = 8;
const KIND_REVIEW_PROTECTION_CHANGED: u32 = 9;
const KIND_NATIVE_MERGE_QUEUE_CHANGED: u32 = 10;
const KIND_WORKFLOW_CHECK_OBSERVED: u32 = 11;
const KIND_NATIVE_PULL_REQUEST_COMMENTED: u32 = 12;
const KIND_REQUIRED_CHECK_PROTECTION_CHANGED: u32 = 13;
const KIND_REVIEW_QUORUM_PROTECTION_CHANGED: u32 = 14;
const KIND_NATIVE_PULL_REQUEST_SOURCE_COMMENTED: u32 = 15;
const KIND_REPOSITORY_REF_POLICY_CHANGED: u32 = 16;
const KIND_REPOSITORY_ACTOR_REF_POLICY_CHANGED: u32 = 17;
const KIND_REPOSITORY_AUTHENTICATED_REF_POLICY_CHANGED: u32 = 18;
const KIND_QUEUE_REQUIRED_PROTECTION_CHANGED: u32 = 19;
const KIND_CANDIDATE_WORKFLOW_CHECK_OBSERVED: u32 = 20;
const KIND_CANDIDATE_CHECK_PROTECTION_CHANGED: u32 = 21;
const KIND_NATIVE_MILESTONE_CHANGED: u32 = 22;
const KIND_NATIVE_NOTIFICATION_PREFERENCE_CHANGED: u32 = 23;
const KIND_NATIVE_DISCUSSION_CHANGED: u32 = 24;
const KIND_NATIVE_AGENT_CREDENTIAL_CHANGED: u32 = 25;
const KIND_PATH_REVIEW_PROTECTION_CHANGED: u32 = 26;
const KIND_NATIVE_PULL_REQUEST_LABELS_CHANGED: u32 = 27;
const KIND_REPOSITORY_PRINCIPAL_KIND_REF_POLICY_CHANGED: u32 = 28;
const KIND_NATIVE_PULL_REQUEST_LABELS_ADDED: u32 = 29;
const KIND_MERGE_POLICY_PROTECTION_CHANGED: u32 = 30;
const KIND_REPOSITORY_TIMED_REF_POLICY_CHANGED: u32 = 31;
const KIND_PLANE_CHANNEL_SEQUENCE_ADVANCED: u32 = 32;
const KIND_NATIVE_RELEASE_CHANGED: u32 = 33;
const KIND_NATIVE_ATTACHMENT_CHANGED: u32 = 34;
const KIND_AUTHENTICATED_REVIEWER_PROTECTION_CHANGED: u32 = 35;
const KIND_REPOSITORY_TEAM_REF_POLICY_CHANGED: u32 = 36;
const KIND_NATIVE_PRINCIPAL_TOKEN_CHANGED: u32 = 37;
const KIND_NATIVE_DEPLOY_KEY_CHANGED: u32 = 38;
const KIND_NATIVE_ORGANISATION_CHANGED: u32 = 39;
const KIND_NATIVE_TEAM_CHANGED: u32 = 40;
const KIND_NATIVE_ACCOUNT_CHANGED: u32 = 41;
const KIND_NATIVE_REPOSITORY_OWNERSHIP_CHANGED: u32 = 42;
const KIND_NATIVE_REPOSITORY_ACCESS_CHANGED: u32 = 43;
const KIND_NATIVE_EXTERNAL_SUBJECT_LINK_CHANGED: u32 = 44;
const KIND_NATIVE_PRINCIPAL_LIFECYCLE_CHANGED: u32 = 45;
const KIND_EVIDENCE_EXCHANGE_POLICY_CHANGED: u32 = 46;
const KIND_FOREIGN_EVIDENCE_IMPORTED: u32 = 47;
const KIND_EVIDENCE_EXCHANGE_POLICY_CHANGED_V2: u32 = 48;
const KIND_FOREIGN_EVIDENCE_IMPORTED_V2: u32 = 49;
const KIND_NATIVE_VERIFIER_KEY_CHANGED: u32 = 50;
const KIND_AUTONOMOUS_MERGE_POLICY_CHANGED: u32 = 51;

/// Complete native coordinates of one merge. The resulting target is always
/// `merge_commit`; there is no independently writable, contradictory after-tip.
/// Source and merge-base coordinates are included so the event commitment also
/// binds the source-side precondition of a sealed merge request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativeMerge {
    pub source_ref: RefName,
    pub source_tip: GitOid,
    pub base_tip: GitOid,
    pub target_ref: RefName,
    pub target_tip_before: GitOid,
    pub merge_commit: GitOid,
}

impl NativeMerge {
    /// Check the closed branch-merge profile before encoding or admission.
    /// No internal-digest/native-OID conversion is performed.
    pub fn validate(&self) -> Result<(), CodecRefusal> {
        if self.source_ref == self.target_ref
            || !self.source_ref.as_bytes().starts_with(b"refs/heads/")
            || !self.target_ref.as_bytes().starts_with(b"refs/heads/")
        {
            return Err(invalid_native("native_merge.branches"));
        }
        let format = self.merge_commit.algorithm();
        if [
            self.source_tip,
            self.base_tip,
            self.target_tip_before,
            self.merge_commit,
        ]
        .iter()
        .any(|oid| oid.is_zero() || oid.algorithm() != format)
        {
            return Err(invalid_native("native_merge.object_format"));
        }
        if self.target_tip_before == self.merge_commit {
            return Err(invalid_native("native_merge.target_transition"));
        }
        Ok(())
    }

    fn write(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.validate()?;
        out.write_bytes("source_ref", self.source_ref.as_bytes())?;
        out.write_git_oid(&self.source_tip);
        out.write_git_oid(&self.base_tip);
        out.write_bytes("target_ref", self.target_ref.as_bytes())?;
        out.write_git_oid(&self.target_tip_before);
        out.write_git_oid(&self.merge_commit);
        Ok(())
    }

    fn read(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let value = Self {
            source_ref: RefName::try_new(input.read_bytes("source_ref")?)
                .map_err(CodecRefusal::from)?,
            source_tip: input.read_git_oid()?,
            base_tip: input.read_git_oid()?,
            target_ref: RefName::try_new(input.read_bytes("target_ref")?)
                .map_err(CodecRefusal::from)?,
            target_tip_before: input.read_git_oid()?,
            merge_commit: input.read_git_oid()?,
        };
        value.validate()?;
        Ok(value)
    }
}

const fn invalid_native(field: &'static str) -> CodecRefusal {
    CodecRefusal::ValueUnrepresentable {
        field,
        observed: 0,
        limit: 1,
    }
}

/// Legacy kinds retain their original fields and bytes. Native lifecycle data
/// remains a native typed value; it is never cast into a legacy Digest field.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForgeEventPayload {
    /// Sponsored metadata authentication grant or its permanent revocation.
    AgentCredentialChangedNative(agent_credential::NativeAgentCredentialEvent),
    /// Strictly increasing per-key sequence advance on the signed web-plane channel.
    PlaneChannelSequenceAdvancedNative(plane_channel::NativePlaneChannelEvent),
    /// Canonical protection replacement: historical unanimous-review kind 9,
    /// required-check kind 13, explicit review-quorum kind 14, queue kind 19,
    /// exact-candidate check kind 21, or path-review kind 26.
    ReviewProtectionChanged(protection::NativeProtectionEvent),
    PullRequestOpened {
        source_ref: Vec<u8>,
        target_ref: Vec<u8>,
        source_tip: Digest,
        target_tip: Digest,
    },
    PullRequestHeadAdvanced {
        source_tip: Digest,
    },
    MergeCommitted {
        merge_commit: Digest,
        target_ref: Vec<u8>,
        target_tip_before: Digest,
        target_tip_after: Digest,
    },
    PullRequestClosed {
        withdrawn: bool,
    },
    MergeCommittedNative(NativeMerge),
    /// Full-state open/update/close event, wire kind 6. Its expected aggregate
    /// predecessor is exactly `event.version - 1`, not a mutable latest value.
    PullRequestChangedNative(NativePullRequestEvent),
    /// Full current decision in a distinct PR/reviewer aggregate, wire kind 7.
    /// It does not advance PR metadata or itself authorize a ref transition.
    PullRequestReviewedNative(NativeReviewEvent),
    /// Required issue event, retaining explicit changes rather than mutable latest state.
    IssueChangedNative(NativeIssueEvent),
    MilestoneChangedNative(milestone::NativeMilestoneEvent),
    /// Native release record bound to an existing tag, required wire kind 33.
    ReleaseChangedNative(release::NativeReleaseEvent),
    /// Native attachment record referencing an issue, PR, or comment, required wire kind 34.
    AttachmentChangedNative(attachment::NativeAttachmentEvent),
    /// Canonical principal bearer token lifecycle, required wire kind 37.
    PrincipalTokenChangedNative(principal_token::NativePrincipalTokenEvent),
    /// Canonical SSH deploy-key lifecycle, required wire kind 38.
    DeployKeyChangedNative(deploy_key::NativeDeployKeyEvent),
    /// Canonical organisation lifecycle and membership/role updates, required wire kind 39.
    OrganisationChangedNative(organisation::NativeOrganisationEvent),
    /// Canonical team lifecycle and membership updates, required wire kind 40.
    TeamChangedNative(team::NativeTeamEvent),
    /// Canonical account lifecycle (identity, sessions, SSH keys), required wire kind 41.
    AccountChangedNative(account::NativeAccountEvent),
    /// Canonical immutable repository-to-account ownership assignment, required wire kind 42.
    RepositoryOwnershipChangedNative(repository_ownership::NativeRepositoryOwnershipEvent),
    /// Canonical repository visibility and collaborator access change, required wire kind 43.
    RepositoryAccessChangedNative(repository_access::NativeRepositoryAccessEvent),
    /// Canonical 1:1 external identity-provider subject link change, required wire kind 44.
    ExternalSubjectLinkChangedNative(external_subject_link::NativeExternalSubjectLinkEvent),
    /// Canonical principal deprovisioning receipt or reactivation, required wire kind 45.
    PrincipalLifecycleChangedNative(principal_lifecycle::NativePrincipalLifecycleEvent),
    /// Canonical foreign-evidence import trust policy and branch tightening rules, required wire kind 46.
    EvidenceExchangePolicyChangedNative(evidence_exchange::NativeEvidenceExchangePolicyEvent),
    /// Canonical verified foreign evidence record imported via `fgit-exchange`, required wire kind 47.
    ForeignEvidenceImportedNative(evidence_exchange::NativeForeignEvidenceEvent),
    /// Canonical repository-controlled agent verifier key lifecycle, required wire kind 50.
    VerifierKeyChangedNative(verifier_key::NativeVerifierKeyEvent),
    /// Canonical repository-controlled autonomous merge policy, required wire kind 51.
    AutonomousMergePolicyChangedNative(autonomous_merge_policy::NativeAutonomousMergePolicyEvent),
    /// Independent discussion lifecycle and conversation, required wire kind 24.
    DiscussionChangedNative(discussion::NativeDiscussionEvent),
    NotificationPreferenceChangedNative(notification::NativeNotificationEvent),
    /// Native merge queue state change event, wire kind 10.
    MergeQueueChangedNative(NativeQueueEvent),
    /// Immutable reported job evidence. Only explicit canonical protection can
    /// grant a named publisher's exact observation authority over a ref update.
    WorkflowCheckObservedNative(workflow_check::NativeWorkflowCheck),
    /// Exact original PR and candidate coordinates with verified job evidence.
    /// Shares the immutable execution stream with ordinary check observations.
    CandidateWorkflowCheckObservedNative(workflow_check::candidate::NativeCandidateWorkflowCheck),
    /// Append-only PR conversation text in its independent stream: kind 12 for
    /// plain text, kind 15 when exact immutable source coordinates are included.
    PullRequestCommentedNative(pull_request_comment::NativePullRequestComment),
    /// Full current labels in a disjoint PR aggregate, required wire kind 27.
    PullRequestLabelsChangedNative(pull_request_labels::NativePullRequestLabelsEvent),
    /// Sealed additions and the complete validated after-set, required kind 29.
    PullRequestLabelsAddedNative(pull_request_labels::NativePullRequestLabelsAddedEvent),
}

impl ForgeEventPayload {
    #[must_use]
    pub fn kind(&self) -> u32 {
        match self {
            Self::AgentCredentialChangedNative(_) => KIND_NATIVE_AGENT_CREDENTIAL_CHANGED,
            Self::PlaneChannelSequenceAdvancedNative(_) => KIND_PLANE_CHANNEL_SEQUENCE_ADVANCED,
            Self::PullRequestOpened { .. } => KIND_OPENED,
            Self::PullRequestHeadAdvanced { .. } => KIND_HEAD_ADVANCED,
            Self::MergeCommitted { .. } => KIND_MERGE_COMMITTED,
            Self::PullRequestClosed { .. } => KIND_CLOSED,
            Self::MergeCommittedNative(_) => KIND_NATIVE_MERGE_COMMITTED,
            Self::PullRequestChangedNative(_) => KIND_NATIVE_PULL_REQUEST_CHANGED,
            Self::PullRequestLabelsChangedNative(_) => KIND_NATIVE_PULL_REQUEST_LABELS_CHANGED,
            Self::PullRequestLabelsAddedNative(_) => KIND_NATIVE_PULL_REQUEST_LABELS_ADDED,
            Self::PullRequestReviewedNative(_) => KIND_NATIVE_PULL_REQUEST_REVIEWED,
            Self::IssueChangedNative(_) => KIND_NATIVE_ISSUE_CHANGED,
            Self::MilestoneChangedNative(_) => KIND_NATIVE_MILESTONE_CHANGED,
            Self::ReleaseChangedNative(_) => KIND_NATIVE_RELEASE_CHANGED,
            Self::AttachmentChangedNative(_) => KIND_NATIVE_ATTACHMENT_CHANGED,
            Self::PrincipalTokenChangedNative(_) => KIND_NATIVE_PRINCIPAL_TOKEN_CHANGED,
            Self::DeployKeyChangedNative(_) => KIND_NATIVE_DEPLOY_KEY_CHANGED,
            Self::OrganisationChangedNative(_) => KIND_NATIVE_ORGANISATION_CHANGED,
            Self::TeamChangedNative(_) => KIND_NATIVE_TEAM_CHANGED,
            Self::AccountChangedNative(_) => KIND_NATIVE_ACCOUNT_CHANGED,
            Self::RepositoryOwnershipChangedNative(_) => KIND_NATIVE_REPOSITORY_OWNERSHIP_CHANGED,
            Self::RepositoryAccessChangedNative(_) => KIND_NATIVE_REPOSITORY_ACCESS_CHANGED,
            Self::ExternalSubjectLinkChangedNative(_) => KIND_NATIVE_EXTERNAL_SUBJECT_LINK_CHANGED,
            Self::PrincipalLifecycleChangedNative(_) => KIND_NATIVE_PRINCIPAL_LIFECYCLE_CHANGED,
            Self::EvidenceExchangePolicyChangedNative(ev) => {
                if ev.is_v2() {
                    KIND_EVIDENCE_EXCHANGE_POLICY_CHANGED_V2
                } else {
                    KIND_EVIDENCE_EXCHANGE_POLICY_CHANGED
                }
            }
            Self::ForeignEvidenceImportedNative(ev) => {
                if ev.is_v2() {
                    KIND_FOREIGN_EVIDENCE_IMPORTED_V2
                } else {
                    KIND_FOREIGN_EVIDENCE_IMPORTED
                }
            }
            Self::VerifierKeyChangedNative(_) => KIND_NATIVE_VERIFIER_KEY_CHANGED,
            Self::AutonomousMergePolicyChangedNative(_) => KIND_AUTONOMOUS_MERGE_POLICY_CHANGED,
            Self::DiscussionChangedNative(_) => KIND_NATIVE_DISCUSSION_CHANGED,
            Self::NotificationPreferenceChangedNative(_) => {
                KIND_NATIVE_NOTIFICATION_PREFERENCE_CHANGED
            }
            Self::ReviewProtectionChanged(change) => {
                if let Some(snapshot) = &change.protection.ref_policy {
                    use fgit_policy::reference_profile::ReferencePolicyProfile;
                    match fgit_policy::reference_profile::classify(snapshot).ok() {
                        Some(ReferencePolicyProfile::ReferenceTeamMembershipV1) => {
                            KIND_REPOSITORY_TEAM_REF_POLICY_CHANGED
                        }
                        Some(ReferencePolicyProfile::ReferenceTimeWindowV1) => {
                            KIND_REPOSITORY_TIMED_REF_POLICY_CHANGED
                        }
                        Some(ReferencePolicyProfile::ReferencePrincipalKindV1) => {
                            KIND_REPOSITORY_PRINCIPAL_KIND_REF_POLICY_CHANGED
                        }
                        Some(ReferencePolicyProfile::ReferenceAuthenticationV1) => {
                            KIND_REPOSITORY_AUTHENTICATED_REF_POLICY_CHANGED
                        }
                        Some(ReferencePolicyProfile::ReferenceActorIdV1) => {
                            KIND_REPOSITORY_ACTOR_REF_POLICY_CHANGED
                        }
                        _ => KIND_REPOSITORY_REF_POLICY_CHANGED,
                    }
                } else if change.protection.has_authenticated_reviewer_requirement() {
                    KIND_AUTHENTICATED_REVIEWER_PROTECTION_CHANGED
                } else if change.protection.has_merge_policy() {
                    KIND_MERGE_POLICY_PROTECTION_CHANGED
                } else if change.protection.has_path_reviews() {
                    KIND_PATH_REVIEW_PROTECTION_CHANGED
                } else if change.protection.has_required_candidate_checks() {
                    KIND_CANDIDATE_CHECK_PROTECTION_CHANGED
                } else if change.protection.has_required_merge_queue() {
                    KIND_QUEUE_REQUIRED_PROTECTION_CHANGED
                } else if change.protection.has_review_quorum() {
                    KIND_REVIEW_QUORUM_PROTECTION_CHANGED
                } else if change.protection.has_required_checks() {
                    KIND_REQUIRED_CHECK_PROTECTION_CHANGED
                } else {
                    KIND_REVIEW_PROTECTION_CHANGED
                }
            }
            Self::MergeQueueChangedNative(_) => KIND_NATIVE_MERGE_QUEUE_CHANGED,
            Self::WorkflowCheckObservedNative(_) => KIND_WORKFLOW_CHECK_OBSERVED,
            Self::CandidateWorkflowCheckObservedNative(_) => KIND_CANDIDATE_WORKFLOW_CHECK_OBSERVED,
            Self::PullRequestCommentedNative(comment) => {
                if comment.anchor.is_some() {
                    KIND_NATIVE_PULL_REQUEST_SOURCE_COMMENTED
                } else {
                    KIND_NATIVE_PULL_REQUEST_COMMENTED
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeEvent {
    pub aggregate: AggregateId,
    pub version: AggregateVersion,
    pub payload: ForgeEventPayload,
}

fn write_aggregate(out: &mut Encoder, aggregate: AggregateId) {
    match aggregate {
        AggregateId::AgentCredential(id) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_AGENT_CREDENTIAL);
            out.write_raw(id.as_bytes());
        }
        AggregateId::PlaneChannelKey(id) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_PLANE_CHANNEL_KEY);
            out.write_raw(id.as_bytes());
        }
        AggregateId::NotificationPreference { principal, issue } => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_NOTIFICATION_PREFERENCE);
            out.write_opaque_id(principal.as_bytes());
            out.write_scalar(issue.get());
        }
        AggregateId::DiscussionNotificationPreference {
            principal,
            discussion,
        } => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_DISCUSSION_NOTIFICATION_PREFERENCE);
            out.write_opaque_id(principal.as_bytes());
            out.write_scalar(discussion.get());
        }
        AggregateId::PullRequestNotificationPreference {
            principal,
            pull_request,
        } => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_PULL_REQUEST_NOTIFICATION_PREFERENCE);
            out.write_opaque_id(principal.as_bytes());
            out.write_scalar(pull_request.get());
        }
        AggregateId::Discussion(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_DISCUSSION);
            out.write_scalar(number.get());
        }
        AggregateId::Milestone(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_MILESTONE);
            out.write_scalar(number.get());
        }
        AggregateId::Release(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_RELEASE);
            out.write_scalar(number.get());
        }
        AggregateId::Attachment(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_ATTACHMENT);
            out.write_scalar(number.get());
        }
        AggregateId::PrincipalToken(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_PRINCIPAL_TOKEN);
            out.write_scalar(number.get());
        }
        AggregateId::DeployKey(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_DEPLOY_KEY);
            out.write_scalar(number.get());
        }
        AggregateId::Account(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_ACCOUNT);
            out.write_scalar(number.get());
        }
        AggregateId::RepositoryOwnership(repo_id) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_REPOSITORY_OWNERSHIP);
            out.write_opaque_id(repo_id.as_bytes());
        }
        AggregateId::RepositoryAccess(repo_id) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_REPOSITORY_ACCESS);
            out.write_opaque_id(repo_id.as_bytes());
        }
        AggregateId::ExternalSubjectLink(principal) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_EXTERNAL_SUBJECT_LINK);
            out.write_opaque_id(principal.as_bytes());
        }
        AggregateId::PrincipalLifecycle(principal) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_PRINCIPAL_LIFECYCLE);
            out.write_opaque_id(principal.as_bytes());
        }
        AggregateId::EvidenceExchangePolicy => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_EVIDENCE_EXCHANGE_POLICY);
        }
        AggregateId::ForeignEvidence(id) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_FOREIGN_EVIDENCE);
            out.write_raw(id.as_bytes());
        }
        AggregateId::VerifierKey(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_VERIFIER_KEY);
            out.write_scalar(number.get());
        }
        AggregateId::AutonomousMergePolicy => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_AUTONOMOUS_MERGE_POLICY);
        }
        AggregateId::PullRequestConversation(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_PULL_REQUEST_CONVERSATION);
            out.write_scalar(number.get());
        }
        AggregateId::PullRequestLabels(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_PULL_REQUEST_LABELS);
            out.write_scalar(number.get());
        }
        AggregateId::WorkflowCheck(id) => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_WORKFLOW_CHECK);
            out.write_raw(id.as_bytes());
        }
        AggregateId::ReviewProtection => {
            out.write_scalar(0_u64);
            out.write_scalar(crate::aggregate::AGGREGATE_KIND_REVIEW_PROTECTION);
        }
        AggregateId::Issue(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(AGGREGATE_KIND_ISSUE);
            out.write_scalar(number.get());
        }
        AggregateId::PullRequest(number) => out.write_scalar(number.get()),
        AggregateId::Organisation(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(AGGREGATE_KIND_ORGANISATION);
            out.write_scalar(number.get());
        }
        AggregateId::Team(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(AGGREGATE_KIND_TEAM);
            out.write_scalar(number.get());
        }
        AggregateId::PullRequestReview {
            pull_request,
            reviewer,
        } => {
            out.write_scalar(0_u64);
            out.write_scalar(AGGREGATE_KIND_PULL_REQUEST_REVIEW);
            out.write_scalar(pull_request.get());
            out.write_opaque_id(reviewer.as_bytes());
        }
        AggregateId::MergeQueue(number) => {
            out.write_scalar(0_u64);
            out.write_scalar(AGGREGATE_KIND_MERGE_QUEUE);
            out.write_scalar(number.get());
        }
    }
}

fn read_aggregate(input: &mut Decoder<'_>) -> Result<AggregateId, CodecRefusal> {
    let slot = input.read_scalar::<u64>("aggregate")?;
    if slot != 0 {
        return Ok(AggregateId::PullRequest(counter("aggregate", slot)?));
    }
    let kind_offset = input.offset();
    let kind = input.read_scalar::<u32>("aggregate.kind")?;
    match kind {
        crate::aggregate::AGGREGATE_KIND_PULL_REQUEST_NOTIFICATION_PREFERENCE => {
            Ok(AggregateId::PullRequestNotificationPreference {
                principal: fgit_types::PrincipalId::from_bytes(
                    input.read_opaque_id("aggregate.notification_principal")?,
                ),
                pull_request: counter(
                    "aggregate.notification_pull_request",
                    input.read_scalar::<u64>("aggregate.notification_pull_request")?,
                )?,
            })
        }
        crate::aggregate::AGGREGATE_KIND_AGENT_CREDENTIAL => {
            let mut bytes = [0_u8; 32];
            bytes.copy_from_slice(input.take("aggregate.agent_credential", 32)?);
            Ok(AggregateId::AgentCredential(
                agent_credential::AgentCredentialId::try_new(bytes)
                    .ok_or_else(|| invalid_native("aggregate.agent_credential"))?,
            ))
        }
        crate::aggregate::AGGREGATE_KIND_PLANE_CHANNEL_KEY => {
            let mut bytes = [0_u8; 32];
            bytes.copy_from_slice(input.take("aggregate.plane_channel_key", 32)?);
            Ok(AggregateId::PlaneChannelKey(
                plane_channel::PlaneKeyId::try_new(bytes)
                    .ok_or_else(|| invalid_native("aggregate.plane_channel_key"))?,
            ))
        }
        crate::aggregate::AGGREGATE_KIND_DISCUSSION_NOTIFICATION_PREFERENCE => {
            Ok(AggregateId::DiscussionNotificationPreference {
                principal: fgit_types::PrincipalId::from_bytes(
                    input.read_opaque_id("aggregate.notification_principal")?,
                ),
                discussion: counter(
                    "aggregate.notification_discussion",
                    input.read_scalar::<u64>("aggregate.notification_discussion")?,
                )?,
            })
        }
        crate::aggregate::AGGREGATE_KIND_NOTIFICATION_PREFERENCE => {
            Ok(AggregateId::NotificationPreference {
                principal: fgit_types::PrincipalId::from_bytes(
                    input.read_opaque_id("aggregate.notification_principal")?,
                ),
                issue: counter(
                    "aggregate.notification_issue",
                    input.read_scalar::<u64>("aggregate.notification_issue")?,
                )?,
            })
        }
        crate::aggregate::AGGREGATE_KIND_DISCUSSION => Ok(AggregateId::Discussion(counter(
            "aggregate.discussion",
            input.read_scalar::<u64>("aggregate.discussion")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_MILESTONE => Ok(AggregateId::Milestone(counter(
            "aggregate.milestone",
            input.read_scalar::<u64>("aggregate.milestone")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_RELEASE => Ok(AggregateId::Release(counter(
            "aggregate.release",
            input.read_scalar::<u64>("aggregate.release")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_ATTACHMENT => Ok(AggregateId::Attachment(counter(
            "aggregate.attachment",
            input.read_scalar::<u64>("aggregate.attachment")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_PRINCIPAL_TOKEN => {
            Ok(AggregateId::PrincipalToken(counter(
                "aggregate.principal_token",
                input.read_scalar::<u64>("aggregate.principal_token")?,
            )?))
        }
        crate::aggregate::AGGREGATE_KIND_DEPLOY_KEY => Ok(AggregateId::DeployKey(counter(
            "aggregate.deploy_key",
            input.read_scalar::<u64>("aggregate.deploy_key")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_ACCOUNT => Ok(AggregateId::Account(counter(
            "aggregate.account",
            input.read_scalar::<u64>("aggregate.account")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_REPOSITORY_OWNERSHIP => Ok(
            AggregateId::RepositoryOwnership(fgit_types::RepositoryId::from_bytes(
                input.read_opaque_id("aggregate.repository_ownership")?,
            )),
        ),
        crate::aggregate::AGGREGATE_KIND_REPOSITORY_ACCESS => Ok(AggregateId::RepositoryAccess(
            fgit_types::RepositoryId::from_bytes(
                input.read_opaque_id("aggregate.repository_access")?,
            ),
        )),
        crate::aggregate::AGGREGATE_KIND_EXTERNAL_SUBJECT_LINK => Ok(
            AggregateId::ExternalSubjectLink(fgit_types::PrincipalId::from_bytes(
                input.read_opaque_id("aggregate.external_subject_link")?,
            )),
        ),
        crate::aggregate::AGGREGATE_KIND_PRINCIPAL_LIFECYCLE => Ok(
            AggregateId::PrincipalLifecycle(fgit_types::PrincipalId::from_bytes(
                input.read_opaque_id("aggregate.principal_lifecycle")?,
            )),
        ),
        crate::aggregate::AGGREGATE_KIND_EVIDENCE_EXCHANGE_POLICY => {
            Ok(AggregateId::EvidenceExchangePolicy)
        }
        crate::aggregate::AGGREGATE_KIND_FOREIGN_EVIDENCE => {
            let mut bytes = [0_u8; 32];
            bytes.copy_from_slice(input.take("aggregate.foreign_evidence", 32)?);
            Ok(AggregateId::ForeignEvidence(
                evidence_exchange::ForeignEvidenceId::from_bytes(bytes),
            ))
        }
        crate::aggregate::AGGREGATE_KIND_VERIFIER_KEY => Ok(AggregateId::VerifierKey(counter(
            "aggregate.verifier_key",
            input.read_scalar::<u64>("aggregate.verifier_key")?,
        )?)),
        crate::aggregate::AGGREGATE_KIND_AUTONOMOUS_MERGE_POLICY => {
            Ok(AggregateId::AutonomousMergePolicy)
        }
        crate::aggregate::AGGREGATE_KIND_PULL_REQUEST_CONVERSATION => {
            Ok(AggregateId::PullRequestConversation(counter(
                "aggregate.conversation",
                input.read_scalar::<u64>("aggregate.conversation")?,
            )?))
        }
        crate::aggregate::AGGREGATE_KIND_PULL_REQUEST_LABELS => {
            Ok(AggregateId::PullRequestLabels(counter(
                "aggregate.pull_request_labels",
                input.read_scalar::<u64>("aggregate.pull_request_labels")?,
            )?))
        }
        crate::aggregate::AGGREGATE_KIND_WORKFLOW_CHECK => {
            let mut bytes = [0_u8; 32];
            bytes.copy_from_slice(input.take("aggregate.workflow_check", 32)?);
            Ok(AggregateId::WorkflowCheck(
                workflow_check::WorkflowCheckId::from_bytes(bytes),
            ))
        }
        crate::aggregate::AGGREGATE_KIND_REVIEW_PROTECTION => Ok(AggregateId::ReviewProtection),
        AGGREGATE_KIND_ISSUE => Ok(AggregateId::Issue(counter(
            "aggregate.issue",
            input.read_scalar::<u64>("aggregate.issue")?,
        )?)),
        AGGREGATE_KIND_ORGANISATION => Ok(AggregateId::Organisation(counter(
            "aggregate.organisation",
            input.read_scalar::<u64>("aggregate.organisation")?,
        )?)),
        AGGREGATE_KIND_TEAM => Ok(AggregateId::Team(counter(
            "aggregate.team",
            input.read_scalar::<u64>("aggregate.team")?,
        )?)),
        AGGREGATE_KIND_PULL_REQUEST_REVIEW => Ok(AggregateId::PullRequestReview {
            pull_request: counter(
                "aggregate.review.pull_request",
                input.read_scalar::<u64>("aggregate.review.pull_request")?,
            )?,
            reviewer: fgit_types::PrincipalId::from_bytes(
                input.read_opaque_id("aggregate.review.reviewer")?,
            ),
        }),
        AGGREGATE_KIND_MERGE_QUEUE => Ok(AggregateId::MergeQueue(counter(
            "aggregate.queue",
            input.read_scalar::<u64>("aggregate.queue")?,
        )?)),
        unknown => Err(CodecRefusal::VariantUnknown {
            field: "aggregate.kind",
            observed: unknown,
            offset: kind_offset,
        }),
    }
}

fn validate_lifecycle(
    event: &ForgeEvent,
    change: &NativePullRequestEvent,
) -> Result<(), CodecRefusal> {
    if !matches!(event.aggregate, AggregateId::PullRequest(_))
        || (change.action == PullRequestAction::Open) != (event.version == AggregateVersion::FIRST)
    {
        return Err(invalid_native("pull_request.aggregate_version"));
    }
    change.data.validate()
}

fn validate_review(event: &ForgeEvent, review: &NativeReviewEvent) -> Result<(), CodecRefusal> {
    if event.aggregate != review.aggregate()
        || (review.decision.is_retraction() && event.version == AggregateVersion::FIRST)
    {
        return Err(invalid_native("review.aggregate_version"));
    }
    review.validate()
}

fn validate_issue(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    if matches!(event.aggregate, AggregateId::ReviewProtection)
        != matches!(event.payload, ForgeEventPayload::ReviewProtectionChanged(_))
    {
        return Err(invalid_native("review_protection.aggregate"));
    }
    if let ForgeEventPayload::ReviewProtectionChanged(change) = &event.payload {
        change.validate()?;
    }
    if matches!(event.aggregate, AggregateId::Issue(_))
        != matches!(event.payload, ForgeEventPayload::IssueChangedNative(_))
    {
        return Err(invalid_native("issue.aggregate_kind"));
    }
    if let ForgeEventPayload::IssueChangedNative(change) = &event.payload {
        change.action.validate()?;
        if matches!(change.action, IssueAction::Open { .. })
            != (event.version == AggregateVersion::FIRST)
        {
            return Err(invalid_native("issue.aggregate_version"));
        }
    }
    Ok(())
}

fn validate_queue(event: &ForgeEvent) -> Result<(), CodecRefusal> {
    if matches!(event.aggregate, AggregateId::MergeQueue(_))
        != matches!(event.payload, ForgeEventPayload::MergeQueueChangedNative(_))
    {
        return Err(invalid_native("queue.aggregate_kind"));
    }
    if let ForgeEventPayload::MergeQueueChangedNative(change) = &event.payload {
        if event.aggregate != AggregateId::MergeQueue(change.queue_number) {
            return Err(invalid_native("queue.aggregate_mismatch"));
        }
        change.validate()?;
    }
    Ok(())
}

fn write_event(out: &mut Encoder, event: &ForgeEvent) -> Result<(), CodecRefusal> {
    agent_credential::validate_event(event)?;
    plane_channel::validate_event(event)?;
    discussion::validate_event(event)?;
    milestone::validate_event(event)?;
    release::validate_event(event)?;
    attachment::validate_event(event)?;
    principal_token::validate_event(event)?;
    deploy_key::validate_event(event)?;
    organisation::validate_event(event)?;
    team::validate_event(event)?;
    account::validate_event_shape(event)?;
    repository_ownership::validate_event_shape(event)?;
    repository_access::validate_event_shape(event)?;
    external_subject_link::validate_event_shape(event)?;
    principal_lifecycle::validate_event_shape(event)?;
    evidence_exchange::validate_event_shape(event)?;
    notification::validate_event(event)?;
    validate_issue(event)?;
    validate_queue(event)?;
    workflow_check::validate_event(event)?;
    pull_request_comment::validate_event(event)?;
    pull_request_labels::validate_event(event)?;
    if matches!(event.aggregate, AggregateId::PullRequestReview { .. })
        != matches!(
            event.payload,
            ForgeEventPayload::PullRequestReviewedNative(_)
        )
    {
        return Err(invalid_native("review.aggregate_kind"));
    }
    write_aggregate(out, event.aggregate);
    out.write_scalar(event.version.get());
    out.write_scalar(event.payload.kind());
    match &event.payload {
        ForgeEventPayload::AgentCredentialChangedNative(change) => change.write(out)?,
        ForgeEventPayload::PlaneChannelSequenceAdvancedNative(record) => record.write(out)?,
        ForgeEventPayload::PullRequestOpened {
            source_ref,
            target_ref,
            source_tip,
            target_tip,
        } => {
            out.write_bytes("source_ref", source_ref)?;
            out.write_bytes("target_ref", target_ref)?;
            out.write_digest(source_tip)?;
            out.write_digest(target_tip)?;
        }
        ForgeEventPayload::PullRequestHeadAdvanced { source_tip } => {
            out.write_digest(source_tip)?;
        }
        ForgeEventPayload::MergeCommitted {
            merge_commit,
            target_ref,
            target_tip_before,
            target_tip_after,
        } => {
            out.write_digest(merge_commit)?;
            out.write_bytes("target_ref", target_ref)?;
            out.write_digest(target_tip_before)?;
            out.write_digest(target_tip_after)?;
        }
        ForgeEventPayload::PullRequestClosed { withdrawn } => out.write_bool(*withdrawn),
        ForgeEventPayload::MergeCommittedNative(merge) => {
            if !matches!(event.aggregate, AggregateId::PullRequest(_)) {
                return Err(invalid_native("native_merge.aggregate"));
            }
            merge.write(out)?;
        }
        ForgeEventPayload::PullRequestChangedNative(change) => {
            validate_lifecycle(event, change)?;
            change.write(out)?;
        }
        ForgeEventPayload::IssueChangedNative(change) => change.write(out)?,
        ForgeEventPayload::MilestoneChangedNative(change) => change.write(out)?,
        ForgeEventPayload::ReleaseChangedNative(change) => change.write(out)?,
        ForgeEventPayload::AttachmentChangedNative(change) => change.write(out)?,
        ForgeEventPayload::PrincipalTokenChangedNative(change) => change.write(out)?,
        ForgeEventPayload::DeployKeyChangedNative(change) => change.write(out)?,
        ForgeEventPayload::OrganisationChangedNative(change) => change.write(out)?,
        ForgeEventPayload::TeamChangedNative(change) => change.write(out)?,
        ForgeEventPayload::AccountChangedNative(change) => change.write(out)?,
        ForgeEventPayload::RepositoryOwnershipChangedNative(change) => change.write(out)?,
        ForgeEventPayload::RepositoryAccessChangedNative(change) => change.write(out)?,
        ForgeEventPayload::ExternalSubjectLinkChangedNative(change) => change.write(out)?,
        ForgeEventPayload::PrincipalLifecycleChangedNative(change) => change.write(out)?,
        ForgeEventPayload::EvidenceExchangePolicyChangedNative(change) => {
            if change.is_v2() {
                change.write_v2(out)?
            } else {
                change.write(out)?
            }
        }
        ForgeEventPayload::ForeignEvidenceImportedNative(change) => {
            if change.is_v2() {
                change.write_v2(out)?
            } else {
                change.write(out)?
            }
        }
        ForgeEventPayload::VerifierKeyChangedNative(change) => change.write(out)?,
        ForgeEventPayload::AutonomousMergePolicyChangedNative(change) => change.write(out)?,
        ForgeEventPayload::DiscussionChangedNative(change) => change.write(out)?,
        ForgeEventPayload::NotificationPreferenceChangedNative(change) => change.write(out),
        ForgeEventPayload::ReviewProtectionChanged(change) => change.write(out)?,
        ForgeEventPayload::PullRequestReviewedNative(review) => {
            validate_review(event, review)?;
            review.write(out)?;
        }
        ForgeEventPayload::MergeQueueChangedNative(queue_event) => queue_event.write(out)?,
        ForgeEventPayload::WorkflowCheckObservedNative(change) => change.write(out)?,
        ForgeEventPayload::CandidateWorkflowCheckObservedNative(change) => change.write(out)?,
        ForgeEventPayload::PullRequestCommentedNative(comment) => comment.write(out)?,
        ForgeEventPayload::PullRequestLabelsChangedNative(change) => change.write(out)?,
        ForgeEventPayload::PullRequestLabelsAddedNative(change) => change.write(out)?,
    }
    Ok(())
}

fn read_event(input: &mut Decoder<'_>) -> Result<ForgeEvent, CodecRefusal> {
    let aggregate = read_aggregate(input)?;
    let version = counter("version", input.read_scalar::<u64>("version")?)?;
    let kind_offset = input.offset();
    let kind = input.read_scalar::<u32>("kind")?;
    let payload = match kind {
        KIND_NATIVE_AGENT_CREDENTIAL_CHANGED => ForgeEventPayload::AgentCredentialChangedNative(
            agent_credential::NativeAgentCredentialEvent::read(input)?,
        ),
        KIND_PLANE_CHANNEL_SEQUENCE_ADVANCED => {
            ForgeEventPayload::PlaneChannelSequenceAdvancedNative(
                plane_channel::NativePlaneChannelEvent::read(input)?,
            )
        }
        KIND_OPENED => ForgeEventPayload::PullRequestOpened {
            source_ref: input.read_bytes("source_ref")?.to_vec(),
            target_ref: input.read_bytes("target_ref")?.to_vec(),
            source_tip: input.read_digest()?,
            target_tip: input.read_digest()?,
        },
        KIND_HEAD_ADVANCED => ForgeEventPayload::PullRequestHeadAdvanced {
            source_tip: input.read_digest()?,
        },
        KIND_MERGE_COMMITTED => ForgeEventPayload::MergeCommitted {
            merge_commit: input.read_digest()?,
            target_ref: input.read_bytes("target_ref")?.to_vec(),
            target_tip_before: input.read_digest()?,
            target_tip_after: input.read_digest()?,
        },
        KIND_CLOSED => ForgeEventPayload::PullRequestClosed {
            withdrawn: input.read_bool("withdrawn")?,
        },
        KIND_NATIVE_MERGE_COMMITTED => {
            if !matches!(aggregate, AggregateId::PullRequest(_)) {
                return Err(invalid_native("native_merge.aggregate"));
            }
            ForgeEventPayload::MergeCommittedNative(NativeMerge::read(input)?)
        }
        KIND_NATIVE_PULL_REQUEST_CHANGED => {
            ForgeEventPayload::PullRequestChangedNative(NativePullRequestEvent::read(input)?)
        }
        KIND_NATIVE_PULL_REQUEST_LABELS_CHANGED => {
            ForgeEventPayload::PullRequestLabelsChangedNative(
                pull_request_labels::NativePullRequestLabelsEvent::read(input)?,
            )
        }
        KIND_NATIVE_PULL_REQUEST_LABELS_ADDED => ForgeEventPayload::PullRequestLabelsAddedNative(
            pull_request_labels::NativePullRequestLabelsAddedEvent::read(input)?,
        ),
        KIND_NATIVE_PULL_REQUEST_REVIEWED => {
            ForgeEventPayload::PullRequestReviewedNative(NativeReviewEvent::read(input)?)
        }
        KIND_NATIVE_ISSUE_CHANGED => {
            ForgeEventPayload::IssueChangedNative(NativeIssueEvent::read(input)?)
        }
        KIND_NATIVE_DISCUSSION_CHANGED => ForgeEventPayload::DiscussionChangedNative(
            discussion::NativeDiscussionEvent::read(input)?,
        ),
        KIND_NATIVE_MILESTONE_CHANGED => {
            ForgeEventPayload::MilestoneChangedNative(milestone::NativeMilestoneEvent::read(input)?)
        }
        KIND_NATIVE_RELEASE_CHANGED => {
            ForgeEventPayload::ReleaseChangedNative(release::NativeReleaseEvent::read(input)?)
        }
        KIND_NATIVE_ATTACHMENT_CHANGED => ForgeEventPayload::AttachmentChangedNative(
            attachment::NativeAttachmentEvent::read(input)?,
        ),
        KIND_NATIVE_PRINCIPAL_TOKEN_CHANGED => ForgeEventPayload::PrincipalTokenChangedNative(
            principal_token::NativePrincipalTokenEvent::read(input)?,
        ),
        KIND_NATIVE_DEPLOY_KEY_CHANGED => ForgeEventPayload::DeployKeyChangedNative(
            deploy_key::NativeDeployKeyEvent::read(input)?,
        ),
        KIND_NATIVE_ORGANISATION_CHANGED => ForgeEventPayload::OrganisationChangedNative(
            organisation::NativeOrganisationEvent::read(input)?,
        ),
        KIND_NATIVE_TEAM_CHANGED => {
            ForgeEventPayload::TeamChangedNative(team::NativeTeamEvent::read(input)?)
        }
        KIND_NATIVE_ACCOUNT_CHANGED => {
            ForgeEventPayload::AccountChangedNative(account::NativeAccountEvent::read(input)?)
        }
        KIND_NATIVE_REPOSITORY_OWNERSHIP_CHANGED => {
            ForgeEventPayload::RepositoryOwnershipChangedNative(
                repository_ownership::NativeRepositoryOwnershipEvent::read(input)?,
            )
        }
        KIND_NATIVE_REPOSITORY_ACCESS_CHANGED => ForgeEventPayload::RepositoryAccessChangedNative(
            repository_access::NativeRepositoryAccessEvent::read(input)?,
        ),
        KIND_NATIVE_EXTERNAL_SUBJECT_LINK_CHANGED => {
            ForgeEventPayload::ExternalSubjectLinkChangedNative(
                external_subject_link::NativeExternalSubjectLinkEvent::read(input)?,
            )
        }
        KIND_NATIVE_PRINCIPAL_LIFECYCLE_CHANGED => {
            ForgeEventPayload::PrincipalLifecycleChangedNative(
                principal_lifecycle::NativePrincipalLifecycleEvent::read(input)?,
            )
        }
        KIND_EVIDENCE_EXCHANGE_POLICY_CHANGED => {
            ForgeEventPayload::EvidenceExchangePolicyChangedNative(
                evidence_exchange::NativeEvidenceExchangePolicyEvent::read(input)?,
            )
        }
        KIND_EVIDENCE_EXCHANGE_POLICY_CHANGED_V2 => {
            ForgeEventPayload::EvidenceExchangePolicyChangedNative(
                evidence_exchange::NativeEvidenceExchangePolicyEvent::read_v2(input)?,
            )
        }
        KIND_FOREIGN_EVIDENCE_IMPORTED => ForgeEventPayload::ForeignEvidenceImportedNative(
            evidence_exchange::NativeForeignEvidenceEvent::read(input)?,
        ),
        KIND_FOREIGN_EVIDENCE_IMPORTED_V2 => ForgeEventPayload::ForeignEvidenceImportedNative(
            evidence_exchange::NativeForeignEvidenceEvent::read_v2(input)?,
        ),
        KIND_NATIVE_VERIFIER_KEY_CHANGED => ForgeEventPayload::VerifierKeyChangedNative(
            verifier_key::NativeVerifierKeyEvent::read(input)?,
        ),
        KIND_AUTONOMOUS_MERGE_POLICY_CHANGED => {
            ForgeEventPayload::AutonomousMergePolicyChangedNative(
                autonomous_merge_policy::NativeAutonomousMergePolicyEvent::read(input)?,
            )
        }
        KIND_NATIVE_NOTIFICATION_PREFERENCE_CHANGED => {
            ForgeEventPayload::NotificationPreferenceChangedNative(
                notification::NativeNotificationEvent::read(input)?,
            )
        }
        KIND_REVIEW_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read(input, false, false, false)?,
        ),
        KIND_REQUIRED_CHECK_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read(input, true, false, false)?,
        ),
        KIND_REVIEW_QUORUM_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read(input, true, true, false)?,
        ),
        KIND_QUEUE_REQUIRED_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read(input, true, true, true)?,
        ),
        KIND_CANDIDATE_CHECK_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_candidate_checks(input)?,
        ),
        KIND_PATH_REVIEW_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_path_reviews(input)?,
        ),
        KIND_MERGE_POLICY_PROTECTION_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_merge_policy(input)?,
        ),
        KIND_AUTHENTICATED_REVIEWER_PROTECTION_CHANGED => {
            ForgeEventPayload::ReviewProtectionChanged(
                protection::NativeProtectionEvent::read_with_authenticated_reviewers(input)?,
            )
        }
        KIND_REPOSITORY_REF_POLICY_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_policy(input)?,
        ),
        KIND_REPOSITORY_ACTOR_REF_POLICY_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_actor_policy(input)?,
        ),
        KIND_REPOSITORY_AUTHENTICATED_REF_POLICY_CHANGED => {
            ForgeEventPayload::ReviewProtectionChanged(
                protection::NativeProtectionEvent::read_with_authentication_policy(input)?,
            )
        }
        KIND_REPOSITORY_PRINCIPAL_KIND_REF_POLICY_CHANGED => {
            ForgeEventPayload::ReviewProtectionChanged(
                protection::NativeProtectionEvent::read_with_principal_kind_policy(input)?,
            )
        }
        KIND_REPOSITORY_TIMED_REF_POLICY_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_time_window_policy(input)?,
        ),
        KIND_REPOSITORY_TEAM_REF_POLICY_CHANGED => ForgeEventPayload::ReviewProtectionChanged(
            protection::NativeProtectionEvent::read_with_team_membership_policy(input)?,
        ),
        KIND_WORKFLOW_CHECK_OBSERVED => ForgeEventPayload::WorkflowCheckObservedNative(
            workflow_check::NativeWorkflowCheck::read(input)?,
        ),
        KIND_CANDIDATE_WORKFLOW_CHECK_OBSERVED => {
            ForgeEventPayload::CandidateWorkflowCheckObservedNative(
                workflow_check::candidate::NativeCandidateWorkflowCheck::read(input)?,
            )
        }
        KIND_NATIVE_PULL_REQUEST_COMMENTED => ForgeEventPayload::PullRequestCommentedNative(
            pull_request_comment::NativePullRequestComment::read(input)?,
        ),
        KIND_NATIVE_PULL_REQUEST_SOURCE_COMMENTED => ForgeEventPayload::PullRequestCommentedNative(
            pull_request_comment::NativePullRequestComment::read_with_anchor(input, true)?,
        ),
        KIND_NATIVE_MERGE_QUEUE_CHANGED => {
            ForgeEventPayload::MergeQueueChangedNative(NativeQueueEvent::read(input)?)
        }
        unknown => {
            return Err(CodecRefusal::VariantUnknown {
                field: "kind",
                observed: unknown,
                offset: kind_offset,
            });
        }
    };
    let event = ForgeEvent {
        aggregate,
        version,
        payload,
    };
    agent_credential::validate_event(&event)?;
    plane_channel::validate_event(&event)?;
    validate_issue(&event)?;
    discussion::validate_event(&event)?;
    milestone::validate_event(&event)?;
    release::validate_event(&event)?;
    attachment::validate_event(&event)?;
    principal_token::validate_event(&event)?;
    deploy_key::validate_event(&event)?;
    organisation::validate_event(&event)?;
    team::validate_event(&event)?;
    account::validate_event_shape(&event)?;
    repository_ownership::validate_event_shape(&event)?;
    repository_access::validate_event_shape(&event)?;
    external_subject_link::validate_event_shape(&event)?;
    principal_lifecycle::validate_event_shape(&event)?;
    evidence_exchange::validate_event_shape(&event)?;
    verifier_key::validate_event(&event)?;
    autonomous_merge_policy::validate_event(&event)?;
    notification::validate_event(&event)?;
    validate_queue(&event)?;
    workflow_check::validate_event(&event)?;
    pull_request_comment::validate_event(&event)?;
    pull_request_labels::validate_event(&event)?;
    if matches!(event.aggregate, AggregateId::PullRequestReview { .. })
        != matches!(
            event.payload,
            ForgeEventPayload::PullRequestReviewedNative(_)
        )
    {
        return Err(invalid_native("review.aggregate_kind"));
    }
    if let ForgeEventPayload::PullRequestChangedNative(change) = &event.payload {
        validate_lifecycle(&event, change)?;
    }
    if let ForgeEventPayload::PullRequestReviewedNative(review) = &event.payload {
        validate_review(&event, review)?;
    }
    Ok(event)
}

fn counter<T: Counter>(field: &'static str, value: u64) -> Result<T, CodecRefusal> {
    T::build(value).ok_or(CodecRefusal::ValueUnrepresentable {
        field,
        observed: value,
        limit: 1,
    })
}
trait Counter: Sized {
    fn build(value: u64) -> Option<Self>;
}
impl Counter for crate::DiscussionNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::MilestoneNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::ReleaseNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::AttachmentNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for IssueNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for PullRequestNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for AggregateVersion {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for OrganisationNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for TeamNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for QueueNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::aggregate::PrincipalTokenNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::aggregate::DeployKeyNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::aggregate::VerifierKeyNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}
impl Counter for crate::aggregate::AccountNumber {
    fn build(value: u64) -> Option<Self> {
        Self::try_new(value)
    }
}

impl CanonicalBody for ForgeEvent {
    const DOMAIN: DomainTag = ForgeEventId::DOMAIN_TAG;
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("forge-event");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;
    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        write_event(out, self)
    }
    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        read_event(input)
    }
}

/// Ordered events admitted by one repository decision; never sorted as a set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeEventBatch {
    pub events: Vec<ForgeEvent>,
}
impl ForgeEventBatch {
    #[must_use]
    pub fn of_one(event: ForgeEvent) -> Self {
        Self {
            events: vec![event],
        }
    }
}
impl CanonicalBody for ForgeEventBatch {
    const DOMAIN: DomainTag = DomainTag::from_static("frankengit/forge-event-batch/v1");
    const SCHEMA_FAMILY: SchemaFamily = SchemaFamily::from_static("forge-event-batch");
    const SCHEMA_MAJOR: u16 = 1;
    const SCHEMA_MINOR: u16 = 0;
    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        out.write_sequence("events", &self.events, write_event)
    }
    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        Ok(Self {
            events: input.read_sequence("events", read_event)?,
        })
    }
}

pub fn event_id<I>(identity: &I, event: &ForgeEvent) -> Result<ForgeEventId, ForgeRefusal>
where
    I: BodyIdentity + ?Sized,
{
    let object = body_id(identity, event).map_err(|cause| match cause {
        CodecRefusal::IdentityDomainUnregistered { .. } => {
            ForgeRefusal::IdentityUnavailable { body: "ForgeEvent" }
        }
        cause => ForgeRefusal::BodyUnrepresentable {
            cause: Box::new(cause),
        },
    })?;
    ForgeEventId::from_internal_object_id(object)
        .map_err(|_| ForgeRefusal::IdentityUnavailable { body: "ForgeEvent" })
}
