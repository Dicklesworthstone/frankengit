//! Aggregate identity, version tracking, and expected-version admission.
//!
//! A forge aggregate is an event stream with a gap-free version. Writing to it
//! requires naming the version you believe it is at, and a mismatch is a typed
//! refusal. There is deliberately no "just take the latest write" path: two
//! callers who both believed they were extending version 7 have produced
//! different histories, and silently keeping the second one destroys the first
//! without telling anybody.

use core::fmt;

use crate::ForgeRefusal;

/// Declares a gap-free counter newtype over `u64`.
///
/// `fgit-types` has the same construction behind a private macro, which is not
/// exported, so the semantics are reproduced here rather than approximated:
/// zero is reserved for "no value yet", the successor is always exactly one
/// greater, and exhaustion is a refusal rather than a wrap.
macro_rules! forge_counter {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        ///
        /// Zero is not a value: it is reserved to mean "none yet" in optional
        /// positions, so it can never name a live one.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(u64);

        impl $name {
            /// The first value this counter ever takes.
            pub const FIRST: Self = Self(1);

            /// Builds a counter from its wire value, refusing zero.
            ///
            /// Returns `None` rather than a typed error so each caller can
            /// name the refusal appropriate to its own surface: a decoder
            /// reports a codec refusal, an API reports a forge refusal.
            #[must_use]
            pub const fn try_new(value: u64) -> Option<Self> {
                if value == 0 { None } else { Some(Self(value)) }
            }

            /// The wire value.
            #[must_use]
            pub const fn get(self) -> u64 {
                self.0
            }

            /// True when `later` is exactly this value's successor.
            #[must_use]
            pub const fn is_immediate_predecessor_of(self, later: Self) -> bool {
                self.0 < later.0 && later.0 - self.0 == 1
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{}", self.0)
            }
        }
    };
}

forge_counter!(
    AggregateVersion,
    "Position of one event within a single forge aggregate's stream."
);
forge_counter!(
    PullRequestNumber,
    "Repository-scoped number identifying one pull request aggregate."
);
forge_counter!(
    IssueNumber,
    "Repository-scoped issue identity, distinct from a pull request number."
);
forge_counter!(
    DiscussionNumber,
    "Repository-scoped discussion identity, independent of issues and pull requests."
);
forge_counter!(
    MilestoneNumber,
    "Repository-scoped milestone identity, distinct from an issue number."
);
forge_counter!(
    ReleaseNumber,
    "Repository-scoped release identity bound to an existing canonical Git tag."
);
forge_counter!(
    AttachmentNumber,
    "Repository-scoped attachment identity referencing an issue, pull request, or comment."
);
forge_counter!(
    PrincipalTokenNumber,
    "Repository-scoped canonical principal bearer token identity."
);
forge_counter!(
    DeployKeyNumber,
    "Repository-scoped canonical SSH deploy-key identity."
);
forge_counter!(
    VerifierKeyNumber,
    "Repository-scoped canonical agent verifier key identity."
);
forge_counter!(
    AccountNumber,
    "Canonical account identity bound 1:1 to a PrincipalId."
);
forge_counter!(
    OrganisationNumber,
    "Tenant-scoped number identifying one organisation aggregate."
);
forge_counter!(
    TeamNumber,
    "Organisation-scoped number identifying one team aggregate."
);
forge_counter!(
    QueueNumber,
    "Repository-scoped number identifying one merge queue aggregate."
);

impl AggregateVersion {
    /// The immediate successor, refusing exhaustion instead of wrapping.
    ///
    /// # Errors
    ///
    /// [`ForgeRefusal::VersionExhausted`] when the counter is saturated.
    pub const fn next(self) -> Result<Self, ForgeRefusal> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(ForgeRefusal::VersionExhausted { observed: self }),
        }
    }
}

/// The version a writer believes an aggregate is at.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExpectedVersion {
    /// The aggregate has no events at all yet.
    ///
    /// Distinct from `Exactly(FIRST)`: this asserts the stream does not exist,
    /// which is what creating a pull request requires. Collapsing the two would
    /// let a create silently append to a stream that already had events.
    NewStream,
    /// The aggregate is at exactly this version.
    Exactly(AggregateVersion),
}

impl fmt::Display for ExpectedVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NewStream => formatter.write_str("a new stream"),
            Self::Exactly(version) => write!(formatter, "version {version}"),
        }
    }
}

/// Which aggregate an event or head belongs to.
///
/// # Why zero is the discriminant
///
/// The aggregate slot is the leading `u64` of an event payload, and every
/// counter here refuses zero, so `counter` already rejects a zero in that slot
/// as `ValueUnrepresentable { observed: 0, limit: 1 }`. No valid encoding has
/// ever contained one. That makes zero a free escape: a nonzero slot is a pull
/// request and is written exactly as it always was, and a zero slot introduces
/// a kind tag followed by the kind's own id.
///
/// The consequence is the point of the design. Every pull-request event keeps
/// its exact canonical bytes and therefore its exact `ForgeEventId`, so adding
/// aggregates does not rewrite the identity of events already committed.
/// Widening the slot to carry a tag unconditionally would have changed every
/// one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AggregateId {
    /// Immutable sponsored credential followed by at most one revocation.
    AgentCredential(crate::event::agent_credential::AgentCredentialId),
    /// Per-key high-water sequence stream for the signed web-plane channel.
    PlaneChannelKey(crate::event::plane_channel::PlaneKeyId),
    /// One repository-scoped review-protection policy stream.
    ReviewProtection,
    /// One pull request. Encoded bare, with no tag.
    PullRequest(PullRequestNumber),
    /// One organisation.
    Organisation(OrganisationNumber),
    /// One team.
    Team(TeamNumber),
    /// One reviewer's decisions about one PR. Independent reviewer streams
    /// permit concurrent reviewers without mutating the PR's content version.
    PullRequestReview {
        pull_request: PullRequestNumber,
        reviewer: fgit_types::PrincipalId,
    },
    /// A canonical repository issue. Existing aggregate encodings are unchanged.
    Issue(IssueNumber),
    /// One repository-scoped merge queue stream.
    MergeQueue(QueueNumber),
    /// One immutable, publisher-owned trusted workflow job observation.
    WorkflowCheck(crate::event::workflow_check::WorkflowCheckId),
    /// Append-only PR conversation. Discussion never advances the PR content
    /// or reviewer streams, so an ordinary comment cannot invalidate a vote.
    PullRequestConversation(PullRequestNumber),
    /// Exact full label sets have independent versions and never stale a review.
    PullRequestLabels(PullRequestNumber),
    /// A repository milestone; issue membership is owned by each issue stream.
    Milestone(MilestoneNumber),
    /// A repository release record bound to an existing canonical Git tag.
    Release(ReleaseNumber),
    /// A repository attachment record referencing an issue, pull request, or comment.
    Attachment(AttachmentNumber),
    /// A revocable, rotatable canonical principal bearer token.
    PrincipalToken(PrincipalTokenNumber),
    /// A revocable, rotatable canonical SSH Ed25519 deploy key.
    DeployKey(DeployKeyNumber),
    /// A canonical account principal with sessions and SSH keys.
    Account(AccountNumber),
    /// Immutable repository-to-account ownership binding.
    RepositoryOwnership(fgit_types::RepositoryId),
    /// Mutable owner-controlled repository visibility and collaborator access policy.
    RepositoryAccess(fgit_types::RepositoryId),
    /// Canonical 1:1 external identity-provider `(issuer, subject)` link for one principal.
    ExternalSubjectLink(fgit_types::PrincipalId),
    /// Canonical principal deprovisioning receipt and membership-only reactivation stream.
    PrincipalLifecycle(fgit_types::PrincipalId),
    /// One repository-scoped foreign-evidence trust policy and branch tightening stream.
    EvidenceExchangePolicy,
    /// One immutable verified foreign evidence record imported via `fgit-exchange`.
    ForeignEvidence(crate::event::evidence_exchange::ForeignEvidenceId),
    /// A repository-controlled, scoped, revocable agent verifier Ed25519 key.
    VerifierKey(VerifierKeyNumber),
    /// One repository-scoped canonical autonomous merge policy stream.
    AutonomousMergePolicy,
    /// Independent repository discussion and its exact-version conversation.
    Discussion(DiscussionNumber),
    /// Self-owned delivery mode and read prefix for one issue.
    NotificationPreference {
        principal: fgit_types::PrincipalId,
        issue: IssueNumber,
    },
    /// Self-owned delivery mode and read prefix for one repository discussion.
    DiscussionNotificationPreference {
        principal: fgit_types::PrincipalId,
        discussion: DiscussionNumber,
    },
    /// Self-owned delivery mode and observed activity prefix for one PR.
    /// Its read prefix counts canonical lifecycle, conversation and review
    /// events; it is not any of those independent aggregate versions.
    PullRequestNotificationPreference {
        principal: fgit_types::PrincipalId,
        pull_request: PullRequestNumber,
    },
}

/// Wire tag for [`AggregateId::Organisation`], written only after a zero slot.
pub(crate) const AGGREGATE_KIND_ORGANISATION: u32 = 1;
/// Wire tag for [`AggregateId::Team`], written only after a zero slot.
pub(crate) const AGGREGATE_KIND_TEAM: u32 = 2;
/// New required aggregate kind; established aggregate bytes remain unchanged.
pub(crate) const AGGREGATE_KIND_PULL_REQUEST_REVIEW: u32 = 3;
/// Required issue aggregate discriminator, appended without reusing a code point.
pub(crate) const AGGREGATE_KIND_ISSUE: u32 = 4;
pub(crate) const AGGREGATE_KIND_REVIEW_PROTECTION: u32 = 5;
/// Wire tag for [`AggregateId::MergeQueue`], written only after a zero slot.
pub(crate) const AGGREGATE_KIND_MERGE_QUEUE: u32 = 6;
/// Required workflow observation aggregate; earlier wire tags are unchanged.
pub(crate) const AGGREGATE_KIND_WORKFLOW_CHECK: u32 = 7;
/// Conversation stream; established aggregate encodings are unchanged.
pub(crate) const AGGREGATE_KIND_PULL_REQUEST_CONVERSATION: u32 = 8;
pub(crate) const AGGREGATE_KIND_MILESTONE: u32 = 9;
pub(crate) const AGGREGATE_KIND_NOTIFICATION_PREFERENCE: u32 = 10;
/// Required discussion aggregate; earlier encodings retain their exact bytes.
pub(crate) const AGGREGATE_KIND_DISCUSSION: u32 = 11;
/// Distinct discussion preferences; issue preference bytes are unchanged.
pub(crate) const AGGREGATE_KIND_DISCUSSION_NOTIFICATION_PREFERENCE: u32 = 12;
/// Required sponsored credential aggregate; established code points are unchanged.
pub(crate) const AGGREGATE_KIND_AGENT_CREDENTIAL: u32 = 13;
/// PR activity preferences; all established aggregate encodings are unchanged.
pub(crate) const AGGREGATE_KIND_PULL_REQUEST_NOTIFICATION_PREFERENCE: u32 = 14;
/// Label state is disjoint from content, reviews and conversation.
pub(crate) const AGGREGATE_KIND_PULL_REQUEST_LABELS: u32 = 15;
/// Per-key high-water sequence stream for the signed web-plane channel.
pub(crate) const AGGREGATE_KIND_PLANE_CHANNEL_KEY: u32 = 16;
/// Native repository release record aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_RELEASE: u32 = 17;
/// Native repository attachment record aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_ATTACHMENT: u32 = 18;
/// Canonical principal bearer token aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_PRINCIPAL_TOKEN: u32 = 19;
/// Canonical SSH deploy-key aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_DEPLOY_KEY: u32 = 20;
/// Canonical account aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_ACCOUNT: u32 = 21;
/// Canonical immutable repository-ownership aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_REPOSITORY_OWNERSHIP: u32 = 22;
/// Canonical repository visibility and collaborator access aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_REPOSITORY_ACCESS: u32 = 23;
/// Canonical external-subject link aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_EXTERNAL_SUBJECT_LINK: u32 = 24;
/// Canonical principal lifecycle (deprovision/reactivation) aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_PRINCIPAL_LIFECYCLE: u32 = 25;
/// Canonical foreign-evidence exchange policy aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_EVIDENCE_EXCHANGE_POLICY: u32 = 26;
/// Canonical verified foreign-evidence record aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_FOREIGN_EVIDENCE: u32 = 27;
/// Canonical agent verifier key aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_VERIFIER_KEY: u32 = 28;
/// Canonical autonomous merge policy aggregate; established encodings unchanged.
pub(crate) const AGGREGATE_KIND_AUTONOMOUS_MERGE_POLICY: u32 = 29;
impl From<AccountNumber> for AggregateId {
    fn from(number: AccountNumber) -> Self {
        Self::Account(number)
    }
}
impl From<PrincipalTokenNumber> for AggregateId {
    fn from(number: PrincipalTokenNumber) -> Self {
        Self::PrincipalToken(number)
    }
}
impl From<DeployKeyNumber> for AggregateId {
    fn from(number: DeployKeyNumber) -> Self {
        Self::DeployKey(number)
    }
}
impl From<VerifierKeyNumber> for AggregateId {
    fn from(number: VerifierKeyNumber) -> Self {
        Self::VerifierKey(number)
    }
}
impl From<ReleaseNumber> for AggregateId {
    fn from(number: ReleaseNumber) -> Self {
        Self::Release(number)
    }
}
impl From<AttachmentNumber> for AggregateId {
    fn from(number: AttachmentNumber) -> Self {
        Self::Attachment(number)
    }
}
impl From<DiscussionNumber> for AggregateId {
    fn from(number: DiscussionNumber) -> Self {
        Self::Discussion(number)
    }
}
impl From<MilestoneNumber> for AggregateId {
    fn from(number: MilestoneNumber) -> Self {
        Self::Milestone(number)
    }
}
impl From<IssueNumber> for AggregateId {
    fn from(number: IssueNumber) -> Self {
        Self::Issue(number)
    }
}

impl From<QueueNumber> for AggregateId {
    fn from(number: QueueNumber) -> Self {
        Self::MergeQueue(number)
    }
}

impl From<PullRequestNumber> for AggregateId {
    fn from(value: PullRequestNumber) -> Self {
        Self::PullRequest(value)
    }
}

impl From<OrganisationNumber> for AggregateId {
    fn from(value: OrganisationNumber) -> Self {
        Self::Organisation(value)
    }
}

impl From<TeamNumber> for AggregateId {
    fn from(value: TeamNumber) -> Self {
        Self::Team(value)
    }
}

impl fmt::Display for AggregateId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentCredential(id) => formatter.write_str(&id.aggregate_label()),
            Self::PlaneChannelKey(id) => formatter.write_str(&id.aggregate_label()),
            Self::ReviewProtection => formatter.write_str("review-protection"),
            Self::Issue(number) => write!(formatter, "issue/{number}"),
            Self::PullRequest(number) => write!(formatter, "pull-request/{number}"),
            Self::Organisation(number) => write!(formatter, "organisation/{number}"),
            Self::Team(number) => write!(formatter, "team/{number}"),
            Self::PullRequestReview {
                pull_request,
                reviewer,
            } => write!(formatter, "review/{pull_request}/{reviewer}"),
            Self::MergeQueue(number) => write!(formatter, "queue/{number}"),
            Self::WorkflowCheck(id) => fmt::Display::fmt(id, formatter),
            Self::PullRequestConversation(number) => write!(formatter, "conversation/{number}"),
            Self::PullRequestLabels(number) => write!(formatter, "pull-request-labels/{number}"),
            Self::Milestone(number) => write!(formatter, "milestone/{number}"),
            Self::Release(number) => write!(formatter, "release/{number}"),
            Self::Attachment(number) => write!(formatter, "attachment/{number}"),
            Self::PrincipalToken(number) => write!(formatter, "principal-token/{number}"),
            Self::DeployKey(number) => write!(formatter, "deploy-key/{number}"),
            Self::Account(number) => write!(formatter, "account/{number}"),
            Self::RepositoryOwnership(repo_id) => write!(formatter, "repo-owner/{repo_id}"),
            Self::RepositoryAccess(repo_id) => write!(formatter, "repo-access/{repo_id}"),
            Self::ExternalSubjectLink(principal) => write!(formatter, "ext-subject/{principal}"),
            Self::PrincipalLifecycle(principal) => {
                write!(formatter, "principal-lifecycle/{principal}")
            }
            Self::EvidenceExchangePolicy => formatter.write_str("evidence-exchange-policy"),
            Self::ForeignEvidence(id) => fmt::Display::fmt(id, formatter),
            Self::VerifierKey(number) => write!(formatter, "verifier-key/{number}"),
            Self::AutonomousMergePolicy => formatter.write_str("autonomous-merge-policy"),
            Self::Discussion(number) => write!(formatter, "discussion/{number}"),
            Self::NotificationPreference { principal, issue } => {
                write!(formatter, "notify/{principal}/{issue}")
            }
            Self::DiscussionNotificationPreference {
                principal,
                discussion,
            } => write!(formatter, "dnotify/{principal}/{discussion}"),
            Self::PullRequestNotificationPreference {
                principal,
                pull_request,
            } => write!(formatter, "pnotify/{principal}/{pull_request}"),
        }
    }
}

/// Where one aggregate's stream currently ends.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AggregateHead {
    /// Which aggregate this stream belongs to.
    pub aggregate: AggregateId,
    /// The last version written, absent when the stream has no events.
    pub version: Option<AggregateVersion>,
}

impl AggregateHead {
    /// A stream with no events yet.
    #[must_use]
    pub fn empty(aggregate: impl Into<AggregateId>) -> Self {
        Self {
            aggregate: aggregate.into(),
            version: None,
        }
    }

    /// A stream whose last written event is at `version`.
    #[must_use]
    pub fn at(aggregate: impl Into<AggregateId>, version: AggregateVersion) -> Self {
        Self {
            aggregate: aggregate.into(),
            version: Some(version),
        }
    }

    /// Admits a write against an expected version, returning the version the
    /// new event will carry.
    ///
    /// This is conditional replacement, not a hint: the returned version is
    /// only valid while the aggregate is still where this call observed it.
    /// The caller carries that version into the event body, so a write that
    /// loses a race cannot be re-labelled and retried without re-admitting.
    ///
    /// # Errors
    ///
    /// [`ForgeRefusal::VersionConflict`] when the aggregate is not where the
    /// caller believed, and [`ForgeRefusal::VersionExhausted`] when the counter
    /// cannot advance.
    pub const fn admit(&self, expected: ExpectedVersion) -> Result<AggregateVersion, ForgeRefusal> {
        match (expected, self.version) {
            (ExpectedVersion::NewStream, None) => Ok(AggregateVersion::FIRST),
            (ExpectedVersion::Exactly(required), Some(current))
                if required.get() == current.get() =>
            {
                current.next()
            }
            (expected, observed) => Err(ForgeRefusal::VersionConflict { expected, observed }),
        }
    }
}
