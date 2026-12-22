//! Typed intents, statements, and the sealed request they belong to.
//!
//! `docs/NORMATIVE_PROTOCOL_CONTRACTS.md` §13 and plan §15.2 are explicit that
//! canonical commands are **intents**, not pre-baked effects: a caller states
//! what it wants and the precondition it believes holds, and the model decides
//! the effect against a pinned basis. Nothing here carries caller-computed
//! derived state, and no intent names a resulting root.
//!
//! A [`TransactionRequest`] is the canonicalized semantic request of §10 step
//! 2. It carries its own [`TxId`] and canonical request digest rather than
//! deriving them: identity derivation is a digest over canonical bytes and
//! belongs to the codec and crypto registries, not to this crate. What the
//! model *does* enforce is the derivation's law — see
//! [`crate::state::IdentityLedger`] — so a broken derivation is caught here
//! even though the digest itself is computed elsewhere.

use std::collections::BTreeSet;

use fgit_types::hash::Digest;
use fgit_types::identity::{PrincipalId, RepositoryId, TenantId, TxId};
use fgit_types::label::{AsciiSlug, SchemaId};
use fgit_types::native::GitOid;
use fgit_types::vocabulary::MismatchPolicy;

use fgit_types::refs::RefName;

use crate::refs::ExpectedRefState;

/// Largest number of intents the model admits in one transaction.
///
/// A bound must exist before work is allocated (`AGENTS.md` §14: "Are resource
/// and adversarial bounds enforced before allocation/work?"). The value is
/// deliberately small: this is an oracle, and a bounded model campaign wants a
/// small state space.
pub const MAX_INTENTS_PER_TRANSACTION: usize = 64;

/// A client-chosen idempotency key.
///
/// The key has no authority of its own: §3.3 binds it together with tenant,
/// repository, principal, and the canonical request digest to derive one
/// [`TxId`]. Reusing a key with a different digest is a pre-seal rejection,
/// never an alias of the first request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdempotencyKey(AsciiSlug);

impl IdempotencyKey {
    /// Wraps a validated label as an idempotency key.
    #[must_use]
    pub const fn new(label: AsciiSlug) -> Self {
        Self(label)
    }

    /// The key label.
    #[must_use]
    pub const fn label(&self) -> AsciiSlug {
        self.0
    }
}

/// Identity of one canonical forge stream.
///
/// Forge streams are the aggregate roots of §20: issues, pull requests,
/// reviews, releases, and queues each advance one authenticated logical
/// position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForgeStreamId(AsciiSlug);

impl ForgeStreamId {
    /// Wraps a validated label as a stream identity.
    #[must_use]
    pub const fn new(label: AsciiSlug) -> Self {
        Self(label)
    }

    /// The stream label.
    #[must_use]
    pub const fn label(&self) -> AsciiSlug {
        self.0
    }
}

/// Identity of one forge entity inside a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForgeEntityId(AsciiSlug);

impl ForgeEntityId {
    /// Wraps a validated label as an entity identity.
    #[must_use]
    pub const fn new(label: AsciiSlug) -> Self {
        Self(label)
    }

    /// The entity label.
    #[must_use]
    pub const fn label(&self) -> AsciiSlug {
        self.0
    }
}

/// The authenticated logical position of one forge stream.
///
/// Position zero is "stream has never advanced"; it is not a live event index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForgeStreamPosition(u64);

impl ForgeStreamPosition {
    /// The position of a stream that has never advanced.
    pub const GENESIS: Self = Self(0);

    /// Wraps a raw position.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw position.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The immediate successor, saturating instead of wrapping.
    ///
    /// Saturation is safe here because the model refuses a stream that has
    /// reached [`u64::MAX`] before it can be advanced again; wrapping would
    /// silently reuse a position.
    #[must_use]
    pub const fn successor(self) -> Self {
        Self(self.0.saturating_add(1))
    }

    /// True when the stream cannot advance any further.
    #[must_use]
    pub const fn is_exhausted(self) -> bool {
        self.0 == u64::MAX
    }
}

/// A canonical forge transition.
///
/// The variants capture §7's merge/ref coupling and the versioned lifecycle
/// of native PR metadata. An update has its own kind: it is neither another
/// opening nor a closure. Detailed event bytes are separately bound by the
/// sealed request and canonical forge-event batch.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ForgeEventKind {
    /// A pull request was opened against a target ref.
    PullRequestOpened {
        /// The pull request.
        pull_request: ForgeEntityId,
        /// The ref the pull request targets.
        target: RefName,
    },
    /// A pull request merged into its target ref.
    ///
    /// This event may only appear together with a ref effect that moves
    /// `target` in the same transaction.
    PullRequestMerged {
        /// The pull request.
        pull_request: ForgeEntityId,
        /// The ref the merge moves.
        target: RefName,
    },
    /// A pull request closed without merging.
    PullRequestClosed {
        /// The pull request.
        pull_request: ForgeEntityId,
    },
    /// Existing metadata or compared tips changed without moving a Git ref.
    /// Appended so ordering of the established variants remains unchanged.
    PullRequestUpdated {
        /// The existing pull request.
        pull_request: ForgeEntityId,
        /// Its unchanged target branch identity.
        target: RefName,
    },
    /// One reviewer's exact-subject decision changed in its own stream. This
    /// does not advance PR metadata, grant access, or authorize a ref move.
    /// The complete decision and subject are bound by the actual event batch.
    PullRequestReviewed {
        /// The independent PR/reviewer aggregate, not the parent PR aggregate.
        review: ForgeEntityId,
        /// The branch whose compared state the decision names.
        target: RefName,
    },
    /// Issue lifecycle or discussion changed; detailed action/text are sealed in its event batch.
    IssueChanged {
        issue: ForgeEntityId,
    },
    ReviewProtectionChanged {
        policy: ForgeEntityId,
    },
    /// An authenticated publisher recorded an immutable workflow observation.
    /// The subject branch is a read precondition, never a requested ref move.
    /// No execution conclusion here grants a protected-check capability.
    WorkflowCheckObserved {
        check: ForgeEntityId,
        source: RefName,
    },
    /// Append-only PR discussion in a separate stream. The accepted event
    /// batch binds its actor and text; this marker grants no ref effect.
    PullRequestCommented {
        conversation: ForgeEntityId,
    },
    /// Queue membership/order changed. The target is observed metadata, not a
    /// ref movement or a grant to publish a speculative merge.
    MergeQueueChanged {
        queue: ForgeEntityId,
        target: RefName,
    },
    /// Standalone discussion metadata; no source or reference effects.
    DiscussionChanged {
        discussion: ForgeEntityId,
    },
    /// Milestone metadata only; issue membership remains an issue-owned event.
    MilestoneChanged {
        milestone: ForgeEntityId,
    },
    /// Personal metadata only; it never authorizes a ref or another recipient.
    NotificationPreferenceChanged {
        preference: ForgeEntityId,
    },
    /// Sponsored metadata credential issuance or revocation. The canonical
    /// event batch binds the exact grant; this marker implies no ref effect.
    AgentCredentialChanged {
        credential: ForgeEntityId,
    },
    /// Independent exact PR label state; no content-version or reference effect.
    PullRequestLabelsChanged {
        labels: ForgeEntityId,
    },
    /// Per-key high-water sequence advance on the signed web-plane channel.
    /// Always published atomically in the same RCR as its accepted intent.
    PlaneChannelSequenceAdvanced {
        channel: ForgeEntityId,
    },
    /// Native release record bound to an existing canonical Git tag; metadata
    /// and asset commitments only, never mutating Git refs or access policy.
    ReleaseChanged {
        release: ForgeEntityId,
    },
    /// Native attachment record referencing an issue, pull request, or comment.
    AttachmentChanged {
        attachment: ForgeEntityId,
    },
    /// Canonical principal token lifecycle (create, rotate, revoke).
    PrincipalTokenChanged {
        token: ForgeEntityId,
    },
    /// Canonical SSH deploy-key lifecycle (create, rotate, revoke).
    DeployKeyChanged {
        deploy_key: ForgeEntityId,
    },
    /// Canonical organisation lifecycle and membership/role updates.
    OrganisationChanged {
        organisation: ForgeEntityId,
    },
    /// Canonical team lifecycle and membership updates.
    TeamChanged {
        team: ForgeEntityId,
    },
    /// Canonical account lifecycle (identity, sessions, account SSH keys).
    AccountChanged {
        account: ForgeEntityId,
    },
    /// Canonical immutable repository-to-account ownership record.
    RepositoryOwnershipChanged {
        ownership: ForgeEntityId,
    },
    /// Canonical repository visibility and owner-granted collaborator access record.
    RepositoryAccessChanged {
        access: ForgeEntityId,
    },
    /// Canonical 1:1 external identity-provider subject link for one principal.
    ExternalSubjectLinkChanged {
        link: ForgeEntityId,
    },
    /// Canonical principal deprovisioning receipt or membership-only reactivation.
    PrincipalLifecycleChanged {
        lifecycle: ForgeEntityId,
    },
    /// Canonical foreign-evidence trust policy and branch tightening rules.
    EvidenceExchangePolicyChanged {
        policy: ForgeEntityId,
    },
    /// Canonical verified foreign evidence record imported under local policy.
    ForeignEvidenceImported {
        evidence: ForgeEntityId,
    },
    /// Canonical repository-controlled agent verifier key enrollment or revocation.
    VerifierKeyChanged {
        verifier_key: ForgeEntityId,
    },
    /// Canonical repository-controlled autonomous merge branch policy.
    AutonomousMergePolicyChanged {
        policy: ForgeEntityId,
    },
}

impl ForgeEventKind {
    /// The ref this event requires to move in the same transaction, if any.
    #[must_use]
    pub const fn required_ref_effect(&self) -> Option<&RefName> {
        match self {
            Self::PullRequestMerged { target, .. } => Some(target),
            Self::PullRequestOpened { .. }
            | Self::PullRequestClosed { .. }
            | Self::PullRequestUpdated { .. }
            | Self::PullRequestReviewed { .. }
            | Self::IssueChanged { .. }
            | Self::DiscussionChanged { .. }
            | Self::MilestoneChanged { .. }
            | Self::NotificationPreferenceChanged { .. }
            | Self::AgentCredentialChanged { .. }
            | Self::PullRequestLabelsChanged { .. }
            | Self::PlaneChannelSequenceAdvanced { .. }
            | Self::ReleaseChanged { .. }
            | Self::AttachmentChanged { .. }
            | Self::PrincipalTokenChanged { .. }
            | Self::DeployKeyChanged { .. }
            | Self::OrganisationChanged { .. }
            | Self::TeamChanged { .. }
            | Self::AccountChanged { .. }
            | Self::RepositoryOwnershipChanged { .. }
            | Self::RepositoryAccessChanged { .. }
            | Self::ExternalSubjectLinkChanged { .. }
            | Self::PrincipalLifecycleChanged { .. }
            | Self::EvidenceExchangePolicyChanged { .. }
            | Self::ForeignEvidenceImported { .. }
            | Self::VerifierKeyChanged { .. }
            | Self::AutonomousMergePolicyChanged { .. }
            | Self::ReviewProtectionChanged { .. }
            | Self::WorkflowCheckObserved { .. }
            | Self::PullRequestCommented { .. }
            | Self::MergeQueueChanged { .. } => None,
        }
    }

    /// The entity this event advances.
    #[must_use]
    pub const fn entity(&self) -> ForgeEntityId {
        match self {
            Self::PullRequestOpened { pull_request, .. }
            | Self::PullRequestMerged { pull_request, .. }
            | Self::PullRequestClosed { pull_request }
            | Self::PullRequestUpdated { pull_request, .. } => *pull_request,
            Self::PullRequestReviewed { review, .. } => *review,
            Self::IssueChanged { issue } => *issue,
            Self::ReviewProtectionChanged { policy } => *policy,
            Self::WorkflowCheckObserved { check, .. } => *check,
            Self::PullRequestCommented { conversation } => *conversation,
            Self::MergeQueueChanged { queue, .. } => *queue,
            Self::DiscussionChanged { discussion } => *discussion,
            Self::MilestoneChanged { milestone } => *milestone,
            Self::NotificationPreferenceChanged { preference } => *preference,
            Self::AgentCredentialChanged { credential } => *credential,
            Self::PullRequestLabelsChanged { labels } => *labels,
            Self::PlaneChannelSequenceAdvanced { channel } => *channel,
            Self::ReleaseChanged { release } => *release,
            Self::AttachmentChanged { attachment } => *attachment,
            Self::PrincipalTokenChanged { token } => *token,
            Self::DeployKeyChanged { deploy_key } => *deploy_key,
            Self::OrganisationChanged { organisation } => *organisation,
            Self::TeamChanged { team } => *team,
            Self::AccountChanged { account } => *account,
            Self::RepositoryOwnershipChanged { ownership } => *ownership,
            Self::RepositoryAccessChanged { access } => *access,
            Self::ExternalSubjectLinkChanged { link } => *link,
            Self::PrincipalLifecycleChanged { lifecycle } => *lifecycle,
            Self::EvidenceExchangePolicyChanged { policy } => *policy,
            Self::ForeignEvidenceImported { evidence } => *evidence,
            Self::VerifierKeyChanged { verifier_key } => *verifier_key,
            Self::AutonomousMergePolicyChanged { policy } => *policy,
        }
    }
}

/// What a retention root protects.
///
/// §25 separates roots that ordinary policy may retire from roots that a
/// transaction may not remove at all. Removing a legal hold through an
/// ordinary transaction is refused; retiring a grace tombstone is not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RetentionClass {
    /// A root held because a canonical ref points at it.
    ReferencedByRef,
    /// A root held by a legal hold or administrator pin. An ordinary
    /// transaction may add one but may not remove one.
    LegalHold,
    /// A grace tombstone retained for a bounded window.
    GraceTombstone,
}

impl RetentionClass {
    /// True when an ordinary sealed transaction may remove a root of this
    /// class.
    #[must_use]
    pub const fn is_ordinarily_removable(self) -> bool {
        match self {
            Self::ReferencedByRef | Self::GraceTombstone => true,
            Self::LegalHold => false,
        }
    }
}

/// One authenticated retention root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RetentionRoot {
    /// The object the root protects.
    pub object: GitOid,
    /// Why it is protected.
    pub class: RetentionClass,
}

/// A stable key for one externally observed effect.
///
/// `AGENTS.md` §9 requires every side effect to carry an idempotency key so a
/// retry cannot duplicate a canonical event (release-blocking invariant 22).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutboxDeliveryKey(AsciiSlug);

impl OutboxDeliveryKey {
    /// Wraps a validated label as a delivery key.
    #[must_use]
    pub const fn new(label: AsciiSlug) -> Self {
        Self(label)
    }

    /// The delivery key label.
    #[must_use]
    pub const fn label(&self) -> AsciiSlug {
        self.0
    }
}

/// A source-control ref intent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RefIntent {
    /// Create or move a ref.
    Update {
        /// The ref to move.
        name: RefName,
        /// The precondition the caller asserts about the basis.
        expected: ExpectedRefState,
        /// The object the ref should hold afterwards.
        new: GitOid,
        /// Whether the caller requested a forced non-fast-forward update.
        force: bool,
    },
    /// Delete a ref.
    Delete {
        /// The ref to delete.
        name: RefName,
        /// The precondition the caller asserts about the basis.
        expected: ExpectedRefState,
    },
}

impl RefIntent {
    /// The ref this intent targets.
    #[must_use]
    pub const fn target(&self) -> &RefName {
        match self {
            Self::Update { name, .. } | Self::Delete { name, .. } => name,
        }
    }

    /// The precondition asserted about the basis.
    #[must_use]
    pub const fn expected(&self) -> &ExpectedRefState {
        match self {
            Self::Update { expected, .. } | Self::Delete { expected, .. } => expected,
        }
    }
}

/// The only direct-ref namespace that a tag lifecycle intent may address.
pub const TAG_REF_PREFIX: &[u8] = b"refs/tags";

/// A validated ref name known to belong to the tag namespace.
///
/// Keeping this separate from [`RefName`] prevents a branch or an arbitrary
/// `refs/` name from being accidentally lowered as a tag operation. The
/// generic ref transaction owns final publication; this type owns only the
/// lifecycle-specific namespace boundary.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TagRefName(RefName);

impl TagRefName {
    /// Accepts one already-valid Git ref name only when it is below `refs/tags/`.
    pub fn try_new(name: RefName) -> Result<Self, TagIntentRefusal> {
        if name.is_under(TAG_REF_PREFIX) {
            Ok(Self(name))
        } else {
            Err(TagIntentRefusal::OutsideTagNamespace(name))
        }
    }

    /// Returns the canonical ref name carried by this tag name.
    #[must_use]
    pub const fn as_ref_name(&self) -> &RefName {
        &self.0
    }

    /// Releases the canonical ref name for lowering into the generic ref model.
    #[must_use]
    pub fn into_ref_name(self) -> RefName {
        self.0
    }
}

/// A typed refusal while constructing a tag lifecycle intent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TagIntentRefusal {
    /// A lifecycle operation named a legal Git ref outside `refs/tags/`.
    OutsideTagNamespace(RefName),
}

/// Signature evidence state for an annotated-tag object.
///
/// The reference layer carries no key material and never turns evidence into
/// trust. Bytes themselves remain in the exact object body; this state makes
/// the absence of verification explicit to policy callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TagSignatureEvidence {
    /// The annotated object contains no observed signature material.
    Absent,
    /// Opaque signature-shaped bytes exist but were not cryptographically verified.
    OpaqueUnverifiable,
    /// The observed signature format is intentionally unsupported.
    Unsupported,
}

/// The ref value selected by a tag operation.
///
/// A lightweight tag points directly to its target and therefore must not be
/// synthesized as an extra tag object. An annotated tag points to its *tag
/// object*; the object parser and quarantined closure establish that object's
/// target and type separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TagReference {
    /// A lightweight tag's direct target object.
    Lightweight { target: GitOid },
    /// An annotated tag object's identity and non-trust signature state.
    Annotated {
        /// The identity of the actual tag object, never a synthesized wrapper.
        tag_object: GitOid,
        /// Evidence state that policy may inspect but must not over-trust.
        signature: TagSignatureEvidence,
    },
}

impl TagReference {
    /// The exact object identity that the tag ref must contain.
    #[must_use]
    pub const fn ref_value(self) -> GitOid {
        match self {
            Self::Lightweight { target } => target,
            Self::Annotated { tag_object, .. } => tag_object,
        }
    }

    /// Signature evidence for an annotated tag, if this is one.
    #[must_use]
    pub const fn signature_evidence(self) -> Option<TagSignatureEvidence> {
        match self {
            Self::Lightweight { .. } => None,
            Self::Annotated { signature, .. } => Some(signature),
        }
    }
}

/// A typed tag lifecycle intent before it lowers to the one ref-transaction
/// normal-form domain.
///
/// The conversion preserves expected-old and force fields exactly. Therefore
/// protected-ref policy, actor/principal checks, policy snapshots, push
/// options, stable transaction identity, read-your-own-writes, and atomic
/// publication remain owned by the existing sealed ref-transaction path rather
/// than by a second tag authority.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TagIntent {
    /// Create or update a lightweight or annotated tag ref.
    Update {
        /// Validated `refs/tags/` name.
        name: TagRefName,
        /// Expected current ref state from the caller's semantic request.
        expected: ExpectedRefState,
        /// Exact ref value selection, with lightweight/annotated distinction.
        reference: TagReference,
        /// Whether this update requests force; policy still decides permission.
        force: bool,
    },
    /// Delete one tag ref under the ordinary expected-old semantics.
    Delete {
        /// Validated `refs/tags/` name.
        name: TagRefName,
        /// Expected current ref state from the caller's semantic request.
        expected: ExpectedRefState,
    },
}

impl TagIntent {
    /// Builds a tag update after validating its namespace.
    pub fn update(
        name: RefName,
        expected: ExpectedRefState,
        reference: TagReference,
        force: bool,
    ) -> Result<Self, TagIntentRefusal> {
        Ok(Self::Update {
            name: TagRefName::try_new(name)?,
            expected,
            reference,
            force,
        })
    }

    /// Builds a tag deletion after validating its namespace.
    pub fn delete(name: RefName, expected: ExpectedRefState) -> Result<Self, TagIntentRefusal> {
        Ok(Self::Delete {
            name: TagRefName::try_new(name)?,
            expected,
        })
    }

    /// Returns the tag namespace target.
    #[must_use]
    pub const fn target(&self) -> &TagRefName {
        match self {
            Self::Update { name, .. } | Self::Delete { name, .. } => name,
        }
    }

    /// Lowers into the sole canonical ref-effect vocabulary.
    ///
    /// This is deliberately a lossless lowering, not a second folder: the
    /// generic folder then supplies ordered read-your-own-writes, absorption,
    /// no-op/error/abort mapping, and target-disjoint normal form.
    #[must_use]
    pub fn into_ref_intent(self) -> RefIntent {
        match self {
            Self::Update {
                name,
                expected,
                reference,
                force,
            } => RefIntent::Update {
                name: name.into_ref_name(),
                expected,
                new: reference.ref_value(),
                force,
            },
            Self::Delete { name, expected } => RefIntent::Delete {
                name: name.into_ref_name(),
                expected,
            },
        }
    }
}

/// The only direct-ref namespace that a notes lifecycle intent may address.
pub const NOTES_REF_PREFIX: &[u8] = b"refs/notes";

/// Default Git notes ref name (`refs/notes/commits`).
pub const DEFAULT_NOTES_REF: &str = "refs/notes/commits";

/// A validated ref name known to belong to the notes namespace.
///
/// Keeping this separate from [`RefName`] prevents a branch or an arbitrary
/// `refs/` name from being accidentally lowered as a notes operation. The
/// generic ref transaction owns final publication; this type owns only the
/// lifecycle-specific namespace boundary.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NotesRefName(RefName);

impl NotesRefName {
    /// Accepts one already-valid Git ref name only when it is below `refs/notes/`.
    pub fn try_new(name: RefName) -> Result<Self, NotesIntentRefusal> {
        if name.is_under(NOTES_REF_PREFIX) {
            Ok(Self(name))
        } else {
            Err(NotesIntentRefusal::OutsideNotesNamespace(name))
        }
    }

    /// The default Git notes ref: `refs/notes/commits`.
    #[must_use]
    pub fn default_commits() -> Self {
        let ref_name = RefName::try_new(DEFAULT_NOTES_REF.as_bytes())
            .expect("refs/notes/commits is a valid canonical ref name");
        Self(ref_name)
    }

    /// Creates a notes ref name under `refs/notes/<subpath>`.
    pub fn from_subpath(subpath: &str) -> Result<Self, NotesIntentRefusal> {
        let full = format!("refs/notes/{subpath}");
        let ref_name =
            RefName::try_new(full.as_bytes()).map_err(NotesIntentRefusal::InvalidRefName)?;
        Self::try_new(ref_name)
    }

    /// Returns the canonical ref name carried by this notes name.
    #[must_use]
    pub const fn as_ref_name(&self) -> &RefName {
        &self.0
    }

    /// Releases the canonical ref name for lowering into the generic ref model.
    #[must_use]
    pub fn into_ref_name(self) -> RefName {
        self.0
    }
}

/// A typed refusal while constructing a notes lifecycle intent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NotesIntentRefusal {
    /// A lifecycle operation named a legal Git ref outside `refs/notes/`.
    OutsideNotesNamespace(RefName),
    /// Invalid ref name syntax.
    InvalidRefName(fgit_types::error::TypeRefusal),
}

/// A typed Git notes lifecycle intent before it lowers to the one ref-transaction
/// normal-form domain.
///
/// The conversion preserves expected-old and force fields exactly. Therefore
/// protected-ref policy, actor/principal checks, policy snapshots, push
/// options, stable transaction identity, read-your-own-writes, and atomic
/// publication remain owned by the existing sealed ref-transaction path rather
/// than by a second notes authority.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NotesIntent {
    /// Create or update a notes ref commit.
    Update {
        /// Validated `refs/notes/` name.
        name: NotesRefName,
        /// Expected current ref state from the caller's semantic request.
        expected: ExpectedRefState,
        /// The new notes commit OID.
        new_commit: GitOid,
        /// Whether this update requests force; policy still decides permission.
        force: bool,
    },
    /// Delete one notes ref under the ordinary expected-old semantics.
    Delete {
        /// Validated `refs/notes/` name.
        name: NotesRefName,
        /// Expected current ref state from the caller's semantic request.
        expected: ExpectedRefState,
    },
}

impl NotesIntent {
    /// Builds a notes ref update after validating its namespace.
    pub fn update(
        name: RefName,
        expected: ExpectedRefState,
        new_commit: GitOid,
        force: bool,
    ) -> Result<Self, NotesIntentRefusal> {
        Ok(Self::Update {
            name: NotesRefName::try_new(name)?,
            expected,
            new_commit,
            force,
        })
    }

    /// Builds a notes ref deletion after validating its namespace.
    pub fn delete(name: RefName, expected: ExpectedRefState) -> Result<Self, NotesIntentRefusal> {
        Ok(Self::Delete {
            name: NotesRefName::try_new(name)?,
            expected,
        })
    }

    /// Returns the notes namespace target.
    #[must_use]
    pub const fn target(&self) -> &NotesRefName {
        match self {
            Self::Update { name, .. } | Self::Delete { name, .. } => name,
        }
    }

    /// Returns the expected-old precondition.
    #[must_use]
    pub const fn expected(&self) -> &ExpectedRefState {
        match self {
            Self::Update { expected, .. } | Self::Delete { expected, .. } => expected,
        }
    }

    /// Lowers into the sole canonical ref-effect vocabulary.
    #[must_use]
    pub fn into_ref_intent(self) -> RefIntent {
        match self {
            Self::Update {
                name,
                expected,
                new_commit,
                force,
            } => RefIntent::Update {
                name: name.into_ref_name(),
                expected,
                new: new_commit,
                force,
            },
            Self::Delete { name, expected } => RefIntent::Delete {
                name: name.into_ref_name(),
                expected,
            },
        }
    }
}

/// A forge transition intent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ForgeIntent {
    /// The stream to advance.
    pub stream: ForgeStreamId,
    /// The position the caller believes the stream currently holds.
    pub expected_position: ForgeStreamPosition,
    /// The transition to append.
    pub event: ForgeEventKind,
}

/// A retention-root intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RetentionIntent {
    /// Add a root.
    AddRoot(RetentionRoot),
    /// Remove a root.
    RemoveRoot(RetentionRoot),
}

/// An outbox effect intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutboxIntent {
    /// The stable delivery key that makes the effect idempotent.
    pub delivery_key: OutboxDeliveryKey,
    /// The digest over the effect's canonical parameters.
    pub parameters: Digest,
}

/// One typed intent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Intent {
    /// A ref intent.
    Ref(RefIntent),
    /// A forge intent.
    Forge(ForgeIntent),
    /// A retention intent.
    Retention(RetentionIntent),
    /// An outbox intent.
    Outbox(OutboxIntent),
}

/// Zero-based position of one statement inside a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementIndex(pub usize);

/// Zero-based position of one intent inside its statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IntentIndex(pub usize);

/// An addressable position of one intent inside a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IntentAddress {
    /// The statement the intent belongs to.
    pub statement: StatementIndex,
    /// The intent's position inside that statement.
    pub intent: IntentIndex,
}

/// An ordered group of intents sharing one precondition-mismatch policy.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Statement {
    /// The intents, evaluated in this order with read-your-own-writes.
    pub intents: Vec<Intent>,
    /// What happens when a precondition does not match the basis.
    pub mismatch_policy: MismatchPolicy,
}

/// Which publication epoch a transaction's bodies must reach before the head
/// may reference them.
///
/// §9 refuses one universal ordering. The canonical source profile requires
/// durability *before* visibility; a lower-value derived generation may become
/// visible with an outstanding durability obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DurabilityProfile {
    /// `Absent -> Staged -> DurabilitySatisfied -> Visible`.
    CanonicalSource,
    /// `Absent -> Staged -> Visible(with DurabilityObligation) -> Durable`.
    DerivedGeneration,
}

impl DurabilityProfile {
    /// True when the profile forbids publication before the declared
    /// placement predicate is satisfied.
    #[must_use]
    pub const fn requires_durability_before_visibility(self) -> bool {
        match self {
            Self::CanonicalSource => true,
            Self::DerivedGeneration => false,
        }
    }
}

/// One canonicalized semantic request.
///
/// Every field here is client-visible semantics that the canonical request
/// digest binds (§3.3). Pack encoding, quarantine placement, retry count,
/// receiving node, wall-clock time, and the authority-head basis are excluded
/// by construction: there is nowhere in this type to put them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionRequest {
    /// The logical mutation identity, derived elsewhere per §3.3.
    pub tx_id: TxId,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target repository.
    pub repository: RepositoryId,
    /// The authenticated principal.
    pub principal: PrincipalId,
    /// The request schema this body conforms to.
    pub schema: SchemaId,
    /// The client-chosen idempotency key.
    pub idempotency_key: IdempotencyKey,
    /// Digest over every client-visible semantic field.
    pub canonical_request_digest: Digest,
    /// Ordered statements.
    pub statements: Vec<Statement>,
    /// Objects the request promises are reachable.
    pub promised_closure: BTreeSet<GitOid>,
    /// Whether all commands must publish together.
    pub atomic: bool,
    /// The durability profile publication must satisfy.
    pub durability: DurabilityProfile,
}

impl TransactionRequest {
    /// Total number of intents across every statement.
    #[must_use]
    pub fn intent_count(&self) -> usize {
        self.statements
            .iter()
            .map(|statement| statement.intents.len())
            .sum()
    }

    /// Every intent with its address, in source order.
    pub fn addressed_intents(&self) -> impl Iterator<Item = (IntentAddress, &Intent)> {
        self.statements
            .iter()
            .enumerate()
            .flat_map(|(statement_index, statement)| {
                statement
                    .intents
                    .iter()
                    .enumerate()
                    .map(move |(intent_index, intent)| {
                        (
                            IntentAddress {
                                statement: StatementIndex(statement_index),
                                intent: IntentIndex(intent_index),
                            },
                            intent,
                        )
                    })
            })
    }

    /// The stable seal fields of §5.2, which a retry must reproduce exactly.
    #[must_use]
    pub const fn seal_fields(&self) -> SealFields {
        SealFields {
            tx_id: self.tx_id,
            tenant: self.tenant,
            repository: self.repository,
            principal: self.principal,
            idempotency_key: self.idempotency_key,
            canonical_request_digest: self.canonical_request_digest,
            schema: self.schema,
        }
    }
}

/// The stable identity fields a transaction seal binds.
///
/// §5.2: a retry that presents matching stable fields continues under the
/// existing seal; any conflicting stable field is an idempotency-key-reuse
/// rejection. Admission capability, policy epoch, issuer, and first-seen time
/// are separate receipts and are deliberately absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SealFields {
    /// The logical mutation identity.
    pub tx_id: TxId,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target repository.
    pub repository: RepositoryId,
    /// The authenticated principal.
    pub principal: PrincipalId,
    /// The client-chosen idempotency key.
    pub idempotency_key: IdempotencyKey,
    /// Digest over every client-visible semantic field.
    pub canonical_request_digest: Digest,
    /// The request schema.
    pub schema: SchemaId,
}

impl SealFields {
    /// The tuple §3.3 binds into the transaction identity, excluding the
    /// identity itself.
    ///
    /// Two requests agreeing on this tuple must derive the same [`TxId`], and
    /// two disagreeing on it must not. [`crate::state::IdentityLedger`]
    /// enforces both directions.
    #[must_use]
    pub const fn derivation_inputs(&self) -> TxIdDerivationInputs {
        TxIdDerivationInputs {
            tenant: self.tenant,
            repository: self.repository,
            principal: self.principal,
            idempotency_key: self.idempotency_key,
            canonical_request_digest: self.canonical_request_digest,
        }
    }
}

/// The inputs §3.3 binds into one transaction identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TxIdDerivationInputs {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Target repository.
    pub repository: RepositoryId,
    /// The authenticated principal.
    pub principal: PrincipalId,
    /// The client-chosen idempotency key.
    pub idempotency_key: IdempotencyKey,
    /// Digest over every client-visible semantic field.
    pub canonical_request_digest: Digest,
}
