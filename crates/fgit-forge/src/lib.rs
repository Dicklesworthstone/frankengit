#![forbid(unsafe_code)]

//! Forge events, aggregates, merge preparation and immutable source reads.
//!
//! # What is canonical here and what is not
//!
//! A forge event is a body whose identity is derived from its bytes, an
//! aggregate version is admitted by conditional replacement of an exact
//! expected version, and a merge publishes as one sealed transaction.
//! Snapshot and source-search results are derived reads of caller-selected
//! immutable state; neither grants authority or becomes another source of
//! truth (`AGENTS.md` 5.1). Persistent API indexes live elsewhere and must carry
//! the authority position they were built from.
//!
//! # The one transaction
//!
//! A merge is not "write the objects, then move the ref, then record that it
//! happened". Those three are one effect package that is admitted together or
//! not at all, because any two of them without the third is a repository state
//! no reader should ever observe: a moved ref with no event is an unexplained
//! history, and an event with no ref movement is a claim about a merge that did
//! not occur. [`MergeEffectPackage`] carries all three, and
//! [`MergeEffectPackage::seal_into_record`] reduces them to a single
//! `RepositoryCommitRecord` carrying both the ref delta root and the forge
//! event batch root.
//!
//! # Layer
//!
//! This crate is L2. It computes and refuses; it does not admit. Admission is
//! L4 and takes the sealed package from here. That split is why nothing in this
//! crate can publish by itself.

pub mod aggregate;
pub mod bisection;
pub mod event;
pub mod federation;
pub mod history;
pub mod initial_commit;
pub mod issue_search;
pub mod merge;
pub mod merge_queue;
pub mod notification_delivery;
pub mod preparation;
pub mod pull_request_search;
pub mod review;
pub mod snapshot;
pub mod source_archive;
pub mod source_search;
pub mod source_symbols;
pub mod webhook;

use core::fmt;

pub use federation::{
    AdmittedProposal, BasisCapsule, CanonicalRef, CurrentAuthorityState, EquivocationDetector,
    EquivocationEvidence, EquivocationEvidenceId, FederatedEventClass, FederationRefusal,
    ImportReceipt, MirrorRef, ObservationOutcome, OfflineEffect, OfflineEvidence, OfflineIntent,
    OfflineSigner, OfflineWorkBundle, PeerId, PeerKeyHistory, PeerStatus, ProposedRefTxn,
    ProposedTxnId, ReviewRouting, SignedClaim, create_offline_bundle, import_offline_bundle,
};

pub use aggregate::{
    AccountNumber, AggregateHead, AggregateId, AggregateVersion, AttachmentNumber, DeployKeyNumber,
    DiscussionNumber, ExpectedVersion, IssueNumber, MilestoneNumber, OrganisationNumber,
    PrincipalTokenNumber, PullRequestNumber, QueueNumber, ReleaseNumber, TeamNumber,
    VerifierKeyNumber,
};
pub use merge_queue::{
    BatchLandingPackage, BatchStatus, MergeQueueSnapshot, QueueAction, QueueBatchEntry,
    QueueBatchId, QueueBatchReceipt, QueueEntry, QueueRef, QueueRefKind, SpeculativeBatchPlan,
    SpeculativeMergeStep, assemble_batch_landing_package,
};

pub use bisection::{
    BisectionContext, BisectionPredicate, BisectionRange, BisectionReceipt, BisectionRefusal,
    BisectionTermination, MonotonicityShape, PolicyEpochPredicate, PredicateOutcome, ProbeRecord,
    PullRequestStatePredicate, RefTargetPredicate, TransitionDirection, compute_midpoint,
    execute_bisection, linear_scan_oracle, logarithmic_probe_budget,
};
pub use event::{ForgeEvent, ForgeEventBatch, ForgeEventPayload, event_id};
/// Re-exported because it is part of this crate's public surface: a
/// `MergeAttempt` is pinned to the workspace epoch it was computed in, so every
/// caller that builds or checks one needs the type. Re-exporting keeps them from
/// taking a dependency on `fgit-treefs` to name a field of ours.
pub use fgit_treefs::WorkspaceEpoch;
pub use merge::{
    EffectRoots, MergeAttempt, MergeEffectPackage, MergedTree, ObservedTips, RefIntent,
    merge_pull_request_tree,
};
pub use snapshot::{
    CandidateCapsule, CheckReceiptSnapshot, ForgeSnapshot, ForgeSnapshotDiff, HistoricalBatch,
    MovementDirection, PositionTarget, PullRequestChange, PullRequestSnapshot, PullRequestState,
    RefChange, SnapshotDisclosurePolicy, SnapshotLimits, SnapshotRefusal,
    apply_forge_event_batch_to_prs, apply_forge_event_to_prs, project_snapshot_from_history,
    verify_continuous_consistency,
};

/// Every way this crate declines to produce a forge effect.
///
/// Each variant carries what was expected and what was observed, because a
/// refusal a caller cannot act on is only marginally better than a panic.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForgeRefusal {
    /// The aggregate is not at the version the caller required.
    ///
    /// This is the variant that makes concurrent forge writes safe. It is
    /// never resolved by taking the later write: two callers who both believed
    /// they were extending version 7 have produced different histories, and
    /// only one of them can be right.
    VersionConflict {
        /// Version the caller required the aggregate to be at.
        expected: ExpectedVersion,
        /// Version the aggregate is actually at, absent for a new stream.
        observed: Option<AggregateVersion>,
    },
    /// The aggregate counter cannot advance any further.
    VersionExhausted {
        /// The version that has no successor.
        observed: AggregateVersion,
    },
    /// A ref moved out from under a merge that was already computed.
    ///
    /// The merge result describes a repository state that no longer exists, so
    /// admitting it would silently discard whatever moved the ref.
    MergeStale {
        /// Which ref moved.
        reference: MergeSide,
        /// The two tips.
        ///
        /// Unboxed since these became `GitOid`. They were boxed when they were
        /// `Digest`, which carries a maximum-length body inline and made a pair
        /// of them the largest thing this enum could hold; a native Git
        /// identity is small enough that every `Result` in the crate no longer
        /// pays for the rarest variant.
        tips: StaleTips,
    },
    /// The workspace advanced after the merge was computed in it.
    ///
    /// Supervision means the result is a statement about one workspace at one
    /// epoch. If the workspace has moved on, the tree was computed over content
    /// that is no longer what the workspace holds, and admitting it would
    /// publish a merge nobody can reproduce from the state it names.
    WorkspaceMoved {
        /// Epoch the merge was computed in.
        computed_in: WorkspaceEpoch,
        /// Epoch observed at admission time.
        observed: WorkspaceEpoch,
    },
    /// The three-way merge produced conflicts, so there is no tree to commit.
    MergeConflicted {
        /// How many paths conflicted.
        paths: usize,
    },
    /// The merge engine refused before producing a result.
    MergeRefused {
        /// What the engine reported.
        cause: TreeMergeError,
    },
    /// A body could not be turned into canonical bytes.
    BodyUnrepresentable {
        /// What the codec reported.
        cause: Box<CodecRefusal>,
    },
    /// A body has no identity in this build's domain registry.
    IdentityUnavailable {
        /// Which body.
        body: &'static str,
    },
}

/// The tips a staleness refusal compares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StaleTips {
    /// Tip the merge was computed against.
    pub computed_against: GitOid,
    /// Tip observed at admission time.
    pub observed: GitOid,
}

/// Which side of a merge a staleness refusal is about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MergeSide {
    /// The branch being merged from.
    Source,
    /// The branch being merged into.
    Target,
}

impl fmt::Display for MergeSide {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Source => "source",
            Self::Target => "target",
        })
    }
}

impl fmt::Display for ForgeRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VersionConflict { expected, observed } => match observed {
                Some(version) => write!(
                    formatter,
                    "aggregate is at version {version}, caller required {expected}"
                ),
                None => write!(
                    formatter,
                    "aggregate has no events yet, caller required {expected}"
                ),
            },
            Self::VersionExhausted { observed } => {
                write!(formatter, "aggregate version {observed} has no successor")
            }
            Self::MergeStale { reference, tips } => write!(
                formatter,
                "{reference} ref moved from {:?} to {:?} after the merge was computed",
                tips.computed_against, tips.observed
            ),
            Self::WorkspaceMoved {
                computed_in,
                observed,
            } => write!(
                formatter,
                "workspace advanced from epoch {} to {} after the merge was computed in it",
                computed_in.get(),
                observed.get()
            ),
            Self::MergeConflicted { paths } => {
                write!(formatter, "three-way merge left {paths} conflicted paths")
            }
            Self::MergeRefused { cause } => write!(formatter, "merge engine refused: {cause:?}"),
            Self::BodyUnrepresentable { cause } => {
                write!(formatter, "body has no canonical bytes: {cause:?}")
            }
            Self::IdentityUnavailable { body } => {
                write!(formatter, "{body} has no identity in this build")
            }
        }
    }
}

impl core::error::Error for ForgeRefusal {}

use fgit_codec::CodecRefusal;
use fgit_diff::TreeMergeError;
/// Exact bounded patch input shared by forge and workspace consumers.
pub use fgit_diff::patch;
use fgit_types::GitOid;

/// Snapshot-pinned directory and exact-byte source browsing contracts.
pub mod source_browse;

/// Native tag construction and snapshot-pinned inspection contracts.
pub mod tags;
