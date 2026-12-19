//! Typed degradation-matrix policy vocabulary and load-bearing evaluator.
//!
//! `ARCHITECTURE.md` section 20 defines the twelve-row failure -> safe-mode
//! degradation matrix, and `registries/degradation_modes.tsv` pins each row to
//! its typed [`AllowedServiceMode`], [`ForbiddenBehavior`], deployment profiles
//! (`embedded` and `hosted`), owning subsystem/bead, and executable suites.
//!
//! Putting the closed vocabulary and admission gate in `fgit-policy` makes the
//! matrix load-bearing rather than advisory:
//! - every failure class has one exact required [`AllowedServiceMode`] and one
//!   exact required [`ForbiddenBehavior`];
//! - parsing refuses unknown tags, duplicate/missing rows, missing `embedded`
//!   or `hosted` profile coverage, and **over-permissive rules** (for instance,
//!   a rule permitting canonical mutation when authority is unavailable);
//! - runtime callers can evaluate `(FailureClass, DeploymentProfile, ServiceAction)`
//!   and receive a typed refusal whenever an action violates the matrix.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Expected registry header marker for `registries/degradation_modes.tsv`.
pub const DEGRADATION_REGISTRY_MARKER: &str = "# franken-registry-v1";

/// Exact column headers required in `registries/degradation_modes.tsv`.
pub const DEGRADATION_REGISTRY_HEADER: [&str; 10] = [
    "id",
    "failure_class",
    "architecture_failure",
    "allowed_service_mode",
    "forbidden_behavior",
    "profiles",
    "owning_subsystem",
    "owning_bead",
    "owning_suite",
    "status",
];

/// Closed set of deployment profiles that every degradation row must cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeploymentProfile {
    /// Single-node / embedded installation profile.
    Embedded,
    /// Hosted multi-tenant / serving-cell deployment profile.
    Hosted,
}

impl DeploymentProfile {
    /// All required deployment profiles in canonical order.
    pub const ALL: [Self; 2] = [Self::Embedded, Self::Hosted];

    /// Stable lowercase tag serialized in `registries/degradation_modes.tsv`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::Hosted => "hosted",
        }
    }

    /// Parses a deployment profile tag, refusing unknown spellings.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "embedded" => Some(Self::Embedded),
            "hosted" => Some(Self::Hosted),
            _ => None,
        }
    }
}

impl fmt::Display for DeploymentProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Closed twelve-class failure taxonomy from `ARCHITECTURE.md` section 20.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FailureClass {
    /// Authority backend unreachable, read-only, or degraded.
    AuthorityUnavailable,
    /// Conditional head replacement lost to a concurrent winner.
    CasLoss,
    /// Serving cell or local node disk/materialization lost.
    CellLocalDiskLost,
    /// Gossip or hint dissemination channel lost or stale.
    GossipLost,
    /// Stored object/microsegment placement corrupted on disk or fabric.
    ObjectPlacementCorrupt,
    /// Derived projection or generation state lost or corrupt.
    ProjectionGenerationLost,
    /// ATP transfer capability or closure verification unavailable.
    AtpUnavailable,
    /// Semantic refinement channel or model unavailable.
    SemanticRefinementUnavailable,
    /// Statistical or model evidence missing, stale, or drifted.
    ModelStatisticalEvidenceUnavailable,
    /// Untrusted execution runner compromised or containment breached.
    RunnerCompromised,
    /// Release build/signing host unavailable for a required target.
    ReleaseHostUnavailable,
    /// Higher acknowledged authority root cannot be resolved/verified.
    HigherAcknowledgedRootUnresolved,
}

impl FailureClass {
    /// Number of normative rows declared by `ARCHITECTURE.md` section 20.
    pub const COUNT: usize = 12;

    /// All twelve failure classes in canonical `ARCHITECTURE.md` §20 order.
    pub const ALL: [Self; Self::COUNT] = [
        Self::AuthorityUnavailable,
        Self::CasLoss,
        Self::CellLocalDiskLost,
        Self::GossipLost,
        Self::ObjectPlacementCorrupt,
        Self::ProjectionGenerationLost,
        Self::AtpUnavailable,
        Self::SemanticRefinementUnavailable,
        Self::ModelStatisticalEvidenceUnavailable,
        Self::RunnerCompromised,
        Self::ReleaseHostUnavailable,
        Self::HigherAcknowledgedRootUnresolved,
    ];

    /// Stable snake_case identifier used in `registries/degradation_modes.tsv`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::AuthorityUnavailable => "authority_unavailable",
            Self::CasLoss => "cas_loss",
            Self::CellLocalDiskLost => "cell_local_disk_lost",
            Self::GossipLost => "gossip_lost",
            Self::ObjectPlacementCorrupt => "object_placement_corrupt",
            Self::ProjectionGenerationLost => "projection_generation_lost",
            Self::AtpUnavailable => "atp_unavailable",
            Self::SemanticRefinementUnavailable => "semantic_refinement_unavailable",
            Self::ModelStatisticalEvidenceUnavailable => "model_statistical_evidence_unavailable",
            Self::RunnerCompromised => "runner_compromised",
            Self::ReleaseHostUnavailable => "release_host_unavailable",
            Self::HigherAcknowledgedRootUnresolved => "higher_acknowledged_root_unresolved",
        }
    }

    /// Exact human-readable failure cell text in `ARCHITECTURE.md` section 20.
    #[must_use]
    pub const fn architecture_failure(self) -> &'static str {
        match self {
            Self::AuthorityUnavailable => "Authority unavailable",
            Self::CasLoss => "CAS loss",
            Self::CellLocalDiskLost => "Cell/local disk lost",
            Self::GossipLost => "Gossip lost",
            Self::ObjectPlacementCorrupt => "Object placement corrupt",
            Self::ProjectionGenerationLost => "Projection/generation lost",
            Self::AtpUnavailable => "ATP unavailable",
            Self::SemanticRefinementUnavailable => "Semantic refinement unavailable",
            Self::ModelStatisticalEvidenceUnavailable => "Model/statistical evidence unavailable",
            Self::RunnerCompromised => "Runner compromised",
            Self::ReleaseHostUnavailable => "Release host unavailable",
            Self::HigherAcknowledgedRootUnresolved => "Higher acknowledged root unresolved",
        }
    }

    /// Required safe service mode dictated by `ARCHITECTURE.md` section 20.
    #[must_use]
    pub const fn required_allowed_mode(self) -> AllowedServiceMode {
        match self {
            Self::AuthorityUnavailable => AllowedServiceMode::VerifiedSnapshotOrBoundedStaleReads,
            Self::CasLoss => AllowedServiceMode::NoVisibilityDeterministicSameSealRetry,
            Self::CellLocalDiskLost => AllowedServiceMode::RebuildFromHeadAndObjectFabric,
            Self::GossipLost => AllowedServiceMode::DirectAuthorityVerification,
            Self::ObjectPlacementCorrupt => {
                AllowedServiceMode::QuarantineRepairOrRefuseByDurability
            }
            Self::ProjectionGenerationLost => {
                AllowedServiceMode::RebuildFromCanonicalWithDegradedFreshness
            }
            Self::AtpUnavailable => AllowedServiceMode::FallbackToOrdinaryGitTransfer,
            Self::SemanticRefinementUnavailable => {
                AllowedServiceMode::ConservativeConflictOrRetryUnchangedCorrectness
            }
            Self::ModelStatisticalEvidenceUnavailable => {
                AllowedServiceMode::DeterministicFallbackPolicy
            }
            Self::RunnerCompromised => {
                AllowedServiceMode::ContainRevokeUntrustedReceiptsAuthorityIntact
            }
            Self::ReleaseHostUnavailable => AllowedServiceMode::TargetIncompleteNoReleaseManifest,
            Self::HigherAcknowledgedRootUnresolved => {
                AllowedServiceMode::FailClosedNoSilentRollback
            }
        }
    }

    /// Required forbidden behavior that MUST NOT occur under this failure class.
    #[must_use]
    pub const fn required_forbidden_behavior(self) -> ForbiddenBehavior {
        match self {
            Self::AuthorityUnavailable => ForbiddenBehavior::CanonicalMutation,
            Self::CasLoss => ForbiddenBehavior::UncommittedVisibilityOrSealRewrite,
            Self::CellLocalDiskLost => ForbiddenBehavior::CanonicalStateLoss,
            Self::GossipLost => ForbiddenBehavior::UnverifiedGossipAsAuthority,
            Self::ObjectPlacementCorrupt => ForbiddenBehavior::ServeOrAdmitCorruptObject,
            Self::ProjectionGenerationLost => {
                ForbiddenBehavior::ClaimFreshGenerationOrPromoteProjection
            }
            Self::AtpUnavailable => ForbiddenBehavior::DropObjectsOrBypassClosureVerification,
            Self::SemanticRefinementUnavailable => ForbiddenBehavior::SilentEditDropOrCorruptMerge,
            Self::ModelStatisticalEvidenceUnavailable => {
                ForbiddenBehavior::UnbackedStatisticalOrAdaptiveDecision
            }
            Self::RunnerCompromised => ForbiddenBehavior::AdmitCompromisedReceiptOrMutateAuthority,
            Self::ReleaseHostUnavailable => ForbiddenBehavior::EmitPartialOrUnsignedReleaseManifest,
            Self::HigherAcknowledgedRootUnresolved => ForbiddenBehavior::SilentRollbackToOlderRoot,
        }
    }

    /// Exact list of canonical safe operations permitted under this failure class.
    #[must_use]
    pub const fn allowed_operations(self) -> &'static [&'static str] {
        match self {
            Self::AuthorityUnavailable => &["verified_snapshot_read", "bounded_stale_read"],
            Self::CasLoss => &["same_seal_revalidation", "deterministic_retry"],
            Self::CellLocalDiskLost => {
                &["rebuild_from_authority_head", "rebuild_from_object_fabric"]
            }
            Self::GossipLost => &["direct_authority_verification"],
            Self::ObjectPlacementCorrupt => {
                &["quarantine_corrupt_placement", "verified_raptorq_repair"]
            }
            Self::ProjectionGenerationLost => &[
                "canonical_authority_read",
                "canonical_authority_write",
                "derived_index_rebuild",
            ],
            Self::AtpUnavailable => &["ordinary_verified_git_transfer"],
            Self::SemanticRefinementUnavailable => {
                &["conservative_conflict_refusal", "lexical_fallback_search"]
            }
            Self::ModelStatisticalEvidenceUnavailable => &["deterministic_fallback_policy"],
            Self::RunnerCompromised => {
                &["contain_and_revoke_runner", "preserve_canonical_authority"]
            }
            Self::ReleaseHostUnavailable => &["mark_target_incomplete"],
            Self::HigherAcknowledgedRootUnresolved => &["fail_closed_diagnostic"],
        }
    }

    /// Parses a `failure_class` tag from `registries/degradation_modes.tsv`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        Self::ALL.into_iter().find(|class| class.tag() == trimmed)
    }

    /// Parses an exact `ARCHITECTURE.md` section 20 failure label.
    #[must_use]
    pub fn parse_architecture_failure(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        Self::ALL
            .into_iter()
            .find(|class| class.architecture_failure() == trimmed)
    }
}

impl fmt::Display for FailureClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Closed set of safe degraded service modes from `ARCHITECTURE.md` section 20.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AllowedServiceMode {
    /// Verified snapshot or bounded-stale reads by policy; no canonical mutation.
    VerifiedSnapshotOrBoundedStaleReads,
    /// No visibility on CAS loss; deterministic revalidation/retry of same seal.
    NoVisibilityDeterministicSameSealRetry,
    /// Rebuild local disk/cell state from canonical head and object fabric.
    RebuildFromHeadAndObjectFabric,
    /// Slower discovery; verify authority directly without trusting gossip.
    DirectAuthorityVerification,
    /// Quarantine, repair via verified symbols, or refuse per durability state.
    QuarantineRepairOrRefuseByDurability,
    /// Rebuild derived projections from canonical sources with degraded freshness.
    RebuildFromCanonicalWithDegradedFreshness,
    /// Fall back to ordinary verified Git/object transfer.
    FallbackToOrdinaryGitTransfer,
    /// Conservative conflict/retry with unchanged correctness.
    ConservativeConflictOrRetryUnchangedCorrectness,
    /// Select pinned deterministic fallback policy.
    DeterministicFallbackPolicy,
    /// Contain and revoke runner; mark receipts untrusted; keep authority intact.
    ContainRevokeUntrustedReceiptsAuthorityIntact,
    /// Mark target incomplete and emit no release manifest.
    TargetIncompleteNoReleaseManifest,
    /// Fail closed and never silently roll back to an older valid root.
    FailClosedNoSilentRollback,
}

impl AllowedServiceMode {
    /// All twelve closed allowed service modes.
    pub const ALL: [Self; FailureClass::COUNT] = [
        Self::VerifiedSnapshotOrBoundedStaleReads,
        Self::NoVisibilityDeterministicSameSealRetry,
        Self::RebuildFromHeadAndObjectFabric,
        Self::DirectAuthorityVerification,
        Self::QuarantineRepairOrRefuseByDurability,
        Self::RebuildFromCanonicalWithDegradedFreshness,
        Self::FallbackToOrdinaryGitTransfer,
        Self::ConservativeConflictOrRetryUnchangedCorrectness,
        Self::DeterministicFallbackPolicy,
        Self::ContainRevokeUntrustedReceiptsAuthorityIntact,
        Self::TargetIncompleteNoReleaseManifest,
        Self::FailClosedNoSilentRollback,
    ];

    /// Stable snake_case identifier used in `registries/degradation_modes.tsv`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::VerifiedSnapshotOrBoundedStaleReads => "verified_snapshot_or_bounded_stale_reads",
            Self::NoVisibilityDeterministicSameSealRetry => {
                "no_visibility_deterministic_same_seal_retry"
            }
            Self::RebuildFromHeadAndObjectFabric => "rebuild_from_head_and_object_fabric",
            Self::DirectAuthorityVerification => "direct_authority_verification",
            Self::QuarantineRepairOrRefuseByDurability => {
                "quarantine_repair_or_refuse_by_durability"
            }
            Self::RebuildFromCanonicalWithDegradedFreshness => {
                "rebuild_from_canonical_with_degraded_freshness"
            }
            Self::FallbackToOrdinaryGitTransfer => "fallback_to_ordinary_git_transfer",
            Self::ConservativeConflictOrRetryUnchangedCorrectness => {
                "conservative_conflict_or_retry_unchanged_correctness"
            }
            Self::DeterministicFallbackPolicy => "deterministic_fallback_policy",
            Self::ContainRevokeUntrustedReceiptsAuthorityIntact => {
                "contain_revoke_untrusted_receipts_authority_intact"
            }
            Self::TargetIncompleteNoReleaseManifest => "target_incomplete_no_release_manifest",
            Self::FailClosedNoSilentRollback => "fail_closed_no_silent_rollback",
        }
    }

    /// Parses an `allowed_service_mode` tag from the registry.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        Self::ALL.into_iter().find(|mode| mode.tag() == trimmed)
    }
}

impl fmt::Display for AllowedServiceMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Closed set of safety violations that MUST NOT occur under their paired failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ForbiddenBehavior {
    /// Permitting canonical mutations while authority is unavailable.
    CanonicalMutation,
    /// Exposing uncommitted state or rewriting a sealed transaction on CAS loss.
    UncommittedVisibilityOrSealRewrite,
    /// Losing canonical repository state when local cell disk is lost.
    CanonicalStateLoss,
    /// Treating absent/stale gossip hints as canonical authority.
    UnverifiedGossipAsAuthority,
    /// Serving or admitting corrupted object bytes without commitment verification.
    ServeOrAdmitCorruptObject,
    /// Claiming fresh/current generation or promoting a projection to authority.
    ClaimFreshGenerationOrPromoteProjection,
    /// Dropping objects or skipping exact closure verification when ATP fails.
    DropObjectsOrBypassClosureVerification,
    /// Silently dropping an edit or producing a corrupt merge without refinement.
    SilentEditDropOrCorruptMerge,
    /// Executing an unbacked statistical/adaptive policy under missing support.
    UnbackedStatisticalOrAdaptiveDecision,
    /// Admitting a compromised runner's receipt or mutating canonical authority.
    AdmitCompromisedReceiptOrMutateAuthority,
    /// Emitting a partial or unsigned release manifest when a host is unavailable.
    EmitPartialOrUnsignedReleaseManifest,
    /// Silently rolling back to an older valid root when a higher root is unresolved.
    SilentRollbackToOlderRoot,
}

impl ForbiddenBehavior {
    /// All twelve closed forbidden behaviors.
    pub const ALL: [Self; FailureClass::COUNT] = [
        Self::CanonicalMutation,
        Self::UncommittedVisibilityOrSealRewrite,
        Self::CanonicalStateLoss,
        Self::UnverifiedGossipAsAuthority,
        Self::ServeOrAdmitCorruptObject,
        Self::ClaimFreshGenerationOrPromoteProjection,
        Self::DropObjectsOrBypassClosureVerification,
        Self::SilentEditDropOrCorruptMerge,
        Self::UnbackedStatisticalOrAdaptiveDecision,
        Self::AdmitCompromisedReceiptOrMutateAuthority,
        Self::EmitPartialOrUnsignedReleaseManifest,
        Self::SilentRollbackToOlderRoot,
    ];

    /// Stable snake_case identifier used in `registries/degradation_modes.tsv`.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::CanonicalMutation => "canonical_mutation",
            Self::UncommittedVisibilityOrSealRewrite => "uncommitted_visibility_or_seal_rewrite",
            Self::CanonicalStateLoss => "canonical_state_loss",
            Self::UnverifiedGossipAsAuthority => "unverified_gossip_as_authority",
            Self::ServeOrAdmitCorruptObject => "serve_or_admit_corrupt_object",
            Self::ClaimFreshGenerationOrPromoteProjection => {
                "claim_fresh_generation_or_promote_projection"
            }
            Self::DropObjectsOrBypassClosureVerification => {
                "drop_objects_or_bypass_closure_verification"
            }
            Self::SilentEditDropOrCorruptMerge => "silent_edit_drop_or_corrupt_merge",
            Self::UnbackedStatisticalOrAdaptiveDecision => {
                "unbacked_statistical_or_adaptive_decision"
            }
            Self::AdmitCompromisedReceiptOrMutateAuthority => {
                "admit_compromised_receipt_or_mutate_authority"
            }
            Self::EmitPartialOrUnsignedReleaseManifest => {
                "emit_partial_or_unsigned_release_manifest"
            }
            Self::SilentRollbackToOlderRoot => "silent_rollback_to_older_root",
        }
    }

    /// Parses a `forbidden_behavior` tag from the registry.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        Self::ALL
            .into_iter()
            .find(|behavior| behavior.tag() == trimmed)
    }
}

impl fmt::Display for ForbiddenBehavior {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.tag())
    }
}

/// Concrete runtime action evaluated against a validated [`DegradationMatrix`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServiceAction {
    /// Perform the exact safe degraded behavior declared for a failure class.
    Allowed(AllowedServiceMode),
    /// Attempt a behavior prohibited under one of the twelve failure classes.
    Forbidden(ForbiddenBehavior),
}

/// One validated row of `registries/degradation_modes.tsv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DegradationRule {
    /// Stable row identifier (`DEG-001`..`DEG-012`).
    pub id: String,
    /// Failure class from `ARCHITECTURE.md` section 20.
    pub failure_class: FailureClass,
    /// Exact `ARCHITECTURE.md` section 20 failure text.
    pub architecture_failure: String,
    /// Required allowed service mode.
    pub allowed_service_mode: AllowedServiceMode,
    /// Required forbidden behavior that must not occur.
    pub forbidden_behavior: ForbiddenBehavior,
    /// Deployment profiles covered by this row (`embedded`, `hosted`).
    pub profiles: BTreeSet<DeploymentProfile>,
    /// Owning subsystem label.
    pub owning_subsystem: String,
    /// Owning bead identifier.
    pub owning_bead: String,
    /// Semicolon-separated list of repository-relative owning suite paths.
    pub owning_suites: Vec<String>,
    /// Registry lifecycle status (`active`, `specified`, etc.).
    pub status: String,
}

/// Typed refusal emitted when parsing or validating a degradation matrix fails.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DegradationMatrixRefusal {
    /// Registry text had no version marker or an unexpected marker.
    InvalidMarker { observed: String },
    /// Header line was missing or did not match [`DEGRADATION_REGISTRY_HEADER`].
    InvalidHeader { observed: Vec<String> },
    /// Row column count did not match [`DEGRADATION_REGISTRY_HEADER`].
    ColumnCountMismatch { line: usize, observed: usize },
    /// A required field was empty on the given line.
    EmptyField { line: usize, field: &'static str },
    /// Row IDs were duplicated.
    DuplicateId { line: usize, id: String },
    /// Row IDs were not strictly sorted.
    UnsortedId {
        line: usize,
        id: String,
        previous: String,
    },
    /// Failure class tag is not in [`FailureClass::ALL`].
    UnknownFailureClass { line: usize, value: String },
    /// Failure class appeared more than once.
    DuplicateFailureClass {
        line: usize,
        failure_class: FailureClass,
    },
    /// `architecture_failure` text drifted from `ARCHITECTURE.md` section 20.
    ArchitectureFailureMismatch {
        line: usize,
        failure_class: FailureClass,
        expected: &'static str,
        observed: String,
    },
    /// `allowed_service_mode` attempted an over-permissive or undeclared mode.
    OverPermissiveOrInvalidAllowedMode {
        line: usize,
        row_id: String,
        failure_class: FailureClass,
        expected: AllowedServiceMode,
        observed: String,
    },
    /// `forbidden_behavior` weakened or contradicted the required safety ban.
    WeakenedForbiddenBehavior {
        line: usize,
        row_id: String,
        failure_class: FailureClass,
        expected: ForbiddenBehavior,
        observed: String,
    },
    /// `profiles` contained an unknown tag or omitted `embedded`/`hosted`.
    IncompleteProfiles {
        line: usize,
        row_id: String,
        detail: String,
    },
    /// One or more of the twelve `ARCHITECTURE.md` §20 failure classes is missing.
    MissingFailureClasses { missing: Vec<FailureClass> },
}

impl fmt::Display for DegradationMatrixRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMarker { observed } => write!(
                formatter,
                "invalid degradation registry marker `{observed}`; expected `{DEGRADATION_REGISTRY_MARKER}`"
            ),
            Self::InvalidHeader { observed } => {
                write!(
                    formatter,
                    "invalid degradation registry header: {observed:?}"
                )
            }
            Self::ColumnCountMismatch { line, observed } => write!(
                formatter,
                "degradation registry line {line} expected {} columns, observed {observed}",
                DEGRADATION_REGISTRY_HEADER.len()
            ),
            Self::EmptyField { line, field } => write!(
                formatter,
                "degradation registry line {line} has empty required field `{field}`"
            ),
            Self::DuplicateId { line, id } => {
                write!(
                    formatter,
                    "duplicate degradation row id `{id}` at line {line}"
                )
            }
            Self::UnsortedId { line, id, previous } => write!(
                formatter,
                "degradation row id `{id}` at line {line} is out of order after `{previous}`"
            ),
            Self::UnknownFailureClass { line, value } => {
                write!(formatter, "unknown failure_class `{value}` at line {line}")
            }
            Self::DuplicateFailureClass {
                line,
                failure_class,
            } => write!(
                formatter,
                "duplicate failure_class `{failure_class}` at line {line}"
            ),
            Self::ArchitectureFailureMismatch {
                line,
                failure_class,
                expected,
                observed,
            } => write!(
                formatter,
                "line {line} failure_class `{failure_class}` architecture_failure `{observed}` does not match `{expected}`"
            ),
            Self::OverPermissiveOrInvalidAllowedMode {
                line,
                row_id,
                failure_class,
                expected,
                observed,
            } => write!(
                formatter,
                "over-permissive or invalid allowed_service_mode `{observed}` for {row_id} ({failure_class}) at line {line}; required `{expected}`"
            ),
            Self::WeakenedForbiddenBehavior {
                line,
                row_id,
                failure_class,
                expected,
                observed,
            } => write!(
                formatter,
                "weakened or invalid forbidden_behavior `{observed}` for {row_id} ({failure_class}) at line {line}; required `{expected}`"
            ),
            Self::IncompleteProfiles {
                line,
                row_id,
                detail,
            } => write!(
                formatter,
                "incomplete deployment profiles for {row_id} at line {line}: {detail}"
            ),
            Self::MissingFailureClasses { missing } => {
                write!(
                    formatter,
                    "degradation matrix missing required classes: {missing:?}"
                )
            }
        }
    }
}

impl std::error::Error for DegradationMatrixRefusal {}

/// Runtime refusal when an attempted action violates the active degradation rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DegradationActionRefusal {
    /// Attempted action is explicitly forbidden under this failure class.
    ForbiddenBehavior {
        failure_class: FailureClass,
        profile: DeploymentProfile,
        forbidden: ForbiddenBehavior,
        allowed: AllowedServiceMode,
    },
    /// Attempted service mode belongs to a different failure class than the active one.
    MismatchedServiceMode {
        failure_class: FailureClass,
        profile: DeploymentProfile,
        attempted: AllowedServiceMode,
        required: AllowedServiceMode,
    },
}

impl fmt::Display for DegradationActionRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenBehavior {
                failure_class,
                profile,
                forbidden,
                allowed,
            } => write!(
                formatter,
                "refused forbidden behavior `{forbidden}` under `{failure_class}` ({profile}); only `{allowed}` is permitted"
            ),
            Self::MismatchedServiceMode {
                failure_class,
                profile,
                attempted,
                required,
            } => write!(
                formatter,
                "refused service mode `{attempted}` under `{failure_class}` ({profile}); required `{required}`"
            ),
        }
    }
}

impl std::error::Error for DegradationActionRefusal {}

/// Validated, complete twelve-row degradation matrix loaded from TSV.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DegradationMatrix {
    rules: BTreeMap<FailureClass, DegradationRule>,
}

impl DegradationMatrix {
    /// Parses and strictly validates `registries/degradation_modes.tsv`.
    ///
    /// Fails closed on any missing class, orphan/unknown tag, missing
    /// `embedded` or `hosted` profile, weakened forbidden behavior, or
    /// over-permissive allowed service mode.
    ///
    /// # Errors
    ///
    /// Returns a [`DegradationMatrixRefusal`] describing the exact line and
    /// violation whenever the TSV text fails schema, completeness, profile,
    /// or over-permissiveness validation.
    pub fn parse_tsv(text: &str) -> Result<Self, DegradationMatrixRefusal> {
        let mut lines = text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty());

        let Some((_, marker)) = lines.next() else {
            return Err(DegradationMatrixRefusal::InvalidMarker {
                observed: String::new(),
            });
        };
        if marker.trim() != DEGRADATION_REGISTRY_MARKER {
            return Err(DegradationMatrixRefusal::InvalidMarker {
                observed: marker.trim().to_owned(),
            });
        }

        let Some((_, header)) = lines.find(|(_, line)| !line.trim_start().starts_with('#')) else {
            return Err(DegradationMatrixRefusal::InvalidHeader {
                observed: Vec::new(),
            });
        };
        let header_cols: Vec<&str> = header.split('\t').collect();
        if header_cols.as_slice() != DEGRADATION_REGISTRY_HEADER {
            return Err(DegradationMatrixRefusal::InvalidHeader {
                observed: header_cols.into_iter().map(str::to_owned).collect(),
            });
        }

        let mut rules = BTreeMap::new();
        let mut seen_ids = BTreeSet::new();
        let mut previous_id: Option<String> = None;

        for (index, line) in lines {
            let line_no = index + 1;
            if line.trim_start().starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() != DEGRADATION_REGISTRY_HEADER.len() {
                return Err(DegradationMatrixRefusal::ColumnCountMismatch {
                    line: line_no,
                    observed: cols.len(),
                });
            }
            for (col_idx, value) in cols.iter().enumerate() {
                if value.trim().is_empty() {
                    return Err(DegradationMatrixRefusal::EmptyField {
                        line: line_no,
                        field: DEGRADATION_REGISTRY_HEADER[col_idx],
                    });
                }
            }

            let id = cols[0].trim().to_owned();
            if !seen_ids.insert(id.clone()) {
                return Err(DegradationMatrixRefusal::DuplicateId { line: line_no, id });
            }
            if let Some(prev) = &previous_id
                && id < *prev
            {
                return Err(DegradationMatrixRefusal::UnsortedId {
                    line: line_no,
                    id,
                    previous: prev.clone(),
                });
            }
            previous_id = Some(id.clone());

            let failure_class = FailureClass::parse(cols[1]).ok_or_else(|| {
                DegradationMatrixRefusal::UnknownFailureClass {
                    line: line_no,
                    value: cols[1].trim().to_owned(),
                }
            })?;
            if rules.contains_key(&failure_class) {
                return Err(DegradationMatrixRefusal::DuplicateFailureClass {
                    line: line_no,
                    failure_class,
                });
            }

            let arch_failure = cols[2].trim();
            let expected_arch = failure_class.architecture_failure();
            if arch_failure != expected_arch {
                return Err(DegradationMatrixRefusal::ArchitectureFailureMismatch {
                    line: line_no,
                    failure_class,
                    expected: expected_arch,
                    observed: arch_failure.to_owned(),
                });
            }

            let expected_allowed = failure_class.required_allowed_mode();
            let allowed_service_mode = match AllowedServiceMode::parse(cols[3]) {
                Some(mode) if mode == expected_allowed => mode,
                _ => {
                    return Err(
                        DegradationMatrixRefusal::OverPermissiveOrInvalidAllowedMode {
                            line: line_no,
                            row_id: id,
                            failure_class,
                            expected: expected_allowed,
                            observed: cols[3].trim().to_owned(),
                        },
                    );
                }
            };

            let expected_forbidden = failure_class.required_forbidden_behavior();
            let forbidden_behavior = match ForbiddenBehavior::parse(cols[4]) {
                Some(behavior) if behavior == expected_forbidden => behavior,
                _ => {
                    return Err(DegradationMatrixRefusal::WeakenedForbiddenBehavior {
                        line: line_no,
                        row_id: id,
                        failure_class,
                        expected: expected_forbidden,
                        observed: cols[4].trim().to_owned(),
                    });
                }
            };

            let mut profiles = BTreeSet::new();
            for token in cols[5].split(',') {
                let Some(profile) = DeploymentProfile::parse(token) else {
                    return Err(DegradationMatrixRefusal::IncompleteProfiles {
                        line: line_no,
                        row_id: id,
                        detail: format!("unknown deployment profile `{}`", token.trim()),
                    });
                };
                profiles.insert(profile);
            }
            for required in DeploymentProfile::ALL {
                if !profiles.contains(&required) {
                    return Err(DegradationMatrixRefusal::IncompleteProfiles {
                        line: line_no,
                        row_id: id,
                        detail: format!("missing required deployment profile `{required}`"),
                    });
                }
            }

            let owning_suites: Vec<String> = cols[8]
                .split(';')
                .map(str::trim)
                .filter(|path| !path.is_empty())
                .map(str::to_owned)
                .collect();
            if owning_suites.is_empty() {
                return Err(DegradationMatrixRefusal::EmptyField {
                    line: line_no,
                    field: "owning_suite",
                });
            }

            rules.insert(
                failure_class,
                DegradationRule {
                    id,
                    failure_class,
                    architecture_failure: arch_failure.to_owned(),
                    allowed_service_mode,
                    forbidden_behavior,
                    profiles,
                    owning_subsystem: cols[6].trim().to_owned(),
                    owning_bead: cols[7].trim().to_owned(),
                    owning_suites,
                    status: cols[9].trim().to_owned(),
                },
            );
        }

        let missing: Vec<FailureClass> = FailureClass::ALL
            .into_iter()
            .filter(|class| !rules.contains_key(class))
            .collect();
        if !missing.is_empty() {
            return Err(DegradationMatrixRefusal::MissingFailureClasses { missing });
        }

        Ok(Self { rules })
    }

    /// Returns the validated rule for a failure class.
    #[must_use]
    pub fn rule(&self, failure_class: FailureClass) -> &DegradationRule {
        &self.rules[&failure_class]
    }

    /// Iterates over all twelve validated rules in canonical `FailureClass` order.
    pub fn rules(&self) -> impl Iterator<Item = &DegradationRule> {
        self.rules.values()
    }

    /// Evaluates whether `action` is permitted under `failure_class` and `profile`.
    ///
    /// Returns the exact [`AllowedServiceMode`] on admission, or a typed
    /// [`DegradationActionRefusal`] whenever the action is forbidden or belongs
    /// to a different failure class.
    ///
    /// # Errors
    ///
    /// Returns [`DegradationActionRefusal::ForbiddenBehavior`] when `action`
    /// attempts a prohibited behavior, or
    /// [`DegradationActionRefusal::MismatchedServiceMode`] when `action` names
    /// a service mode belonging to a different failure class.
    pub fn admit_action(
        &self,
        failure_class: FailureClass,
        profile: DeploymentProfile,
        action: ServiceAction,
    ) -> Result<AllowedServiceMode, DegradationActionRefusal> {
        let rule = self.rule(failure_class);
        debug_assert!(rule.profiles.contains(&profile));
        match action {
            ServiceAction::Allowed(mode) if mode == rule.allowed_service_mode => Ok(mode),
            ServiceAction::Allowed(attempted) => {
                Err(DegradationActionRefusal::MismatchedServiceMode {
                    failure_class,
                    profile,
                    attempted,
                    required: rule.allowed_service_mode,
                })
            }
            ServiceAction::Forbidden(forbidden) => {
                Err(DegradationActionRefusal::ForbiddenBehavior {
                    failure_class,
                    profile,
                    forbidden,
                    allowed: rule.allowed_service_mode,
                })
            }
        }
    }
}

/// Structured runtime receipt emitted when [`DegradationMatrix`] evaluates an
/// operation under an active [`FailureClass`] and [`DeploymentProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DegradationDecisionReceipt {
    pub failure_class: FailureClass,
    pub deployment_profile: DeploymentProfile,
    pub degradation_mode: AllowedServiceMode,
    pub allowed_operations: &'static [&'static str],
    pub refused_operation: Option<&'static str>,
    pub forbidden_behavior: ForbiddenBehavior,
    pub admitted: bool,
}

impl DegradationDecisionReceipt {
    /// Serializes canonical JSON object fields (without enclosing braces) so
    /// embedded CLI and hosted HTTP refusal/diagnostic envelopes can embed
    /// exact machine-readable degradation metadata.
    #[must_use]
    pub fn to_json_fields(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("\"failure_class\":\"");
        out.push_str(self.failure_class.tag());
        out.push_str("\",\"deployment_profile\":\"");
        out.push_str(self.deployment_profile.tag());
        out.push_str("\",\"degradation_mode\":\"");
        out.push_str(self.degradation_mode.tag());
        out.push_str("\",\"allowed_operations\":[");
        for (idx, op) in self.allowed_operations.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(op);
            out.push('"');
        }
        out.push_str("],\"refused_operation\":");
        match self.refused_operation {
            Some(op) => {
                out.push('"');
                out.push_str(op);
                out.push('"');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"forbidden_behavior\":\"");
        out.push_str(self.forbidden_behavior.tag());
        out.push_str("\",\"admitted\":");
        out.push_str(if self.admitted { "true" } else { "false" });
        out
    }

    /// Serializes this receipt as a standalone canonical JSON object.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!("{{{}}}", self.to_json_fields())
    }
}

/// Alias emphasizing the load-bearing runtime policy role of [`DegradationMatrix`].
pub type DegradationPolicy = DegradationMatrix;

impl DegradationMatrix {
    /// Constructs the normative twelve-row `ARCHITECTURE.md` §20 degradation
    /// policy directly from the closed typed vocabulary without filesystem I/O.
    ///
    /// Verified by unit test to match `registries/degradation_modes.tsv`
    /// rule-for-rule across every failure class and deployment profile.
    #[must_use]
    pub fn canonical() -> Self {
        let mut rules = BTreeMap::new();
        for (idx, failure_class) in FailureClass::ALL.into_iter().enumerate() {
            let mut profiles = BTreeSet::new();
            for profile in DeploymentProfile::ALL {
                profiles.insert(profile);
            }
            rules.insert(
                failure_class,
                DegradationRule {
                    id: format!("DEG-{:03}", idx + 1),
                    failure_class,
                    architecture_failure: failure_class.architecture_failure().to_owned(),
                    allowed_service_mode: failure_class.required_allowed_mode(),
                    forbidden_behavior: failure_class.required_forbidden_behavior(),
                    profiles,
                    owning_subsystem: "canonical-runtime".to_owned(),
                    owning_bead: "frankengit-fg088-degradation-matrix-3rvu".to_owned(),
                    owning_suites: vec!["crates/fgit-node/tests/degradation_matrix.rs".to_owned()],
                    status: "active".to_owned(),
                },
            );
        }
        Self { rules }
    }

    /// Evaluates `(failure_class, profile, action)` and returns a structured
    /// [`DegradationDecisionReceipt`] on both admission (`Ok`) and refusal (`Err`).
    ///
    /// # Errors
    ///
    /// Returns `Err(DegradationDecisionReceipt)` with `admitted: false` and a
    /// populated `refused_operation` whenever `action` violates the active rule.
    pub fn evaluate_decision(
        &self,
        failure_class: FailureClass,
        profile: DeploymentProfile,
        action: ServiceAction,
    ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
        let rule = self.rule(failure_class);
        match self.admit_action(failure_class, profile, action) {
            Ok(mode) => Ok(DegradationDecisionReceipt {
                failure_class,
                deployment_profile: profile,
                degradation_mode: mode,
                allowed_operations: failure_class.allowed_operations(),
                refused_operation: None,
                forbidden_behavior: rule.forbidden_behavior,
                admitted: true,
            }),
            Err(DegradationActionRefusal::ForbiddenBehavior {
                forbidden, allowed, ..
            }) => Err(DegradationDecisionReceipt {
                failure_class,
                deployment_profile: profile,
                degradation_mode: allowed,
                allowed_operations: failure_class.allowed_operations(),
                refused_operation: Some(forbidden.tag()),
                forbidden_behavior: rule.forbidden_behavior,
                admitted: false,
            }),
            Err(DegradationActionRefusal::MismatchedServiceMode {
                attempted,
                required,
                ..
            }) => Err(DegradationDecisionReceipt {
                failure_class,
                deployment_profile: profile,
                degradation_mode: required,
                allowed_operations: failure_class.allowed_operations(),
                refused_operation: Some(attempted.tag()),
                forbidden_behavior: rule.forbidden_behavior,
                admitted: false,
            }),
        }
    }
}

#[cfg(test)]
mod runtime_receipt_tests {
    use super::*;

    #[test]
    fn canonical_matrix_matches_registry_tsv_and_emits_structured_receipts() {
        let canonical = DegradationPolicy::canonical();
        let tsv = include_str!("../../../registries/degradation_modes.tsv");
        let parsed = DegradationMatrix::parse_tsv(tsv).expect("parse degradation_modes.tsv");

        for class in FailureClass::ALL {
            let c_rule = canonical.rule(class);
            let p_rule = parsed.rule(class);
            assert_eq!(c_rule.id, p_rule.id);
            assert_eq!(c_rule.failure_class, p_rule.failure_class);
            assert_eq!(c_rule.architecture_failure, p_rule.architecture_failure);
            assert_eq!(c_rule.allowed_service_mode, p_rule.allowed_service_mode);
            assert_eq!(c_rule.forbidden_behavior, p_rule.forbidden_behavior);
            assert_eq!(c_rule.profiles, p_rule.profiles);
            assert!(!class.allowed_operations().is_empty());

            for profile in DeploymentProfile::ALL {
                let ok = canonical
                    .evaluate_decision(
                        class,
                        profile,
                        ServiceAction::Allowed(class.required_allowed_mode()),
                    )
                    .expect("required allowed mode must be admitted");
                assert!(ok.admitted);
                assert_eq!(ok.refused_operation, None);
                assert_eq!(ok.degradation_mode, class.required_allowed_mode());
                let ok_json = ok.to_json();
                assert!(ok_json.contains(class.tag()));
                assert!(ok_json.contains(profile.tag()));
                assert!(ok_json.contains(class.required_allowed_mode().tag()));
                assert!(ok_json.contains("\"refused_operation\":null"));

                let err = canonical
                    .evaluate_decision(
                        class,
                        profile,
                        ServiceAction::Forbidden(class.required_forbidden_behavior()),
                    )
                    .expect_err("required forbidden behavior must be refused");
                assert!(!err.admitted);
                assert_eq!(
                    err.refused_operation,
                    Some(class.required_forbidden_behavior().tag())
                );
                let err_json = err.to_json();
                assert!(err_json.contains("\"admitted\":false"));
                assert!(err_json.contains(class.required_forbidden_behavior().tag()));
            }
        }
    }
}
