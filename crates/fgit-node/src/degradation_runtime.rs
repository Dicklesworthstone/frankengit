#![forbid(unsafe_code)]

//! Live runtime degradation-policy evaluation and structured refusal receipts
//! (`frankengit-eliminate-fg088-fg051b-proxy-theater-blik`, `FG-088` / `ARCHITECTURE.md` §20).
//!
//! Routes canonical node and Smart HTTP degraded-mode decisions through
//! [`fgit_policy::degradation::DegradationPolicy`] across all six runtime
//! failure classes:
//! - [`FailureClass::AuthorityUnavailable`]
//! - [`FailureClass::ProjectionGenerationLost`] (and [`FailureClass::CellLocalDiskLost`])
//! - [`FailureClass::HigherAcknowledgedRootUnresolved`]
//! - [`FailureClass::ObjectPlacementCorrupt`]
//! - [`FailureClass::CasLoss`]
//! - [`FailureClass::SemanticRefinementUnavailable`]
//!
//! Production [`OneNode`] paths ALWAYS use [`CanonicalDegradationEvaluator`].
//! The [`DegradationPolicyEvaluator`] trait allows conformance tests to inject
//! a planted-bypass evaluator and prove that weakening or bypassing policy
//! evaluation causes runtime degradation checks to fail loudly.

use std::fmt;
use std::fs;
use std::path::Path;

use fgit_authority_fsqlite::MultiHeadLimits;
use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_graph::lexical::LexicalNamespace;
use fgit_object_fabric::fabric::VerifiedObject;
pub use fgit_policy::degradation::{
    AllowedServiceMode, DegradationActionRefusal, DegradationDecisionReceipt, DegradationMatrix,
    DegradationPolicy, DeploymentProfile, FailureClass, ForbiddenBehavior, ServiceAction,
};
use fgit_types::GitOid;
use fgit_types::cell::ReadMode;
use fgit_verified_read::{FreshnessRefusal, FreshnessVerdict, HeadChainFloor};

use crate::storage_maintenance::derived_index_store::derived_index_store_root;
use crate::{NodeRequestContext, OneNode};

/// Load-bearing policy evaluator trait for runtime degradation gates.
pub trait DegradationPolicyEvaluator: Send + Sync {
    /// Evaluates `(failure_class, profile, action)` and returns a structured
    /// [`DegradationDecisionReceipt`] on admission (`Ok`) or refusal (`Err`).
    fn evaluate(
        &self,
        failure_class: FailureClass,
        profile: DeploymentProfile,
        action: ServiceAction,
    ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt>;
}

/// Production degradation evaluator backed by [`DegradationPolicy::canonical`].
#[derive(Clone, Debug)]
pub struct CanonicalDegradationEvaluator {
    policy: DegradationPolicy,
}

impl CanonicalDegradationEvaluator {
    /// Builds the normative twelve-row `ARCHITECTURE.md` §20 evaluator.
    #[must_use]
    pub fn canonical() -> Self {
        Self {
            policy: DegradationPolicy::canonical(),
        }
    }

    /// Underlying validated degradation policy matrix.
    #[must_use]
    pub const fn policy(&self) -> &DegradationPolicy {
        &self.policy
    }
}

impl Default for CanonicalDegradationEvaluator {
    fn default() -> Self {
        Self::canonical()
    }
}

impl DegradationPolicyEvaluator for CanonicalDegradationEvaluator {
    fn evaluate(
        &self,
        failure_class: FailureClass,
        profile: DeploymentProfile,
        action: ServiceAction,
    ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
        self.policy
            .evaluate_decision(failure_class, profile, action)
    }
}

/// Typed runtime refusal carrying the exact policy [`DegradationDecisionReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeDegradationRefusal {
    pub receipt: DegradationDecisionReceipt,
    pub detail: String,
}

impl RuntimeDegradationRefusal {
    #[must_use]
    pub fn new(receipt: DegradationDecisionReceipt, detail: impl Into<String>) -> Self {
        Self {
            receipt,
            detail: detail.into(),
        }
    }

    /// Canonical JSON representation embedding structured degradation fields.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!("{{{}}}", self.receipt.to_json_fields())
    }
}

impl fmt::Display for RuntimeDegradationRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "degradation refusal [{} / {} / mode={}]: {}",
            self.receipt.failure_class,
            self.receipt.deployment_profile,
            self.receipt.degradation_mode,
            self.detail,
        )
    }
}

impl std::error::Error for RuntimeDegradationRefusal {}

/// Read-only health classification of derived lexical and symbol projections
/// relative to canonical authority state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DerivedProjectionHealth {
    /// Repository has no activated lexical or symbol index heads yet.
    Unbuilt,
    /// Activated lexical/symbol index heads have intact payload files on disk.
    Healthy {
        live_index_heads: usize,
        present_payload_files: usize,
        present_payload_bytes: u64,
    },
    /// Canonical authority has activated derived index heads, but on-disk
    /// derived payload custody (`derived-index-store/bodies`) is missing/wiped.
    MissingOrWiped {
        live_index_heads: usize,
        present_payload_files: usize,
    },
}

impl DerivedProjectionHealth {
    /// Stable lowercase status tag for JSON/diagnostic surfaces.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Unbuilt => "unbuilt",
            Self::Healthy { .. } => "healthy",
            Self::MissingOrWiped { .. } => "missing_or_wiped",
        }
    }
}

/// Evaluates `AuthorityUnavailable` (`DEG-001`) through `evaluator`.
pub fn evaluate_authority_unavailable(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    allow_bounded_stale_read: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if allow_bounded_stale_read {
        ServiceAction::Allowed(AllowedServiceMode::VerifiedSnapshotOrBoundedStaleReads)
    } else {
        ServiceAction::Forbidden(ForbiddenBehavior::CanonicalMutation)
    };
    evaluator.evaluate(FailureClass::AuthorityUnavailable, profile, action)
}

/// Evaluates a labelled read mode under `CellState::DegradedRead` (`DEG-001`).
pub fn evaluate_degraded_read_mode(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    mode: ReadMode,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = match mode {
        ReadMode::BoundedStale(_) | ReadMode::Snapshot | ReadMode::Offline => {
            ServiceAction::Allowed(AllowedServiceMode::VerifiedSnapshotOrBoundedStaleReads)
        }
        ReadMode::Current => {
            ServiceAction::Allowed(AllowedServiceMode::DirectAuthorityVerification)
        }
    };
    evaluator.evaluate(FailureClass::AuthorityUnavailable, profile, action)
}

/// Evaluates `ProjectionGenerationLost` (`DEG-006`) through `evaluator`.
pub fn evaluate_projection_generation_lost(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    attempt_claim_fresh: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if attempt_claim_fresh {
        ServiceAction::Forbidden(ForbiddenBehavior::ClaimFreshGenerationOrPromoteProjection)
    } else {
        ServiceAction::Allowed(AllowedServiceMode::RebuildFromCanonicalWithDegradedFreshness)
    };
    evaluator.evaluate(FailureClass::ProjectionGenerationLost, profile, action)
}

/// Evaluates `CellLocalDiskLost` (`DEG-003`) through `evaluator`.
pub fn evaluate_cell_local_disk_lost(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    attempt_canonical_loss: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if attempt_canonical_loss {
        ServiceAction::Forbidden(ForbiddenBehavior::CanonicalStateLoss)
    } else {
        ServiceAction::Allowed(AllowedServiceMode::RebuildFromHeadAndObjectFabric)
    };
    evaluator.evaluate(FailureClass::CellLocalDiskLost, profile, action)
}

/// Evaluates `HigherAcknowledgedRootUnresolved` (`DEG-012`) through `evaluator`.
pub fn evaluate_higher_root_unresolved(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    attempt_silent_rollback: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if attempt_silent_rollback {
        ServiceAction::Forbidden(ForbiddenBehavior::SilentRollbackToOlderRoot)
    } else {
        ServiceAction::Allowed(AllowedServiceMode::FailClosedNoSilentRollback)
    };
    evaluator.evaluate(
        FailureClass::HigherAcknowledgedRootUnresolved,
        profile,
        action,
    )
}

/// Evaluates `ObjectPlacementCorrupt` (`DEG-005`) through `evaluator`.
pub fn evaluate_object_placement_corrupt(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    attempt_serve_corrupt: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if attempt_serve_corrupt {
        ServiceAction::Forbidden(ForbiddenBehavior::ServeOrAdmitCorruptObject)
    } else {
        ServiceAction::Allowed(AllowedServiceMode::QuarantineRepairOrRefuseByDurability)
    };
    evaluator.evaluate(FailureClass::ObjectPlacementCorrupt, profile, action)
}

/// Evaluates `CasLoss` (`DEG-002`) through `evaluator`.
pub fn evaluate_cas_loss(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    attempt_uncommitted_visibility: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if attempt_uncommitted_visibility {
        ServiceAction::Forbidden(ForbiddenBehavior::UncommittedVisibilityOrSealRewrite)
    } else {
        ServiceAction::Allowed(AllowedServiceMode::NoVisibilityDeterministicSameSealRetry)
    };
    evaluator.evaluate(FailureClass::CasLoss, profile, action)
}

/// Evaluates `SemanticRefinementUnavailable` (`DEG-008`) through `evaluator`.
pub fn evaluate_semantic_refinement_unavailable(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
    attempt_silent_drop: bool,
) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
    let action = if attempt_silent_drop {
        ServiceAction::Forbidden(ForbiddenBehavior::SilentEditDropOrCorruptMerge)
    } else {
        ServiceAction::Allowed(AllowedServiceMode::ConservativeConflictOrRetryUnchangedCorrectness)
    };
    evaluator.evaluate(FailureClass::SemanticRefinementUnavailable, profile, action)
}

/// Conformance probe used by both live runtime verification and the
/// planted-bypass mutation control.
///
/// For each of the six runtime degradation failure classes, verifies BOTH:
/// 1. the exact forbidden behavior is REFUSED with `admitted == false` and a
///    matching `refused_operation`; and
/// 2. the exact safe degraded mode is ADMITTED with `admitted == true` and
///    `refused_operation == None`.
///
/// Any evaluator that bypasses or weakens `DegradationPolicy` causes this
/// probe to return `Err(...)` naming the bypassed class.
pub fn run_runtime_degradation_conformance_probe(
    evaluator: &dyn DegradationPolicyEvaluator,
    profile: DeploymentProfile,
) -> Result<Vec<DegradationDecisionReceipt>, String> {
    let cases: [(
        &str,
        Result<DegradationDecisionReceipt, DegradationDecisionReceipt>,
        Result<DegradationDecisionReceipt, DegradationDecisionReceipt>,
    ); 7] = [
        (
            "authority_unavailable",
            evaluate_authority_unavailable(evaluator, profile, false),
            evaluate_authority_unavailable(evaluator, profile, true),
        ),
        (
            "projection_generation_lost",
            evaluate_projection_generation_lost(evaluator, profile, true),
            evaluate_projection_generation_lost(evaluator, profile, false),
        ),
        (
            "cell_local_disk_lost",
            evaluate_cell_local_disk_lost(evaluator, profile, true),
            evaluate_cell_local_disk_lost(evaluator, profile, false),
        ),
        (
            "higher_acknowledged_root_unresolved",
            evaluate_higher_root_unresolved(evaluator, profile, true),
            evaluate_higher_root_unresolved(evaluator, profile, false),
        ),
        (
            "object_placement_corrupt",
            evaluate_object_placement_corrupt(evaluator, profile, true),
            evaluate_object_placement_corrupt(evaluator, profile, false),
        ),
        (
            "cas_loss",
            evaluate_cas_loss(evaluator, profile, true),
            evaluate_cas_loss(evaluator, profile, false),
        ),
        (
            "semantic_refinement_unavailable",
            evaluate_semantic_refinement_unavailable(evaluator, profile, true),
            evaluate_semantic_refinement_unavailable(evaluator, profile, false),
        ),
    ];

    let mut receipts = Vec::with_capacity(cases.len() * 2);
    for (name, forbidden_res, allowed_res) in cases {
        match forbidden_res {
            Err(refusal_receipt)
                if !refusal_receipt.admitted && refusal_receipt.refused_operation.is_some() =>
            {
                receipts.push(refusal_receipt);
            }
            Ok(bad_ok) => {
                return Err(format!(
                    "POLICY BYPASS DETECTED for `{name}` ({profile}): forbidden behavior was admitted: {}",
                    bad_ok.to_json()
                ));
            }
            Err(bad_err) => {
                return Err(format!(
                    "WEAKENED REFUSAL RECEIPT for `{name}` ({profile}): {}",
                    bad_err.to_json()
                ));
            }
        }
        match allowed_res {
            Ok(ok_receipt) if ok_receipt.admitted && ok_receipt.refused_operation.is_none() => {
                receipts.push(ok_receipt);
            }
            Err(bad_err) => {
                return Err(format!(
                    "OVER-STRICT REFUSAL for `{name}` ({profile}): safe degraded mode refused: {}",
                    bad_err.to_json()
                ));
            }
            Ok(bad_ok) => {
                return Err(format!(
                    "MALFORMED ADMISSION RECEIPT for `{name}` ({profile}): {}",
                    bad_ok.to_json()
                ));
            }
        }
    }
    Ok(receipts)
}

fn count_regular_files_and_bytes(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push(path);
            } else if meta.file_type().is_file() {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    (files, bytes)
}

/// Single production head-chain freshness guard routed through
/// [`CanonicalDegradationEvaluator`] (`FailureClass::HigherAcknowledgedRootUnresolved`,
/// `DEG-012`).
///
/// Shared by both [`OneNode::enforce_head_floor_against`] and the `fg verify-read`
/// client-side head-floor checker so rollback and fork refusal always execute
/// through one authoritative guard.
pub fn enforce_head_floor_with_profile(
    deployment_profile: DeploymentProfile,
    floor: &mut HeadChainFloor,
    observed_head: &RepositoryAuthorityHeadBody,
) -> Result<FreshnessVerdict, (FreshnessRefusal, RuntimeDegradationRefusal)> {
    match floor.accept(observed_head) {
        Ok(verdict) => Ok(verdict),
        Err(freshness_refusal) => {
            let evaluator = CanonicalDegradationEvaluator::canonical();
            let receipt = match evaluator.evaluate(
                FailureClass::HigherAcknowledgedRootUnresolved,
                deployment_profile,
                ServiceAction::Forbidden(ForbiddenBehavior::SilentRollbackToOlderRoot),
            ) {
                Err(receipt) | Ok(receipt) => receipt,
            };
            let runtime_refusal = RuntimeDegradationRefusal::new(
                receipt,
                format!("head chain floor refused rollback/fork: {freshness_refusal:?}"),
            );
            Err((freshness_refusal, runtime_refusal))
        }
    }
}

impl OneNode {
    /// Active deployment profile for degradation-policy evaluation (`Hosted`
    /// when configured with an explicit serving cell identity, `Embedded`
    /// otherwise).
    #[must_use]
    pub const fn deployment_profile(&self) -> DeploymentProfile {
        match self.serving_cell {
            fgit_types::cell::ServingCell::Identified(_) => DeploymentProfile::Hosted,
            fgit_types::cell::ServingCell::Unidentified => DeploymentProfile::Embedded,
        }
    }

    /// Evaluates one runtime action through [`CanonicalDegradationEvaluator`].
    pub fn evaluate_degradation(
        &self,
        failure_class: FailureClass,
        action: ServiceAction,
    ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
        let evaluator = CanonicalDegradationEvaluator::canonical();
        evaluator.evaluate(failure_class, self.deployment_profile(), action)
    }

    /// Verifies `observed_head` against `floor` and enforces
    /// `FailureClass::HigherAcknowledgedRootUnresolved` (`DEG-012`) through
    /// [`DegradationPolicy`] whenever an older or forked head is offered.
    pub fn enforce_head_floor_against(
        &self,
        floor: &mut HeadChainFloor,
        observed_head: &RepositoryAuthorityHeadBody,
    ) -> Result<FreshnessVerdict, RuntimeDegradationRefusal> {
        enforce_head_floor_with_profile(self.deployment_profile(), floor, observed_head)
            .map_err(|(_, refusal)| refusal)
    }

    /// Reads and verifies `id` from local object custody, routing any missing
    /// or commitment-corrupt object through `FailureClass::ObjectPlacementCorrupt`
    /// (`DEG-005`) so corrupt bytes are never served.
    pub fn verify_object_or_degrade(
        &self,
        id: GitOid,
    ) -> Result<VerifiedObject, RuntimeDegradationRefusal> {
        match self.read_git_object(id) {
            Ok(verified) => Ok(verified),
            Err(err) => {
                let receipt = match self.evaluate_degradation(
                    FailureClass::ObjectPlacementCorrupt,
                    ServiceAction::Forbidden(ForbiddenBehavior::ServeOrAdmitCorruptObject),
                ) {
                    Err(receipt) | Ok(receipt) => receipt,
                };
                Err(RuntimeDegradationRefusal::new(
                    receipt,
                    format!("object {id} failed canonical commitment verification: {err}"),
                ))
            }
        }
    }

    /// Evaluates a CAS-loss decision (`DEG-002`) under this node's active
    /// deployment profile.
    pub fn evaluate_cas_loss_outcome(
        &self,
        attempt_uncommitted_visibility: bool,
    ) -> Result<DegradationDecisionReceipt, DegradationDecisionReceipt> {
        let evaluator = CanonicalDegradationEvaluator::canonical();
        evaluate_cas_loss(
            &evaluator,
            self.deployment_profile(),
            attempt_uncommitted_visibility,
        )
    }

    /// Purely read-only inspection of derived lexical and symbol projection
    /// health against canonical authority heads (never mutates storage).
    pub async fn inspect_derived_projection_health_in(
        &self,
        request: &NodeRequestContext,
    ) -> DerivedProjectionHealth {
        let Ok(heads) = self
            .authority
            .list_heads_snapshot(request.authority(), MultiHeadLimits::default())
            .await
        else {
            return DerivedProjectionHealth::Unbuilt;
        };
        let lexical_prefix = fgit_graph::lexical::namespace_key_prefix(LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        });
        let mut symbol_prefix = b"fgit-symbol-index/v1/".to_vec();
        symbol_prefix.extend_from_slice(self.tenant_id.as_bytes());
        symbol_prefix.extend_from_slice(self.repository_id.as_bytes());
        symbol_prefix.extend_from_slice(self.repository_incarnation_id().as_bytes());
        symbol_prefix.push(match self.object_format {
            fgit_types::GitHashAlgorithm::Sha1 => 1,
            fgit_types::GitHashAlgorithm::Sha256 => 2,
        });

        let mut live_index_heads = 0usize;
        for head in &heads {
            let is_lexical = head
                .key
                .strip_prefix(lexical_prefix.as_slice())
                .is_some_and(|rest| {
                    rest.starts_with(b"head/") || rest.starts_with(b"scoped-head/")
                });
            let is_symbol = head
                .key
                .strip_prefix(symbol_prefix.as_slice())
                .is_some_and(|rest| rest.starts_with(b"head/"));
            if is_lexical || is_symbol {
                live_index_heads = live_index_heads.saturating_add(1);
            }
        }

        let bodies_dir = derived_index_store_root(&self.storage_root).join("bodies");
        let (present_payload_files, present_payload_bytes) =
            count_regular_files_and_bytes(&bodies_dir);

        if live_index_heads == 0 && present_payload_files == 0 {
            DerivedProjectionHealth::Unbuilt
        } else if live_index_heads > 0 && present_payload_files == 0 {
            DerivedProjectionHealth::MissingOrWiped {
                live_index_heads,
                present_payload_files,
            }
        } else {
            DerivedProjectionHealth::Healthy {
                live_index_heads,
                present_payload_files,
                present_payload_bytes,
            }
        }
    }
}
