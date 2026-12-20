#![forbid(unsafe_code)]
//! Live `fgit-witness` CAS conflict-witness refinement, 6-rung semantic rebase
//! ladder, and expected-loss retry coordination for `fgit-admission`
//! (`frankengit-3a9ci`, `docs/NORMATIVE_PROTOCOL_CONTRACTS.md` §12, Plan §15.5–16.5).
//!
//! Strictly `#![forbid(unsafe_code)]` and strictly integer-only (zero floating
//! point anywhere). Sketches prioritize value-of-information refinement only;
//! exact [`Footprint`] values alone can construct a [`DisjointnessProof`] via
//! [`prove_disjoint`].

use std::fmt::Write as _;
use std::sync::{Mutex, OnceLock};

use fgit_authority::SemanticRequest;
use fgit_crypto::sha256_digest;
use fgit_statistics::beta_bernoulli::{BetaPrior, IncrementalPosterior};
use fgit_types::{AsciiSlug, Digest, DigestAlgorithmId, DigestBytes};
use fgit_witness::footprint::{Footprint, Scope};
use fgit_witness::ladder::{
    Climb, ConflictCertificate, Observations, Revalidation, Rung, climb, exact_revalidation,
};
use fgit_witness::retry::{
    Action, Attempt, EscalationTrigger, PriorityClass, RetryController, RetryDecision,
    RetryEvidenceIdentity,
};
use fgit_witness::sketch::{DisjointnessProof, OverlapEstimate, OverlapSketch, prove_disjoint};
use fgit_witness::voi::{Cost, Decision as VoiDecision, Inputs as VoiInputs, decide, receipt};

/// Deterministic receipt emitted for each CAS conflict replan evaluated by
/// [`CasWitnessCoordinator`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasReplanWitnessReceipt {
    /// 1-based CAS replan index.
    pub replan_attempt: u32,
    /// Sketch overlap triage priority in ppm (advisory only, never proves absence).
    pub sketch_refinement_priority_ppm: u32,
    /// Value-of-information decision (`Refine` vs `RetainCoarseConflict`).
    pub voi_decision: VoiDecision,
    /// Canonical NDJSON VoI receipt (`fgit_witness::voi::receipt`).
    pub voi_receipt_json: String,
    /// Exact footprint-only disjointness proof, when concurrent scopes were disjoint.
    pub disjointness_proof: Option<DisjointnessProof>,
    /// Rung reached on the 6-rung semantic rebase ladder.
    pub ladder_rung: Rung,
    /// Whether rung-1 exact revalidation reused the prepared capsule unchanged.
    pub capsule_reused_unchanged: bool,
    /// Optional conflict certificate produced by revalidation or climb.
    pub certificate: Option<ConflictCertificate>,
    /// Sequenced expected-loss retry decision with bound `StatisticalEvidenceBody`.
    pub retry_decision: RetryDecision,
}

impl CasReplanWitnessReceipt {
    /// Stable lowercase action label for telemetry and diagnostics.
    #[must_use]
    pub const fn retry_action_str(&self) -> &'static str {
        match self.retry_decision.action {
            Action::RetryNow => "retry_now",
            Action::BackoffFor { .. } => "backoff",
            Action::EscalateToSerialized {
                trigger: EscalationTrigger::AttemptCount,
            } => "escalate_attempt_count",
            Action::EscalateToSerialized {
                trigger: EscalationTrigger::Age,
            } => "escalate_age",
        }
    }
}

/// Process-wide summary of live `fgit-witness` CAS replan activity.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasWitnessTelemetrySnapshot {
    /// Total CAS losses evaluated through `CasWitnessCoordinator`.
    pub cas_losses_observed: u64,
    /// Total `voi::decide` evaluations executed.
    pub voi_decisions: u64,
    /// Total exact `sketch::prove_disjoint` checks executed.
    pub disjointness_checks: u64,
    /// Total exact disjointness proofs produced (strictly from exact footprints).
    pub disjointness_proofs: u64,
    /// Total 6-rung `ladder::climb` / `exact_revalidation` runs.
    pub ladder_evaluations: u64,
    /// Total rung-1 unchanged capsule reuses certified.
    pub rung1_capsule_reuses: u64,
    /// Total `RetryController::decide` decisions produced.
    pub retry_decisions: u64,
    /// Total deterministic starvation escalations triggered.
    pub starvation_escalations: u64,
    /// Most recent policy epoch observed from `RetryController`.
    pub last_policy_epoch: u64,
    /// Most recent ladder rung name (`"none"` if no CAS loss occurred).
    pub last_rung: String,
    /// Most recent retry action name (`"none"` if no CAS loss occurred).
    pub last_retry_action: String,
    /// Most recent retry policy selection (`"candidate"` / `"fallback"` / `"none"`).
    pub last_policy_selection: String,
}

impl CasWitnessTelemetrySnapshot {
    /// Deterministic single-line JSON for `fg serve-http` shutdown stderr and
    /// `fg doctor --joint-budget --json`.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let last_rung = if self.last_rung.is_empty() {
            "none"
        } else {
            self.last_rung.as_str()
        };
        let last_action = if self.last_retry_action.is_empty() {
            "none"
        } else {
            self.last_retry_action.as_str()
        };
        let last_sel = if self.last_policy_selection.is_empty() {
            "none"
        } else {
            self.last_policy_selection.as_str()
        };
        let _ = write!(
            out,
            "{{\"schema\":\"frankengit.cas_witness_telemetry.v1\",\"cas_losses_observed\":{},\"voi_decisions\":{},\"disjointness_checks\":{},\"disjointness_proofs\":{},\"ladder_evaluations\":{},\"rung1_capsule_reuses\":{},\"retry_decisions\":{},\"starvation_escalations\":{},\"last_policy_epoch\":{},\"last_rung\":\"{}\",\"last_retry_action\":\"{}\",\"last_policy_selection\":\"{}\"}}",
            self.cas_losses_observed,
            self.voi_decisions,
            self.disjointness_checks,
            self.disjointness_proofs,
            self.ladder_evaluations,
            self.rung1_capsule_reuses,
            self.retry_decisions,
            self.starvation_escalations,
            self.last_policy_epoch,
            last_rung,
            last_action,
            last_sel,
        );
        out
    }
}

fn global_cas_witness_telemetry() -> &'static Mutex<CasWitnessTelemetrySnapshot> {
    static TELEMETRY: OnceLock<Mutex<CasWitnessTelemetrySnapshot>> = OnceLock::new();
    TELEMETRY.get_or_init(|| Mutex::new(CasWitnessTelemetrySnapshot::default()))
}

/// Returns a snapshot of live `fgit-witness` CAS replan telemetry.
#[must_use]
pub fn cas_witness_telemetry_snapshot() -> CasWitnessTelemetrySnapshot {
    global_cas_witness_telemetry()
        .lock()
        .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
}

/// Resets the process-wide `fgit-witness` CAS telemetry counters (intended for
/// isolated unit/integration tests).
pub fn reset_cas_witness_telemetry() {
    if let Ok(mut guard) = global_cas_witness_telemetry().lock() {
        *guard = CasWitnessTelemetrySnapshot::default();
    }
}

fn record_telemetry(rec: &CasReplanWitnessReceipt) {
    let mut guard = global_cas_witness_telemetry()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    guard.cas_losses_observed = guard.cas_losses_observed.saturating_add(1);
    guard.voi_decisions = guard.voi_decisions.saturating_add(1);
    guard.disjointness_checks = guard.disjointness_checks.saturating_add(1);
    if rec.disjointness_proof.is_some() {
        guard.disjointness_proofs = guard.disjointness_proofs.saturating_add(1);
    }
    guard.ladder_evaluations = guard.ladder_evaluations.saturating_add(1);
    if rec.capsule_reused_unchanged {
        guard.rung1_capsule_reuses = guard.rung1_capsule_reuses.saturating_add(1);
    }
    guard.retry_decisions = guard.retry_decisions.saturating_add(1);
    if matches!(
        rec.retry_decision.action,
        Action::EscalateToSerialized { .. }
    ) {
        guard.starvation_escalations = guard.starvation_escalations.saturating_add(1);
    }
    guard.last_policy_epoch = rec.retry_decision.epoch.get();
    guard.last_rung = rec.ladder_rung.as_str().to_owned();
    guard.last_retry_action = rec.retry_action_str().to_owned();
    guard.last_policy_selection = if rec.retry_decision.selection.admits_candidate() {
        "candidate".to_owned()
    } else {
        "fallback".to_owned()
    };
}

/// Builds the exact [`Footprint`] of refs touched by one canonical
/// [`SemanticRequest`]. Falls back to conservative [`Scope::Generation`] when
/// no explicit ref commands are present.
#[must_use]
pub fn semantic_request_footprint(semantic: &SemanticRequest) -> Footprint {
    let commands = semantic.ref_commands();
    if commands.is_empty() {
        return Footprint::from_scopes([Scope::Generation]);
    }
    Footprint::from_scopes(
        commands
            .iter()
            .map(|cmd| Scope::ExactRef(cmd.name.as_bytes().to_vec())),
    )
}

/// Stateful per-admission CAS conflict-witness coordinator wiring all four
/// `fgit-witness` primitives (`OverlapSketch`+`voi::decide`, `prove_disjoint`,
/// `ladder::exact_revalidation`/`climb`, and `RetryController`).
pub struct CasWitnessCoordinator {
    tx_footprint: Footprint,
    priority: PriorityClass,
    retry_controller: RetryController,
    posterior: IncrementalPosterior,
    sequence: u64,
    age_ticks: u32,
}

impl CasWitnessCoordinator {
    /// Constructs a coordinator bound to a repository admission identity and
    /// exact target [`Footprint`].
    #[must_use]
    pub fn for_semantic_request(
        semantic: &SemanticRequest,
        priority: PriorityClass,
        fingerprint_seed: &[u8],
    ) -> Self {
        let tx_footprint = semantic_request_footprint(semantic);
        Self::new(tx_footprint, priority, fingerprint_seed)
    }

    /// Constructs a coordinator over an explicit exact [`Footprint`].
    #[must_use]
    pub fn new(tx_footprint: Footprint, priority: PriorityClass, fingerprint_seed: &[u8]) -> Self {
        let raw_fp = sha256_digest(fingerprint_seed);
        let fp_bytes = DigestBytes::try_new(&raw_fp).expect("sha256 digest is 32 bytes");
        let alg = DigestAlgorithmId::try_new(2).expect("sha256 algorithm id 2 is valid");
        let identity = RetryEvidenceIdentity::new(
            AsciiSlug::from_static("admission-cas-replan"),
            AsciiSlug::from_static("cas-conflict-witness-ladder"),
            Digest::new(alg, fp_bytes),
        );
        let retry_controller =
            RetryController::new(identity).expect("pinned retry controller profile is valid");
        let posterior = IncrementalPosterior::new(BetaPrior::uniform());
        Self {
            tx_footprint,
            priority,
            retry_controller,
            posterior,
            sequence: 0,
            age_ticks: 0,
        }
    }

    /// The exact ref [`Footprint`] owned by this transaction.
    #[must_use]
    pub const fn footprint(&self) -> &Footprint {
        &self.tx_footprint
    }

    /// Records a CAS loss against a concurrent basis footprint and observed
    /// pre/post scope values, walking:
    /// 1. `OverlapSketch` triage + `voi::decide` (advisory only),
    /// 2. Exact `sketch::prove_disjoint` (strictly on exact [`Footprint`]s),
    /// 3. `ladder::exact_revalidation` + `ladder::climb` (6-rung semantic rebase ladder),
    /// 4. `RetryController::decide` (identity-bound expected-loss backoff + hard
    ///    starvation escalator).
    #[must_use]
    pub fn on_cas_loss<C>(
        &mut self,
        replan_attempt: u32,
        capsule: &C,
        before_observations: &Observations,
        after_observations: &Observations,
        concurrent_footprint: &Footprint,
    ) -> CasReplanWitnessReceipt {
        // 1. Advisory overlap sketch triage -> VoI refinement decision.
        let tx_sketch = OverlapSketch::of(&self.tx_footprint);
        let peer_sketch = OverlapSketch::of(concurrent_footprint);
        let estimate: OverlapEstimate = tx_sketch.estimate(peer_sketch);
        let priority_ppm = estimate.refinement_priority();

        // Scale expected saved retry cost deterministically by triage priority (integer only).
        let expected_saved = 500_u64.saturating_add(u64::from(priority_ppm) / 1_000);
        let voi_inputs = VoiInputs {
            expected_saved_retry_cost: Cost::new(expected_saved),
            refinement_cpu_cost: Cost::new(100),
            refinement_io_cost: Cost::new(50),
            added_latency_cost: Cost::new(25),
            risk_margin: Cost::new(50),
            budget: Cost::new(1_000),
        };
        let voi_decision = decide(voi_inputs);
        let voi_receipt_json = receipt(voi_inputs, voi_decision);

        // 2. Exact footprint-only disjointness check (sketches structurally forbidden!).
        let disjointness_proof = prove_disjoint(&self.tx_footprint, concurrent_footprint);

        // 3. 6-rung semantic rebase ladder: rung-1 exact revalidation first, then climb.
        let (ladder_rung, capsule_reused_unchanged, certificate) =
            match exact_revalidation(capsule, before_observations, after_observations) {
                Revalidation::Reuse {
                    reused,
                    certificate,
                } => {
                    // Structural proof that rung 1 returned the exact same borrow untouched.
                    let same_ptr = std::ptr::eq(reused.capsule(), std::ptr::from_ref(capsule));
                    debug_assert!(same_ptr);
                    (Rung::ExactRevalidation, same_ptr, Some(certificate))
                }
                Revalidation::Advance { next, certificate } => {
                    if voi_decision.refines() {
                        match climb(next, 4, |rung| match rung {
                            Rung::DeterministicReplay if disjointness_proof.is_some() => {
                                Some(certificate.clone())
                            }
                            Rung::BoundedRefinement if disjointness_proof.is_some() => {
                                Some(certificate.clone())
                            }
                            _ => None,
                        }) {
                            Climb::Certified(cert) => {
                                let rung = if disjointness_proof.is_some() {
                                    Rung::DeterministicReplay
                                } else {
                                    cert.rung()
                                };
                                (rung, false, Some(cert))
                            }
                            Climb::RetainCoarseConflict(_) => {
                                (Rung::TypedRetryOrRefusal, false, Some(certificate))
                            }
                        }
                    } else {
                        (Rung::TypedRetryOrRefusal, false, Some(certificate))
                    }
                }
            };

        // 4. Sequenced expected-loss retry controller with hard starvation escalator.
        self.posterior.observe(false);
        self.sequence = self.sequence.saturating_add(1);
        self.age_ticks = self
            .age_ticks
            .saturating_add(replan_attempt.saturating_mul(4).max(1));
        let retry_decision = self
            .retry_controller
            .decide(
                self.sequence,
                Attempt {
                    attempts: replan_attempt,
                    age_ticks: self.age_ticks,
                    priority: self.priority,
                    posterior: self.posterior,
                },
            )
            .expect("retry controller sequence advances monotonically");

        let out = CasReplanWitnessReceipt {
            replan_attempt,
            sketch_refinement_priority_ppm: priority_ppm,
            voi_decision,
            voi_receipt_json,
            disjointness_proof,
            ladder_rung,
            capsule_reused_unchanged,
            certificate,
            retry_decision,
        };
        record_telemetry(&out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rung_one_reuse_disjoint_proof_and_starvation_escalation_work_deterministically() {
        let tx_fp = Footprint::from_scopes([Scope::ExactRef(b"refs/heads/feature-a".to_vec())]);
        let disjoint_peer =
            Footprint::from_scopes([Scope::ExactRef(b"refs/heads/feature-b".to_vec())]);
        let overlapping_peer =
            Footprint::from_scopes([Scope::ExactRef(b"refs/heads/feature-a".to_vec())]);

        let mut c1 =
            CasWitnessCoordinator::new(tx_fp.clone(), PriorityClass::Foreground, b"seed-3a9ci");
        let mut c2 = CasWitnessCoordinator::new(tx_fp, PriorityClass::Foreground, b"seed-3a9ci");

        let capsule = b"prepared-capsule".to_vec();
        let obs_a = Observations::from_pairs([(
            Scope::ExactRef(b"refs/heads/feature-a".to_vec()),
            b"oid-1".to_vec(),
        )]);
        let obs_changed = Observations::from_pairs([(
            Scope::ExactRef(b"refs/heads/feature-a".to_vec()),
            b"oid-2".to_vec(),
        )]);

        // Disjoint peer + unchanged observation -> rung 1 reuses capsule unchanged + exact disjointness proof.
        let r1 = c1.on_cas_loss(1, &capsule, &obs_a, &obs_a, &disjoint_peer);
        let r2 = c2.on_cas_loss(1, &capsule, &obs_a, &obs_a, &disjoint_peer);
        assert_eq!(r1, r2, "receipts must replay bit-identically");
        assert!(r1.capsule_reused_unchanged);
        assert_eq!(r1.ladder_rung, Rung::ExactRevalidation);
        assert!(r1.disjointness_proof.is_some());
        assert!(r1.voi_decision.refines());

        // Overlapping peer + moved ref -> no disjointness proof, climbs to TypedRetryOrRefusal.
        let r_ov = c1.on_cas_loss(2, &capsule, &obs_a, &obs_changed, &overlapping_peer);
        assert!(!r_ov.capsule_reused_unchanged);
        assert!(r_ov.disjointness_proof.is_none());
        assert_eq!(r_ov.ladder_rung, Rung::TypedRetryOrRefusal);

        // Hard starvation escalator at attempt >= 8 cannot be vetoed by posterior!
        let r_esc = c1.on_cas_loss(
            fgit_witness::retry::STARVATION_ATTEMPTS,
            &capsule,
            &obs_a,
            &obs_changed,
            &overlapping_peer,
        );
        assert_eq!(
            r_esc.retry_decision.action,
            Action::EscalateToSerialized {
                trigger: EscalationTrigger::AttemptCount,
            }
        );
    }
}
