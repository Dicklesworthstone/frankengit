//! Shared compiled integer-only parts-per-million (`u64`/`u128`, ZERO floating-point)
//! expected-loss decision core (`frankengit-gj1zu`, `A11`).
//!
//! Extends [`crate::expected_loss`] (which evaluates peak-outward Beta-Bernoulli
//! pairwise superiority in parts per million) with exact integer Bayes expected-loss
//! action selection across FrankenGit's five compiled asymmetric Loss Matrices:
//!
//! 1. [`POLICY_DELIVERY_MATRIX`] — shadow-canary & CI delivery promotion (`B10`/`znx5`/`15zs`)
//! 2. [`IVM_MAINTENANCE_MATRIX`] — Z-Set incremental delta vs full rebuild (`A2`)
//! 3. [`S3_FIFO_ADMISSION_MATRIX`] — scan-resistant S3-FIFO cache admission (`A3`)
//! 4. [`COMBINER_BATCHING_MATRIX`] — `FlatCombiner` microbatching & shedding (`A6`)
//! 5. [`STORAGE_REPAIR_MATRIX`] — local LRC vs global RaptorQ storage repair (`738g`/`1vgmt`)
//!
//! # Constitutional Invariants (`AGENTS.md §8`, Plan §33.4)
//!
//! - **Zero floating-point arithmetic:** Every posterior probability is an exact
//!   integer in `0..=1_000_000` (`PPM_SCALE`), every loss is a bounded `u64`, and
//!   every expected loss `EL_ppm(a) = Σ_s L(a, s) * P_ppm(s)` is accumulated in
//!   checked `u128`. Bit-identical across x86_64, aarch64, and WASM targets.
//! - **Proof Obligation #1 (Decision Safety Feasibility):** Any empty posterior,
//!   dimension mismatch, unnormalized posterior (`Σ P_ppm != 1_000_000`), arithmetic
//!   overflow, insufficient calibration sample count, or upstream [`PolicyGate`]
//!   fallback trigger fails closed to the matrix's pinned conservative action.
//! - **Advisory boundary:** Every compiled matrix carries [`EffectClass::AnswerPreservingPhysical`]
//!   or [`EffectClass::AnswerAffectingExecution`] — NEVER
//!   [`EffectClass::CanonicalStateAffecting`]. No matrix can grant access, move refs,
//!   delete canonical objects, or bypass authorization.

use core::fmt;
use std::fmt::Write as _;

use fgit_crypto::sha256_digest;

use crate::authority::EffectClass;
use crate::fallback::{FallbackTrigger, PolicySelection};

/// Exact integer denominator for parts-per-million posteriors (`1.0 == 1_000_000`).
pub const PPM_SCALE: u64 = 1_000_000;

/// Pre-allocation ceiling on loss-matrix state columns (`A11` §3).
pub const MAX_LOSS_MATRIX_STATES: usize = 16;

/// Pre-allocation ceiling on loss-matrix action rows (`A11` §3).
pub const MAX_LOSS_MATRIX_ACTIONS: usize = 16;

/// Pre-allocation ceiling on structured evidence terms attached to one decision.
pub const MAX_EVIDENCE_TERMS: usize = 64;

/// Maximum individual loss weight permitted in a compiled or custom matrix.
pub const MAX_LOSS_VALUE: u64 = 1_000_000_000;

/// Schema version of the compiled asymmetric loss-matrix digest preimage.
pub const LOSS_MATRIX_SCHEMA_VERSION: u16 = 1;

/// Closed enumeration of FrankenGit's five compiled expected-loss decision domains.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DecisionDomain {
    /// Shadow-canary & CI delivery promotion (`B10`/`znx5`/`15zs`).
    PolicyDelivery,
    /// Unified Z-Set IVM delta vs full rebuild (`A2`).
    IvmMaintenance,
    /// S3-FIFO scan-resistant cache admission (`A3`).
    S3FifoAdmission,
    /// `FlatCombiner` microbatch sizing & conservative shedding (`A6`).
    CombinerBatching,
    /// Local LRC vs global RaptorQ storage repair (`738g`/`1vgmt`).
    StorageRepair,
}

impl DecisionDomain {
    /// All five compiled decision domains in canonical order.
    pub const ALL: [Self; 5] = [
        Self::PolicyDelivery,
        Self::IvmMaintenance,
        Self::S3FifoAdmission,
        Self::CombinerBatching,
        Self::StorageRepair,
    ];

    /// Stable lowercase slug used in canonical JSON, CLI flags, and digest preimages.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::PolicyDelivery => "policy_delivery",
            Self::IvmMaintenance => "ivm_maintenance",
            Self::S3FifoAdmission => "s3_fifo_admission",
            Self::CombinerBatching => "combiner_batching",
            Self::StorageRepair => "storage_repair",
        }
    }

    /// Parses a domain from its canonical slug.
    #[must_use]
    pub fn parse_slug(raw: &str) -> Option<Self> {
        match raw {
            "policy_delivery" | "policy-delivery" => Some(Self::PolicyDelivery),
            "ivm_maintenance" | "ivm-maintenance" => Some(Self::IvmMaintenance),
            "s3_fifo_admission" | "s3-fifo-admission" => Some(Self::S3FifoAdmission),
            "combiner_batching" | "combiner-batching" => Some(Self::CombinerBatching),
            "storage_repair" | "storage-repair" => Some(Self::StorageRepair),
            _ => None,
        }
    }
}

impl fmt::Display for DecisionDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.slug())
    }
}

/// Typed reason why [`CompiledLossMatrix::evaluate`] selected the deterministic
/// conservative fallback instead of an unconstrained Bayes minimizer.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum DecisionFallbackReason {
    /// Posterior slice was empty.
    EmptyPosterior,
    /// Posterior slice length did not match the matrix state count.
    StateCountMismatch {
        /// Matrix state dimension.
        expected: usize,
        /// Caller-supplied posterior dimension.
        observed: usize,
    },
    /// Posterior entries did not sum to exactly [`PPM_SCALE`] (`1_000_000`).
    UnnormalizedPosterior {
        /// Exact `u128` sum of caller-supplied ppm weights.
        sum_ppm: u128,
    },
    /// Checked `u128` expected-loss accumulation overflowed.
    LossEvaluationOverflow,
    /// Calibration sample count fell below the matrix/caller minimum (`CalibrationTooSmall`).
    CalibrationTooSmall {
        /// Observed calibration samples.
        observed: u64,
        /// Minimum required calibration samples.
        required: u64,
    },
    /// Upstream [`crate::PolicyGate`] disqualified adaptive candidate selection.
    PolicyGateFallback(FallbackTrigger),
    /// Matrix or evidence dimension exceeded its pre-allocation bound.
    BoundsExceeded {
        /// Bounded dimension name.
        field: &'static str,
        /// Hard upper limit.
        limit: usize,
        /// Observed size.
        observed: usize,
    },
}

impl DecisionFallbackReason {
    /// Stable lowercase machine-readable code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyPosterior => "empty_posterior",
            Self::StateCountMismatch { .. } => "state_count_mismatch",
            Self::UnnormalizedPosterior { .. } => "unnormalized_posterior",
            Self::LossEvaluationOverflow => "loss_evaluation_overflow",
            Self::CalibrationTooSmall { .. } => "calibration_too_small",
            Self::PolicyGateFallback(FallbackTrigger::EvidenceGap) => "policy_gate_evidence_gap",
            Self::PolicyGateFallback(FallbackTrigger::SupportFailure) => {
                "policy_gate_support_failure"
            }
            Self::PolicyGateFallback(FallbackTrigger::RegimeAlarm) => "policy_gate_regime_alarm",
            Self::PolicyGateFallback(FallbackTrigger::NumericBoundViolation) => {
                "policy_gate_numeric_bound_violation"
            }
            Self::PolicyGateFallback(FallbackTrigger::StaleWindow) => "policy_gate_stale_window",
            Self::BoundsExceeded { .. } => "bounds_exceeded",
        }
    }
}

impl fmt::Display for DecisionFallbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPosterior => f.write_str("empty_posterior"),
            Self::StateCountMismatch { expected, observed } => {
                write!(
                    f,
                    "state_count_mismatch(expected={expected},observed={observed})"
                )
            }
            Self::UnnormalizedPosterior { sum_ppm } => {
                write!(
                    f,
                    "unnormalized_posterior(sum_ppm={sum_ppm},expected={PPM_SCALE})"
                )
            }
            Self::LossEvaluationOverflow => f.write_str("loss_evaluation_overflow"),
            Self::CalibrationTooSmall { observed, required } => {
                write!(
                    f,
                    "calibration_too_small(observed={observed},required={required})"
                )
            }
            Self::PolicyGateFallback(trigger) => write!(f, "policy_gate_fallback({trigger:?})"),
            Self::BoundsExceeded {
                field,
                limit,
                observed,
            } => write!(
                f,
                "bounds_exceeded({field}:observed={observed}>limit={limit})"
            ),
        }
    }
}

/// Exact integer counterfactual describing the minimal single-axis posterior mass
/// shift (or fallback clearance) that flips the selected action `a*`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CounterfactualFlip {
    /// Shifting `shift_ppm` parts-per-million of probability mass from
    /// `from_state_name` to `to_state_name` strictly flips `a* -> target_action_name`.
    PosteriorShift {
        /// Index of state losing probability mass.
        from_state_index: usize,
        /// Name of state losing probability mass.
        from_state_name: &'static str,
        /// Index of state gaining probability mass.
        to_state_index: usize,
        /// Name of state gaining probability mass.
        to_state_name: &'static str,
        /// Exact minimal integer ppm mass transfer (`1..=posterior[from_state]`).
        shift_ppm: u64,
        /// Action index chosen once the shift is applied.
        target_action_index: usize,
        /// Action name chosen once the shift is applied.
        target_action_name: &'static str,
    },
    /// Decision was forced to conservative fallback; clearing `reason` with a
    /// normalized posterior focused on `recovery_state_name` flips to `recovery_action_name`.
    ClearFallback {
        /// Trigger that forced conservative fallback.
        reason: DecisionFallbackReason,
        /// State index under which the non-conservative action dominates once recovered.
        recovery_state_index: usize,
        /// State name under which recovery flips the action.
        recovery_state_name: &'static str,
        /// Action index achieved after recovery.
        recovery_action_index: usize,
        /// Action name achieved after recovery.
        recovery_action_name: &'static str,
    },
}

impl CounterfactualFlip {
    /// Human-readable one-line counterfactual statement embedded in Galaxy-Brain cards.
    #[must_use]
    pub fn describe(&self, current_action: &str) -> String {
        match self {
            Self::PosteriorShift {
                from_state_name,
                to_state_name,
                shift_ppm,
                target_action_name,
                ..
            } => format!(
                "Shifting {shift_ppm} ppm from P({from_state_name}) to P({to_state_name}) flips {current_action} -> {target_action_name}."
            ),
            Self::ClearFallback {
                reason,
                recovery_state_name,
                recovery_action_name,
                ..
            } => format!(
                "Clearing fallback ({}) with normalized P({recovery_state_name})=1000000 ppm flips {current_action} -> {recovery_action_name}.",
                reason.code()
            ),
        }
    }

    /// Applies a [`CounterfactualFlip::PosteriorShift`] directly to a posterior vector,
    /// producing the exact perturbed posterior that witnesses the action flip.
    #[must_use]
    pub fn apply_to_posterior(&self, posterior_ppm: &[u64]) -> Option<Vec<u64>> {
        match self {
            Self::PosteriorShift {
                from_state_index,
                to_state_index,
                shift_ppm,
                ..
            } => {
                if *from_state_index >= posterior_ppm.len()
                    || *to_state_index >= posterior_ppm.len()
                    || posterior_ppm[*from_state_index] < *shift_ppm
                {
                    return None;
                }
                let mut next = posterior_ppm.to_vec();
                next[*from_state_index] -= *shift_ppm;
                next[*to_state_index] = next[*to_state_index].checked_add(*shift_ppm)?;
                Some(next)
            }
            Self::ClearFallback { .. } => None,
        }
    }
}

/// Caller inputs for one integer-only Bayes expected-loss evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecisionInput<'a> {
    /// Integer posterior distribution in parts per million (must sum to `1_000_000`).
    pub posterior_ppm: &'a [u64],
    /// Number of calibration observations backing the posterior.
    pub calibration_samples: u64,
    /// Minimum required calibration observations before adaptive selection is permitted.
    pub min_calibration_samples: u64,
    /// Upstream [`crate::PolicyGate`] admissibility verdict.
    pub policy_selection: PolicySelection,
}

impl<'a> DecisionInput<'a> {
    /// Builds a standard calibrated, candidate-admissible decision input.
    #[must_use]
    pub const fn calibrated(
        posterior_ppm: &'a [u64],
        calibration_samples: u64,
        min_calibration_samples: u64,
    ) -> Self {
        Self {
            posterior_ppm,
            calibration_samples,
            min_calibration_samples,
            policy_selection: PolicySelection::Candidate,
        }
    }

    /// Attaches an explicit [`PolicySelection`] from [`crate::PolicyGate`].
    #[must_use]
    pub const fn with_policy_selection(mut self, selection: PolicySelection) -> Self {
        self.policy_selection = selection;
        self
    }
}

/// Complete replayable output of one expected-loss decision evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionOutcome {
    /// Owning decision domain.
    pub domain: DecisionDomain,
    /// Revision-pinned SHA-256 digest of the compiled loss matrix (`policy_id`).
    pub policy_id: [u8; 32],
    /// Selected admissible action index (guaranteed `< matrix.action_count()`).
    pub action_index: usize,
    /// Selected action's canonical name.
    pub action_name: &'static str,
    /// Constitutional effect class (never `CanonicalStateAffecting`).
    pub effect_class: EffectClass,
    /// Exact integer expected loss `EL_ppm(a) = Σ_s L(a, s) * P_ppm(s)` for every action `a`.
    /// Empty when input validation failed before expected losses could be computed.
    pub expected_losses_ppm: Vec<u128>,
    /// Runner-up action index (lowest expected loss among actions other than `action_index`).
    pub runner_up_action_index: Option<usize>,
    /// Runner-up action name.
    pub runner_up_action_name: Option<&'static str>,
    /// Exact integer expected-loss margin `EL(runner_up) - EL(chosen)` (0 on fallback).
    pub margin_ppm: u128,
    /// Whether deterministic conservative fallback was triggered.
    pub fallback_triggered: bool,
    /// Exact typed fallback reason when `fallback_triggered == true`.
    pub fallback_reason: Option<DecisionFallbackReason>,
    /// Constructive minimal counterfactual that flips `action_index`.
    pub counterfactual: CounterfactualFlip,
}

impl DecisionOutcome {
    /// Lowercase 64-character hex encoding of `policy_id`.
    #[must_use]
    pub fn policy_id_hex(&self) -> String {
        hex_lower(&self.policy_id)
    }

    /// One-line substituted expected-loss summary suitable for Galaxy-Brain cards.
    #[must_use]
    pub fn substituted_summary(&self, matrix: &CompiledLossMatrix) -> String {
        if self.expected_losses_ppm.is_empty() {
            return format!(
                "fallback={} -> action={}",
                self.fallback_reason
                    .map_or("none", DecisionFallbackReason::code),
                self.action_name
            );
        }
        let mut out = String::new();
        for (idx, el) in self.expected_losses_ppm.iter().enumerate() {
            if idx > 0 {
                out.push_str(", ");
            }
            let _ = write!(out, "EL({})={el}", matrix.action_names[idx]);
        }
        if let Some(reason) = self.fallback_reason {
            let _ = write!(out, "; fallback({}) -> {}", reason.code(), self.action_name);
        } else {
            let _ = write!(
                out,
                " -> a*={} (margin={} ppm)",
                self.action_name, self.margin_ppm
            );
        }
        out
    }
}

/// Immutable, versioned, SHA-256-hashed compiled asymmetric loss matrix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CompiledLossMatrix {
    /// Owning adaptive subsystem domain.
    pub domain: DecisionDomain,
    /// Schema version (currently `1`).
    pub schema_version: u16,
    /// Human-readable title for Galaxy-Brain cards and diagnostics.
    pub title: &'static str,
    /// State names (columns).
    pub state_names: &'static [&'static str],
    /// Action names (rows).
    pub action_names: &'static [&'static str],
    /// Pinned fail-closed conservative action index.
    pub conservative_action_index: usize,
    /// Conservatism rank per action (higher = safer on exact expected-loss tie).
    pub conservatism_rank: &'static [u8],
    /// Asymmetric loss table `losses[action_index][state_index]`.
    pub losses: &'static [&'static [u64]],
    /// Constitutional effect class (`AnswerPreservingPhysical` or `AnswerAffectingExecution`).
    pub effect_class: EffectClass,
    /// Short intuition explaining the asymmetry for Galaxy-Brain transparency cards.
    pub intuition: &'static str,
}

impl CompiledLossMatrix {
    /// Number of states (columns).
    #[must_use]
    pub const fn state_count(&self) -> usize {
        self.state_names.len()
    }

    /// Number of actions (rows).
    #[must_use]
    pub const fn action_count(&self) -> usize {
        self.action_names.len()
    }

    /// Pinned fail-closed conservative action name.
    #[must_use]
    pub const fn conservative_action_name(&self) -> &'static str {
        self.action_names[self.conservative_action_index]
    }

    /// Deterministic SHA-256 `policy_id` over the canonical domain-separated encoding
    /// of this compiled matrix.
    #[must_use]
    pub fn policy_id_bytes(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(512);
        preimage.extend_from_slice(b"frankengit/loss-matrix/v1\0");
        preimage.extend_from_slice(self.domain.slug().as_bytes());
        preimage.push(0);
        preimage.extend_from_slice(&self.schema_version.to_be_bytes());
        preimage.extend_from_slice(&(self.state_names.len() as u32).to_be_bytes());
        for state in self.state_names {
            preimage.extend_from_slice(&(state.len() as u32).to_be_bytes());
            preimage.extend_from_slice(state.as_bytes());
        }
        preimage.extend_from_slice(&(self.action_names.len() as u32).to_be_bytes());
        for (idx, action) in self.action_names.iter().enumerate() {
            preimage.extend_from_slice(&(action.len() as u32).to_be_bytes());
            preimage.extend_from_slice(action.as_bytes());
            preimage.push(self.conservatism_rank[idx]);
        }
        preimage.extend_from_slice(&(self.conservative_action_index as u32).to_be_bytes());
        for row in self.losses {
            for &weight in *row {
                preimage.extend_from_slice(&weight.to_be_bytes());
            }
        }
        sha256_digest(&preimage)
    }

    /// Lowercase 64-character hex encoding of [`Self::policy_id_bytes`].
    #[must_use]
    pub fn policy_id_hex(&self) -> String {
        hex_lower(&self.policy_id_bytes())
    }

    /// Evaluates exact integer Bayes expected loss `a* = argmin_a Σ_s L(a, s) * P_ppm(s)`
    /// with deterministic conservative tie-breaking and fail-closed safety guarantees
    /// (Proof Obligation #1).
    #[must_use]
    pub fn evaluate(&self, input: DecisionInput<'_>) -> DecisionOutcome {
        let policy_id = self.policy_id_bytes();

        if self.state_names.len() > MAX_LOSS_MATRIX_STATES {
            return self.build_fallback(
                policy_id,
                Vec::new(),
                DecisionFallbackReason::BoundsExceeded {
                    field: "states",
                    limit: MAX_LOSS_MATRIX_STATES,
                    observed: self.state_names.len(),
                },
            );
        }
        if self.action_names.len() > MAX_LOSS_MATRIX_ACTIONS {
            return self.build_fallback(
                policy_id,
                Vec::new(),
                DecisionFallbackReason::BoundsExceeded {
                    field: "actions",
                    limit: MAX_LOSS_MATRIX_ACTIONS,
                    observed: self.action_names.len(),
                },
            );
        }

        if input.posterior_ppm.is_empty() {
            return self.build_fallback(
                policy_id,
                Vec::new(),
                DecisionFallbackReason::EmptyPosterior,
            );
        }
        if input.posterior_ppm.len() != self.state_names.len() {
            return self.build_fallback(
                policy_id,
                Vec::new(),
                DecisionFallbackReason::StateCountMismatch {
                    expected: self.state_names.len(),
                    observed: input.posterior_ppm.len(),
                },
            );
        }

        let mut sum_ppm: u128 = 0;
        for &p in input.posterior_ppm {
            sum_ppm += u128::from(p);
        }
        if sum_ppm != u128::from(PPM_SCALE) {
            return self.build_fallback(
                policy_id,
                Vec::new(),
                DecisionFallbackReason::UnnormalizedPosterior { sum_ppm },
            );
        }

        let mut expected_losses = Vec::with_capacity(self.action_names.len());
        for row in self.losses {
            if row.len() != self.state_names.len() {
                return self.build_fallback(
                    policy_id,
                    Vec::new(),
                    DecisionFallbackReason::StateCountMismatch {
                        expected: self.state_names.len(),
                        observed: row.len(),
                    },
                );
            }
            let mut acc: u128 = 0;
            for (&loss_val, &prob_ppm) in row.iter().zip(input.posterior_ppm.iter()) {
                if loss_val > MAX_LOSS_VALUE {
                    return self.build_fallback(
                        policy_id,
                        Vec::new(),
                        DecisionFallbackReason::LossEvaluationOverflow,
                    );
                }
                let Some(term) = u128::from(loss_val).checked_mul(u128::from(prob_ppm)) else {
                    return self.build_fallback(
                        policy_id,
                        Vec::new(),
                        DecisionFallbackReason::LossEvaluationOverflow,
                    );
                };
                let Some(next) = acc.checked_add(term) else {
                    return self.build_fallback(
                        policy_id,
                        Vec::new(),
                        DecisionFallbackReason::LossEvaluationOverflow,
                    );
                };
                acc = next;
            }
            expected_losses.push(acc);
        }

        if let PolicySelection::Fallback(trigger) = input.policy_selection {
            return self.build_fallback(
                policy_id,
                expected_losses,
                DecisionFallbackReason::PolicyGateFallback(trigger),
            );
        }
        if input.calibration_samples < input.min_calibration_samples {
            return self.build_fallback(
                policy_id,
                expected_losses,
                DecisionFallbackReason::CalibrationTooSmall {
                    observed: input.calibration_samples,
                    required: input.min_calibration_samples,
                },
            );
        }

        // Exact integer argmin with deterministic total order:
        // 1. smallest expected loss `EL_ppm(a)`
        // 2. highest `conservatism_rank[a]` on exact tie (conservative safety!)
        // 3. lowest `action_index` if both expected loss and conservatism rank tie.
        let mut best_idx = 0usize;
        for idx in 1..expected_losses.len() {
            if self.is_strictly_preferred(idx, best_idx, &expected_losses) {
                best_idx = idx;
            }
        }

        let mut runner_up: Option<usize> = None;
        for idx in 0..expected_losses.len() {
            if idx == best_idx {
                continue;
            }
            match runner_up {
                None => runner_up = Some(idx),
                Some(cur) if self.is_strictly_preferred(idx, cur, &expected_losses) => {
                    runner_up = Some(idx);
                }
                Some(_) => {}
            }
        }

        let margin_ppm = runner_up.map_or(0, |r| {
            expected_losses[r].saturating_sub(expected_losses[best_idx])
        });
        let counterfactual =
            self.compute_minimal_counterfactual(input.posterior_ppm, best_idx, &expected_losses);

        DecisionOutcome {
            domain: self.domain,
            policy_id,
            action_index: best_idx,
            action_name: self.action_names[best_idx],
            effect_class: self.effect_class,
            expected_losses_ppm: expected_losses,
            runner_up_action_index: runner_up,
            runner_up_action_name: runner_up.map(|idx| self.action_names[idx]),
            margin_ppm,
            fallback_triggered: false,
            fallback_reason: None,
            counterfactual,
        }
    }

    /// Returns `true` iff action `lhs` strictly beats `rhs` under the closed
    /// expected-loss + conservative tie-break order.
    const fn is_strictly_preferred(&self, lhs: usize, rhs: usize, losses: &[u128]) -> bool {
        if losses[lhs] != losses[rhs] {
            return losses[lhs] < losses[rhs];
        }
        if self.conservatism_rank[lhs] != self.conservatism_rank[rhs] {
            return self.conservatism_rank[lhs] > self.conservatism_rank[rhs];
        }
        lhs < rhs
    }

    /// Finds the smallest exact integer single-axis probability mass transfer
    /// `shift_ppm` from one state `s_from` (with `posterior[s_from] > 0`) to another
    /// state `s_to` that actually flips the chosen action away from `chosen_idx`.
    fn compute_minimal_counterfactual(
        &self,
        posterior_ppm: &[u64],
        chosen_idx: usize,
        expected_losses: &[u128],
    ) -> CounterfactualFlip {
        let mut best_flip: Option<(u64, usize, usize, usize)> = None;

        for from_s in 0..self.state_names.len() {
            let available = posterior_ppm[from_s];
            if available == 0 {
                continue;
            }
            for to_s in 0..self.state_names.len() {
                if to_s == from_s {
                    continue;
                }
                for alt_a in 0..self.action_names.len() {
                    if alt_a == chosen_idx {
                        continue;
                    }
                    // Moving delta ppm from `from_s` to `to_s` changes
                    // `EL(chosen) - EL(alt)` by `delta * gain`, where:
                    //   gain = (L(chosen, to_s) - L(alt, to_s)) - (L(chosen, from_s) - L(alt, from_s))
                    let d_to = i128::from(self.losses[chosen_idx][to_s])
                        - i128::from(self.losses[alt_a][to_s]);
                    let d_from = i128::from(self.losses[chosen_idx][from_s])
                        - i128::from(self.losses[alt_a][from_s]);
                    let gain = d_to - d_from;
                    if gain <= 0 {
                        continue;
                    }
                    let gain_u = gain as u128;
                    let gap = expected_losses[alt_a].saturating_sub(expected_losses[chosen_idx]);
                    // Does `alt_a` win on an exact tie against `chosen_idx`?
                    let alt_wins_tie = (self.conservatism_rank[alt_a]
                        > self.conservatism_rank[chosen_idx])
                        || (self.conservatism_rank[alt_a] == self.conservatism_rank[chosen_idx]
                            && alt_a < chosen_idx);

                    let needed_u128 = if alt_wins_tie {
                        if gap == 0 { 1 } else { gap.div_ceil(gain_u) }
                    } else {
                        (gap / gain_u) + 1
                    };

                    if needed_u128 == 0 || needed_u128 > u128::from(available) {
                        continue;
                    }
                    let shift_ppm = needed_u128 as u64;
                    // Verify the resulting actual winner under the shifted posterior
                    // (a third action could overtake even sooner along this axis!).
                    let mut perturbed = posterior_ppm.to_vec();
                    perturbed[from_s] -= shift_ppm;
                    perturbed[to_s] += shift_ppm;
                    let winner = self.argmin_only(&perturbed);
                    if winner == chosen_idx {
                        continue;
                    }
                    let candidate = (shift_ppm, from_s, to_s, winner);
                    let replace = match best_flip {
                        None => true,
                        Some(cur) => candidate < cur,
                    };
                    if replace {
                        best_flip = Some(candidate);
                    }
                }
            }
        }

        if let Some((shift_ppm, from_s, to_s, target_a)) = best_flip {
            CounterfactualFlip::PosteriorShift {
                from_state_index: from_s,
                from_state_name: self.state_names[from_s],
                to_state_index: to_s,
                to_state_name: self.state_names[to_s],
                shift_ppm,
                target_action_index: target_a,
                target_action_name: self.action_names[target_a],
            }
        } else {
            // Fallback guard if a custom degenerate matrix has a dominant action across all states.
            CounterfactualFlip::ClearFallback {
                reason: DecisionFallbackReason::EmptyPosterior,
                recovery_state_index: 0,
                recovery_state_name: self.state_names[0],
                recovery_action_index: self.conservative_action_index,
                recovery_action_name: self.action_names[self.conservative_action_index],
            }
        }
    }

    fn argmin_only(&self, posterior_ppm: &[u64]) -> usize {
        let mut losses = Vec::with_capacity(self.action_names.len());
        for row in self.losses {
            let mut acc: u128 = 0;
            for (&w, &p) in row.iter().zip(posterior_ppm.iter()) {
                acc += u128::from(w) * u128::from(p);
            }
            losses.push(acc);
        }
        let mut best = 0usize;
        for idx in 1..losses.len() {
            if self.is_strictly_preferred(idx, best, &losses) {
                best = idx;
            }
        }
        best
    }

    fn build_fallback(
        &self,
        policy_id: [u8; 32],
        expected_losses_ppm: Vec<u128>,
        reason: DecisionFallbackReason,
    ) -> DecisionOutcome {
        // Find a pure-state recovery point that selects a non-conservative action
        // once the fallback condition is cleared.
        let mut recovery_state = 0usize;
        let mut recovery_action = 0usize;
        for s in 0..self.state_names.len() {
            let mut unit = vec![0u64; self.state_names.len()];
            unit[s] = PPM_SCALE;
            let best = self.argmin_only(&unit);
            if best != self.conservative_action_index {
                recovery_state = s;
                recovery_action = best;
                break;
            }
        }

        DecisionOutcome {
            domain: self.domain,
            policy_id,
            action_index: self.conservative_action_index,
            action_name: self.action_names[self.conservative_action_index],
            effect_class: self.effect_class,
            expected_losses_ppm,
            runner_up_action_index: None,
            runner_up_action_name: None,
            margin_ppm: 0,
            fallback_triggered: true,
            fallback_reason: Some(reason),
            counterfactual: CounterfactualFlip::ClearFallback {
                reason,
                recovery_state_index: recovery_state,
                recovery_state_name: self.state_names[recovery_state],
                recovery_action_index: recovery_action,
                recovery_action_name: self.action_names[recovery_action],
            },
        }
    }
}

// ---------------------------------------------------------------------------
// The 5 Compiled Immutable Asymmetric Loss Matrices (`frankengit-gj1zu`)
// ---------------------------------------------------------------------------

/// Matrix 1: Policy / Shadow-Canary Delivery (`B10`/`znx5` + `15zs` e-process).
///
/// States: `{clean, noisy, degraded}`
/// Actions: `{promote, hold, rollback}`
pub const POLICY_DELIVERY_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
    domain: DecisionDomain::PolicyDelivery,
    schema_version: LOSS_MATRIX_SCHEMA_VERSION,
    title: "Policy & Shadow-Canary Delivery Promotion Gate",
    state_names: &["clean", "noisy", "degraded"],
    action_names: &["promote", "hold", "rollback"],
    conservative_action_index: 2,
    conservatism_rank: &[0, 1, 2],
    losses: &[
        &[0, 12, 50], // promote
        &[4, 1, 15],  // hold
        &[15, 6, 1],  // rollback
    ],
    effect_class: EffectClass::AnswerAffectingExecution,
    intuition: "Asymmetric delivery loss penalizes promoting a degraded rollout 50x vs 1x for rollback, while holding during noisy windows avoids premature churn.",
};

/// Matrix 2: Unified Z-Set IVM Delta vs Full Rebuild (`A2`).
///
/// States: `{small_valid, large_or_skewed, corrupted}`
/// Actions: `{incremental_delta, full_rebuild}`
pub const IVM_MAINTENANCE_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
    domain: DecisionDomain::IvmMaintenance,
    schema_version: LOSS_MATRIX_SCHEMA_VERSION,
    title: "Unified Watermarked Z-Set IVM Delta vs Full Rebuild",
    state_names: &["small_valid", "large_or_skewed", "corrupted"],
    action_names: &["incremental_delta", "full_rebuild"],
    conservative_action_index: 1,
    conservatism_rank: &[0, 1],
    losses: &[
        &[0, 18, 80], // incremental_delta
        &[12, 3, 1],  // full_rebuild
    ],
    effect_class: EffectClass::AnswerPreservingPhysical,
    intuition: "Applying an incremental delta over a corrupted read-model incurs 80x loss vs 1x for a clean full rebuild, while valid small deltas avoid 12x full-rebuild work.",
};

/// Matrix 3: S3-FIFO Scan-Resistant Cache Admission (`A3`).
///
/// States: `{high_reuse, medium_reuse, one_hit_wonder}`
/// Actions: `{admit_main, admit_small, reject}`
pub const S3_FIFO_ADMISSION_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
    domain: DecisionDomain::S3FifoAdmission,
    schema_version: LOSS_MATRIX_SCHEMA_VERSION,
    title: "S3-FIFO Scan-Resistant Cache Admission Controller",
    state_names: &["high_reuse", "medium_reuse", "one_hit_wonder"],
    action_names: &["admit_main", "admit_small", "reject"],
    conservative_action_index: 1,
    conservatism_rank: &[0, 2, 1],
    losses: &[
        &[0, 6, 18],  // admit_main
        &[6, 2, 4],   // admit_small (bounded minimax conservative fallback)
        &[30, 10, 0], // reject
    ],
    effect_class: EffectClass::AnswerPreservingPhysical,
    intuition: "Rejecting a high-reuse object costs 30x miss latency and polluting main with a one-hit scan costs 18x eviction damage; small-queue admission bounds worst-case loss.",
};

/// Matrix 4: `FlatCombiner` Microbatch Sizing & Shedding (`A6`).
///
/// States: `{steady, bursty, io_stall}`
/// Actions: `{batch_large, batch_small, conservative_single_tx_shed}`
pub const COMBINER_BATCHING_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
    domain: DecisionDomain::CombinerBatching,
    schema_version: LOSS_MATRIX_SCHEMA_VERSION,
    title: "FlatCombiner Tail-Safe Microbatch & Shedding Controller",
    state_names: &["steady", "bursty", "io_stall"],
    action_names: &["batch_large", "batch_small", "conservative_single_tx_shed"],
    conservative_action_index: 2,
    conservatism_rank: &[0, 1, 2],
    losses: &[
        &[0, 8, 45], // batch_large
        &[4, 1, 14], // batch_small
        &[16, 7, 2], // conservative_single_tx_shed
    ],
    effect_class: EffectClass::AnswerAffectingExecution,
    intuition: "Large microbatches during an I/O stall amplify p99 tail latency 45x vs 2x for conservative single-tx shedding, while steady load rewards batching.",
};

/// Matrix 5: Storage Repair Local LRC vs Global RaptorQ (`738g`/`1vgmt`).
///
/// States: `{clean, minor_corrupt, severe_corrupt}`
/// Actions: `{defer, local_lrc_repair, global_raptorq_repair}`
pub const STORAGE_REPAIR_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
    domain: DecisionDomain::StorageRepair,
    schema_version: LOSS_MATRIX_SCHEMA_VERSION,
    title: "Hierarchical LRC Local vs Global RaptorQ Repair Planner",
    state_names: &["clean", "minor_corrupt", "severe_corrupt"],
    action_names: &["defer", "local_lrc_repair", "global_raptorq_repair"],
    conservative_action_index: 2,
    conservatism_rank: &[0, 1, 2],
    losses: &[
        &[0, 14, 50], // defer
        &[5, 1, 18],  // local_lrc_repair
        &[16, 6, 1],  // global_raptorq_repair
    ],
    effect_class: EffectClass::AnswerPreservingPhysical,
    intuition: "Deferring severe corruption risks 50x durability loss vs 1x for global RaptorQ reconstruction, whereas minor single-shard loss resolves cheaply via local LRC.",
};

/// Looks up the compiled immutable asymmetric loss matrix for `domain`.
#[must_use]
pub const fn compiled_matrix(domain: DecisionDomain) -> &'static CompiledLossMatrix {
    match domain {
        DecisionDomain::PolicyDelivery => &POLICY_DELIVERY_MATRIX,
        DecisionDomain::IvmMaintenance => &IVM_MAINTENANCE_MATRIX,
        DecisionDomain::S3FifoAdmission => &S3_FIFO_ADMISSION_MATRIX,
        DecisionDomain::CombinerBatching => &COMBINER_BATCHING_MATRIX,
        DecisionDomain::StorageRepair => &STORAGE_REPAIR_MATRIX,
    }
}

/// All five compiled matrices in canonical domain order.
pub const ALL_COMPILED_MATRICES: [&CompiledLossMatrix; 5] = [
    &POLICY_DELIVERY_MATRIX,
    &IVM_MAINTENANCE_MATRIX,
    &S3_FIFO_ADMISSION_MATRIX,
    &COMBINER_BATCHING_MATRIX,
    &STORAGE_REPAIR_MATRIX,
];

// Compile-time structural & constitutional invariant checks over all 5 matrices.
const _: () = {
    let mut m_idx = 0;
    while m_idx < ALL_COMPILED_MATRICES.len() {
        let m = ALL_COMPILED_MATRICES[m_idx];
        assert!(!m.state_names.is_empty());
        assert!(!m.action_names.is_empty());
        assert!(m.state_names.len() <= MAX_LOSS_MATRIX_STATES);
        assert!(m.action_names.len() <= MAX_LOSS_MATRIX_ACTIONS);
        assert!(m.losses.len() == m.action_names.len());
        assert!(m.conservatism_rank.len() == m.action_names.len());
        assert!(m.conservative_action_index < m.action_names.len());
        assert!(
            !matches!(m.effect_class, EffectClass::CanonicalStateAffecting),
            "compiled decision matrix may NEVER affect canonical state (AGENTS.md §8)"
        );
        let mut r = 0;
        while r < m.losses.len() {
            assert!(m.losses[r].len() == m.state_names.len());
            let mut c = 0;
            while c < m.losses[r].len() {
                assert!(m.losses[r][c] <= MAX_LOSS_VALUE);
                c += 1;
            }
            r += 1;
        }
        m_idx += 1;
    }
};

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn all_five_matrices_have_distinct_stable_sha256_policy_ids() {
        let mut seen = BTreeSet::new();
        for domain in DecisionDomain::ALL {
            let m = compiled_matrix(domain);
            let h1 = m.policy_id_hex();
            let h2 = m.policy_id_hex();
            assert_eq!(h1, h2);
            assert_eq!(h1.len(), 64);
            assert!(seen.insert(h1), "duplicate policy_id for {domain}");
        }
        assert_eq!(seen.len(), 5);
    }

    #[test]
    fn every_matrix_selects_expected_action_for_each_pure_state_and_flips_on_counterfactual() {
        let expected_pure: [(DecisionDomain, &[&str]); 5] = [
            (
                DecisionDomain::PolicyDelivery,
                &["promote", "hold", "rollback"],
            ),
            (
                DecisionDomain::IvmMaintenance,
                &["incremental_delta", "full_rebuild", "full_rebuild"],
            ),
            (
                DecisionDomain::S3FifoAdmission,
                &["admit_main", "admit_small", "reject"],
            ),
            (
                DecisionDomain::CombinerBatching,
                &["batch_large", "batch_small", "conservative_single_tx_shed"],
            ),
            (
                DecisionDomain::StorageRepair,
                &["defer", "local_lrc_repair", "global_raptorq_repair"],
            ),
        ];

        for (domain, expected_actions) in expected_pure {
            let m = compiled_matrix(domain);
            assert_eq!(expected_actions.len(), m.state_count());
            for (state_idx, expected_action) in expected_actions.iter().enumerate() {
                let mut post = vec![0u64; m.state_count()];
                post[state_idx] = PPM_SCALE;
                let out = m.evaluate(DecisionInput::calibrated(&post, 32, 10));
                assert!(!out.fallback_triggered, "{domain} state {state_idx}");
                assert_eq!(
                    out.action_name, *expected_action,
                    "{domain} state {state_idx}"
                );
                assert!(out.action_index < m.action_count());
                assert_ne!(out.effect_class, EffectClass::CanonicalStateAffecting);

                // Verify counterfactual flip ACTUALLY flips `a*` when applied!
                let perturbed = out
                    .counterfactual
                    .apply_to_posterior(&post)
                    .expect("pure-state decision must yield a PosteriorShift counterfactual");
                assert_eq!(
                    perturbed.iter().map(|&v| u128::from(v)).sum::<u128>(),
                    u128::from(PPM_SCALE)
                );
                let flipped = m.evaluate(DecisionInput::calibrated(&perturbed, 32, 10));
                assert_ne!(
                    flipped.action_index, out.action_index,
                    "{domain} counterfactual failed to flip action"
                );
                if let CounterfactualFlip::PosteriorShift {
                    target_action_index,
                    shift_ppm,
                    from_state_index,
                    to_state_index,
                    ..
                } = out.counterfactual
                {
                    assert_eq!(flipped.action_index, target_action_index);
                    // Minimality check: shifting by (shift_ppm - 1) must NOT flip!
                    if shift_ppm > 1 {
                        let mut sub = post.clone();
                        sub[from_state_index] -= shift_ppm - 1;
                        sub[to_state_index] += shift_ppm - 1;
                        let not_yet = m.evaluate(DecisionInput::calibrated(&sub, 32, 10));
                        assert_eq!(
                            not_yet.action_index, out.action_index,
                            "{domain} counterfactual shift_ppm={shift_ppm} was not minimal"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn exact_tie_breaks_conservatively() {
        // PolicyDelivery: promote=[0,12,50], hold=[4,1,15], rollback=[15,6,1].
        // Choose P(clean)=p, P(noisy)=1-p, P(degraded)=0 such that EL(promote) == EL(hold):
        //   12*(1-p) == 4*p + 1*(1-p)  =>  11*(1-p) = 4*p  =>  15*p = 11 (non-integer).
        // Instead use exact integer solution for IVM:
        //   delta=[0,18,80], rebuild=[12,3,1].
        //   EL(delta) == EL(rebuild) with P(corrupted)=0:
        //   18*(1-p) = 12*p + 3*(1-p) => 15*(1-p) = 12*p => 27*p = 15 (non-int).
        //   With P(large)=0: 80*(1-p) = 12*p + 1*(1-p) => 79*(1-p) = 12*p.
        //   Exact integer tie on PolicyDelivery:
        //     promote: 12*n + 50*d
        //     hold:    4*c + 1*n + 15*d
        //     c = 1_000_000 - n - d.
        //     12*n + 50*d = 4_000_000 - 3*n + 11*d => 15*n + 39*d = 4_000_000.
        //     Pick d = 50_000 -> 39*50_000 = 1_950_000 -> 15*n = 2_050_000 (no).
        //     Pick d = 100_000 -> 39*100_000 = 3_900_000 -> 15*n = 100_000 (no).
        //     Pick d = 25_000 -> 39*25_000 = 975_000 -> 4_000_000 - 975_000 = 3_025_000 (mod 15 != 0).
        //     4_000_000 ≡ 1 (mod 3), 39 ≡ 0 (mod 3), 15 ≡ 0 (mod 3) -> impossible on promote==hold!
        //     Check hold == rollback on PolicyDelivery:
        //       4*c + 1*n + 15*d = 15*c + 6*n + 1*d => 14*d = 11*c + 5*n.
        //       Since c = 1_000_000 - n - d: 25*d = 11_000_000 - 6*n.
        //       Pick n = 250_000 -> 25*d = 9_500_000 -> d = 380_000, c = 370_000!
        //       Check: EL(hold) = 4*370_000 + 250_000 + 15*380_000 = 1_480_000 + 250_000 + 5_700_000 = 7_430_000.
        //              EL(rollback) = 15*370_000 + 6*250_000 + 380_000 = 5_550_000 + 1_500_000 + 380_000 = 7_430_000.
        //              EL(promote) = 12*250_000 + 50*380_000 = 22_000_000.
        let post = [370_000, 250_000, 380_000];
        let out = POLICY_DELIVERY_MATRIX.evaluate(DecisionInput::calibrated(&post, 20, 10));
        assert!(!out.fallback_triggered);
        assert_eq!(out.expected_losses_ppm[1], 7_430_000);
        assert_eq!(out.expected_losses_ppm[2], 7_430_000);
        // Exact tie between hold (rank 1) and rollback (rank 2) MUST pick rollback!
        assert_eq!(out.action_name, "rollback");
        assert_eq!(out.margin_ppm, 0);
    }

    #[test]
    fn fail_closed_on_empty_mismatch_unnormalized_calibration_and_gate_fallback() {
        for domain in DecisionDomain::ALL {
            let m = compiled_matrix(domain);
            let conservative = m.conservative_action_name();

            // 1. Empty posterior
            let e = m.evaluate(DecisionInput::calibrated(&[], 50, 10));
            assert!(e.fallback_triggered);
            assert_eq!(e.action_name, conservative);
            assert_eq!(
                e.fallback_reason,
                Some(DecisionFallbackReason::EmptyPosterior)
            );

            // 2. Dimension mismatch
            let mm = m.evaluate(DecisionInput::calibrated(&[PPM_SCALE], 50, 10));
            assert!(mm.fallback_triggered);
            assert_eq!(mm.action_name, conservative);
            assert!(matches!(
                mm.fallback_reason,
                Some(DecisionFallbackReason::StateCountMismatch { .. })
            ));

            // 3. Unnormalized posterior (sum != 1_000_000)
            let mut bad = vec![0u64; m.state_count()];
            bad[0] = PPM_SCALE - 1;
            let un = m.evaluate(DecisionInput::calibrated(&bad, 50, 10));
            assert!(un.fallback_triggered);
            assert_eq!(un.action_name, conservative);
            assert_eq!(
                un.fallback_reason,
                Some(DecisionFallbackReason::UnnormalizedPosterior {
                    sum_ppm: u128::from(PPM_SCALE - 1)
                })
            );

            // 4. CalibrationTooSmall
            let mut valid = vec![0u64; m.state_count()];
            valid[0] = PPM_SCALE;
            let cal = m.evaluate(DecisionInput::calibrated(&valid, 3, 10));
            assert!(cal.fallback_triggered);
            assert_eq!(cal.action_name, conservative);
            assert_eq!(
                cal.fallback_reason,
                Some(DecisionFallbackReason::CalibrationTooSmall {
                    observed: 3,
                    required: 10
                })
            );

            // 5. Upstream PolicyGate fallback trigger
            let gate = m.evaluate(
                DecisionInput::calibrated(&valid, 50, 10)
                    .with_policy_selection(PolicySelection::Fallback(FallbackTrigger::RegimeAlarm)),
            );
            assert!(gate.fallback_triggered);
            assert_eq!(gate.action_name, conservative);
            assert_eq!(
                gate.fallback_reason,
                Some(DecisionFallbackReason::PolicyGateFallback(
                    FallbackTrigger::RegimeAlarm
                ))
            );
            // Clearing fallback recovers non-conservative action
            if let CounterfactualFlip::ClearFallback {
                recovery_state_index,
                recovery_action_index,
                ..
            } = gate.counterfactual
            {
                let mut rec_post = vec![0u64; m.state_count()];
                rec_post[recovery_state_index] = PPM_SCALE;
                let recovered = m.evaluate(DecisionInput::calibrated(&rec_post, 50, 10));
                assert!(!recovered.fallback_triggered);
                assert_eq!(recovered.action_index, recovery_action_index);
                assert_ne!(recovered.action_index, m.conservative_action_index);
            } else {
                panic!("fallback decision must emit ClearFallback counterfactual");
            }
        }
    }

    #[test]
    fn fail_closed_on_overflow_and_preallocation_bounds() {
        const OVERFLOW_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
            domain: DecisionDomain::PolicyDelivery,
            schema_version: LOSS_MATRIX_SCHEMA_VERSION,
            title: "Overflow Guard Matrix",
            state_names: &["clean", "degraded"],
            action_names: &["promote", "rollback"],
            conservative_action_index: 1,
            conservatism_rank: &[0, 1],
            losses: &[&[0, u64::MAX], &[1, 0]],
            effect_class: EffectClass::AnswerAffectingExecution,
            intuition: "Test loss overflow guard.",
        };
        let out = OVERFLOW_MATRIX.evaluate(DecisionInput::calibrated(&[500_000, 500_000], 20, 10));
        assert!(out.fallback_triggered);
        assert_eq!(out.action_name, "rollback");
        assert_eq!(
            out.fallback_reason,
            Some(DecisionFallbackReason::LossEvaluationOverflow)
        );

        const TOO_MANY_STATES: [&str; MAX_LOSS_MATRIX_STATES + 1] = [
            "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13",
            "s14", "s15", "s16",
        ];
        const OVERSIZED_MATRIX: CompiledLossMatrix = CompiledLossMatrix {
            domain: DecisionDomain::PolicyDelivery,
            schema_version: LOSS_MATRIX_SCHEMA_VERSION,
            title: "Oversized State Matrix",
            state_names: &TOO_MANY_STATES,
            action_names: &["promote", "rollback"],
            conservative_action_index: 1,
            conservatism_rank: &[0, 1],
            losses: &[
                &[0; MAX_LOSS_MATRIX_STATES + 1],
                &[1; MAX_LOSS_MATRIX_STATES + 1],
            ],
            effect_class: EffectClass::AnswerAffectingExecution,
            intuition: "Test state bound cap.",
        };
        let mut post = [0u64; MAX_LOSS_MATRIX_STATES + 1];
        post[0] = PPM_SCALE;
        let capped = OVERSIZED_MATRIX.evaluate(DecisionInput::calibrated(&post, 20, 10));
        assert!(capped.fallback_triggered);
        assert_eq!(capped.action_name, "rollback");
        assert_eq!(
            capped.fallback_reason,
            Some(DecisionFallbackReason::BoundsExceeded {
                field: "states",
                limit: MAX_LOSS_MATRIX_STATES,
                observed: MAX_LOSS_MATRIX_STATES + 1,
            })
        );
    }

    #[test]
    fn static_zero_float_guard_in_decision_core_source() {
        let src = include_str!("decision_core.rs");
        // Split non-comment, non-test code lines and verify zero floating-point tokens!
        let code_before_tests = src.split("#[cfg(test)]").next().unwrap_or(src);
        let forbidden_tokens = [concat!("f", "32"), concat!("f", "64")];
        for (line_no, raw) in code_before_tests.lines().enumerate() {
            let trimmed = raw.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            for forbidden in forbidden_tokens {
                assert!(
                    !trimmed.contains(forbidden),
                    "forbidden float token {forbidden} found at decision_core.rs:{}: {trimmed}",
                    line_no + 1
                );
            }
        }
    }
}
