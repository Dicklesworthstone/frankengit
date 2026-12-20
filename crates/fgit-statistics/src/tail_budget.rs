#![forbid(unsafe_code)]
//! Integer-only `CVaR_α` and Posterior-Centered 1-Wasserstein DRO tail-budget
//! gate (`frankengit-7mfqd`, `10-TAIL-RISK-DRO-EVT-CVAR`).
//!
//! Strictly `#![forbid(unsafe_code)]`, strictly `L2`, and ZERO floating-point
//! operations (no binary floating-point types) anywhere. All probabilities, quantiles, conditional
//! tail expectations, Wasserstein radii, and evidence cards use exact integer
//! arithmetic so decisions replay bit-for-bit identically across architectures.
//!
//! # Reconciling `Bayesian × DRO (-)`
//!
//! Instead of stacking an uncalibrated worst-case ambiguity ball on top of raw
//! samples, the 1-Wasserstein ambiguity ball `B_ε(P_hat)` is centered on the
//! empirical distribution with radius `ε_us` annealed from the Bayesian prior
//! radius and empirical calibration error:
//!
//! ```text
//! ε_us = ceil(prior_radius_us * prior_strength / (prior_strength + n))
//!        + empirical_calibration_error_us
//! CVaR_α_dro = CVaR_α(P_hat) + ceil(ε_us * 1_000_000 / (1_000_000 - α_ppm))
//! ```
//!
//! # Redundancy discipline
//!
//! `CVaR_α` is used strictly for tail-loss budgeting. Never stack redundant EVT
//! + Large Deviations + CVaR bounds on the same scalar latency metric.

use fgit_codec::encode_body;
use fgit_crypto::sha256_digest;
use fgit_types::{AsciiSlug, Digest, DigestAlgorithmId, DigestBytes};

use crate::evidence::{
    AssumptionSet, BindingRefusal, RegimeBinding, SequenceWindow, StatisticalEvidenceBody,
};
use crate::fallback::{FallbackTrigger, PolicySelection};
use crate::regime::{Cusum, CusumConfig};

/// Fixed-point denominator for parts-per-million probabilities (`1_000_000`).
pub const TAIL_PPM_SCALE: u64 = 1_000_000;
/// Default `CVaR` confidence level (`α = 0.99` -> top `1%` conditional tail).
pub const DEFAULT_CVAR_ALPHA_PPM: u32 = 990_000;
/// Minimum sample count required before leaving conservative max-latency fallback.
pub const DEFAULT_MIN_TAIL_SAMPLES: usize = 20;
/// Default Bayesian prior uncertainty radius (`5_000 us` = `5 ms`) before annealing.
pub const DEFAULT_PRIOR_RADIUS_US: u64 = 5_000;
/// Default prior pseudo-count weight for radius annealing.
pub const DEFAULT_PRIOR_STRENGTH: u64 = 20;
/// Default maximum tolerated calibration error in ppm (`100_000` = `10%`).
pub const DEFAULT_MAX_CALIBRATION_ERROR_PPM: u32 = 100_000;

/// Selectable tail-gating policy with explicit rollback to fixed `p99`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TailGateMode {
    /// Production default: exact integer `CVaR_α` + 1-Wasserstein DRO upper bound.
    #[default]
    CvarDro,
    /// Explicit A/B rollback comparator: fixed empirical `p99` ceiling.
    FixedP99,
}

impl TailGateMode {
    /// Canonical lowercase label for CLI, metrics, and NDJSON telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CvarDro => "cvar-dro",
            Self::FixedP99 => "fixed-p99",
        }
    }

    /// Parses canonical CLI values (`cvar-dro`, `fixed-p99`).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw {
            "cvar-dro" => Ok(Self::CvarDro),
            "fixed-p99" => Ok(Self::FixedP99),
            _ => Err("tail gate mode must be cvar-dro or fixed-p99"),
        }
    }
}

/// Typed refusals returned on invalid tail-budget inputs or bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailBudgetRefusal {
    /// `alpha_ppm` must lie strictly in `(0, 1_000_000)`.
    InvalidAlphaPpm(u32),
    /// `tail_budget_us` must be strictly positive.
    ZeroTailBudget,
    /// `min_samples` must be at least 1.
    ZeroMinSamples,
    /// No latency samples were supplied.
    EmptySamples,
    /// `prior_strength` must be at least 1 for posterior annealing.
    ZeroPriorStrength,
    /// Integer arithmetic overflow when scaling tail weights or DRO penalty.
    Overflow,
    /// Canonical evidence binding failed construction.
    EvidenceBinding(BindingRefusal),
    /// Canonical evidence encoding failed.
    EvidenceEncode,
}

/// Posterior-centered 1-Wasserstein radius specification (`ε_us`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PosteriorRadiusSpec {
    /// Prior uncertainty radius in microseconds before empirical annealing.
    pub prior_radius_us: u64,
    /// Prior pseudo-count weight controlling annealing decay `prior_strength / (prior_strength + n)`.
    pub prior_strength: u64,
    /// Empirical posterior calibration error in microseconds (adds directly to `ε_us`).
    pub empirical_calibration_error_us: u64,
    /// Normalized empirical calibration error in ppm (`0..=1_000_000`) for fallback gating.
    pub calibration_error_ppm: u32,
}

impl Default for PosteriorRadiusSpec {
    fn default() -> Self {
        Self {
            prior_radius_us: DEFAULT_PRIOR_RADIUS_US,
            prior_strength: DEFAULT_PRIOR_STRENGTH,
            empirical_calibration_error_us: 0,
            calibration_error_ppm: 0,
        }
    }
}

impl PosteriorRadiusSpec {
    /// Constructs a fixed 1-Wasserstein radius `epsilon_us` (useful for exact
    /// analytical verification and sensitivity sweeps).
    #[must_use]
    pub const fn fixed(epsilon_us: u64) -> Self {
        Self {
            prior_radius_us: 0,
            prior_strength: 1,
            empirical_calibration_error_us: epsilon_us,
            calibration_error_ppm: 0,
        }
    }

    /// Computes the exact integer annealed 1-Wasserstein radius `ε_us` for `n` samples.
    ///
    /// # Errors
    ///
    /// Returns [`TailBudgetRefusal::ZeroPriorStrength`] if `prior_strength == 0`.
    pub fn effective_radius_us(&self, sample_count: usize) -> Result<u64, TailBudgetRefusal> {
        if self.prior_strength == 0 {
            return Err(TailBudgetRefusal::ZeroPriorStrength);
        }
        let n = u128::try_from(sample_count).map_err(|_| TailBudgetRefusal::Overflow)?;
        let strength = u128::from(self.prior_strength);
        let denom = strength.checked_add(n).ok_or(TailBudgetRefusal::Overflow)?;
        let prior_num = u128::from(self.prior_radius_us)
            .checked_mul(strength)
            .ok_or(TailBudgetRefusal::Overflow)?;
        let prior_term = if prior_num == 0 {
            0_u128
        } else {
            prior_num
                .checked_add(denom - 1)
                .ok_or(TailBudgetRefusal::Overflow)?
                / denom
        };
        let total = prior_term
            .checked_add(u128::from(self.empirical_calibration_error_us))
            .ok_or(TailBudgetRefusal::Overflow)?;
        u64::try_from(total).map_err(|_| TailBudgetRefusal::Overflow)
    }
}

/// Configuration for [`evaluate_tail_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TailBudgetConfig {
    /// Confidence level `α` in parts per million (`990_000` => `CVaR_0.99`).
    pub alpha_ppm: u32,
    /// Hard upper tail latency budget in microseconds (`CVaR_α_dro <= tail_budget_us`).
    pub tail_budget_us: u64,
    /// Minimum sample count required before leaving conservative fallback (`DEFAULT_MIN_TAIL_SAMPLES`).
    pub min_samples: usize,
    /// Maximum empirical calibration error in ppm before forcing conservative fallback.
    pub max_calibration_error_ppm: u32,
    /// Active gate mode (`CvarDro` default or `FixedP99` rollback).
    pub mode: TailGateMode,
}

impl TailBudgetConfig {
    /// Builds a validated `CVaR_0.99` + 1-Wasserstein DRO configuration with `tail_budget_us`.
    #[must_use]
    pub const fn new(tail_budget_us: u64) -> Self {
        Self {
            alpha_ppm: DEFAULT_CVAR_ALPHA_PPM,
            tail_budget_us,
            min_samples: DEFAULT_MIN_TAIL_SAMPLES,
            max_calibration_error_ppm: DEFAULT_MAX_CALIBRATION_ERROR_PPM,
            mode: TailGateMode::CvarDro,
        }
    }

    /// Validates configuration invariants fail-closed.
    ///
    /// # Errors
    ///
    /// Returns typed [`TailBudgetRefusal`] if any parameter is out of range.
    pub const fn validate(&self) -> Result<(), TailBudgetRefusal> {
        if self.alpha_ppm == 0 || self.alpha_ppm as u64 >= TAIL_PPM_SCALE {
            return Err(TailBudgetRefusal::InvalidAlphaPpm(self.alpha_ppm));
        }
        if self.tail_budget_us == 0 {
            return Err(TailBudgetRefusal::ZeroTailBudget);
        }
        if self.min_samples == 0 {
            return Err(TailBudgetRefusal::ZeroMinSamples);
        }
        Ok(())
    }
}

/// Deterministic fallback reason recorded in every [`TailRiskCard`] and evidence body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailFallbackReason {
    /// Full `CVaR_α` + 1-Wasserstein DRO bound evaluated with sufficient support.
    None,
    /// Sample support below `min_samples`: evaluated conservatively via `max_observed + ε`.
    InsufficientTailSupportFallback {
        /// Samples observed.
        observed: usize,
        /// Minimum samples required (`n_min`).
        required: usize,
    },
    /// Posterior calibration error exceeded ceiling: evaluated conservatively via `max_observed + ε`.
    RadiusCalibrationDegraded {
        /// Observed calibration error in ppm.
        calibration_error_ppm: u32,
        /// Configured ceiling in ppm.
        max_ppm: u32,
    },
    /// Explicit `--tail-gate fixed-p99` rollback mode selected by caller.
    RollbackFixedP99,
}

impl TailFallbackReason {
    /// Canonical lowercase JSON wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InsufficientTailSupportFallback { .. } => "insufficient_tail_support_fallback",
            Self::RadiusCalibrationDegraded { .. } => "radius_calibration_degraded",
            Self::RollbackFixedP99 => "rollback_fixed_p99",
        }
    }
}

/// Terminal gate verdict returned by [`evaluate_tail_budget`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailBudgetVerdict {
    /// Active gate metric stayed within `tail_budget_us`.
    Admitted,
    /// Conservative fallback metric stayed within `tail_budget_us`.
    FallbackAdmitted,
    /// Active gate metric exceeded `tail_budget_us` — fail-closed promotion refusal.
    RefusedTailBudgetExceeded,
    /// Conservative fallback metric exceeded `tail_budget_us` — fail-closed promotion refusal.
    FallbackRefusedTailBudgetExceeded,
}

impl TailBudgetVerdict {
    /// Canonical lowercase label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::FallbackAdmitted => "fallback_admitted",
            Self::RefusedTailBudgetExceeded => "refused_tail_budget_exceeded",
            Self::FallbackRefusedTailBudgetExceeded => "fallback_refused_tail_budget_exceeded",
        }
    }

    /// Returns `true` only when the gate cleared the tail budget.
    #[must_use]
    pub const fn is_admitted(self) -> bool {
        matches!(self, Self::Admitted | Self::FallbackAdmitted)
    }

    /// Exit code convention for CLI harnesses (`0` = admitted, `1` = refused).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        if self.is_admitted() { 0 } else { 1 }
    }
}

/// Level 2 Galaxy-Brain Tail-Risk Transparency Card (`frankengit-7mfqd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailRiskCard {
    /// Canonical Unicode math equation evaluated by the gate.
    pub equation: String,
    /// Concrete integer-substituted evaluation line.
    pub substituted: String,
    /// Confidence level `α` in parts per million (`990_000` => `0.99`).
    pub alpha_ppm: u32,
    /// Empirical `CVaR_α(P_hat)` in integer microseconds (ceiling).
    pub cvar_99_us: u64,
    /// 1-Wasserstein robust upper bound `CVaR_α_dro` in integer microseconds.
    pub cvar_dro_us: u64,
    /// 1-Wasserstein DRO inflation penalty `ceil(ε * 1_000_000 / (1_000_000 - α))` in microseconds.
    pub dro_penalty_us: u64,
    /// Effective posterior-annealed 1-Wasserstein radius `ε_us` in microseconds.
    pub wasserstein_radius_us: u64,
    /// Empirical median (`p50`) in microseconds.
    pub p50_us: u64,
    /// Empirical `p95` in microseconds.
    pub p95_us: u64,
    /// Empirical `p99` in microseconds.
    pub p99_us: u64,
    /// Maximum observed sample latency in microseconds.
    pub max_observed_us: u64,
    /// Active scalar metric compared against `tail_budget_us`.
    pub gated_metric_us: u64,
    /// Configured upper tail latency budget in microseconds.
    pub tail_budget_us: u64,
    /// Number of latency samples evaluated.
    pub sample_count: usize,
    /// Active gate mode (`cvar-dro` or `fixed-p99`).
    pub mode: TailGateMode,
    /// Terminal verdict (`admitted`, `fallback_admitted`, or `refused_*`).
    pub verdict: TailBudgetVerdict,
    /// Deterministic fallback reason (or `none`).
    pub fallback_reason: TailFallbackReason,
    /// SHA-256 hex digest of the canonical card JSON payload (without `card_sha256`).
    pub card_sha256: String,
}

impl TailRiskCard {
    /// Renders a deterministic single-line JSON object for NDJSON logs and receipts.
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\"schema\":\"frankengit.galaxy_brain.tail_risk.v1\",\"equation\":\"{}\",\"substituted\":\"{}\",\"alpha_ppm\":{},\"cvar_99_us\":{},\"cvar_dro_us\":{},\"dro_penalty_us\":{},\"wasserstein_radius_us\":{},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{},\"max_observed_us\":{},\"gated_metric_us\":{},\"tail_budget_us\":{},\"sample_count\":{},\"mode\":\"{}\",\"verdict\":\"{}\",\"fallback_reason\":\"{}\",\"card_sha256\":\"{}\"}}",
            escape_json(&self.equation),
            escape_json(&self.substituted),
            self.alpha_ppm,
            self.cvar_99_us,
            self.cvar_dro_us,
            self.dro_penalty_us,
            self.wasserstein_radius_us,
            self.p50_us,
            self.p95_us,
            self.p99_us,
            self.max_observed_us,
            self.gated_metric_us,
            self.tail_budget_us,
            self.sample_count,
            self.mode.as_str(),
            self.verdict.as_str(),
            self.fallback_reason.as_str(),
            self.card_sha256,
        )
    }
}

/// Complete output of [`evaluate_tail_budget`], pairing the Level 2
/// [`TailRiskCard`] with a canonical [`StatisticalEvidenceBody`] and its
/// SHA-256 commitment digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailBudgetEvaluation {
    /// Level 2 Galaxy-Brain Tail-Risk transparency card.
    pub card: TailRiskCard,
    /// Canonical `AGENTS.md §8` seven-binding statistical evidence body.
    pub evidence: StatisticalEvidenceBody,
    /// SHA-256 hex digest over canonical codec bytes of `evidence`.
    pub evidence_sha256: String,
}

/// Identity bindings required to stamp a canonical [`StatisticalEvidenceBody`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailEvidenceIdentity {
    /// Population label (ASCII slug, e.g. `clone_tail_sha256`).
    pub population: AsciiSlug,
    /// Selection policy label (ASCII slug, e.g. `live_trace_replay`).
    pub selection: AsciiSlug,
    /// Implementation/toolchain fingerprint string hashed into `Digest`.
    pub fingerprint_tag: String,
    /// Inclusive first sequence index of the evaluated sample window.
    pub window_first: u64,
}

impl TailEvidenceIdentity {
    /// Convenience constructor for standard benchmark / SLO traces.
    #[must_use]
    pub fn new(population: AsciiSlug, selection: AsciiSlug, fingerprint_tag: String) -> Self {
        Self {
            population,
            selection,
            fingerprint_tag,
            window_first: 1,
        }
    }
}

/// Computes exact nearest-rank empirical percentile in microseconds from a
/// **sorted non-empty** slice (`pct_ppm` in `0..=1_000_000`).
#[must_use]
pub fn sorted_percentile_us(sorted_us: &[u64], pct_ppm: u32) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let n = sorted_us.len();
    let idx = (((n - 1) as u128) * u128::from(pct_ppm) / u128::from(TAIL_PPM_SCALE)) as usize;
    sorted_us[idx.min(n - 1)]
}

/// Computes exact integer empirical `CVaR_α(P_hat)` (Rockafellar-Uryasev upper
/// tail conditional expectation) in microseconds with conservative ceiling
/// rounding and ZERO floating point.
///
/// Does not mutate `samples_us` (preserves caller's arrival order).
///
/// # Errors
///
/// Returns [`TailBudgetRefusal::EmptySamples`] if `samples_us` is empty or
/// [`TailBudgetRefusal::InvalidAlphaPpm`] if `alpha_ppm` is outside `(0, 1_000_000)`.
pub fn exact_cvar_us(samples_us: &[u64], alpha_ppm: u32) -> Result<u64, TailBudgetRefusal> {
    if samples_us.is_empty() {
        return Err(TailBudgetRefusal::EmptySamples);
    }
    if alpha_ppm == 0 || alpha_ppm as u64 >= TAIL_PPM_SCALE {
        return Err(TailBudgetRefusal::InvalidAlphaPpm(alpha_ppm));
    }
    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    exact_cvar_sorted_us(&sorted, alpha_ppm)
}

/// Computes exact integer `CVaR_α(P_hat)` over an already ascending-sorted slice.
pub(crate) fn exact_cvar_sorted_us(
    sorted_us: &[u64],
    alpha_ppm: u32,
) -> Result<u64, TailBudgetRefusal> {
    if sorted_us.is_empty() {
        return Err(TailBudgetRefusal::EmptySamples);
    }
    let tail_mass_ppm = TAIL_PPM_SCALE - u64::from(alpha_ppm);
    let n = u128::try_from(sorted_us.len()).map_err(|_| TailBudgetRefusal::Overflow)?;
    let total_tail_weight = n
        .checked_mul(u128::from(tail_mass_ppm))
        .ok_or(TailBudgetRefusal::Overflow)?;
    let unit_weight = u128::from(TAIL_PPM_SCALE);

    let mut remaining = total_tail_weight;
    let mut weighted_sum = 0_u128;
    for &sample in sorted_us.iter().rev() {
        if remaining == 0 {
            break;
        }
        let take = remaining.min(unit_weight);
        let term = take
            .checked_mul(u128::from(sample))
            .ok_or(TailBudgetRefusal::Overflow)?;
        weighted_sum = weighted_sum
            .checked_add(term)
            .ok_or(TailBudgetRefusal::Overflow)?;
        remaining -= take;
    }

    // Conservative ceiling division: ceil(weighted_sum / total_tail_weight).
    let cvar = weighted_sum
        .checked_add(total_tail_weight - 1)
        .ok_or(TailBudgetRefusal::Overflow)?
        / total_tail_weight;
    u64::try_from(cvar).map_err(|_| TailBudgetRefusal::Overflow)
}

/// Computes exact integer 1-Wasserstein DRO penalty
/// `ceil(epsilon_us * 1_000_000 / (1_000_000 - alpha_ppm))` in microseconds.
///
/// # Errors
///
/// Returns [`TailBudgetRefusal::InvalidAlphaPpm`] or [`TailBudgetRefusal::Overflow`].
pub fn wasserstein_dro_penalty_us(
    epsilon_us: u64,
    alpha_ppm: u32,
) -> Result<u64, TailBudgetRefusal> {
    if alpha_ppm == 0 || alpha_ppm as u64 >= TAIL_PPM_SCALE {
        return Err(TailBudgetRefusal::InvalidAlphaPpm(alpha_ppm));
    }
    if epsilon_us == 0 {
        return Ok(0);
    }
    let tail_mass_ppm = u128::from(TAIL_PPM_SCALE - u64::from(alpha_ppm));
    let num = u128::from(epsilon_us)
        .checked_mul(u128::from(TAIL_PPM_SCALE))
        .ok_or(TailBudgetRefusal::Overflow)?;
    let penalty = num
        .checked_add(tail_mass_ppm - 1)
        .ok_or(TailBudgetRefusal::Overflow)?
        / tail_mass_ppm;
    u64::try_from(penalty).map_err(|_| TailBudgetRefusal::Overflow)
}

/// Evaluates the integer-only `CVaR_α` + Posterior-Centered 1-Wasserstein DRO
/// tail-budget gate over arrival-ordered microsecond samples (without mutating
/// the caller's slice).
///
/// # Errors
///
/// Returns typed [`TailBudgetRefusal`] on invalid configuration, empty sample
/// vector, overflow, or invalid evidence bindings.
pub fn evaluate_tail_budget(
    samples_us: &[u64],
    config: TailBudgetConfig,
    radius_spec: PosteriorRadiusSpec,
    identity: &TailEvidenceIdentity,
) -> Result<TailBudgetEvaluation, TailBudgetRefusal> {
    config.validate()?;
    if samples_us.is_empty() {
        return Err(TailBudgetRefusal::EmptySamples);
    }

    let mut sorted = samples_us.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();

    let p50_us = sorted_percentile_us(&sorted, 500_000);
    let p95_us = sorted_percentile_us(&sorted, 950_000);
    let p99_us = sorted_percentile_us(&sorted, 990_000);
    let max_observed_us = *sorted.last().unwrap_or(&0);

    let cvar_99_us = exact_cvar_sorted_us(&sorted, config.alpha_ppm)?;
    let wasserstein_radius_us = radius_spec.effective_radius_us(n)?;
    let dro_penalty_us = wasserstein_dro_penalty_us(wasserstein_radius_us, config.alpha_ppm)?;
    let cvar_dro_us = cvar_99_us
        .checked_add(dro_penalty_us)
        .ok_or(TailBudgetRefusal::Overflow)?;

    let (fallback_reason, gated_metric_us, verdict, selection) = match config.mode {
        TailGateMode::FixedP99 => {
            let v = if p99_us <= config.tail_budget_us {
                TailBudgetVerdict::FallbackAdmitted
            } else {
                TailBudgetVerdict::FallbackRefusedTailBudgetExceeded
            };
            (
                TailFallbackReason::RollbackFixedP99,
                p99_us,
                v,
                PolicySelection::Fallback(FallbackTrigger::SupportFailure),
            )
        }
        TailGateMode::CvarDro => {
            if n < config.min_samples {
                let conservative = max_observed_us
                    .checked_add(wasserstein_radius_us)
                    .ok_or(TailBudgetRefusal::Overflow)?;
                let v = if conservative <= config.tail_budget_us {
                    TailBudgetVerdict::FallbackAdmitted
                } else {
                    TailBudgetVerdict::FallbackRefusedTailBudgetExceeded
                };
                (
                    TailFallbackReason::InsufficientTailSupportFallback {
                        observed: n,
                        required: config.min_samples,
                    },
                    conservative,
                    v,
                    PolicySelection::Fallback(FallbackTrigger::EvidenceGap),
                )
            } else if radius_spec.calibration_error_ppm > config.max_calibration_error_ppm {
                let conservative = max_observed_us
                    .checked_add(wasserstein_radius_us)
                    .ok_or(TailBudgetRefusal::Overflow)?;
                let v = if conservative <= config.tail_budget_us {
                    TailBudgetVerdict::FallbackAdmitted
                } else {
                    TailBudgetVerdict::FallbackRefusedTailBudgetExceeded
                };
                (
                    TailFallbackReason::RadiusCalibrationDegraded {
                        calibration_error_ppm: radius_spec.calibration_error_ppm,
                        max_ppm: config.max_calibration_error_ppm,
                    },
                    conservative,
                    v,
                    PolicySelection::Fallback(FallbackTrigger::NumericBoundViolation),
                )
            } else {
                let v = if cvar_dro_us <= config.tail_budget_us {
                    TailBudgetVerdict::Admitted
                } else {
                    TailBudgetVerdict::RefusedTailBudgetExceeded
                };
                (
                    TailFallbackReason::None,
                    cvar_dro_us,
                    v,
                    PolicySelection::Candidate,
                )
            }
        }
    };

    let equation = match config.mode {
        TailGateMode::CvarDro => {
            "CVaR_alpha_dro = CVaR_alpha(P_hat) + ceil(eps_us * 1e6 / (1e6 - alpha_ppm)) <= tail_budget_us"
                .to_owned()
        }
        TailGateMode::FixedP99 => "p99_us <= tail_budget_us (rollback fixed-p99)".to_owned(),
    };
    let substituted = match fallback_reason {
        TailFallbackReason::None => format!(
            "{cvar_99_us} + {dro_penalty_us} = {cvar_dro_us} us {} {} us (eps={wasserstein_radius_us} us, n={n}, p50={p50_us}, p95={p95_us}, p99={p99_us})",
            if cvar_dro_us <= config.tail_budget_us {
                "<="
            } else {
                ">"
            },
            config.tail_budget_us,
        ),
        TailFallbackReason::RollbackFixedP99 => format!(
            "p99={p99_us} us {} {} us (cvar_dro={cvar_dro_us} us, n={n})",
            if p99_us <= config.tail_budget_us {
                "<="
            } else {
                ">"
            },
            config.tail_budget_us,
        ),
        TailFallbackReason::InsufficientTailSupportFallback { observed, required } => format!(
            "fallback(n={observed}<{required}): max({max_observed_us}) + eps({wasserstein_radius_us}) = {gated_metric_us} us {} {} us",
            if gated_metric_us <= config.tail_budget_us {
                "<="
            } else {
                ">"
            },
            config.tail_budget_us,
        ),
        TailFallbackReason::RadiusCalibrationDegraded {
            calibration_error_ppm,
            max_ppm,
        } => format!(
            "fallback(cal_err={calibration_error_ppm}>{max_ppm} ppm): max({max_observed_us}) + eps({wasserstein_radius_us}) = {gated_metric_us} us {} {} us",
            if gated_metric_us <= config.tail_budget_us {
                "<="
            } else {
                ">"
            },
            config.tail_budget_us,
        ),
    };

    let preimage = format!(
        "frankengit/tail-risk-card/v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        config.alpha_ppm,
        cvar_99_us,
        cvar_dro_us,
        dro_penalty_us,
        wasserstein_radius_us,
        p50_us,
        p95_us,
        p99_us,
        max_observed_us,
        gated_metric_us,
        config.tail_budget_us,
        config.mode.as_str(),
        verdict.as_str(),
    );
    let card_sha256 = hex_lower(&sha256_digest(preimage.as_bytes()));

    let card = TailRiskCard {
        equation,
        substituted,
        alpha_ppm: config.alpha_ppm,
        cvar_99_us,
        cvar_dro_us,
        dro_penalty_us,
        wasserstein_radius_us,
        p50_us,
        p95_us,
        p99_us,
        max_observed_us,
        gated_metric_us,
        tail_budget_us: config.tail_budget_us,
        sample_count: n,
        mode: config.mode,
        verdict,
        fallback_reason,
        card_sha256,
    };

    let window_last = identity
        .window_first
        .checked_add(u64::try_from(n - 1).map_err(|_| TailBudgetRefusal::Overflow)?)
        .ok_or(TailBudgetRefusal::Overflow)?;
    let window = SequenceWindow::try_new(identity.window_first, window_last)
        .map_err(TailBudgetRefusal::EvidenceBinding)?;
    let cusum = Cusum::new(CusumConfig {
        target: 0,
        slack: 10_000,
        threshold: 5_000_000,
        max_deviation: 100_000_000,
        max_observations: 100_000,
    })
    .expect("static non-zero CUSUM config for tail-budget regime binding");
    let regime = RegimeBinding::from_detector(0, &cusum);
    let assumptions = AssumptionSet::try_new(vec![
        AsciiSlug::from_static("integer-only-rockafellar-uryasev-cvar"),
        AsciiSlug::from_static("posterior-centered-1-wasserstein-dro-ball"),
        AsciiSlug::from_static("non-redundant-cvar-tail-budget-only"),
    ])
    .map_err(TailBudgetRefusal::EvidenceBinding)?;

    let fp_preimage = format!(
        "tail-budget-v1:{}:alpha={}:budget={}:min_n={}:mode={}",
        identity.fingerprint_tag,
        config.alpha_ppm,
        config.tail_budget_us,
        config.min_samples,
        config.mode.as_str(),
    );
    let fp_raw = sha256_digest(fp_preimage.as_bytes());
    let alg = DigestAlgorithmId::try_new(2).expect("SHA-256 digest algorithm id = 2");
    let fp_bytes = DigestBytes::try_new(&fp_raw).expect("32-byte SHA-256 digest");
    let fingerprint = Digest::new(alg, fp_bytes);

    let evidence = StatisticalEvidenceBody {
        population: identity.population.clone(),
        selection: identity.selection.clone(),
        window,
        regime,
        policy: selection,
        assumptions,
        fingerprint,
    };
    let encoded = encode_body(&evidence).map_err(|_| TailBudgetRefusal::EvidenceEncode)?;
    let evidence_sha256 = hex_lower(&sha256_digest(&encoded));

    Ok(TailBudgetEvaluation {
        card,
        evidence,
        evidence_sha256,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
