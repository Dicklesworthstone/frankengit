#![forbid(unsafe_code)]
//! Anytime-valid integer-only performance regression gate (`frankengit-15zs`).
//!
//! Activates `fgit-statistics::{EProcess, BoundedRatioEProcess, compare_ppm,
//! PolicyGate, StatisticalEvidenceBody}` and emits a SHA-256-committed
//! `GalaxyBrainCard` (`CardKind::EFdr`) for CI / benchmark gating with zero
//! floating-point operations and zero optional-stopping inflation.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fgit_codec::encode_body;
use fgit_crypto::sha256_digest;
use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
    GalaxyBrainRefusal,
};
use fgit_statistics::beta_bernoulli::{BetaPrior, Outcomes};
use fgit_statistics::e_process::{
    BoundedRatioAssumptionFailure, BoundedRatioEProcess, BoundedRatioEProcessConfig,
    BoundedRatioEProcessRefusal, EProcess, EProcessAssumptionFailure, EProcessConfig,
    EProcessRefusal, mix_e_wealth_ppm,
};
use fgit_statistics::evidence::{
    AssumptionSet, BindingRefusal, RegimeBinding, SequenceWindow, StatisticalEvidenceBody,
};
use fgit_statistics::expected_loss::{TailComparison, compare_ppm, probability_b_exceeds_a_ppm};
use fgit_statistics::fallback::{FallbackTrigger, PolicyGate, PolicySelection};
use fgit_statistics::regime::{Cusum, CusumConfig};
use fgit_types::{AsciiSlug, Digest, DigestAlgorithmId, DigestBytes};

use crate::BenchmarkRefusal;

/// Parts per million (`1_000_000`).
pub const PPM: u128 = 1_000_000;
/// Default Type-I error bound `alpha = 0.01` (`10_000 ppm` -> `100_000_000 ppm` wealth threshold).
pub const DEFAULT_ALPHA_PPM: u32 = 10_000;
/// Default minimum paired interleaved samples before admitting candidate verdicts.
pub const DEFAULT_MIN_SAMPLES: usize = 8;
/// Default upper bound on clamped integer latency ratio (`2.0x = 2_000_000 ppm`).
pub const DEFAULT_RATIO_BOUND_PPM: u32 = 2_000_000;
/// Default Bernoulli betting fraction (`0.50 = 500_000 ppm`).
pub const DEFAULT_BERNOULLI_BET_PPM: u32 = 500_000;
/// Maximum Beta posterior terms evaluated via `compare_ppm` (`fgit_statistics::expected_loss::MAX_TERMS` cap).
const COMPARE_PPM_MAX_TRIALS: u32 = 250;

/// One interleaved paired integer latency measurement in microseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairedLatencySample {
    /// Baseline arm elapsed time in microseconds (strictly positive).
    pub baseline_us: u64,
    /// Candidate arm elapsed time in microseconds (strictly positive).
    pub candidate_us: u64,
}

/// Configuration for [`evaluate_paired_perf_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerfEProcessGateConfig {
    /// Overall anytime-valid Type-I error bound in ppm (`10_000` => `1%`, threshold `100_000_000`).
    pub alpha_ppm: u32,
    /// Tolerated relative regression margin `delta_0` in ppm (`0` => strict no-regression null).
    pub delta_0_ppm: u32,
    /// Upper support bound `B` in ppm for `BoundedRatioEProcess` (`>= 1_000_000 + delta_0_ppm + 1`).
    pub bound_ppm: u32,
    /// Minimum number of paired samples required before leaving deterministic fallback.
    pub min_samples: usize,
    /// Fixed Bernoulli betting fraction `lambda` in ppm (`< 1_000_000 / 0.5`).
    pub bernoulli_bet_ppm: u32,
}

impl Default for PerfEProcessGateConfig {
    fn default() -> Self {
        Self {
            alpha_ppm: DEFAULT_ALPHA_PPM,
            delta_0_ppm: 0,
            bound_ppm: DEFAULT_RATIO_BOUND_PPM,
            min_samples: DEFAULT_MIN_SAMPLES,
            bernoulli_bet_ppm: DEFAULT_BERNOULLI_BET_PPM,
        }
    }
}

/// Identity and Artifact Graph metadata bound into every gate receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerfGateMetadata {
    /// Population label (ASCII slug, e.g. `perf_paired_sha1`).
    pub population: String,
    /// Selection policy label (ASCII slug, e.g. `interleaved_ab`).
    pub selection: String,
    /// Claim identifier bound into the Galaxy-Brain `e_fdr` card.
    pub claim_id: String,
    /// Evidence / run identifier.
    pub evidence_id: String,
    /// Trace identifier.
    pub trace_id: String,
    /// Git commit SHA (40 lowercase hex for `sha1`, 64 lowercase hex for `sha256`).
    pub git_sha: String,
    /// Object format domain (`"sha1"` or `"sha256"`).
    pub object_format: String,
    /// Implementation/toolchain fingerprint string hashed into `StatisticalEvidenceBody::fingerprint`.
    pub toolchain_fingerprint: String,
}

/// Fail-closed verdict returned by [`evaluate_paired_perf_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PerfGateVerdict {
    /// Enough valid samples were observed and the anytime-valid e-process stayed below threshold.
    Admitted {
        /// Final convex-mixture wealth in ppm (`< threshold_ppm`).
        wealth_ppm: u128,
        /// Threshold `ceil(1e12 / alpha_ppm)` in ppm.
        threshold_ppm: u128,
    },
    /// Anytime-valid e-process crossed `threshold_ppm` — fail-closed regression refusal.
    RegressionDetected {
        /// 1-based paired sample step on which the alarm latched.
        alarm_step: usize,
        /// Latched convex-mixture wealth in ppm (`>= threshold_ppm`).
        wealth_ppm: u128,
        /// Threshold `ceil(1e12 / alpha_ppm)` in ppm.
        threshold_ppm: u128,
    },
    /// `PolicyGate` selected deterministic conservative fallback rather than extrapolating.
    InsufficientSupportFallback {
        /// Exact `FallbackTrigger` reported by `PolicyGate::select`.
        trigger: FallbackTrigger,
    },
}

impl PerfGateVerdict {
    /// Canonical lowercase label for logs and JSON artifacts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admitted { .. } => "admitted",
            Self::RegressionDetected { .. } => "regression_detected",
            Self::InsufficientSupportFallback { .. } => "insufficient_support_fallback",
        }
    }

    /// Exit code used by `fgit-benchmark e-process-gate`:
    /// `0` admitted, `3` regression refusal, `4` deterministic fallback.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::Admitted { .. } => 0,
            Self::RegressionDetected { .. } => 3,
            Self::InsufficientSupportFallback { .. } => 4,
        }
    }
}

/// Complete machine-readable evaluation artifact from [`evaluate_paired_perf_gate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerfEProcessGateReport {
    /// Fail-closed verdict.
    pub verdict: PerfGateVerdict,
    /// Number of paired samples supplied.
    pub sample_count: usize,
    /// Count of pairs where `candidate_us * 1e6 > baseline_us * (1e6 + delta_0_ppm)`.
    pub regression_pair_count: u32,
    /// Final Bernoulli sign e-process wealth in ppm.
    pub bernoulli_wealth_ppm: u128,
    /// Final bounded-ratio e-process wealth in ppm.
    pub ratio_wealth_ppm: u128,
    /// Final convex-mixture wealth `floor((bernoulli + ratio) / 2)` in ppm.
    pub wealth_ppm: u128,
    /// Threshold `ceil(1e12 / alpha_ppm)` in ppm.
    pub threshold_ppm: u128,
    /// Optional 1-based step where the mixture alarm latched.
    pub alarm_step: Option<usize>,
    /// Exact Beta-Bernoulli tail comparison via `fgit_statistics::expected_loss::compare_ppm`,
    /// when both tails are representable at scale `2^-96`.
    pub expected_loss_comparison: Option<TailComparison>,
    /// Exact posterior `P(candidate_reg_rate > baseline_non_reg_rate)` in ppm via
    /// `compare_ppm` (or `probability_b_exceeds_a_ppm` when the complementary tail underflows `2^-96`).
    pub expected_loss_b_exceeds_a_ppm: Option<u32>,
    /// Selected policy from `fgit_statistics::fallback::PolicyGate`.
    pub policy_selection: PolicySelection,
    /// Canonical section-8 statistical evidence body (all 7 bindings).
    pub evidence_body: StatisticalEvidenceBody,
    /// Canonical encoded bytes of `evidence_body`.
    pub evidence_body_bytes: Vec<u8>,
    /// Lowercase hex SHA-256 of `evidence_body_bytes`.
    pub evidence_body_sha256: String,
    /// SHA-256-committed Galaxy-Brain Transparency Card (`CardKind::EFdr`).
    pub galaxy_brain_card: GalaxyBrainCard,
}

impl PerfEProcessGateReport {
    /// Emits deterministic canonical JSON for CLI and E2E consumers.
    #[must_use]
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        out.push('{');
        push_kv_str(&mut out, "verdict", self.verdict.as_str(), false);
        push_kv_u128(&mut out, "sample_count", self.sample_count as u128, true);
        push_kv_u128(
            &mut out,
            "regression_pair_count",
            u128::from(self.regression_pair_count),
            true,
        );
        push_kv_u128(&mut out, "wealth_ppm", self.wealth_ppm, true);
        push_kv_u128(
            &mut out,
            "bernoulli_wealth_ppm",
            self.bernoulli_wealth_ppm,
            true,
        );
        push_kv_u128(&mut out, "ratio_wealth_ppm", self.ratio_wealth_ppm, true);
        push_kv_u128(&mut out, "threshold_ppm", self.threshold_ppm, true);
        out.push_str(",\"alarm_step\":");
        match self.alarm_step {
            Some(step) => {
                let _ = write!(out, "{step}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"fallback_reason\":");
        match self.policy_selection.trigger() {
            Some(trigger) => write_json_str(&mut out, fallback_trigger_name(trigger)),
            None => out.push_str("null"),
        }
        out.push_str(",\"expected_loss_compare\":");
        match self.expected_loss_comparison {
            Some(comp) => {
                let _ = write!(
                    out,
                    "{{\"b_exceeds_a_ppm\":{},\"a_exceeds_b_ppm\":{},\"tie_ppm\":{},\"rounding_residual_ppm\":{},\"sums_to_one_million\":{}}}",
                    comp.b_exceeds_a_ppm(),
                    comp.a_exceeds_b_ppm(),
                    comp.tie_ppm(),
                    comp.rounding_residual_ppm(),
                    comp.sums_to_one_million(),
                );
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"expected_loss_b_exceeds_a_ppm\":");
        match self.expected_loss_b_exceeds_a_ppm {
            Some(ppm) => {
                let _ = write!(out, "{ppm}");
            }
            None => out.push_str("null"),
        }
        push_kv_str(
            &mut out,
            "evidence_body_sha256",
            &self.evidence_body_sha256,
            true,
        );
        out.push_str(",\"galaxy_brain_card\":");
        out.push_str(&self.galaxy_brain_card.to_canonical_json());
        out.push('}');
        out
    }
}

/// Evaluates paired interleaved baseline/candidate latency samples using
/// `fgit_statistics::{EProcess, BoundedRatioEProcess, compare_ppm, PolicyGate}`
/// and builds canonical section-8 evidence plus a SHA-256-committed `e_fdr`
/// [`GalaxyBrainCard`].
///
/// # Errors
///
/// Returns [`BenchmarkRefusal`] if metadata/config cannot form valid canonical
/// slugs, bounds, or Artifact Graph links.
pub fn evaluate_paired_perf_gate(
    config: PerfEProcessGateConfig,
    samples: &[PairedLatencySample],
    meta: &PerfGateMetadata,
) -> Result<PerfEProcessGateReport, BenchmarkRefusal> {
    if config.alpha_ppm == 0 || config.alpha_ppm >= 1_000_000 {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "alpha_ppm",
            detail: format!(
                "alpha_ppm {} must be strictly inside (0, 1_000_000)",
                config.alpha_ppm
            ),
        });
    }
    if config.min_samples == 0 {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "min_samples",
            detail: "min_samples must be at least 1".into(),
        });
    }

    let null_mean_u128 = PPM + u128::from(config.delta_0_ppm);
    let null_mean_ppm =
        u32::try_from(null_mean_u128).map_err(|_| BenchmarkRefusal::InvalidMetric {
            field: "delta_0_ppm",
            detail: "1_000_000 + delta_0_ppm exceeds u32".into(),
        })?;
    let threshold_ppm = (PPM * PPM).div_ceil(u128::from(config.alpha_ppm));
    // Component processes latch at `alpha / 2` (`2 / alpha`) so the exact
    // convex mixture `floor((W_bern + W_ratio) / 2)` can cross `1 / alpha` as
    // soon as either component reaches `2 / alpha` while strictly preserving
    // `P(exists t: W_mix >= 1 / alpha) <= alpha`.
    let component_alpha_ppm = (config.alpha_ppm / 2).max(1);

    let mut gate = PolicyGate::all_clear();
    if samples.len() < config.min_samples {
        gate.set(FallbackTrigger::EvidenceGap);
    }

    let mut bern = match EProcess::new(EProcessConfig {
        null_rate_parts_per_million: 500_000,
        bet_parts_per_million: config.bernoulli_bet_ppm,
        alarm_alpha_parts_per_million: component_alpha_ppm,
    }) {
        Ok(proc) => Some(proc),
        Err(err) => {
            return Err(map_e_assumption(err));
        }
    };

    let mut ratio = match BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
        bound_ppm: config.bound_ppm,
        null_mean_ppm,
        alarm_alpha_parts_per_million: component_alpha_ppm,
    }) {
        Ok(proc) => Some(proc),
        Err(err) => {
            return Err(map_ratio_assumption(err));
        }
    };

    // Track baseline stationarity with a deterministic integer CUSUM detector
    // (purely observational regime binding for `StatisticalEvidenceBody`).
    let baseline_anchor = samples.first().map_or(1_i64, |s| {
        i64::try_from(s.baseline_us).unwrap_or(i64::MAX / 4).max(1)
    });
    let slack = (baseline_anchor / 2).max(1);
    let max_dev = baseline_anchor.saturating_mul(16).max(16);
    let cusum_thresh = max_dev.saturating_mul(4);
    let mut baseline_cusum = Cusum::new(CusumConfig {
        target: baseline_anchor,
        slack,
        threshold: cusum_thresh,
        max_deviation: max_dev,
        max_observations: u32::try_from(samples.len().max(1)).unwrap_or(u32::MAX),
    })
    .map_err(|err| BenchmarkRefusal::InvalidMetric {
        field: "cusum",
        detail: format!("failed to construct baseline CUSUM binding: {err:?}"),
    })?;

    let mut regression_pair_count: u32 = 0;
    let mut alarm_step: Option<usize> = None;
    let mut bern_wealth = PPM;
    let mut ratio_wealth = PPM;
    let mut mix_wealth = PPM;

    for (idx, sample) in samples.iter().enumerate() {
        if sample.baseline_us == 0 || sample.candidate_us == 0 {
            gate.set(FallbackTrigger::SupportFailure);
            continue;
        }

        let base_i64 = i64::try_from(sample.baseline_us).unwrap_or(i64::MAX / 4);
        let _ = baseline_cusum.observe(base_i64);
        if baseline_cusum.saturated() {
            gate.set(FallbackTrigger::NumericBoundViolation);
        }

        // Strict inequality `candidate_us * 1e6 > baseline_us * (1e6 + delta_0_ppm)`
        // ensures discrete ties count conservatively under the null `P(indicator) <= 0.5`.
        let lhs = u128::from(sample.candidate_us).saturating_mul(PPM);
        let rhs = u128::from(sample.baseline_us).saturating_mul(null_mean_u128);
        let is_regression = lhs > rhs;
        if is_regression {
            regression_pair_count = regression_pair_count.saturating_add(1);
        }

        // Clamped integer latency ratio `min(bound_ppm, floor(candidate_us * 1e6 / baseline_us))`.
        let raw_ratio = lhs / u128::from(sample.baseline_us);
        let clamped_ratio = raw_ratio.min(u128::from(config.bound_ppm));
        let obs_ppm = u32::try_from(clamped_ratio).unwrap_or(config.bound_ppm);

        if alarm_step.is_none() {
            if let Some(b_proc) = bern.as_mut() {
                match b_proc.observe(is_regression) {
                    Ok(step) => bern_wealth = step.wealth_parts_per_million(),
                    Err(EProcessRefusal::WealthOverflow) => {
                        gate.set(FallbackTrigger::NumericBoundViolation);
                    }
                }
            }
            if let Some(r_proc) = ratio.as_mut() {
                match r_proc.observe(obs_ppm) {
                    Ok(step) => ratio_wealth = step.wealth_parts_per_million,
                    Err(BoundedRatioEProcessRefusal::ObservationOutOfBounds { .. }) => {
                        gate.set(FallbackTrigger::SupportFailure);
                    }
                    Err(BoundedRatioEProcessRefusal::WealthOverflow) => {
                        gate.set(FallbackTrigger::NumericBoundViolation);
                    }
                }
            }
            mix_wealth = mix_e_wealth_ppm(bern_wealth, ratio_wealth);
            if mix_wealth >= threshold_ppm {
                alarm_step = Some(idx + 1);
            }
        }
    }

    // Activate `fgit_statistics::expected_loss::{compare_ppm, probability_b_exceeds_a_ppm}`
    // comparing the candidate-slower Beta posterior against the baseline-slower Beta posterior
    // (capped cleanly to `COMPARE_PPM_MAX_TRIALS` proportional counts if large).
    let (expected_loss_comparison, expected_loss_b_exceeds_a_ppm) =
        compute_expected_loss_comparison(
            u32::try_from(samples.len()).unwrap_or(u32::MAX),
            regression_pair_count,
        );

    let policy_selection = gate.select();
    let verdict = match policy_selection {
        PolicySelection::Fallback(trigger) => {
            PerfGateVerdict::InsufficientSupportFallback { trigger }
        }
        PolicySelection::Candidate => match alarm_step {
            Some(step) => PerfGateVerdict::RegressionDetected {
                alarm_step: step,
                wealth_ppm: mix_wealth,
                threshold_ppm,
            },
            None => PerfGateVerdict::Admitted {
                wealth_ppm: mix_wealth,
                threshold_ppm,
            },
        },
    };

    let evidence_body =
        build_evidence_body(meta, samples.len(), &baseline_cusum, policy_selection)?;
    let evidence_body_bytes =
        encode_body(&evidence_body).map_err(|err| BenchmarkRefusal::InvalidMetric {
            field: "statistical_evidence_body",
            detail: err.to_string(),
        })?;
    let evidence_body_sha256 = hex_lower(&sha256_digest(&evidence_body_bytes));

    let galaxy_brain_card = build_efdr_card_from_inputs(&EfdrCardInputs {
        config,
        meta,
        verdict,
        sample_count: samples.len(),
        regression_pair_count,
        bern_wealth,
        ratio_wealth,
        mix_wealth,
        threshold_ppm,
        alarm_step,
        expected_loss_comparison,
        expected_loss_b_exceeds_a_ppm,
        policy_selection,
        evidence_body_sha256: &evidence_body_sha256,
    })?;

    Ok(PerfEProcessGateReport {
        verdict,
        sample_count: samples.len(),
        regression_pair_count,
        bernoulli_wealth_ppm: bern_wealth,
        ratio_wealth_ppm: ratio_wealth,
        wealth_ppm: mix_wealth,
        threshold_ppm,
        alarm_step,
        expected_loss_comparison,
        expected_loss_b_exceeds_a_ppm,
        policy_selection,
        evidence_body,
        evidence_body_bytes,
        evidence_body_sha256,
        galaxy_brain_card,
    })
}

fn compute_expected_loss_comparison(
    total_samples: u32,
    regression_pairs: u32,
) -> (Option<TailComparison>, Option<u32>) {
    if total_samples == 0 {
        return (None, None);
    }
    let (trials, reg_s) = if total_samples <= COMPARE_PPM_MAX_TRIALS {
        (total_samples, regression_pairs.min(total_samples))
    } else {
        let scaled = u32::try_from(
            (u128::from(regression_pairs) * u128::from(COMPARE_PPM_MAX_TRIALS))
                / u128::from(total_samples),
        )
        .unwrap_or(COMPARE_PPM_MAX_TRIALS)
        .min(COMPARE_PPM_MAX_TRIALS);
        (COMPARE_PPM_MAX_TRIALS, scaled)
    };
    let non_reg_s = trials.saturating_sub(reg_s);
    let prior = BetaPrior::uniform();
    let Ok(baseline_post) = prior.update(Outcomes {
        successes: non_reg_s,
        trials,
    }) else {
        return (None, None);
    };
    let Ok(candidate_reg_post) = prior.update(Outcomes {
        successes: reg_s,
        trials,
    }) else {
        return (None, None);
    };
    let full = compare_ppm(baseline_post, candidate_reg_post).ok();
    let b_gt_a = full
        .map(|c| c.b_exceeds_a_ppm())
        .or_else(|| probability_b_exceeds_a_ppm(baseline_post, candidate_reg_post).ok());
    (full, b_gt_a)
}

fn build_evidence_body(
    meta: &PerfGateMetadata,
    sample_count: usize,
    baseline_cusum: &Cusum,
    policy: PolicySelection,
) -> Result<StatisticalEvidenceBody, BenchmarkRefusal> {
    let population = AsciiSlug::try_new("population", meta.population.as_bytes()).map_err(|e| {
        BenchmarkRefusal::InvalidMetric {
            field: "population",
            detail: e.to_string(),
        }
    })?;
    let selection = AsciiSlug::try_new("selection", meta.selection.as_bytes()).map_err(|e| {
        BenchmarkRefusal::InvalidMetric {
            field: "selection",
            detail: e.to_string(),
        }
    })?;
    let last_pos = u64::try_from(sample_count.max(1)).unwrap_or(u64::MAX);
    let window = SequenceWindow::try_new(1, last_pos).map_err(map_binding_refusal)?;
    let assumptions = AssumptionSet::try_new(vec![
        AsciiSlug::from_static("anytime-valid-e-process-alpha-ppm"),
        AsciiSlug::from_static("directed-lower-bound-integer-rounding"),
        AsciiSlug::from_static("interleaved-paired-observations"),
        AsciiSlug::from_static("predictable-bet-filtration-strict"),
    ])
    .map_err(map_binding_refusal)?;
    let fp_raw = sha256_digest(meta.toolchain_fingerprint.as_bytes());
    let fp_bytes = DigestBytes::try_new(&fp_raw).map_err(|e| BenchmarkRefusal::InvalidMetric {
        field: "toolchain_fingerprint",
        detail: e.to_string(),
    })?;
    let fingerprint = Digest::new(
        DigestAlgorithmId::try_new(2).map_err(|e| BenchmarkRefusal::InvalidMetric {
            field: "digest_algorithm",
            detail: e.to_string(),
        })?,
        fp_bytes,
    );
    Ok(StatisticalEvidenceBody {
        population,
        selection,
        window,
        regime: RegimeBinding::from_detector(1, baseline_cusum),
        policy,
        assumptions,
        fingerprint,
    })
}

struct EfdrCardInputs<'a> {
    config: PerfEProcessGateConfig,
    meta: &'a PerfGateMetadata,
    verdict: PerfGateVerdict,
    sample_count: usize,
    regression_pair_count: u32,
    bern_wealth: u128,
    ratio_wealth: u128,
    mix_wealth: u128,
    threshold_ppm: u128,
    alarm_step: Option<usize>,
    expected_loss_comparison: Option<TailComparison>,
    expected_loss_b_exceeds_a_ppm: Option<u32>,
    policy_selection: PolicySelection,
    evidence_body_sha256: &'a str,
}

fn build_efdr_card_from_inputs(
    inp: &EfdrCardInputs<'_>,
) -> Result<GalaxyBrainCard, BenchmarkRefusal> {
    let policy_id = hex_lower(&sha256_digest(
        format!(
            "e-process-perf-gate-v1:alpha={}:delta0={}:bound={}:min_n={}:bet={}",
            inp.config.alpha_ppm,
            inp.config.delta_0_ppm,
            inp.config.bound_ppm,
            inp.config.min_samples,
            inp.config.bernoulli_bet_ppm,
        )
        .as_bytes(),
    ));
    let links = ArtifactGraphLinks::try_new(
        &inp.meta.claim_id,
        &inp.meta.evidence_id,
        policy_id,
        &inp.meta.trace_id,
        &inp.meta.git_sha,
        &inp.meta.object_format,
    )
    .map_err(map_gb_refusal)?;

    let mut values = BTreeMap::new();
    values.insert(
        "alpha_ppm".into(),
        CardScalar::Unsigned(u128::from(inp.config.alpha_ppm)),
    );
    values.insert(
        "bernoulli_wealth_ppm".into(),
        CardScalar::Unsigned(inp.bern_wealth),
    );
    values.insert(
        "bound_ppm".into(),
        CardScalar::Unsigned(u128::from(inp.config.bound_ppm)),
    );
    values.insert(
        "delta_0_ppm".into(),
        CardScalar::Unsigned(u128::from(inp.config.delta_0_ppm)),
    );
    values.insert(
        "evidence_body_sha256".into(),
        CardScalar::Text(inp.evidence_body_sha256.to_owned()),
    );
    values.insert(
        "fallback_reason".into(),
        CardScalar::Text(inp.policy_selection.trigger().map_or_else(
            || "none".to_owned(),
            |t| fallback_trigger_name(t).to_owned(),
        )),
    );
    values.insert(
        "min_samples".into(),
        CardScalar::Unsigned(inp.config.min_samples as u128),
    );
    values.insert(
        "ratio_wealth_ppm".into(),
        CardScalar::Unsigned(inp.ratio_wealth),
    );
    values.insert(
        "regression_pair_count".into(),
        CardScalar::Unsigned(u128::from(inp.regression_pair_count)),
    );
    values.insert(
        "sample_count".into(),
        CardScalar::Unsigned(inp.sample_count as u128),
    );
    values.insert(
        "threshold_ppm".into(),
        CardScalar::Unsigned(inp.threshold_ppm),
    );
    values.insert(
        "verdict".into(),
        CardScalar::Text(inp.verdict.as_str().to_owned()),
    );
    values.insert("wealth_ppm".into(), CardScalar::Unsigned(inp.mix_wealth));
    if let Some(step) = inp.alarm_step {
        values.insert("alarm_step".into(), CardScalar::Unsigned(step as u128));
    }
    if let Some(ppm) = inp.expected_loss_b_exceeds_a_ppm {
        values.insert(
            "compare_b_exceeds_a_ppm".into(),
            CardScalar::Unsigned(u128::from(ppm)),
        );
    }
    if let Some(comp) = inp.expected_loss_comparison {
        values.insert(
            "compare_a_exceeds_b_ppm".into(),
            CardScalar::Unsigned(u128::from(comp.a_exceeds_b_ppm())),
        );
    }

    let equation = "W_t = floor((W_bern(t) + W_ratio(t)) / 2) >= ceil(1e12 / alpha_ppm)".to_owned();
    let substituted = format!(
        "floor(({} + {}) / 2) = {} {} {} (n={}, reg_pairs={})",
        inp.bern_wealth,
        inp.ratio_wealth,
        inp.mix_wealth,
        if inp.mix_wealth >= inp.threshold_ppm {
            ">="
        } else {
            "<"
        },
        inp.threshold_ppm,
        inp.sample_count,
        inp.regression_pair_count,
    );
    let counterfactual = match inp.verdict {
        PerfGateVerdict::Admitted { .. } => format!(
            "Verdict flips to regression_detected if wealth_ppm reaches >= {} ppm (gap {} ppm).",
            inp.threshold_ppm,
            inp.threshold_ppm.saturating_sub(inp.mix_wealth)
        ),
        PerfGateVerdict::RegressionDetected { alarm_step, .. } => format!(
            "Verdict flips to admitted only if candidate latency removes the shift so wealth_ppm stays < {} ppm (alarmed at step {alarm_step}).",
            inp.threshold_ppm
        ),
        PerfGateVerdict::InsufficientSupportFallback { trigger } => format!(
            "Verdict leaves deterministic fallback ({}) once >= {} valid positive interleaved pairs pass PolicyGate.",
            fallback_trigger_name(trigger),
            inp.config.min_samples
        ),
    };

    let card = GalaxyBrainCard::build(GalaxyBrainCardSpec {
        card_kind: CardKind::EFdr,
        title: "Anytime-Valid Integer E-Process Performance Regression Gate".to_owned(),
        equation,
        substituted,
        values,
        intuition: "Convex average of exact integer Bernoulli and predictable bounded-ratio betting martingales guarantees P(false alarm at any stopping step) <= alpha_ppm without optional-stopping inflation.".to_owned(),
        assumptions: vec![
            "interleaved paired baseline/candidate timing under shared host conditions".to_owned(),
            "predictable integer bets computed strictly from past observations X_1..X_{t-1}".to_owned(),
            "directed lower-bound integer rounding W'_t <= W_t preserves Ville's inequality exactly".to_owned(),
        ],
        counterfactual,
        evidence_links: links,
    })
    .map_err(map_gb_refusal)?;
    card.verify_digest().map_err(map_gb_refusal)?;
    Ok(card)
}

const fn fallback_trigger_name(trigger: FallbackTrigger) -> &'static str {
    match trigger {
        FallbackTrigger::EvidenceGap => "evidence_gap",
        FallbackTrigger::SupportFailure => "support_failure",
        FallbackTrigger::RegimeAlarm => "regime_alarm",
        FallbackTrigger::NumericBoundViolation => "numeric_bound_violation",
        FallbackTrigger::StaleWindow => "stale_window",
    }
}

fn map_e_assumption(err: EProcessAssumptionFailure) -> BenchmarkRefusal {
    BenchmarkRefusal::InvalidMetric {
        field: "e_process",
        detail: format!("invalid Bernoulli EProcess configuration: {err:?}"),
    }
}

fn map_ratio_assumption(err: BoundedRatioAssumptionFailure) -> BenchmarkRefusal {
    BenchmarkRefusal::InvalidMetric {
        field: "bounded_ratio_e_process",
        detail: format!("invalid BoundedRatioEProcess configuration: {err:?}"),
    }
}

fn map_binding_refusal(err: BindingRefusal) -> BenchmarkRefusal {
    BenchmarkRefusal::InvalidMetric {
        field: "statistical_evidence_binding",
        detail: format!("{err:?}"),
    }
}

fn map_gb_refusal(err: GalaxyBrainRefusal) -> BenchmarkRefusal {
    BenchmarkRefusal::InvalidMetric {
        field: "galaxy_brain_card",
        detail: err.to_string(),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn write_json_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_kv_str(out: &mut String, key: &str, value: &str, comma: bool) {
    if comma {
        out.push(',');
    }
    write_json_str(out, key);
    out.push(':');
    write_json_str(out, value);
}

fn push_kv_u128(out: &mut String, key: &str, value: u128, comma: bool) {
    if comma {
        out.push(',');
    }
    write_json_str(out, key);
    out.push(':');
    let _ = write!(out, "{value}");
}
