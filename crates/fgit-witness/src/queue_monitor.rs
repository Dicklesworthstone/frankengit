//! Little's Law & Pollaczek-Khinchine / Kingman Queueing Saturation Monitor
//! (`frankengit-u4g6t`, `A9`, Family 31 Queueing Theory × Family 11 Latency Algebras).
//!
//! Tracks sliding-window empirical arrival rate `lambda`, service rate `mu`,
//! squared coefficient of variation `C_s^2`, utilization `rho = lambda / (c * mu)`,
//! and Little's Law residual `|L_obs - lambda * W_obs| / max(1, L_obs)` using
//! strictly integer-only `u64`/`u128` fixed-point arithmetic (ZERO floats!).
//!
//! - Uses exact **Pollaczek-Khinchine M/G/1** for serialized single-server lanes
//!   (`c = 1`: `WriterGate(1)` / `FsqliteAuthorityStore`) so heavy-tailed fsync
//!   and pack-write variance (`C_s^2 >> 1`) is captured honestly rather than
//!   under-predicted by naive M/M/1.
//! - Uses **Kingman's G/G/c** approximation for multi-worker `upload-pack` (`c > 1`).
//! - Enforces a cold-start guard (`sample_count < 16` -> `WarmingUpConservative`)
//!   and emits [`BudgetEnvelopeBreached`] + deterministic `503 Retry-After`
//!   shedding whenever `r >= R_e2e`, `rho >= rho_max` (default `0.85`), or a stage
//!   exceeds its certified service-curve latency for `k` consecutive observations.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Write as _};

use fgit_statistics::decision_core::{
    DecisionDomain, DecisionInput, DecisionOutcome, compiled_matrix,
};

use crate::network_calculus::{
    ArrivalCurve, ComposedServiceCurve, HashDomainTag, MAX_STAGES, NS_PER_SEC, PPM_SCALE,
    PipelineKind, ceil_div_u128,
};

/// Pre-allocation ceiling on sliding-window queue samples (`A9` contract).
pub const MAX_WINDOW_SAMPLES: usize = 512;

/// Minimum samples required before certifying stability (cold-start guard).
pub const COLD_START_MIN_SAMPLES: usize = 16;

/// Default saturation threshold `rho_max = 0.85` in parts-per-million.
pub const DEFAULT_RHO_MAX_PPM: u64 = 850_000;

/// Default consecutive stage-curve breaches required to trip shedding (`k = 3`).
pub const DEFAULT_CONSECUTIVE_BREACH_K: u32 = 3;

/// Queueing server discipline selecting Pollaczek-Khinchine (M/G/1) vs Kingman (G/G/c).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueDiscipline {
    /// Serialized single-server lane (`c = 1`): exact Pollaczek-Khinchine M/G/1.
    SerializedMg1,
    /// Multi-worker pool (`c > 1`): Kingman G/G/c heavy-tail approximation.
    MultiServerGgc { servers: u32 },
}

impl QueueDiscipline {
    /// Effective server concurrency `c >= 1`.
    #[must_use]
    pub const fn servers(self) -> u32 {
        match self {
            Self::SerializedMg1 => 1,
            Self::MultiServerGgc { servers } => {
                if servers == 0 {
                    1
                } else {
                    servers
                }
            }
        }
    }

    /// Stable label for JSON receipts and assumption ledgers.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::SerializedMg1 => "pollaczek_khinchine_mg1",
            Self::MultiServerGgc { .. } => "kingman_ggc",
        }
    }
}

/// One bounded sliding-window observation recorded from a live pipeline request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueueObservation {
    /// Interarrival time since previous request in nanoseconds (clamped to `>= 1`).
    pub interarrival_ns: u64,
    /// Active service duration in nanoseconds (clamped to `>= 1`).
    pub service_time_ns: u64,
    /// Total observed sojourn time (wait + service `W_obs`) in nanoseconds.
    pub sojourn_time_ns: u64,
    /// Observed in-flight occupancy `L_obs` (requests currently inside pipeline).
    pub observed_in_flight: u64,
    /// Optional per-stage measured latencies in nanoseconds (truncated to `MAX_STAGES`).
    pub stage_latencies_ns: Vec<(&'static str, u64)>,
}

/// Configuration for [`QueueSaturationMonitor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueMonitorConfig {
    pub pipeline: PipelineKind,
    pub hash_domain: HashDomainTag,
    pub discipline: QueueDiscipline,
    /// Sliding window capacity (`1..=MAX_WINDOW_SAMPLES`).
    pub window_size: usize,
    /// Maximum allowed utilization `rho` in ppm (default `850_000` = `0.85`).
    pub rho_max_ppm: u64,
    /// Consecutive stage breaches `k` required to trip stage-curve violation.
    pub consecutive_breach_threshold: u32,
    /// Cold-start guard threshold (default `16`).
    pub cold_start_min_samples: usize,
    /// Total end-to-end latency budget in nanoseconds.
    pub latency_budget_ns: u64,
    /// One-flag rollback switch: when `false`, monitor stays passive and never sheds.
    pub enabled: bool,
}

impl QueueMonitorConfig {
    /// Default configuration for `upload-pack` (`beta_clone`, multi-server G/G/c).
    #[must_use]
    pub const fn for_clone(hash_domain: HashDomainTag, workers: u32) -> Self {
        let servers = if workers <= 1 { 1 } else { workers };
        let discipline = if servers == 1 {
            QueueDiscipline::SerializedMg1
        } else {
            QueueDiscipline::MultiServerGgc { servers }
        };
        Self {
            pipeline: PipelineKind::UploadPackClone,
            hash_domain,
            discipline,
            window_size: 128,
            rho_max_ppm: DEFAULT_RHO_MAX_PPM,
            consecutive_breach_threshold: DEFAULT_CONSECUTIVE_BREACH_K,
            cold_start_min_samples: COLD_START_MIN_SAMPLES,
            latency_budget_ns: PipelineKind::UploadPackClone.default_budget_ns(),
            enabled: true,
        }
    }

    /// Default configuration for `receive-pack` (`beta_push`, serialized M/G/1 lane).
    #[must_use]
    pub const fn for_push(hash_domain: HashDomainTag) -> Self {
        Self {
            pipeline: PipelineKind::ReceivePackPush,
            hash_domain,
            discipline: QueueDiscipline::SerializedMg1,
            window_size: 128,
            rho_max_ppm: DEFAULT_RHO_MAX_PPM,
            consecutive_breach_threshold: DEFAULT_CONSECUTIVE_BREACH_K,
            cold_start_min_samples: COLD_START_MIN_SAMPLES,
            latency_budget_ns: PipelineKind::ReceivePackPush.default_budget_ns(),
            enabled: true,
        }
    }

    /// Clamps window size to the pre-allocation bound `1..=MAX_WINDOW_SAMPLES`.
    #[must_use]
    pub const fn effective_window_size(&self) -> usize {
        if self.window_size == 0 {
            1
        } else if self.window_size > MAX_WINDOW_SAMPLES {
            MAX_WINDOW_SAMPLES
        } else {
            self.window_size
        }
    }
}

/// Exact integer queueing and Little's Law snapshot over the current sliding window.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueMetricsSnapshot {
    pub sample_count: usize,
    /// Empirical arrival rate `lambda` in milli-requests/sec (`1000 == 1.0 req/s`).
    pub lambda_milli_per_sec: u64,
    /// Empirical single-server service rate `mu` in milli-requests/sec.
    pub mu_milli_per_sec: u64,
    /// Mean service duration `E[S]` in nanoseconds.
    pub mean_service_ns: u64,
    /// Mean sojourn duration `E[W]` in nanoseconds.
    pub mean_sojourn_ns: u64,
    /// Empirical squared coefficient of variation of service times `C_s^2` in ppm.
    pub c_s_squared_ppm: u64,
    /// Empirical squared coefficient of variation of interarrivals `C_a^2` in ppm.
    pub c_a_squared_ppm: u64,
    /// Empirical utilization `rho = lambda / (c * mu)` in ppm (`850_000 == 0.85`).
    pub rho_ppm: u64,
    /// Predicted mean queueing wait `W_q` under Pollaczek-Khinchine (M/G/1) or Kingman (G/G/c).
    pub predicted_wait_ns: u64,
    /// Naive M/M/1 baseline wait `(rho / (1 - rho)) * E[S]` for heavy-tail comparison.
    pub mm1_baseline_wait_ns: u64,
    /// Observed mean in-flight count `L_obs * 1000`.
    pub littles_observed_l_milli: u64,
    /// Little's Law predicted occupancy `lambda * W_obs * 1000`.
    pub littles_predicted_l_milli: u64,
    /// Normalized Little's Law residual `|L_obs - lambda*W_obs| / max(1, L_obs)` in ppm.
    pub littles_residual_ppm: u64,
}

impl QueueMetricsSnapshot {
    /// Empty cold-start metrics snapshot.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            sample_count: 0,
            lambda_milli_per_sec: 0,
            mu_milli_per_sec: 0,
            mean_service_ns: 0,
            mean_sojourn_ns: 0,
            c_s_squared_ppm: 0,
            c_a_squared_ppm: 0,
            rho_ppm: 0,
            predicted_wait_ns: 0,
            mm1_baseline_wait_ns: 0,
            littles_observed_l_milli: 0,
            littles_predicted_l_milli: 0,
            littles_residual_ppm: 0,
        }
    }
}

/// Specific cause of a [`BudgetEnvelopeBreached`] witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BreachReason {
    /// Arrival rate `r >= R_e2e` violates min-plus stability.
    ArrivalInstability,
    /// Empirical utilization `rho >= rho_max` approaches queueing collapse.
    UtilizationSaturated,
    /// A pipeline stage exceeded its certified latency offset `k` times consecutively.
    StageLatencyCurveBreached,
    /// Composed horizontal delay bound exceeds the declared pipeline latency budget.
    BudgetExceeded,
}

impl BreachReason {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::ArrivalInstability => "arrival_instability",
            Self::UtilizationSaturated => "utilization_saturated",
            Self::StageLatencyCurveBreached => "stage_latency_curve_breached",
            Self::BudgetExceeded => "budget_exceeded",
        }
    }
}

/// Typed witness emitted whenever a pipeline envelope or stability bound is breached.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BudgetEnvelopeBreached {
    pub stage: &'static str,
    pub observed_ms: u64,
    pub certified_bound_ms: u64,
    pub rho_ppm: u64,
    pub reason: BreachReason,
    pub retry_after_secs: u64,
}

impl fmt::Display for BudgetEnvelopeBreached {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "BudgetEnvelopeBreached(stage={}, reason={}, observed_ms={}, certified_bound_ms={}, rho_ppm={}, retry_after={}s)",
            self.stage,
            self.reason.slug(),
            self.observed_ms,
            self.certified_bound_ms,
            self.rho_ppm,
            self.retry_after_secs,
        )
    }
}

/// Overall certification state of a [`PipelineBudgetCertificate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertificateStatus {
    /// Fewer than `cold_start_min_samples` observations: no stability promise issued.
    WarmingUpConservative,
    /// Stability (`r < R_e2e`, `rho < rho_max`) and stage curves all satisfied.
    Certified,
    /// Bound breached: deterministic overload shedding engaged.
    Breached(BudgetEnvelopeBreached),
    /// Monitor disabled via explicit rollback config flag.
    DisabledRollback,
}

impl CertificateStatus {
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::WarmingUpConservative => "warming_up_conservative",
            Self::Certified => "certified",
            Self::Breached(_) => "breached",
            Self::DisabledRollback => "disabled_rollback",
        }
    }
}

/// Deterministic overload control recommendation emitted alongside a certificate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SheddingAction {
    /// Pipeline is within certified bounds (or cold-start conservative admission).
    Admit,
    /// Engage deterministic `503 Service Unavailable` with bounded `Retry-After`.
    ShedWith503 {
        retry_after_secs: u64,
        witness: BudgetEnvelopeBreached,
    },
}

/// Compact, deterministic end-to-end latency and queueing stability certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PipelineBudgetCertificate {
    pub pipeline: PipelineKind,
    pub hash_domain: HashDomainTag,
    pub discipline: QueueDiscipline,
    pub status: CertificateStatus,
    pub composed_curve: ComposedServiceCurve,
    pub arrival_curve: ArrivalCurve,
    /// Certified worst-case horizontal delay bound in nanoseconds (`None` when unstable).
    pub certified_delay_ns: Option<u64>,
    /// Certified worst-case vertical backlog bound in work units (`None` when unstable).
    pub certified_backlog: Option<u64>,
    /// Latest observed sojourn/request latency in nanoseconds.
    pub observed_delay_ns: u64,
    /// End-to-end latency budget ceiling in nanoseconds.
    pub latency_budget_ns: u64,
    pub metrics: QueueMetricsSnapshot,
    pub shedding: SheddingAction,
    /// Compiled `A11` `CombinerBatching` expected-loss recommendation derived from live `rho`.
    pub decision_outcome: DecisionOutcome,
    pub assumptions: Vec<&'static str>,
    pub non_claim: &'static str,
}

impl PipelineBudgetCertificate {
    /// Deterministic canonical JSON representation of the certificate.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        let certified_delay_ms = self.certified_delay_ns.map(|ns| ns / 1_000_000);
        let observed_delay_ms = self.observed_delay_ns / 1_000_000;
        let _ = write!(
            out,
            "{{\"schema\":\"frankengit.pipeline-budget-cert.v1\",\"pipeline\":\"{}\",\"hash_domain\":\"{}\",\"discipline\":\"{}\",\"status\":\"{}\",\"composed_curve\":{},\"arrival\":{{\"rate_per_sec\":{},\"burst\":{}}},\"certified_delay_ns\":{},\"certified_delay_ms\":{},\"certified_backlog\":{},\"observed_delay_ns\":{},\"observed_delay_ms\":{},\"latency_budget_ns\":{},\"metrics\":{{\"sample_count\":{},\"lambda_milli_per_sec\":{},\"mu_milli_per_sec\":{},\"mean_service_ns\":{},\"mean_sojourn_ns\":{},\"rho_ppm\":{},\"c_s_squared_ppm\":{},\"c_a_squared_ppm\":{},\"predicted_wait_ns\":{},\"mm1_baseline_wait_ns\":{},\"littles_observed_l_milli\":{},\"littles_predicted_l_milli\":{},\"littles_residual_ppm\":{}}},\"shedding\":",
            self.pipeline.slug(),
            self.hash_domain.slug(),
            self.discipline.slug(),
            self.status.slug(),
            self.composed_curve.to_json(),
            self.arrival_curve.rate_per_sec,
            self.arrival_curve.burst,
            opt_u64_json(self.certified_delay_ns),
            opt_u64_json(certified_delay_ms),
            opt_u64_json(self.certified_backlog),
            self.observed_delay_ns,
            observed_delay_ms,
            self.latency_budget_ns,
            self.metrics.sample_count,
            self.metrics.lambda_milli_per_sec,
            self.metrics.mu_milli_per_sec,
            self.metrics.mean_service_ns,
            self.metrics.mean_sojourn_ns,
            self.metrics.rho_ppm,
            self.metrics.c_s_squared_ppm,
            self.metrics.c_a_squared_ppm,
            self.metrics.predicted_wait_ns,
            self.metrics.mm1_baseline_wait_ns,
            self.metrics.littles_observed_l_milli,
            self.metrics.littles_predicted_l_milli,
            self.metrics.littles_residual_ppm,
        );
        match self.shedding {
            SheddingAction::Admit => out.push_str("{\"action\":\"admit\",\"retry_after_secs\":0}"),
            SheddingAction::ShedWith503 {
                retry_after_secs,
                witness,
            } => {
                let _ = write!(
                    out,
                    "{{\"action\":\"shed_503\",\"retry_after_secs\":{retry_after_secs},\"witness\":{{\"stage\":\"{}\",\"reason\":\"{}\",\"observed_ms\":{},\"certified_bound_ms\":{},\"rho_ppm\":{}}}}}",
                    witness.stage,
                    witness.reason.slug(),
                    witness.observed_ms,
                    witness.certified_bound_ms,
                    witness.rho_ppm,
                );
            }
        }
        let _ = write!(
            out,
            ",\"a11_decision\":{{\"domain\":\"{}\",\"action\":\"{}\",\"policy_id\":\"{}\",\"fallback_triggered\":{}}},\"assumptions\":[",
            self.decision_outcome.domain.slug(),
            self.decision_outcome.action_name,
            self.decision_outcome.policy_id_hex(),
            self.decision_outcome.fallback_triggered,
        );
        for (idx, assumption) in self.assumptions.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "\"{assumption}\"");
        }
        let _ = write!(out, "],\"non_claim\":\"{}\"}}", self.non_claim);
        out
    }

    /// Structured `frankengit.e2e.v1` telemetry line for benchmark & operator logs.
    #[must_use]
    pub fn to_e2e_ndjson(&self, replay_cmd: &str) -> String {
        let certified_delay_ms = self.certified_delay_ns.map(|ns| ns / 1_000_000);
        let observed_delay_ms = self.observed_delay_ns / 1_000_000;
        format!(
            "{{\"schema\":\"frankengit.e2e.v1\",\"kind\":\"pipeline_budget_certificate\",\"pipeline\":\"{}\",\"hash_domain\":\"{}\",\"status\":\"{}\",\"stage_curves\":{},\"rho\":{},\"c_s_squared\":{},\"littles_residual\":{},\"certified_delay_ms\":{},\"observed_delay_ms\":{},\"replay_cmd\":\"{}\"}}",
            self.pipeline.slug(),
            self.hash_domain.slug(),
            self.status.slug(),
            self.composed_curve.to_json(),
            self.metrics.rho_ppm,
            self.metrics.c_s_squared_ppm,
            self.metrics.littles_residual_ppm,
            opt_u64_json(certified_delay_ms),
            observed_delay_ms,
            replay_cmd,
        )
    }
}

/// Sliding-window Little's Law & Pollaczek-Khinchine / Kingman saturation monitor.
#[derive(Clone, Debug)]
pub struct QueueSaturationMonitor {
    config: QueueMonitorConfig,
    samples: VecDeque<QueueObservation>,
    stage_breach_streaks: BTreeMap<&'static str, u32>,
    last_observed_delay_ns: u64,
}

impl QueueSaturationMonitor {
    /// Creates a pre-bounded sliding-window monitor.
    #[must_use]
    pub fn new(config: QueueMonitorConfig) -> Self {
        let cap = config.effective_window_size();
        Self {
            config,
            samples: VecDeque::with_capacity(cap),
            stage_breach_streaks: BTreeMap::new(),
            last_observed_delay_ns: 0,
        }
    }

    /// Current monitor configuration.
    #[must_use]
    pub const fn config(&self) -> QueueMonitorConfig {
        self.config
    }

    /// Number of observations currently retained in the sliding window.
    #[must_use]
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Resets retained sliding-window samples and breach streaks cleanly (e.g., on drain/shutdown).
    pub fn reset(&mut self) {
        self.samples.clear();
        self.stage_breach_streaks.clear();
        self.last_observed_delay_ns = 0;
    }

    /// Records one observation (evicting the oldest sample once at window capacity)
    /// and computes a fresh [`PipelineBudgetCertificate`].
    pub fn record(
        &mut self,
        mut obs: QueueObservation,
        curve: &ComposedServiceCurve,
        arrival: ArrivalCurve,
    ) -> PipelineBudgetCertificate {
        obs.interarrival_ns = obs.interarrival_ns.max(1);
        obs.service_time_ns = obs.service_time_ns.max(1);
        if obs.stage_latencies_ns.len() > MAX_STAGES {
            obs.stage_latencies_ns.truncate(MAX_STAGES);
        }
        self.last_observed_delay_ns = obs.sojourn_time_ns;

        // Update consecutive stage-breach streaks against the certified curve.
        let mut tripped_stage: Option<(&'static str, u64, u64)> = None;
        for &(stage_name, stage_ns) in &obs.stage_latencies_ns {
            if let Some(bound_ns) = curve.stage_latency_bound_ns(stage_name) {
                let streak = self.stage_breach_streaks.entry(stage_name).or_insert(0);
                if stage_ns > bound_ns {
                    *streak = streak.saturating_add(1);
                    if *streak >= self.config.consecutive_breach_threshold
                        && tripped_stage.is_none()
                    {
                        tripped_stage = Some((stage_name, stage_ns, bound_ns));
                    }
                } else {
                    *streak = 0;
                }
            }
        }

        let cap = self.config.effective_window_size();
        if self.samples.len() >= cap {
            let _ = self.samples.pop_front();
        }
        self.samples.push_back(obs);

        self.certify_internal(curve, arrival, tripped_stage)
    }

    /// Evaluates the current sliding-window metrics without adding a new sample.
    #[must_use]
    pub fn certify(
        &self,
        curve: &ComposedServiceCurve,
        arrival: ArrivalCurve,
    ) -> PipelineBudgetCertificate {
        let tripped = self
            .stage_breach_streaks
            .iter()
            .find_map(|(&stage, &streak)| {
                if streak >= self.config.consecutive_breach_threshold {
                    let bound = curve.stage_latency_bound_ns(stage).unwrap_or(0);
                    Some((stage, self.last_observed_delay_ns, bound))
                } else {
                    None
                }
            });
        self.certify_internal(curve, arrival, tripped)
    }

    /// Computes exact integer queueing metrics over the current sliding window.
    #[must_use]
    pub fn metrics_snapshot(&self) -> QueueMetricsSnapshot {
        let n = self.samples.len();
        if n == 0 {
            return QueueMetricsSnapshot::empty();
        }
        let n_u128 = u128::try_from(n).unwrap_or(1);

        let sum_ia: u128 = self
            .samples
            .iter()
            .map(|s| u128::from(s.interarrival_ns))
            .sum();
        let sum_svc: u128 = self
            .samples
            .iter()
            .map(|s| u128::from(s.service_time_ns))
            .sum();
        let sum_soj: u128 = self
            .samples
            .iter()
            .map(|s| u128::from(s.sojourn_time_ns))
            .sum();
        let sum_l: u128 = self
            .samples
            .iter()
            .map(|s| u128::from(s.observed_in_flight))
            .sum();

        let mean_ia_ns = (sum_ia / n_u128).max(1);
        let mean_svc_ns = (sum_svc / n_u128).max(1);
        let mean_soj_ns = sum_soj / n_u128;

        // Rates in milli-requests/sec = 10^12 / mean_ns.
        let milli_scale: u128 = 1_000_000_000_000;
        let lambda_milli = (milli_scale / mean_ia_ns).min(u128::from(u64::MAX)) as u64;
        let mu_milli = (milli_scale / mean_svc_ns).min(u128::from(u64::MAX)) as u64;

        // Exact empirical squared coefficient of variation C^2 = Var(X) / E[X]^2 in ppm.
        let c_s_squared_ppm = squared_cv_ppm(
            self.samples.iter().map(|s| u128::from(s.service_time_ns)),
            mean_svc_ns,
            n_u128,
        );
        let c_a_squared_ppm = squared_cv_ppm(
            self.samples.iter().map(|s| u128::from(s.interarrival_ns)),
            mean_ia_ns,
            n_u128,
        );

        // Utilization rho = lambda / (c * mu) = mean_svc_ns / (c * mean_ia_ns) in ppm.
        let servers = u128::from(self.config.discipline.servers());
        let rho_denom = servers.saturating_mul(mean_ia_ns).max(1);
        let rho_ppm_u128 = mean_svc_ns.saturating_mul(u128::from(PPM_SCALE)) / rho_denom;
        let rho_ppm = rho_ppm_u128.min(u128::from(u64::MAX)) as u64;

        let mm1_baseline_wait_ns = compute_mm1_wait_ns(rho_ppm, mean_svc_ns);
        let predicted_wait_ns = match self.config.discipline {
            QueueDiscipline::SerializedMg1 => {
                compute_pollaczek_khinchine_wait_ns(rho_ppm, c_s_squared_ppm, mean_svc_ns)
            }
            QueueDiscipline::MultiServerGgc { servers: c } => compute_kingman_ggc_wait_ns(
                rho_ppm,
                c_a_squared_ppm,
                c_s_squared_ppm,
                c.max(1),
                mean_svc_ns,
            ),
        };

        // Little's Law: L_obs vs lambda * W_obs (both in milli-requests).
        let littles_observed_l_milli =
            (sum_l.saturating_mul(1_000) / n_u128).min(u128::from(u64::MAX)) as u64;
        let littles_predicted_l_milli = (u128::from(lambda_milli).saturating_mul(mean_soj_ns)
            / u128::from(NS_PER_SEC))
        .min(u128::from(u64::MAX)) as u64;
        let diff = littles_observed_l_milli.abs_diff(littles_predicted_l_milli);
        let denom_l = littles_observed_l_milli.max(1);
        let littles_residual_ppm = (u128::from(diff).saturating_mul(u128::from(PPM_SCALE))
            / u128::from(denom_l))
        .min(u128::from(u64::MAX)) as u64;

        QueueMetricsSnapshot {
            sample_count: n,
            lambda_milli_per_sec: lambda_milli,
            mu_milli_per_sec: mu_milli,
            mean_service_ns: mean_svc_ns.min(u128::from(u64::MAX)) as u64,
            mean_sojourn_ns: mean_soj_ns.min(u128::from(u64::MAX)) as u64,
            c_s_squared_ppm,
            c_a_squared_ppm,
            rho_ppm,
            predicted_wait_ns,
            mm1_baseline_wait_ns,
            littles_observed_l_milli,
            littles_predicted_l_milli,
            littles_residual_ppm,
        }
    }

    fn certify_internal(
        &self,
        curve: &ComposedServiceCurve,
        arrival: ArrivalCurve,
        tripped_stage: Option<(&'static str, u64, u64)>,
    ) -> PipelineBudgetCertificate {
        let metrics = self.metrics_snapshot();
        let delay_res = curve.horizontal_delay_bound_ns(arrival, true);
        let backlog_res = curve.vertical_backlog_bound(arrival, true);
        let (certified_delay_ns, certified_backlog) = match (delay_res, backlog_res) {
            (Ok(d), Ok(b)) => (Some(d), Some(b)),
            _ => (None, None),
        };

        // Derive A11 CombinerBatching expected-loss recommendation from empirical rho.
        let decision_outcome =
            evaluate_a11_batching_decision(&metrics, self.config.cold_start_min_samples);

        let assumptions = vec![
            "rate_latency_service_curves_integer_ppm",
            self.config.discipline.slug(),
            "separate_sha1_sha256_hash_domain_calibration",
            "cold_start_guard_min_16_samples",
        ];
        let non_claim = "Single-node compositional network-calculus and queueing certificate; advisory overload shedding only — never authorizes canonical mutations or relaxes ref/object commitments.";

        if !self.config.enabled {
            return PipelineBudgetCertificate {
                pipeline: self.config.pipeline,
                hash_domain: self.config.hash_domain,
                discipline: self.config.discipline,
                status: CertificateStatus::DisabledRollback,
                composed_curve: curve.clone(),
                arrival_curve: arrival,
                certified_delay_ns,
                certified_backlog,
                observed_delay_ns: self.last_observed_delay_ns,
                latency_budget_ns: self.config.latency_budget_ns,
                metrics,
                shedding: SheddingAction::Admit,
                decision_outcome,
                assumptions,
                non_claim,
            };
        }

        // 1. Structural arrival instability (r >= R_e2e) ALWAYS fails closed immediately,
        //    even during cold start — no finite delay bound exists!
        if delay_res.is_err() {
            let bottleneck = curve
                .stage_shares
                .iter()
                .find(|s| s.is_bottleneck_rate)
                .map_or("pipeline_bottleneck", |s| s.stage_name);
            let witness = BudgetEnvelopeBreached {
                stage: bottleneck,
                observed_ms: self.last_observed_delay_ns / 1_000_000,
                certified_bound_ms: self.config.latency_budget_ns / 1_000_000,
                rho_ppm: metrics.rho_ppm.max(PPM_SCALE),
                reason: BreachReason::ArrivalInstability,
                retry_after_secs: 5,
            };
            return PipelineBudgetCertificate {
                pipeline: self.config.pipeline,
                hash_domain: self.config.hash_domain,
                discipline: self.config.discipline,
                status: CertificateStatus::Breached(witness),
                composed_curve: curve.clone(),
                arrival_curve: arrival,
                certified_delay_ns: None,
                certified_backlog: None,
                observed_delay_ns: self.last_observed_delay_ns,
                latency_budget_ns: self.config.latency_budget_ns,
                metrics,
                shedding: SheddingAction::ShedWith503 {
                    retry_after_secs: witness.retry_after_secs,
                    witness,
                },
                decision_outcome,
                assumptions,
                non_claim,
            };
        }

        // 2. Composed delay bound exceeding declared serving budget fails closed.
        if let Some(delay_ns) = certified_delay_ns
            && delay_ns > self.config.latency_budget_ns
        {
            let witness = BudgetEnvelopeBreached {
                stage: "composed_pipeline",
                observed_ms: delay_ns / 1_000_000,
                certified_bound_ms: self.config.latency_budget_ns / 1_000_000,
                rho_ppm: metrics.rho_ppm,
                reason: BreachReason::BudgetExceeded,
                retry_after_secs: 3,
            };
            return PipelineBudgetCertificate {
                pipeline: self.config.pipeline,
                hash_domain: self.config.hash_domain,
                discipline: self.config.discipline,
                status: CertificateStatus::Breached(witness),
                composed_curve: curve.clone(),
                arrival_curve: arrival,
                certified_delay_ns,
                certified_backlog,
                observed_delay_ns: self.last_observed_delay_ns,
                latency_budget_ns: self.config.latency_budget_ns,
                metrics,
                shedding: SheddingAction::ShedWith503 {
                    retry_after_secs: witness.retry_after_secs,
                    witness,
                },
                decision_outcome,
                assumptions,
                non_claim,
            };
        }

        // 3. Cold-start guard: fewer than `cold_start_min_samples` -> never certify stability prematurely.
        if metrics.sample_count < self.config.cold_start_min_samples {
            return PipelineBudgetCertificate {
                pipeline: self.config.pipeline,
                hash_domain: self.config.hash_domain,
                discipline: self.config.discipline,
                status: CertificateStatus::WarmingUpConservative,
                composed_curve: curve.clone(),
                arrival_curve: arrival,
                certified_delay_ns,
                certified_backlog,
                observed_delay_ns: self.last_observed_delay_ns,
                latency_budget_ns: self.config.latency_budget_ns,
                metrics,
                shedding: SheddingAction::Admit,
                decision_outcome,
                assumptions,
                non_claim,
            };
        }

        // 4. Utilization saturation (rho >= rho_max, default 0.85) triggers 503 shedding
        //    BEFORE queueing collapses.
        if metrics.rho_ppm >= self.config.rho_max_ppm {
            let bottleneck = curve
                .stage_shares
                .iter()
                .find(|s| s.is_bottleneck_rate)
                .map_or("pipeline_bottleneck", |s| s.stage_name);
            let retry_after = if metrics.rho_ppm >= PPM_SCALE { 5 } else { 2 };
            let witness = BudgetEnvelopeBreached {
                stage: bottleneck,
                observed_ms: metrics.mean_sojourn_ns / 1_000_000,
                certified_bound_ms: certified_delay_ns.unwrap_or(self.config.latency_budget_ns)
                    / 1_000_000,
                rho_ppm: metrics.rho_ppm,
                reason: BreachReason::UtilizationSaturated,
                retry_after_secs: retry_after,
            };
            return PipelineBudgetCertificate {
                pipeline: self.config.pipeline,
                hash_domain: self.config.hash_domain,
                discipline: self.config.discipline,
                status: CertificateStatus::Breached(witness),
                composed_curve: curve.clone(),
                arrival_curve: arrival,
                certified_delay_ns,
                certified_backlog,
                observed_delay_ns: self.last_observed_delay_ns,
                latency_budget_ns: self.config.latency_budget_ns,
                metrics,
                shedding: SheddingAction::ShedWith503 {
                    retry_after_secs: retry_after,
                    witness,
                },
                decision_outcome,
                assumptions,
                non_claim,
            };
        }

        // 5. Consecutive k-breach stage latency curve violation.
        if let Some((stage, obs_ns, bound_ns)) = tripped_stage {
            let witness = BudgetEnvelopeBreached {
                stage,
                observed_ms: obs_ns / 1_000_000,
                certified_bound_ms: bound_ns / 1_000_000,
                rho_ppm: metrics.rho_ppm,
                reason: BreachReason::StageLatencyCurveBreached,
                retry_after_secs: 2,
            };
            return PipelineBudgetCertificate {
                pipeline: self.config.pipeline,
                hash_domain: self.config.hash_domain,
                discipline: self.config.discipline,
                status: CertificateStatus::Breached(witness),
                composed_curve: curve.clone(),
                arrival_curve: arrival,
                certified_delay_ns,
                certified_backlog,
                observed_delay_ns: self.last_observed_delay_ns,
                latency_budget_ns: self.config.latency_budget_ns,
                metrics,
                shedding: SheddingAction::ShedWith503 {
                    retry_after_secs: witness.retry_after_secs,
                    witness,
                },
                decision_outcome,
                assumptions,
                non_claim,
            };
        }

        PipelineBudgetCertificate {
            pipeline: self.config.pipeline,
            hash_domain: self.config.hash_domain,
            discipline: self.config.discipline,
            status: CertificateStatus::Certified,
            composed_curve: curve.clone(),
            arrival_curve: arrival,
            certified_delay_ns,
            certified_backlog,
            observed_delay_ns: self.last_observed_delay_ns,
            latency_budget_ns: self.config.latency_budget_ns,
            metrics,
            shedding: SheddingAction::Admit,
            decision_outcome,
            assumptions,
            non_claim,
        }
    }
}

/// Exact integer empirical `C^2 = Var(X) / E[X]^2` scaled by `1_000_000` (ppm).
fn squared_cv_ppm(values: impl Iterator<Item = u128>, mean: u128, n: u128) -> u64 {
    if n <= 1 || mean == 0 {
        return 0;
    }
    let sum_sq_dev: u128 = values
        .map(|v| {
            let diff = v.abs_diff(mean);
            diff.saturating_mul(diff)
        })
        .sum();
    // Population variance = sum_sq_dev / n; C^2_ppm = (sum_sq_dev * PPM_SCALE) / (n * mean^2).
    // Scale carefully to avoid u128 overflow even for multi-second nanosecond squares.
    let var = sum_sq_dev / n;
    let mean_sq = mean.saturating_mul(mean).max(1);
    let ratio = if let Some(scaled) = var.checked_mul(u128::from(PPM_SCALE)) {
        scaled / mean_sq
    } else {
        // Divide both numerator and denominator by 1_000_000 first when var is huge.
        let v_down = var / 1_000_000;
        let m_down = (mean_sq / 1_000_000).max(1);
        v_down.saturating_mul(u128::from(PPM_SCALE)) / m_down
    };
    ratio.min(u128::from(u64::MAX)) as u64
}

/// Exact integer M/M/1 waiting time `(rho / (1 - rho)) * E[S]`.
#[must_use]
pub fn compute_mm1_wait_ns(rho_ppm: u64, mean_service_ns: u128) -> u64 {
    if rho_ppm >= PPM_SCALE {
        return u64::MAX;
    }
    let one_minus = u128::from(PPM_SCALE - rho_ppm);
    let wait = mean_service_ns.saturating_mul(u128::from(rho_ppm)) / one_minus;
    wait.min(u128::from(u64::MAX)) as u64
}

/// Exact integer Pollaczek-Khinchine M/G/1 waiting time:
/// `W_q = (rho / (1 - rho)) * ((1 + C_s^2) / 2) * E[S]`.
#[must_use]
pub fn compute_pollaczek_khinchine_wait_ns(
    rho_ppm: u64,
    c_s_squared_ppm: u64,
    mean_service_ns: u128,
) -> u64 {
    if rho_ppm >= PPM_SCALE {
        return u64::MAX;
    }
    let one_minus = u128::from(PPM_SCALE - rho_ppm);
    // factor_ppm = (PPM_SCALE + c_s_squared_ppm) / 2  (in ppm, where 1_000_000 == 1.0)
    let factor_ppm = u128::from(PPM_SCALE).saturating_add(u128::from(c_s_squared_ppm)) / 2;
    let num = mean_service_ns
        .saturating_mul(u128::from(rho_ppm))
        .saturating_mul(factor_ppm);
    let den = one_minus.saturating_mul(u128::from(PPM_SCALE));
    let wait = ceil_div_u128(num, den).unwrap_or(u128::from(u64::MAX));
    wait.min(u128::from(u64::MAX)) as u64
}

/// Integer Kingman G/G/c multi-server waiting time approximation:
/// `W_q ≈ ((C_a^2 + C_s^2) / 2) * (rho^k / (c * (1 - rho))) * E[S]`
/// where `k = max(1, isqrt(2 * (c + 1)) - 1)`.
#[must_use]
pub fn compute_kingman_ggc_wait_ns(
    rho_ppm: u64,
    c_a_squared_ppm: u64,
    c_s_squared_ppm: u64,
    servers: u32,
    mean_service_ns: u128,
) -> u64 {
    if rho_ppm >= PPM_SCALE {
        return u64::MAX;
    }
    let c = u128::from(servers.max(1));
    let one_minus = u128::from(PPM_SCALE - rho_ppm);
    let var_factor_ppm =
        u128::from(c_a_squared_ppm).saturating_add(u128::from(c_s_squared_ppm)) / 2;
    let exp = integer_sqrt_u64(2_u64.saturating_mul(u64::from(servers.max(1)) + 1))
        .saturating_sub(1)
        .max(1);
    let rho_pow_ppm = pow_ppm(rho_ppm, exp);
    let num = mean_service_ns
        .saturating_mul(var_factor_ppm)
        .saturating_mul(u128::from(rho_pow_ppm));
    let den = c
        .saturating_mul(one_minus)
        .saturating_mul(u128::from(PPM_SCALE));
    let wait = ceil_div_u128(num, den).unwrap_or(u128::from(u64::MAX));
    wait.min(u128::from(u64::MAX)) as u64
}

const fn integer_sqrt_u64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = x.midpoint(n / x);
    }
    x
}

fn pow_ppm(base_ppm: u64, exp: u64) -> u64 {
    let mut acc: u128 = u128::from(PPM_SCALE);
    let b = u128::from(base_ppm.min(PPM_SCALE));
    for _ in 0..exp.min(32) {
        acc = (acc * b) / u128::from(PPM_SCALE);
    }
    acc.min(u128::from(PPM_SCALE)) as u64
}

fn evaluate_a11_batching_decision(
    metrics: &QueueMetricsSnapshot,
    min_cal_samples: usize,
) -> DecisionOutcome {
    let matrix = compiled_matrix(DecisionDomain::CombinerBatching);
    // States: [low_load, moderate_load, overload] summing to exactly 1_000_000.
    let posterior: [u64; 3] = if metrics.rho_ppm >= DEFAULT_RHO_MAX_PPM {
        [50_000, 150_000, 800_000]
    } else if metrics.rho_ppm >= 500_000 {
        [200_000, 650_000, 150_000]
    } else {
        [800_000, 150_000, 50_000]
    };
    let n = u64::try_from(metrics.sample_count).unwrap_or(u64::MAX);
    let min_n = u64::try_from(min_cal_samples).unwrap_or(16);
    matrix.evaluate(DecisionInput::calibrated(&posterior, n, min_n))
}

fn opt_u64_json(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_calculus::{beta_clone_default, beta_push_default};

    #[test]
    fn pollaczek_khinchine_captures_heavy_tail_variance_vs_mm1_and_md1() {
        let rho = 750_000; // 0.75
        let mean_svc = 100_000_000_u128; // 100ms
        let mm1 = compute_mm1_wait_ns(rho, mean_svc);
        // M/M/1: (0.75 / 0.25) * 100ms = 300ms
        assert_eq!(mm1, 300_000_000);

        // Exponential service (C_s^2 = 1.0): PK == M/M/1.
        let pk_exp = compute_pollaczek_khinchine_wait_ns(rho, 1_000_000, mean_svc);
        assert_eq!(pk_exp, mm1);

        // Deterministic service (C_s^2 = 0.0 -> M/D/1): PK == 0.5 * M/M/1 = 150ms.
        let pk_det = compute_pollaczek_khinchine_wait_ns(rho, 0, mean_svc);
        assert_eq!(pk_det, 150_000_000);

        // Heavy-tailed fsync/pack service (C_s^2 = 5.0): PK == ((1 + 5)/2) * M/M/1 = 900ms (3x M/M/1!).
        let pk_heavy = compute_pollaczek_khinchine_wait_ns(rho, 5_000_000, mean_svc);
        assert_eq!(pk_heavy, 900_000_000);
        assert!(pk_heavy > mm1 * 2);

        // Multi-server Kingman G/G/c wait strictly decreases as server count c increases.
        let w2 = compute_kingman_ggc_wait_ns(rho, 1_000_000, 3_000_000, 2, mean_svc);
        let w8 = compute_kingman_ggc_wait_ns(rho, 1_000_000, 3_000_000, 8, mean_svc);
        assert!(
            w8 < w2,
            "expected 8-server Kingman wait {w8} < 2-server {w2}"
        );
    }

    #[test]
    fn cold_start_guard_utilization_shedding_stage_breach_and_rollback() {
        let curve = beta_push_default(HashDomainTag::Sha1);
        let stable_arrival = ArrivalCurve::new(2_000, 500); // r=2_000 < R_e2e (~5_825)
        let mut monitor =
            QueueSaturationMonitor::new(QueueMonitorConfig::for_push(HashDomainTag::Sha1));

        // 1. Cold-start guard: first 15 samples MUST remain WarmingUpConservative.
        for _ in 0..(COLD_START_MIN_SAMPLES - 1) {
            let cert = monitor.record(
                QueueObservation {
                    interarrival_ns: 200_000_000, // 5/s
                    service_time_ns: 50_000_000,  // 20/s -> rho = 0.25
                    sojourn_time_ns: 60_000_000,
                    observed_in_flight: 1,
                    stage_latencies_ns: vec![("combiner", 4_000_000), ("fsqlite", 30_000_000)],
                },
                &curve,
                stable_arrival,
            );
            assert_eq!(cert.status, CertificateStatus::WarmingUpConservative);
            assert_eq!(cert.shedding, SheddingAction::Admit);
        }

        // 2. 16th sample transitions to Certified!
        let cert_ok = monitor.record(
            QueueObservation {
                interarrival_ns: 200_000_000,
                service_time_ns: 50_000_000,
                sojourn_time_ns: 60_000_000,
                observed_in_flight: 1,
                stage_latencies_ns: vec![("combiner", 4_000_000), ("fsqlite", 30_000_000)],
            },
            &curve,
            stable_arrival,
        );
        assert_eq!(cert_ok.status, CertificateStatus::Certified);
        assert_eq!(cert_ok.shedding, SheddingAction::Admit);
        assert_eq!(cert_ok.metrics.rho_ppm, 250_000);
        assert!(cert_ok.to_json().contains("\"status\":\"certified\""));
        assert!(
            cert_ok
                .to_e2e_ndjson("fg witness")
                .contains("\"schema\":\"frankengit.e2e.v1\"")
        );

        // 3. Unstable arrival r >= R_e2e fails closed immediately with 503 shedding!
        let unstable_arrival = ArrivalCurve::new(curve.rate_per_sec, 100);
        let cert_unstable = monitor.certify(&curve, unstable_arrival);
        assert!(matches!(
            cert_unstable.status,
            CertificateStatus::Breached(BudgetEnvelopeBreached {
                reason: BreachReason::ArrivalInstability,
                ..
            })
        ));
        assert!(matches!(
            cert_unstable.shedding,
            SheddingAction::ShedWith503 { .. }
        ));

        // 4. Consecutive k=3 stage-latency curve breach on `fsqlite` trips shedding and names stage!
        let mut breach_cert = cert_ok;
        for _ in 0..DEFAULT_CONSECUTIVE_BREACH_K {
            breach_cert = monitor.record(
                QueueObservation {
                    interarrival_ns: 200_000_000,
                    service_time_ns: 50_000_000,
                    sojourn_time_ns: 120_000_000,
                    observed_in_flight: 1,
                    stage_latencies_ns: vec![("fsqlite", 200_000_000)], // > ~46.35ms certified bound
                },
                &curve,
                stable_arrival,
            );
        }
        assert!(matches!(
            breach_cert.status,
            CertificateStatus::Breached(BudgetEnvelopeBreached {
                stage: "fsqlite",
                reason: BreachReason::StageLatencyCurveBreached,
                ..
            })
        ));

        // 5. Saturation rho >= 0.85 triggers UtilizationSaturated + 503 shedding!
        let mut sat_mon =
            QueueSaturationMonitor::new(QueueMonitorConfig::for_push(HashDomainTag::Sha256));
        let push_256 = beta_push_default(HashDomainTag::Sha256);
        let mut last = None;
        for _ in 0..20 {
            last = Some(sat_mon.record(
                QueueObservation {
                    interarrival_ns: 100_000_000, // 10/s
                    service_time_ns: 90_000_000,  // rho = 0.90 >= 0.85
                    sojourn_time_ns: 300_000_000,
                    observed_in_flight: 3,
                    stage_latencies_ns: vec![],
                },
                &push_256,
                stable_arrival,
            ));
        }
        let sat_cert = last.unwrap();
        assert!(sat_cert.metrics.rho_ppm >= DEFAULT_RHO_MAX_PPM);
        assert!(matches!(
            sat_cert.status,
            CertificateStatus::Breached(BudgetEnvelopeBreached {
                reason: BreachReason::UtilizationSaturated,
                ..
            })
        ));
        assert!(matches!(
            sat_cert.shedding,
            SheddingAction::ShedWith503 { .. }
        ));

        // 6. One-flag rollback (`enabled = false`) disables shedding cleanly.
        let mut disabled_cfg = QueueMonitorConfig::for_clone(HashDomainTag::Sha1, 4);
        disabled_cfg.enabled = false;
        let mut disabled_mon = QueueSaturationMonitor::new(disabled_cfg);
        let clone_curve = beta_clone_default(HashDomainTag::Sha1);
        let rb = disabled_mon.record(
            QueueObservation {
                interarrival_ns: 10_000_000,
                service_time_ns: 95_000_000,
                sojourn_time_ns: 500_000_000,
                observed_in_flight: 10,
                stage_latencies_ns: vec![],
            },
            &clone_curve,
            ArrivalCurve::new(clone_curve.rate_per_sec + 100, 100),
        );
        assert_eq!(rb.status, CertificateStatus::DisabledRollback);
        assert_eq!(rb.shedding, SheddingAction::Admit);
    }

    #[test]
    fn littles_law_residual_is_near_zero_for_consistent_stationary_trace() {
        let curve = beta_clone_default(HashDomainTag::Sha1);
        let mut mon =
            QueueSaturationMonitor::new(QueueMonitorConfig::for_clone(HashDomainTag::Sha1, 4));
        // lambda = 10 req/s (interarrival = 100ms), W = 200ms -> L = lambda * W = 2.0 reqs!
        for _ in 0..24 {
            let _ = mon.record(
                QueueObservation {
                    interarrival_ns: 100_000_000,
                    service_time_ns: 150_000_000,
                    sojourn_time_ns: 200_000_000,
                    observed_in_flight: 2,
                    stage_latencies_ns: vec![],
                },
                &curve,
                ArrivalCurve::new(10_000, 1_000),
            );
        }
        let snap = mon.metrics_snapshot();
        assert_eq!(snap.littles_observed_l_milli, 2_000);
        assert_eq!(snap.littles_predicted_l_milli, 2_000);
        assert_eq!(snap.littles_residual_ppm, 0);
    }
}
