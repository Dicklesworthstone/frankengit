//! Mondrian Conformal Risk Control (CRC) + Ramdas E-Process Bridged CUSUM
//! Tail-Safe Microbatch Window Controller for [`crate::combiner::FlatCombiner`]
//! (`frankengit-x3lm`, `A6`).
//!
//! # Architecture & Zero-Leakage Composition
//!
//! 1. **Mondrian Conformal Risk Control (`fgit_statistics::conformal::MondrianConformalGuard`)**
//!    stratifies group-commit latency residuals by
//!    `(GitHashAlgorithm, PayloadSizeBucket, BatchSizeBucket)` with a bounded
//!    sliding window (`N <= 256`, `O(1)` memory) and deterministic fine -> coarse
//!    -> global stratum merge fallback when a fine stratum has fewer than
//!    `min_stratum_samples` observations. Large JSONL pushes (`> 1 MiB`) never
//!    contaminate small PR-merge conformal intervals.
//! 2. **Anytime-Valid Ramdas E-Process Bridge (`fgit_statistics::e_process`)**
//!    pairs a predictable Kelly-betting [`BoundedRatioEProcess`] (monitoring
//!    `observed_commit_us / baseline_upper_us`) with a Bernoulli tail-exceedance
//!    [`EProcess`] via [`mix_e_wealth_ppm`], bridging Mondrian CRC and two-sided
//!    integer [`fgit_statistics::regime::Cusum`] so online surveillance has zero
//!    optional-stopping calibration leakage (`P(exists t: M_t >= 1/alpha) <= alpha`).
//! 3. **Compiled Asymmetric Loss Matrix (`COMBINER_BATCHING_MATRIX`)** replaces
//!    ad-hoc heuristics with exact integer Bayesian expected-loss minimization
//!    over `{steady, bursty, io_stall}` x `{batch_large, batch_small, conservative_single_tx_shed}`,
//!    emitting SHA-256-committed [`GalaxyBrainCard`] records for both
//!    [`CardKind::ConformalBudget`] and [`CardKind::RegimeTransition`].
//! 4. **Timescale Separation (`TimescaleSeparationGuard`)** enforces
//!    `window_max_ms <= 50 ms` (Tier 1) and `>= 10x` separation against
//!    `RetryBackoffController`'s minimum backoff (`>= 250 ms`, Tier 2) at
//!    construction time so the two loops cannot resonate.
//! 5. **`fgit-witness` Overload Shedding (`QueueSaturationMonitor`)** bounds
//!    utilization (`rho <= 0.85`) and queue depth (`<= hard_queue_ceiling`),
//!    emitting typed [`OverloadShedReceipt`] (`503 Retry-After`) instead of
//!    queuing unboundedly into multi-second tail collapse (`NEG-051`).
//! 6. **Per-Slot Cancellation Semantics ([`SlotLifecycleGate`])** preserves
//!    strict Asupersync obligation accounting (`AGENTS.md §3.2/§5.2`):
//!    cancelling BEFORE authority submission aborts the [`PreparedTxnSlot`] with
//!    zero canonical mutation (`CancelledBeforeSubmission`), whereas cancelling
//!    AFTER submission settles and retains the terminal `TxId` for idempotent
//!    reconciliation (`SettledPostSubmission`).
//!
//! # Determinism & Authority Boundary
//!
//! All arithmetic is strictly fixed-point integer (`u32`/`u64`/`u128`/`i64` ppm).
//! Microbatch bounds affect ONLY physical grouping and wait-window timing —
//! never transaction ordering, conflict tie-breaks, canonical bytes, or
//! authorization.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, CardScalar, GalaxyBrainCard, GalaxyBrainCardSpec,
    GalaxyBrainRefusal,
};
use fgit_resource::SettledObligation;
use fgit_resource::kinds::{NoCandidateReason, PreparedTxnSlot, SlotAbandoned};
use fgit_statistics::composition_guard::{
    CompositionGuardRefusal, ControllerTier, MIN_TIMESCALE_SEPARATION_FACTOR, TierScheduleEntry,
    TimescaleCertificate, TimescaleSeparationGuard,
};
use fgit_statistics::conformal::{
    ConformalRefusal, DEFAULT_MAX_ECE_PPM, MondrianConformalConfig, MondrianConformalFailure,
    MondrianConformalGuard, MondrianStepReceipt,
};
use fgit_statistics::decision_core::{
    COMBINER_BATCHING_MATRIX, CounterfactualFlip, DecisionInput, DecisionOutcome, PPM_SCALE,
};
use fgit_statistics::e_process::{
    BoundedRatioAssumptionFailure, BoundedRatioEProcess, BoundedRatioEProcessConfig,
    BoundedRatioEProcessRefusal, EProcess, EProcessAssumptionFailure, EProcessConfig,
    mix_e_wealth_ppm,
};
use fgit_statistics::fallback::{FallbackTrigger, PolicyGate, PolicySelection};
use fgit_statistics::regime::{CusumConfig, Scaled};
use fgit_types::GitHashAlgorithm;
use fgit_types::identity::TxId;
use fgit_witness::network_calculus::{
    ArrivalCurve, ComposedServiceCurve, HashDomainTag, NS_PER_SEC, beta_push_default,
};
use fgit_witness::queue_monitor::{
    QueueMonitorConfig, QueueObservation, QueueSaturationMonitor, SheddingAction,
};

use crate::combiner::{BatchBounds, BatchBoundsRefusal};
use crate::lanes::{PreparedCapsule, ReservedPreparedSlot};

/// Default sliding-window size per Mondrian stratum (`O(1)` memory).
pub const DEFAULT_CALIBRATION_WINDOW: usize = 256;
/// Default conformal significance level (`alpha = 0.05` = `50_000 ppm`),
/// satisfying exact finite-sample rank feasibility `ceil((n + 1)(1 - alpha)) <= n`
/// at `n >= 20` (`DEFAULT_MIN_STRATUM_SAMPLES`).
pub const DEFAULT_CONFORMAL_ALPHA_PPM: u32 = 50_000;
/// Default e-process alarm threshold (`1 / 0.01 = 100x` = `100_000_000 ppm`).
pub const DEFAULT_EPROCESS_THRESHOLD_PPM: u128 = 100_000_000;
/// Hard upper ceiling on Tier 1 combiner flush window (`50 ms` in microseconds).
pub const MAX_COMBINER_WINDOW_US: u64 = 50_000;
/// Default Tier 1 combiner flush window (`10 ms` in microseconds, strictly inside `2..=20 ms`).
pub const DEFAULT_COMBINER_WINDOW_US: u64 = 10_000;
/// Default Tier 2 minimum retry backoff (`250 ms` in microseconds, `>= 25x` Tier 1 default).
pub const DEFAULT_RETRY_BACKOFF_MIN_US: u64 = 250_000;
/// Default `p99` latency SLO for group-commit push admission (`250 ms`).
pub const DEFAULT_PUSH_SLO_P99_US: u64 = 250_000;
/// Default hard in-flight writer queue ceiling before `fgit-witness` sheds excess load.
pub const DEFAULT_HARD_QUEUE_CEILING: u32 = 32;
/// Default canonical byte ceiling per combined microbatch (`1 MiB`).
pub const DEFAULT_BATCH_BYTE_CEILING: u64 = 1024 * 1024;
/// Default minimum observations in a fine stratum before merging to coarse/global
/// (`20` satisfies exact split-conformal rank feasibility at `alpha = 50_000 ppm`).
pub const DEFAULT_MIN_STRATUM_SAMPLES: usize = 20;
/// Default minimum global observations before leaving cold-start fallback.
pub const DEFAULT_MIN_GLOBAL_SAMPLES: usize = 20;

/// Coarse stratum ID offset inside [`MondrianConformalGuard`].
const COARSE_STRATUM_BASE: u16 = 100;
/// Global fallback stratum ID inside [`MondrianConformalGuard`].
const GLOBAL_STRATUM_ID: u16 = 200;

/// Payload size stratification preventing large JSONL pushes from contaminating
/// small PR-merge conformal intervals.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PayloadSizeBucket {
    /// Small interactive PR/branch push (`<= 64 KiB`).
    SmallPr,
    /// Medium multi-object pack push (`64 KiB + 1 ..= 1 MiB`).
    MediumPack,
    /// Large bulk / JSONL push (`> 1 MiB`).
    LargeJsonl,
}

impl PayloadSizeBucket {
    /// Classifies payload byte length into its deterministic Mondrian bucket.
    #[must_use]
    pub const fn from_bytes(bytes: u64) -> Self {
        if bytes <= 64 * 1024 {
            Self::SmallPr
        } else if bytes <= 1024 * 1024 {
            Self::MediumPack
        } else {
            Self::LargeJsonl
        }
    }

    /// Compact integer code (`0..3`).
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::SmallPr => 0,
            Self::MediumPack => 1,
            Self::LargeJsonl => 2,
        }
    }

    /// Stable lowercase slug for receipts and Galaxy-Brain cards.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SmallPr => "small_pr",
            Self::MediumPack => "medium_pack",
            Self::LargeJsonl => "large_jsonl",
        }
    }
}

/// Batch size stratification for Mondrian Conformal Risk Control.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum BatchSizeBucket {
    /// Single transaction (`1`).
    Single,
    /// Small microbatch (`2..=8`).
    SmallBatch,
    /// Medium microbatch (`9..=24`).
    MediumBatch,
    /// Large microbatch (`25..=64`).
    LargeBatch,
}

impl BatchSizeBucket {
    /// Classifies microbatch decision count into its deterministic Mondrian bucket.
    #[must_use]
    pub const fn from_batch_size(batch_size: u32) -> Self {
        if batch_size <= 1 {
            Self::Single
        } else if batch_size <= 8 {
            Self::SmallBatch
        } else if batch_size <= 24 {
            Self::MediumBatch
        } else {
            Self::LargeBatch
        }
    }

    /// Compact integer code (`0..4`).
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Single => 0,
            Self::SmallBatch => 1,
            Self::MediumBatch => 2,
            Self::LargeBatch => 3,
        }
    }

    /// Stable lowercase slug for receipts and Galaxy-Brain cards.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::SmallBatch => "small_batch",
            Self::MediumBatch => "medium_batch",
            Self::LargeBatch => "large_batch",
        }
    }
}

/// Exact Mondrian stratum key `(hash_algorithm, payload_bucket, batch_bucket)`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CombinerStratumKey {
    /// Native Git hash domain (`SHA-1` or `SHA-256`).
    pub hash_algorithm: GitHashAlgorithm,
    /// Payload size class.
    pub payload_bucket: PayloadSizeBucket,
    /// Microbatch size class.
    pub batch_bucket: BatchSizeBucket,
}

impl CombinerStratumKey {
    /// Constructs a stratum key from raw hash format, payload bytes, and batch size.
    #[must_use]
    pub const fn classify(
        hash_algorithm: GitHashAlgorithm,
        payload_bytes: u64,
        batch_size: u32,
    ) -> Self {
        Self {
            hash_algorithm,
            payload_bucket: PayloadSizeBucket::from_bytes(payload_bytes),
            batch_bucket: BatchSizeBucket::from_batch_size(batch_size),
        }
    }

    /// Dense deterministic fine stratum ID (`0..24`).
    #[must_use]
    pub const fn fine_id(self) -> u16 {
        let h = match self.hash_algorithm {
            GitHashAlgorithm::Sha1 => 0_u16,
            GitHashAlgorithm::Sha256 => 1_u16,
        };
        h * 12 + self.payload_bucket.code() * 4 + self.batch_bucket.code()
    }

    /// Dense deterministic coarse stratum ID (`100..106`), merging batch sizes
    /// within the same `(hash_algorithm, payload_bucket)` so large JSONL pushes
    /// still stay strictly isolated from small PR pushes.
    #[must_use]
    pub const fn coarse_id(self) -> u16 {
        let h = match self.hash_algorithm {
            GitHashAlgorithm::Sha1 => 0_u16,
            GitHashAlgorithm::Sha256 => 1_u16,
        };
        COARSE_STRATUM_BASE + h * 3 + self.payload_bucket.code()
    }

    /// Stable human- and machine-readable stratum label.
    #[must_use]
    pub fn label(self) -> String {
        let alg = match self.hash_algorithm {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        format!(
            "{}:{}:{}",
            alg,
            self.payload_bucket.as_str(),
            self.batch_bucket.as_str()
        )
    }

    /// Maps `GitHashAlgorithm` to `fgit-witness`'s [`HashDomainTag`].
    #[must_use]
    pub const fn witness_hash_domain(self) -> HashDomainTag {
        match self.hash_algorithm {
            GitHashAlgorithm::Sha1 => HashDomainTag::Sha1,
            GitHashAlgorithm::Sha256 => HashDomainTag::Sha256,
        }
    }
}

/// Operating mode supporting instant static rollback without restart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdaptiveCombinerMode {
    /// Active Mondrian CRC + Ramdas e-process + CUSUM + compiled loss matrix.
    Adaptive,
    /// Instant rollback to fixed deterministic [`BatchBounds`] (zero adaptation).
    StaticRollback {
        /// Fixed batch bounds applied deterministically.
        bounds: BatchBounds,
    },
}

impl AdaptiveCombinerMode {
    /// Stable lowercase mode slug for telemetry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Adaptive => "adaptive",
            Self::StaticRollback { .. } => "static_rollback",
        }
    }
}

/// Active regime inferred by the adaptive microbatch controller.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CombinerRegime {
    /// In-regime steady commits; full batching permitted.
    Steady,
    /// Elevated arrival / queue variance; smaller microbatches bound wait tail.
    Bursty,
    /// Cold-start, CUSUM shift, e-process alarm, ECE breach, or I/O stall:
    /// conservative single-tx fallback (`window = 0`, `B = 1`) + shedding active.
    ConservativeFallback,
    /// Instant static rollback engaged by operator toggle.
    StaticRollback,
}

impl CombinerRegime {
    /// Stable lowercase slug matching `frankengit.e2e.v1` telemetry expectations.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Steady => "steady",
            Self::Bursty => "bursty",
            Self::ConservativeFallback => "conservative_fallback",
            Self::StaticRollback => "static_rollback",
        }
    }
}

/// Typed refusal returned when constructing or stepping [`AdaptiveCombinerController`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AdaptiveWindowRefusal {
    /// Tier 1 combiner window violates `<= 50 ms` or `< 10x` separation vs Tier 2 retry backoff.
    TimescaleViolation(CompositionGuardRefusal),
    /// Configured combiner window exceeded the hard `50 ms` ceiling.
    WindowExceedsHardCeiling {
        /// Offered max window in microseconds.
        offered_us: u64,
        /// Hard maximum (`50_000 us`).
        maximum_us: u64,
    },
    /// Invalid numeric configuration bound.
    InvalidConfig {
        /// Field name.
        field: &'static str,
        /// Actionable explanation.
        reason: &'static str,
    },
    /// Underlying [`MondrianConformalGuard`] rejected its configuration.
    Mondrian(MondrianConformalFailure),
    /// Underlying conformal quantile check failed.
    Conformal(ConformalRefusal),
    /// Underlying [`BoundedRatioEProcess`] rejected its configuration.
    RatioEProcessConfig(BoundedRatioAssumptionFailure),
    /// Underlying [`BoundedRatioEProcess`] refused a step.
    RatioEProcessStep(BoundedRatioEProcessRefusal),
    /// Underlying Bernoulli [`EProcess`] rejected its configuration.
    BernoulliEProcessConfig(EProcessAssumptionFailure),
    /// Derived [`BatchBounds`] violated non-zero constraints.
    BatchBounds(BatchBoundsRefusal),
    /// Galaxy-Brain transparency card construction failed.
    GalaxyBrain(GalaxyBrainRefusal),
}

impl fmt::Display for AdaptiveWindowRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TimescaleViolation(err) => write!(f, "timescale separation violated: {err:?}"),
            Self::WindowExceedsHardCeiling {
                offered_us,
                maximum_us,
            } => write!(
                f,
                "combiner max window {offered_us} us exceeds hard ceiling {maximum_us} us"
            ),
            Self::InvalidConfig { field, reason } => write!(f, "invalid {field}: {reason}"),
            Self::Mondrian(err) => write!(f, "mondrian conformal config failed: {err:?}"),
            Self::Conformal(err) => write!(f, "conformal evaluation failed: {err:?}"),
            Self::RatioEProcessConfig(err) => write!(f, "ratio e-process config failed: {err:?}"),
            Self::RatioEProcessStep(err) => write!(f, "ratio e-process step failed: {err:?}"),
            Self::BernoulliEProcessConfig(err) => {
                write!(f, "bernoulli e-process config failed: {err:?}")
            }
            Self::BatchBounds(err) => write!(f, "batch bounds invalid: {err:?}"),
            Self::GalaxyBrain(err) => write!(f, "galaxy-brain card failed: {err}"),
        }
    }
}

impl std::error::Error for AdaptiveWindowRefusal {}

/// Validated configuration for [`AdaptiveCombinerController`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdaptiveWindowConfig {
    /// Operating mode (`Adaptive` or `StaticRollback`).
    pub mode: AdaptiveCombinerMode,
    /// Target conformal miscoverage level `alpha` in ppm (default `10_000` = `1%`).
    pub alpha_ppm: u32,
    /// Maximum tolerated under-coverage ECE in ppm (default `50_000` = `5%`).
    pub max_ece_ppm: u32,
    /// Bounded sliding calibration window size per stratum (default `256`).
    pub window_size: usize,
    /// Minimum observations in a fine stratum before merging to coarse (default `8`).
    pub min_stratum_samples: usize,
    /// Minimum global observations before leaving cold-start fallback (default `16`).
    pub min_global_samples: usize,
    /// Maximum Tier 1 microbatch wait window in microseconds (`2_000..=20_000` default `10_000`).
    pub max_window_us: u64,
    /// Small-batch wait window in microseconds (`<= max_window_us`, default `4_000`).
    pub small_window_us: u64,
    /// Logical tick duration in microseconds used to convert wait windows to `BatchBounds` ticks.
    pub tick_duration_us: u64,
    /// Tier 2 minimum retry backoff period in microseconds (must be `>= 10 * max_window_us`).
    pub retry_backoff_min_us: u64,
    /// `p99` group-commit latency SLO in microseconds (default `250_000` = `250 ms`).
    pub slo_p99_us: u64,
    /// Expected steady-state group-commit fsync latency target for integer CUSUM (`us`).
    pub cusum_target_us: Scaled,
    /// Integer CUSUM slack (`us`, strictly positive).
    pub cusum_slack_us: Scaled,
    /// Integer CUSUM alarm threshold (`us`, strictly positive).
    pub cusum_threshold_us: Scaled,
    /// Maximum decisions in `batch_large` action (`1..=64`, default `32`).
    pub batch_large_limit: u32,
    /// Maximum decisions in `batch_small` action (`1..=batch_large_limit`, default `8`).
    pub batch_small_limit: u32,
    /// Canonical byte ceiling per combined microbatch (default `1 MiB`).
    pub byte_ceiling: u64,
    /// Hard ceiling on in-flight queued writers before `fgit-witness` overload shedding.
    pub hard_queue_ceiling: u32,
    /// Default hash domain used to initialize the `fgit-witness` `QueueSaturationMonitor`.
    pub hash_algorithm: GitHashAlgorithm,
    /// Consecutive in-regime observations required after an alarm to clear fallback.
    pub recovery_cooldown_samples: u32,
}

impl AdaptiveWindowConfig {
    /// Production-safe default configuration for `hash_algorithm`.
    #[must_use]
    pub const fn default_for(hash_algorithm: GitHashAlgorithm) -> Self {
        Self {
            mode: AdaptiveCombinerMode::Adaptive,
            alpha_ppm: DEFAULT_CONFORMAL_ALPHA_PPM,
            max_ece_ppm: DEFAULT_MAX_ECE_PPM,
            window_size: DEFAULT_CALIBRATION_WINDOW,
            min_stratum_samples: DEFAULT_MIN_STRATUM_SAMPLES,
            min_global_samples: DEFAULT_MIN_GLOBAL_SAMPLES,
            max_window_us: DEFAULT_COMBINER_WINDOW_US,
            small_window_us: 4_000,
            tick_duration_us: 1_000,
            retry_backoff_min_us: DEFAULT_RETRY_BACKOFF_MIN_US,
            slo_p99_us: DEFAULT_PUSH_SLO_P99_US,
            cusum_target_us: 15_000,
            cusum_slack_us: 10_000,
            cusum_threshold_us: 120_000,
            batch_large_limit: 32,
            batch_small_limit: 8,
            byte_ceiling: DEFAULT_BATCH_BYTE_CEILING,
            hard_queue_ceiling: DEFAULT_HARD_QUEUE_CEILING,
            hash_algorithm,
            recovery_cooldown_samples: 8,
        }
    }

    /// Validates all numeric, conformal, CUSUM, and `>= 10x` timescale-separation bounds.
    ///
    /// # Errors
    ///
    /// Returns typed [`AdaptiveWindowRefusal`] if any invariant is violated.
    pub fn validate(&self) -> Result<TimescaleCertificate, AdaptiveWindowRefusal> {
        if self.max_window_us > MAX_COMBINER_WINDOW_US {
            return Err(AdaptiveWindowRefusal::WindowExceedsHardCeiling {
                offered_us: self.max_window_us,
                maximum_us: MAX_COMBINER_WINDOW_US,
            });
        }
        if self.max_window_us == 0 || self.small_window_us > self.max_window_us {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "small_window_us",
                reason: "must satisfy 0 < max_window_us and small_window_us <= max_window_us",
            });
        }
        if self.tick_duration_us == 0 {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "tick_duration_us",
                reason: "must be strictly positive",
            });
        }
        if self.slo_p99_us == 0 {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "slo_p99_us",
                reason: "must be strictly positive",
            });
        }
        if self.batch_large_limit == 0
            || self.batch_small_limit == 0
            || self.batch_small_limit > self.batch_large_limit
            || self.batch_large_limit > 64
        {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "batch_large_limit",
                reason: "must satisfy 1 <= batch_small_limit <= batch_large_limit <= 64",
            });
        }
        if self.byte_ceiling == 0 {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "byte_ceiling",
                reason: "must be strictly positive",
            });
        }
        if self.hard_queue_ceiling == 0 {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "hard_queue_ceiling",
                reason: "must be strictly positive",
            });
        }
        if self.min_stratum_samples == 0
            || self.min_global_samples < self.min_stratum_samples
            || self.window_size < self.min_global_samples
        {
            return Err(AdaptiveWindowRefusal::InvalidConfig {
                field: "window_size",
                reason: "must satisfy 0 < min_stratum_samples <= min_global_samples <= window_size",
            });
        }
        // Enforce Tier 1 combiner window vs Tier 2 retry backoff >= 10x separation!
        let guard = TimescaleSeparationGuard::new(MIN_TIMESCALE_SEPARATION_FACTOR)
            .map_err(AdaptiveWindowRefusal::TimescaleViolation)?;
        let schedule = [
            TierScheduleEntry {
                tier: ControllerTier::Combiner,
                tau_us: self.max_window_us,
            },
            TierScheduleEntry {
                tier: ControllerTier::RetryController,
                tau_us: self.retry_backoff_min_us,
            },
        ];
        guard
            .validate(&schedule)
            .map_err(AdaptiveWindowRefusal::TimescaleViolation)
    }
}

/// One measured group-commit observation fed into [`AdaptiveCombinerController`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitObservation {
    /// Mondrian stratum `(hash_algorithm, payload_bucket, batch_bucket)`.
    pub stratum: CombinerStratumKey,
    /// Observed wall-clock group-commit / fsync duration in microseconds.
    pub observed_commit_us: u64,
    /// Interarrival time since the preceding commit in microseconds.
    pub interarrival_us: u64,
    /// Number of transactions committed in this batch (`>= 1`).
    pub batch_size: u32,
    /// Observed queue depth at submission time.
    pub queue_depth: u32,
    /// Canonical payload bytes admitted in this commit.
    pub payload_bytes: u64,
    /// Canonical lowercase hex Git commit SHA bound into Galaxy-Brain cards
    /// (40 hex for SHA-1, 64 hex for SHA-256).
    pub git_sha: String,
    /// Deterministic trace / request correlation token.
    pub trace_id: String,
}

/// Reason `fgit-witness` overload shedding refused a new writer before authority submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverloadShedReason {
    /// Active queue depth reached or exceeded `hard_queue_ceiling`.
    HardQueueCeilingExceeded,
    /// `fgit-witness::QueueSaturationMonitor` certified saturation (`rho >= 0.85` / envelope breach).
    WitnessSaturationEnvelopeBreached,
    /// Controller is in `ConservativeFallback` (I/O stall / regime alarm) with backlog present.
    ConservativeFallbackBackpressure,
}

impl OverloadShedReason {
    /// Stable lowercase reason code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardQueueCeilingExceeded => "hard_queue_ceiling_exceeded",
            Self::WitnessSaturationEnvelopeBreached => "witness_saturation_envelope_breached",
            Self::ConservativeFallbackBackpressure => "conservative_fallback_backpressure",
        }
    }
}

/// Typed overload-shedding receipt returned when excess write load is refused fail-closed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OverloadShedReceipt {
    /// Typed shedding trigger.
    pub reason: OverloadShedReason,
    /// Suggested retry-after hint in milliseconds (`>= retry_backoff_min_us / 1000`).
    pub retry_after_ms: u64,
    /// Observed utilization `rho` in ppm from `fgit-witness::QueueSaturationMonitor`.
    pub rho_ppm: u64,
    /// Observed writer queue depth.
    pub queue_depth: u32,
    /// Hard queue ceiling configured on the controller.
    pub hard_queue_ceiling: u32,
    /// Active controller regime at the instant of shedding.
    pub regime: CombinerRegime,
    /// SHA-256 digest of the governing Galaxy-Brain card when available.
    pub card_sha256: Option<String>,
}

/// Calibration stratum fallback level selected for a Mondrian decision step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StratumMergeLevel {
    /// Fine `(hash_algorithm, payload_bucket, batch_bucket)` stratum had sufficient samples.
    Fine,
    /// Merged to coarse `(hash_algorithm, payload_bucket)` stratum.
    Coarse,
    /// Merged all the way to the global fallback stratum.
    Global,
}

impl StratumMergeLevel {
    /// Returns whether calibration merged beyond the fine stratum (`Coarse` or `Global`).
    #[must_use]
    pub const fn merged_to_coarse(self) -> bool {
        matches!(self, Self::Coarse | Self::Global)
    }

    /// Returns whether calibration merged all the way to the global fallback stratum.
    #[must_use]
    pub const fn merged_to_global(self) -> bool {
        matches!(self, Self::Global)
    }
}

/// Complete deterministic decision receipt emitted for every adaptive window update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdaptiveDecisionReceipt {
    /// Active operating mode.
    pub mode: AdaptiveCombinerMode,
    /// Active inferred regime.
    pub regime: CombinerRegime,
    /// Index of action chosen by `COMBINER_BATCHING_MATRIX` (`0`, `1`, or `2`).
    pub selected_action_index: usize,
    /// Name of action chosen (`batch_large`, `batch_small`, `conservative_single_tx_shed`).
    pub selected_action_name: &'static str,
    /// Resulting deterministic [`BatchBounds`] for `FlatCombiner`.
    pub batch_bounds: BatchBounds,
    /// Effective wait window in microseconds (`0` in conservative fallback).
    pub window_us: u64,
    /// Active Mondrian conformal upper bound in microseconds.
    pub conformal_upper_us: u64,
    /// Fine stratum key observed.
    pub stratum: CombinerStratumKey,
    /// Effective stratum ID selected after deterministic merge fallback (`0..24`, `100..106`, or `200`).
    pub effective_stratum_id: u16,
    /// Calibration stratum fallback level selected for this step.
    pub stratum_merge_level: StratumMergeLevel,
    /// Post-shift sample count backing the selected stratum.
    pub calibration_samples: usize,
    /// Empirical coverage in ppm (`0..=1_000_000`).
    pub empirical_coverage_ppm: u32,
    /// Empirical miscoverage in ppm (`1_000_000 - empirical_coverage_ppm`).
    pub empirical_miscoverage_ppm: u32,
    /// Under-coverage calibration error in ppm (`max(0, miscoverage - alpha)`).
    pub ece_ppm: u32,
    /// Anytime-valid Bernoulli e-process wealth in ppm.
    pub bernoulli_e_wealth_ppm: u128,
    /// Anytime-valid predictable [`BoundedRatioEProcess`] wealth in ppm.
    pub ratio_e_wealth_ppm: u128,
    /// Exact floored convex mixture wealth `floor((w_bern + w_ratio) / 2)` in ppm.
    pub mixed_e_wealth_ppm: u128,
    /// Whether the Ramdas e-process bridge alarmed (`>= 100_000_000 ppm`).
    pub e_process_alarmed: bool,
    /// Whether the integer CUSUM detector triggered a regime changepoint.
    pub cusum_alarmed: bool,
    /// Exact integer normalized posterior `[steady, bursty, io_stall]` summing to `1_000_000`.
    pub posterior_ppm: [u64; 3],
    /// Expected loss of the selected action in scaled integer units.
    pub expected_loss_ppm: u128,
    /// Exact counterfactual witness flipping `a*`.
    pub counterfactual: CounterfactualFlip,
    /// Current `fgit-witness` queue utilization `rho` in ppm.
    pub witness_rho_ppm: u64,
    /// Typed overload shed receipt when shedding is currently active.
    pub shed_recommendation: Option<OverloadShedReceipt>,
    /// SHA-256-committed `conformal_budget` Galaxy-Brain Transparency Card.
    pub conformal_budget_card: GalaxyBrainCard,
    /// SHA-256-committed `regime_transition` Galaxy-Brain Transparency Card (emitted on regime transitions).
    pub regime_transition_card: Option<GalaxyBrainCard>,
    /// Verified Tier 1 vs Tier 2 timescale separation certificate (`>= 10x`).
    pub timescale_certificate: TimescaleCertificate,
}

#[derive(Clone, Debug)]
struct StratumEProcessBridge {
    bernoulli: EProcess,
    ratio: BoundedRatioEProcess,
    last_bern_wealth_ppm: u128,
    last_ratio_wealth_ppm: u128,
    last_mixed_wealth_ppm: u128,
    alarmed: bool,
}

impl StratumEProcessBridge {
    fn new(alpha_ppm: u32) -> Result<Self, AdaptiveWindowRefusal> {
        // Split alpha evenly across both supermartingales (alpha / 2 each) so
        // the convex mixture retains strict Ville's inequality <= alpha.
        let comp_alpha = (alpha_ppm / 2).max(1);
        let bernoulli = EProcess::new(EProcessConfig {
            null_rate_parts_per_million: 50_000,
            bet_parts_per_million: 500_000,
            alarm_alpha_parts_per_million: comp_alpha,
        })
        .map_err(AdaptiveWindowRefusal::BernoulliEProcessConfig)?;
        // Bounded ratio X_t = min(4_000_000, observed_us * 1_000_000 / baseline_us)
        // under null E[X_t | F_{t-1}] <= 1_000_000 (no latency inflation).
        let ratio = BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
            bound_ppm: 4_000_000,
            null_mean_ppm: 1_000_000,
            alarm_alpha_parts_per_million: comp_alpha,
        })
        .map_err(AdaptiveWindowRefusal::RatioEProcessConfig)?;
        Ok(Self {
            bernoulli,
            ratio,
            last_bern_wealth_ppm: 1_000_000,
            last_ratio_wealth_ppm: 1_000_000,
            last_mixed_wealth_ppm: 1_000_000,
            alarmed: false,
        })
    }

    fn observe(
        &mut self,
        exceeded_conformal_bound: bool,
        observed_us: u64,
        baseline_us: u64,
    ) -> (u128, u128, u128, bool) {
        let bern_step = self.bernoulli.observe(exceeded_conformal_bound);
        let (bern_w, bern_alarm) = match bern_step {
            Ok(step) => (step.wealth_parts_per_million(), step.alarmed()),
            Err(_) => (DEFAULT_EPROCESS_THRESHOLD_PPM, true),
        };
        let denom = u128::from(baseline_us.max(1));
        let ratio_raw = u128::from(observed_us)
            .saturating_mul(1_000_000)
            .checked_div(denom)
            .unwrap_or(4_000_000);
        let ratio_ppm = u32::try_from(ratio_raw.min(4_000_000)).unwrap_or(4_000_000);
        let ratio_step = self.ratio.observe(ratio_ppm);
        let (ratio_w, ratio_alarm) = match ratio_step {
            Ok(step) => (step.wealth_parts_per_million, step.alarmed),
            Err(_) => (DEFAULT_EPROCESS_THRESHOLD_PPM, true),
        };
        let mixed_w = mix_e_wealth_ppm(bern_w, ratio_w);
        let alarmed = bern_alarm || ratio_alarm || mixed_w >= DEFAULT_EPROCESS_THRESHOLD_PPM;
        self.last_bern_wealth_ppm = bern_w;
        self.last_ratio_wealth_ppm = ratio_w;
        self.last_mixed_wealth_ppm = mixed_w;
        self.alarmed = alarmed;
        (bern_w, ratio_w, mixed_w, alarmed)
    }

    fn reset(&mut self, alpha_ppm: u32) {
        if let Ok(fresh) = Self::new(alpha_ppm) {
            *self = fresh;
        }
    }
}

/// Tail-safe Mondrian CRC + Ramdas E-Process + integer CUSUM + `fgit-witness`
/// microbatch window controller for [`crate::combiner::FlatCombiner`].
#[derive(Clone, Debug)]
pub struct AdaptiveCombinerController {
    config: AdaptiveWindowConfig,
    timescale_cert: TimescaleCertificate,
    mondrian: MondrianConformalGuard,
    e_bridges: BTreeMap<u16, StratumEProcessBridge>,
    witness_monitor: QueueSaturationMonitor,
    witness_curve: ComposedServiceCurve,
    active_regime: CombinerRegime,
    active_bounds: BatchBounds,
    active_window_us: u64,
    last_conformal_upper_us: u64,
    last_mixed_e_wealth_ppm: u128,
    last_witness_rho_ppm: u64,
    last_witness_shed: bool,
    observations: u64,
    regime_transitions: u64,
    shed_count: u64,
    calm_streak: u32,
    fallback_latched: bool,
    last_conformal_card_sha256: Option<String>,
    last_transition_card_sha256: Option<String>,
    last_conformal_card_json: Option<String>,
    last_transition_card_json: Option<String>,
}

impl AdaptiveCombinerController {
    /// Constructs a validated controller enforcing conformal, CUSUM, e-process,
    /// and `>= 10x` timescale-separation invariants fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`AdaptiveWindowRefusal`] if any assumption fails.
    pub fn new(config: AdaptiveWindowConfig) -> Result<Self, AdaptiveWindowRefusal> {
        let timescale_cert = config.validate()?;
        let mondrian_cfg = MondrianConformalConfig {
            alpha_parts_per_million: config.alpha_ppm,
            window_size: config.window_size,
            min_post_shift_samples: config.min_stratum_samples,
            max_ece_ppm: config.max_ece_ppm,
            conservative_floor_bound: Scaled::try_from(config.slo_p99_us).unwrap_or(Scaled::MAX),
            cusum: CusumConfig {
                target: config.cusum_target_us,
                slack: config.cusum_slack_us,
                threshold: config.cusum_threshold_us,
                max_deviation: 60_000_000,
                max_observations: 1_000_000,
            },
            e_process: EProcessConfig {
                null_rate_parts_per_million: 50_000,
                bet_parts_per_million: 400_000,
                alarm_alpha_parts_per_million: config.alpha_ppm.max(1),
            },
        };
        let mondrian =
            MondrianConformalGuard::new(mondrian_cfg).map_err(AdaptiveWindowRefusal::Mondrian)?;
        // Validate e-process bridge assumptions up front so runtime creation never fails.
        let _ = StratumEProcessBridge::new(config.alpha_ppm)?;

        let hash_domain = match config.hash_algorithm {
            GitHashAlgorithm::Sha1 => HashDomainTag::Sha1,
            GitHashAlgorithm::Sha256 => HashDomainTag::Sha256,
        };
        let witness_monitor =
            QueueSaturationMonitor::new(QueueMonitorConfig::for_push(hash_domain));
        let witness_curve = beta_push_default(hash_domain);

        let (initial_regime, initial_bounds, initial_window_us) = match config.mode {
            AdaptiveCombinerMode::Adaptive => (
                CombinerRegime::ConservativeFallback,
                BatchBounds::try_new(1, config.byte_ceiling, 0)
                    .map_err(AdaptiveWindowRefusal::BatchBounds)?,
                0,
            ),
            AdaptiveCombinerMode::StaticRollback { bounds } => (
                CombinerRegime::StaticRollback,
                bounds,
                bounds
                    .max_ready_age_ticks()
                    .saturating_mul(config.tick_duration_us),
            ),
        };

        Ok(Self {
            config,
            timescale_cert,
            mondrian,
            e_bridges: BTreeMap::new(),
            witness_monitor,
            witness_curve,
            active_regime: initial_regime,
            active_bounds: initial_bounds,
            active_window_us: initial_window_us,
            last_conformal_upper_us: config.slo_p99_us,
            last_mixed_e_wealth_ppm: 1_000_000,
            last_witness_rho_ppm: 0,
            last_witness_shed: false,
            observations: 0,
            regime_transitions: 0,
            shed_count: 0,
            calm_streak: 0,
            fallback_latched: false,
            last_conformal_card_sha256: None,
            last_transition_card_sha256: None,
            last_conformal_card_json: None,
            last_transition_card_json: None,
        })
    }

    /// Returns the active validated configuration.
    #[must_use]
    pub const fn config(&self) -> AdaptiveWindowConfig {
        self.config
    }

    /// Returns the verified Tier 1 / Tier 2 `>= 10x` timescale certificate.
    #[must_use]
    pub const fn timescale_certificate(&self) -> &TimescaleCertificate {
        &self.timescale_cert
    }

    /// Returns the current active [`BatchBounds`] for [`crate::combiner::FlatCombiner`].
    #[must_use]
    pub const fn select_batch_bounds(&self) -> BatchBounds {
        self.active_bounds
    }

    /// Current operating mode.
    #[must_use]
    pub const fn mode(&self) -> AdaptiveCombinerMode {
        self.config.mode
    }

    /// Current inferred regime.
    #[must_use]
    pub const fn regime(&self) -> CombinerRegime {
        self.active_regime
    }

    /// Current effective wait window in microseconds.
    #[must_use]
    pub const fn active_window_us(&self) -> u64 {
        self.active_window_us
    }

    /// Total number of shed admission attempts recorded.
    #[must_use]
    pub const fn shed_count(&self) -> u64 {
        self.shed_count
    }

    /// Total number of observations processed.
    #[must_use]
    pub const fn observations(&self) -> u64 {
        self.observations
    }

    /// Instant rollback / mode toggle without restarting the node.
    pub fn set_mode(&mut self, mode: AdaptiveCombinerMode) {
        self.config.mode = mode;
        match mode {
            AdaptiveCombinerMode::StaticRollback { bounds } => {
                if self.active_regime != CombinerRegime::StaticRollback {
                    self.regime_transitions = self.regime_transitions.saturating_add(1);
                }
                self.active_regime = CombinerRegime::StaticRollback;
                self.active_bounds = bounds;
                self.active_window_us = bounds
                    .max_ready_age_ticks()
                    .saturating_mul(self.config.tick_duration_us);
            }
            AdaptiveCombinerMode::Adaptive => {
                if self.active_regime == CombinerRegime::StaticRollback {
                    self.regime_transitions = self.regime_transitions.saturating_add(1);
                    self.active_regime = CombinerRegime::ConservativeFallback;
                    if let Ok(b) = BatchBounds::try_new(1, self.config.byte_ceiling, 0) {
                        self.active_bounds = b;
                    }
                    self.active_window_us = 0;
                }
            }
        }
    }

    /// Evaluates `fgit-witness` overload admission BEFORE a writer enters the
    /// authority publication path.
    ///
    /// # Errors
    ///
    /// Returns typed [`OverloadShedReceipt`] (`503 Retry-After`) when the hard
    /// queue ceiling, `fgit-witness` saturation envelope, or conservative-fallback
    /// stall backpressure ceiling is exceeded.
    pub fn check_admission(&mut self, queue_depth: u32) -> Result<(), OverloadShedReceipt> {
        let retry_after_ms = (self.config.retry_backoff_min_us / 1_000).max(250);
        if queue_depth >= self.config.hard_queue_ceiling {
            self.shed_count = self.shed_count.saturating_add(1);
            return Err(OverloadShedReceipt {
                reason: OverloadShedReason::HardQueueCeilingExceeded,
                retry_after_ms,
                rho_ppm: self.last_witness_rho_ppm,
                queue_depth,
                hard_queue_ceiling: self.config.hard_queue_ceiling,
                regime: self.active_regime,
                card_sha256: self.last_conformal_card_sha256.clone(),
            });
        }
        if matches!(
            self.config.mode,
            AdaptiveCombinerMode::StaticRollback { .. }
        ) {
            return Ok(());
        }
        if self.last_witness_shed && queue_depth > 1 {
            // One-shot backpressure shed when at least one other push is
            // already in flight or waiting (`queue_depth` includes the
            // arriving push, so `queue_depth <= 1` means a lone push behind
            // nobody — refusing it cannot shorten any queue,
            // frankengit-lone-push-refused-as-overload-ui81z). Clear the latch
            // on refusal so the next probe can re-measure stall recovery.
            self.last_witness_shed = false;
            self.shed_count = self.shed_count.saturating_add(1);
            return Err(OverloadShedReceipt {
                reason: OverloadShedReason::WitnessSaturationEnvelopeBreached,
                retry_after_ms,
                rho_ppm: self.last_witness_rho_ppm,
                queue_depth,
                hard_queue_ceiling: self.config.hard_queue_ceiling,
                regime: self.active_regime,
                card_sha256: self.last_conformal_card_sha256.clone(),
            });
        }
        if self.fallback_latched && queue_depth >= (self.config.hard_queue_ceiling / 2).max(2) {
            self.shed_count = self.shed_count.saturating_add(1);
            return Err(OverloadShedReceipt {
                reason: OverloadShedReason::ConservativeFallbackBackpressure,
                retry_after_ms,
                rho_ppm: self.last_witness_rho_ppm,
                queue_depth,
                hard_queue_ceiling: self.config.hard_queue_ceiling,
                regime: self.active_regime,
                card_sha256: self.last_conformal_card_sha256.clone(),
            });
        }
        Ok(())
    }

    /// Absorbs one measured commit observation, updates Mondrian CRC (fine,
    /// coarse, and global strata), steps the Ramdas e-process bridge + CUSUM +
    /// `fgit-witness` `QueueSaturationMonitor`, selects the next microbatch
    /// action via compiled [`COMBINER_BATCHING_MATRIX`], and emits SHA-256-committed
    /// Galaxy-Brain cards.
    ///
    /// # Errors
    ///
    /// Returns [`AdaptiveWindowRefusal`] if conformal, bounds, or card invariants fail.
    pub fn observe_and_select(
        &mut self,
        obs: &CommitObservation,
    ) -> Result<AdaptiveDecisionReceipt, AdaptiveWindowRefusal> {
        self.observations = self.observations.saturating_add(1);
        let obs_scaled = Scaled::try_from(obs.observed_commit_us).unwrap_or(Scaled::MAX);

        // 1. Update fine, coarse, and global Mondrian strata so fine buckets
        //    never starve while large JSONL payloads stay isolated from small PRs.
        let fine_id = obs.stratum.fine_id();
        let coarse_id = obs.stratum.coarse_id();
        let fine_rec = self
            .mondrian
            .observe(fine_id, obs_scaled)
            .map_err(AdaptiveWindowRefusal::Conformal)?;
        let coarse_rec = self
            .mondrian
            .observe(coarse_id, obs_scaled)
            .map_err(AdaptiveWindowRefusal::Conformal)?;
        let global_rec = self
            .mondrian
            .observe(GLOBAL_STRATUM_ID, obs_scaled)
            .map_err(AdaptiveWindowRefusal::Conformal)?;

        // Deterministic stratum merge hierarchy: fine -> coarse -> global.
        let (selected_rec, stratum_merge_level) =
            if fine_rec.post_shift_samples >= self.config.min_stratum_samples {
                (fine_rec, StratumMergeLevel::Fine)
            } else if coarse_rec.post_shift_samples >= self.config.min_stratum_samples {
                (coarse_rec, StratumMergeLevel::Coarse)
            } else {
                (global_rec, StratumMergeLevel::Global)
            };
        let merged_to_coarse = stratum_merge_level.merged_to_coarse();
        let merged_to_global = stratum_merge_level.merged_to_global();

        let conformal_upper_us = u64::try_from(selected_rec.active_bound.max(1)).unwrap_or(1);

        // 2. Step the anytime-valid Ramdas e-process bridge per coarse stratum
        //    (preventing large JSONL bursts from triggering false alarms on small PRs).
        let alpha_ppm = self.config.alpha_ppm;
        let bridge = match self.e_bridges.entry(coarse_id) {
            std::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::btree_map::Entry::Vacant(e) => {
                let fresh = StratumEProcessBridge::new(alpha_ppm)?;
                e.insert(fresh)
            }
        };
        let baseline_us = u64::try_from(self.config.cusum_target_us.max(1))
            .unwrap_or(1)
            .max(conformal_upper_us.min(self.config.slo_p99_us));
        let exceeded =
            !selected_rec.observed_covered || obs.observed_commit_us > self.config.slo_p99_us;
        let (bern_w, ratio_w, mixed_w, bridge_alarmed) =
            bridge.observe(exceeded, obs.observed_commit_us, baseline_us);

        let cusum_alarmed = selected_rec.changepoint_triggered
            || fine_rec.changepoint_triggered
            || coarse_rec.changepoint_triggered;
        let e_process_alarmed = bridge_alarmed || selected_rec.e_process_alarmed;

        // Track latched fallback and clean post-spike recovery cooldown.
        let in_regime_now = !cusum_alarmed
            && !e_process_alarmed
            && obs.observed_commit_us <= self.config.slo_p99_us
            && selected_rec.ece_ppm <= self.config.max_ece_ppm;
        if cusum_alarmed || e_process_alarmed || obs.observed_commit_us > self.config.slo_p99_us {
            self.fallback_latched = true;
            self.calm_streak = 0;
        } else if self.fallback_latched && in_regime_now {
            self.calm_streak = self.calm_streak.saturating_add(1);
            if self.calm_streak >= self.config.recovery_cooldown_samples {
                self.fallback_latched = false;
                self.calm_streak = 0;
                if let Some(b) = self.e_bridges.get_mut(&coarse_id) {
                    b.reset(self.config.alpha_ppm);
                }
                self.witness_monitor.reset();
            }
        }

        // 3. Feed real latency & occupancy into `fgit-witness::QueueSaturationMonitor`.
        let interarrival_ns = obs.interarrival_us.max(1).saturating_mul(1_000);
        let service_ns = obs.observed_commit_us.max(1).saturating_mul(1_000);
        let rate_per_sec = u64::try_from(
            u128::from(NS_PER_SEC)
                .checked_div(u128::from(interarrival_ns))
                .unwrap_or(1)
                .max(1),
        )
        .unwrap_or(u64::MAX);
        let arrival = ArrivalCurve {
            burst: u64::from(obs.queue_depth.max(1)),
            rate_per_sec,
        };
        let witness_cert = self.witness_monitor.record(
            QueueObservation {
                interarrival_ns,
                service_time_ns: service_ns,
                sojourn_time_ns: service_ns,
                observed_in_flight: u64::from(obs.queue_depth.max(1)),
                stage_latencies_ns: vec![("fsqlite_commit", service_ns)],
            },
            &self.witness_curve,
            arrival,
        );
        self.last_witness_rho_ppm = witness_cert.metrics.rho_ppm;
        let sustained_stall_alarm = self.observations >= 12
            && obs.observed_commit_us > self.config.slo_p99_us
            && (cusum_alarmed
                || e_process_alarmed
                || selected_rec.ece_ppm > self.config.max_ece_ppm);
        self.last_witness_shed =
            matches!(witness_cert.shedding, SheddingAction::ShedWith503 { .. })
                || sustained_stall_alarm;

        // 4. Construct exact integer posterior `[steady, bursty, io_stall]` summing to 1_000_000.
        let posterior_ppm = compute_integer_regime_posterior(RegimePosteriorInputs {
            obs,
            rec: &selected_rec,
            conformal_upper_us,
            slo_p99_us: self.config.slo_p99_us,
            mixed_e_wealth_ppm: mixed_w,
            cusum_alarmed,
            e_process_alarmed,
            fallback_latched: self.fallback_latched,
            witness_rho_ppm: self.last_witness_rho_ppm,
            hard_queue_ceiling: self.config.hard_queue_ceiling,
        });

        let mut gate = PolicyGate::all_clear();
        if cusum_alarmed || e_process_alarmed || self.fallback_latched {
            gate.set(FallbackTrigger::RegimeAlarm);
        } else if selected_rec.ece_ppm > self.config.max_ece_ppm
            || !matches!(selected_rec.selection, PolicySelection::Candidate)
        {
            gate.set(FallbackTrigger::SupportFailure);
        }
        let policy_selection = gate.select();

        let cal_samples_u64 = u64::try_from(selected_rec.post_shift_samples).unwrap_or(u64::MAX);
        let min_cal_u64 = u64::try_from(self.config.min_stratum_samples).unwrap_or(u64::MAX);
        let decision: DecisionOutcome = COMBINER_BATCHING_MATRIX.evaluate(DecisionInput {
            posterior_ppm: &posterior_ppm,
            calibration_samples: cal_samples_u64,
            min_calibration_samples: min_cal_u64,
            policy_selection,
        });
        let selected_expected_loss_ppm = decision
            .expected_losses_ppm
            .get(decision.action_index)
            .copied()
            .unwrap_or(0);

        let prev_regime = self.active_regime;
        let (next_regime, next_bounds, next_window_us) = match self.config.mode {
            AdaptiveCombinerMode::StaticRollback { bounds } => (
                CombinerRegime::StaticRollback,
                bounds,
                bounds
                    .max_ready_age_ticks()
                    .saturating_mul(self.config.tick_duration_us),
            ),
            AdaptiveCombinerMode::Adaptive => match decision.action_index {
                0 => {
                    let ticks = (self.config.max_window_us / self.config.tick_duration_us).max(1);
                    let bounds = BatchBounds::try_new(
                        self.config.batch_large_limit,
                        self.config.byte_ceiling,
                        ticks,
                    )
                    .map_err(AdaptiveWindowRefusal::BatchBounds)?;
                    (CombinerRegime::Steady, bounds, self.config.max_window_us)
                }
                1 => {
                    let ticks = (self.config.small_window_us / self.config.tick_duration_us).max(1);
                    let bounds = BatchBounds::try_new(
                        self.config.batch_small_limit,
                        self.config.byte_ceiling,
                        ticks,
                    )
                    .map_err(AdaptiveWindowRefusal::BatchBounds)?;
                    (CombinerRegime::Bursty, bounds, self.config.small_window_us)
                }
                _ => {
                    let bounds = BatchBounds::try_new(1, self.config.byte_ceiling, 0)
                        .map_err(AdaptiveWindowRefusal::BatchBounds)?;
                    (CombinerRegime::ConservativeFallback, bounds, 0)
                }
            },
        };

        self.active_regime = next_regime;
        self.active_bounds = next_bounds;
        self.active_window_us = next_window_us;
        self.last_conformal_upper_us = conformal_upper_us;
        self.last_mixed_e_wealth_ppm = mixed_w;

        let obj_fmt = match obs.stratum.hash_algorithm {
            GitHashAlgorithm::Sha1 => "sha1",
            GitHashAlgorithm::Sha256 => "sha256",
        };
        let sanitized_sha = normalize_git_sha(&obs.git_sha, obj_fmt);
        let trace_id = if obs.trace_id.is_empty() {
            format!("combiner-step-{}", self.observations)
        } else {
            obs.trace_id.clone()
        };
        let policy_id = COMBINER_BATCHING_MATRIX.policy_id_hex();
        let evidence_links = ArtifactGraphLinks::try_new(
            "CLM-COMBINER-ADAPTIVE-WINDOW",
            format!("ev-combiner-{}", self.observations),
            policy_id,
            trace_id,
            sanitized_sha,
            obj_fmt,
        )
        .map_err(AdaptiveWindowRefusal::GalaxyBrain)?;

        // 5. Emit SHA-256-committed `conformal_budget` Galaxy-Brain Card.
        let mut cb_values = BTreeMap::new();
        cb_values.insert("stratum".into(), CardScalar::Text(obs.stratum.label()));
        cb_values.insert(
            "effective_stratum_id".into(),
            CardScalar::Unsigned(u128::from(selected_rec.stratum)),
        );
        cb_values.insert(
            "merged_to_coarse".into(),
            CardScalar::Bool(merged_to_coarse),
        );
        cb_values.insert(
            "merged_to_global".into(),
            CardScalar::Bool(merged_to_global),
        );
        cb_values.insert(
            "calibration_samples".into(),
            CardScalar::Unsigned(u128::try_from(selected_rec.post_shift_samples).unwrap_or(0)),
        );
        cb_values.insert(
            "conformal_upper_us".into(),
            CardScalar::Unsigned(u128::from(conformal_upper_us)),
        );
        cb_values.insert(
            "slo_p99_us".into(),
            CardScalar::Unsigned(u128::from(self.config.slo_p99_us)),
        );
        cb_values.insert(
            "empirical_coverage_ppm".into(),
            CardScalar::Unsigned(u128::from(selected_rec.empirical_coverage_ppm)),
        );
        cb_values.insert(
            "ece_ppm".into(),
            CardScalar::Unsigned(u128::from(selected_rec.ece_ppm)),
        );
        cb_values.insert("mixed_e_wealth_ppm".into(), CardScalar::Unsigned(mixed_w));
        cb_values.insert(
            "selected_action".into(),
            CardScalar::Text(decision.action_name.to_owned()),
        );
        cb_values.insert(
            "batch_limit".into(),
            CardScalar::Unsigned(u128::from(next_bounds.max_decisions())),
        );
        cb_values.insert(
            "window_us".into(),
            CardScalar::Unsigned(u128::from(next_window_us)),
        );
        cb_values.insert(
            "witness_rho_ppm".into(),
            CardScalar::Unsigned(u128::from(self.last_witness_rho_ppm)),
        );

        let conformal_budget_card = GalaxyBrainCard::build(GalaxyBrainCardSpec {
            card_kind: CardKind::ConformalBudget,
            title: "FlatCombiner Mondrian CRC + E-Process Microbatch Budget".into(),
            equation: CardKind::ConformalBudget.default_equation().into(),
            substituted: format!(
                "stratum={} q_hat={}us <= slo={}us | cov={}ppm ece={}ppm E_mix={}ppm -> a*={} (B={}, w={}us)",
                obs.stratum.label(),
                conformal_upper_us,
                self.config.slo_p99_us,
                selected_rec.empirical_coverage_ppm,
                selected_rec.ece_ppm,
                mixed_w,
                decision.action_name,
                next_bounds.max_decisions(),
                next_window_us
            ),
            values: cb_values,
            intuition: COMBINER_BATCHING_MATRIX.intuition.into(),
            assumptions: vec![
                format!(
                    "Mondrian CRC stratified by (hash_alg, payload_bucket, batch_bucket) with alpha={} ppm and max_ece={} ppm",
                    self.config.alpha_ppm, self.config.max_ece_ppm
                ),
                "Anytime-valid Ramdas betting e-process (Bernoulli + BoundedRatio convex mixture) guards optional-stopping calibration leakage".into(),
                format!(
                    "Timescale separation >= 10x certified: Tier1={}us << Tier2={}us",
                    self.config.max_window_us, self.config.retry_backoff_min_us
                ),
                "Microbatch bounds tune physical grouping only; canonical TxId ordering and authority CAS remain strictly invariant".into(),
            ],
            counterfactual: decision.counterfactual.describe(decision.action_name),
            evidence_links: evidence_links.clone(),
        })
        .map_err(AdaptiveWindowRefusal::GalaxyBrain)?;

        self.last_conformal_card_sha256 = Some(conformal_budget_card.card_sha256.clone());
        self.last_conformal_card_json = Some(conformal_budget_card.to_canonical_json());

        // 6. Emit `regime_transition` Galaxy-Brain Card whenever regime transitions OR alarms fire.
        let regime_transition_card = if next_regime != prev_regime
            || cusum_alarmed
            || e_process_alarmed
        {
            if next_regime != prev_regime {
                self.regime_transitions = self.regime_transitions.saturating_add(1);
            }
            let mut rt_values = BTreeMap::new();
            rt_values.insert(
                "from_regime".into(),
                CardScalar::Text(prev_regime.as_str().into()),
            );
            rt_values.insert(
                "to_regime".into(),
                CardScalar::Text(next_regime.as_str().into()),
            );
            rt_values.insert("cusum_alarmed".into(), CardScalar::Bool(cusum_alarmed));
            rt_values.insert(
                "e_process_alarmed".into(),
                CardScalar::Bool(e_process_alarmed),
            );
            rt_values.insert(
                "bernoulli_e_wealth_ppm".into(),
                CardScalar::Unsigned(bern_w),
            );
            rt_values.insert("ratio_e_wealth_ppm".into(), CardScalar::Unsigned(ratio_w));
            rt_values.insert("mixed_e_wealth_ppm".into(), CardScalar::Unsigned(mixed_w));
            rt_values.insert(
                "observed_commit_us".into(),
                CardScalar::Unsigned(u128::from(obs.observed_commit_us)),
            );
            rt_values.insert(
                "regime_epoch".into(),
                CardScalar::Unsigned(u128::from(selected_rec.regime_epoch)),
            );
            let card = GalaxyBrainCard::build(GalaxyBrainCardSpec {
                card_kind: CardKind::RegimeTransition,
                title: "FlatCombiner E-Process Bridged CUSUM Regime Transition".into(),
                equation: CardKind::RegimeTransition.default_equation().into(),
                substituted: format!(
                    "{} -> {} (epoch={}, obs={}us, cusum_alarm={}, e_alarm={}, E_mix={}ppm)",
                    prev_regime.as_str(),
                    next_regime.as_str(),
                    selected_rec.regime_epoch,
                    obs.observed_commit_us,
                    cusum_alarmed,
                    e_process_alarmed,
                    mixed_w
                ),
                values: rt_values,
                intuition: "Integer CUSUM + Ramdas betting e-process flushes stale pre-shift residuals and latches conservative single-tx fallback before p99 collapses.".into(),
                assumptions: vec![
                    format!(
                        "Two-sided integer CUSUM (target={}us, slack={}us, threshold={}us) uses zero division and zero floats",
                        self.config.cusum_target_us, self.config.cusum_slack_us, self.config.cusum_threshold_us
                    ),
                    format!(
                        "Recovery requires {} consecutive in-regime observations within SLO and ECE ceiling",
                        self.config.recovery_cooldown_samples
                    ),
                ],
                counterfactual: decision.counterfactual.describe(decision.action_name),
                evidence_links,
            })
            .map_err(AdaptiveWindowRefusal::GalaxyBrain)?;
            self.last_transition_card_sha256 = Some(card.card_sha256.clone());
            self.last_transition_card_json = Some(card.to_canonical_json());
            Some(card)
        } else {
            None
        };

        let shed_recommendation = if obs.queue_depth >= self.config.hard_queue_ceiling {
            Some(OverloadShedReceipt {
                reason: OverloadShedReason::HardQueueCeilingExceeded,
                retry_after_ms: (self.config.retry_backoff_min_us / 1_000).max(250),
                rho_ppm: self.last_witness_rho_ppm,
                queue_depth: obs.queue_depth,
                hard_queue_ceiling: self.config.hard_queue_ceiling,
                regime: next_regime,
                card_sha256: self.last_conformal_card_sha256.clone(),
            })
        } else if self.last_witness_shed && obs.queue_depth > 1 {
            Some(OverloadShedReceipt {
                reason: OverloadShedReason::WitnessSaturationEnvelopeBreached,
                retry_after_ms: (self.config.retry_backoff_min_us / 1_000).max(250),
                rho_ppm: self.last_witness_rho_ppm,
                queue_depth: obs.queue_depth,
                hard_queue_ceiling: self.config.hard_queue_ceiling,
                regime: next_regime,
                card_sha256: self.last_conformal_card_sha256.clone(),
            })
        } else {
            None
        };

        Ok(AdaptiveDecisionReceipt {
            mode: self.config.mode,
            regime: next_regime,
            selected_action_index: decision.action_index,
            selected_action_name: decision.action_name,
            batch_bounds: next_bounds,
            window_us: next_window_us,
            conformal_upper_us,
            stratum: obs.stratum,
            effective_stratum_id: selected_rec.stratum,
            stratum_merge_level,
            calibration_samples: selected_rec.post_shift_samples,
            empirical_coverage_ppm: selected_rec.empirical_coverage_ppm,
            empirical_miscoverage_ppm: selected_rec.empirical_miscoverage_ppm,
            ece_ppm: selected_rec.ece_ppm,
            bernoulli_e_wealth_ppm: bern_w,
            ratio_e_wealth_ppm: ratio_w,
            mixed_e_wealth_ppm: mixed_w,
            e_process_alarmed,
            cusum_alarmed,
            posterior_ppm,
            expected_loss_ppm: selected_expected_loss_ppm,
            counterfactual: decision.counterfactual,
            witness_rho_ppm: self.last_witness_rho_ppm,
            shed_recommendation,
            conformal_budget_card,
            regime_transition_card,
            timescale_certificate: self.timescale_cert.clone(),
        })
    }

    /// Deterministic canonical JSON telemetry snapshot for `frankengit.e2e.v1`
    /// observability (strictly derived, never canonical authority).
    #[must_use]
    pub fn snapshot_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = write!(
            out,
            "{{\"schema\":\"frankengit.adaptive-combiner-telemetry.v1\",\
\"mode\":\"{}\",\
\"regime\":\"{}\",\
\"batch_limit\":{},\
\"byte_ceiling\":{},\
\"window_us\":{},\
\"conformal_upper_us\":{},\
\"mixed_e_wealth_ppm\":{},\
\"witness_rho_ppm\":{},\
\"hard_queue_ceiling\":{},\
\"observations\":{},\
\"regime_transitions\":{},\
\"shed_count\":{},\
\"timescale_min_ratio_milli\":{}",
            self.config.mode.as_str(),
            self.active_regime.as_str(),
            self.active_bounds.max_decisions(),
            self.active_bounds.max_canonical_bytes(),
            self.active_window_us,
            self.last_conformal_upper_us,
            self.last_mixed_e_wealth_ppm,
            self.last_witness_rho_ppm,
            self.config.hard_queue_ceiling,
            self.observations,
            self.regime_transitions,
            self.shed_count,
            self.timescale_cert.min_observed_ratio_milli
        );
        if let Some(ref sha) = self.last_conformal_card_sha256 {
            let _ = write!(out, ",\"last_conformal_card_sha256\":\"{sha}\"");
        } else {
            out.push_str(",\"last_conformal_card_sha256\":null");
        }
        if let Some(ref sha) = self.last_transition_card_sha256 {
            let _ = write!(out, ",\"last_transition_card_sha256\":\"{sha}\"");
        } else {
            out.push_str(",\"last_transition_card_sha256\":null");
        }
        if let Some(ref card) = self.last_conformal_card_json {
            let _ = write!(out, ",\"last_conformal_card\":{card}");
        } else {
            out.push_str(",\"last_conformal_card\":null");
        }
        if let Some(ref card) = self.last_transition_card_json {
            let _ = write!(out, ",\"last_transition_card\":{card}");
        } else {
            out.push_str(",\"last_transition_card\":null");
        }
        out.push('}');
        out
    }
}

struct RegimePosteriorInputs<'a> {
    obs: &'a CommitObservation,
    rec: &'a MondrianStepReceipt,
    conformal_upper_us: u64,
    slo_p99_us: u64,
    mixed_e_wealth_ppm: u128,
    cusum_alarmed: bool,
    e_process_alarmed: bool,
    fallback_latched: bool,
    witness_rho_ppm: u64,
    hard_queue_ceiling: u32,
}

fn compute_integer_regime_posterior(inputs: RegimePosteriorInputs<'_>) -> [u64; 3] {
    // States: [0: steady, 1: bursty, 2: io_stall], always summing to PPM_SCALE = 1_000_000.
    let slo = inputs.slo_p99_us.max(1);
    let mut io_stall: u64 = 20_000;
    if inputs.cusum_alarmed || inputs.e_process_alarmed || inputs.fallback_latched {
        io_stall = io_stall.saturating_add(750_000);
    }
    if inputs.obs.observed_commit_us > slo || inputs.conformal_upper_us > slo {
        io_stall = io_stall.saturating_add(500_000);
    } else if inputs.obs.observed_commit_us.saturating_mul(2) > slo {
        io_stall = io_stall.saturating_add(150_000);
    }
    if inputs.mixed_e_wealth_ppm >= 10_000_000 {
        io_stall = io_stall.saturating_add(200_000);
    }
    if inputs.rec.ece_ppm > DEFAULT_MAX_ECE_PPM {
        io_stall = io_stall.saturating_add(250_000);
    }
    io_stall = io_stall.min(920_000);

    let remaining = PPM_SCALE.saturating_sub(io_stall);
    let queue_pressure = inputs.obs.queue_depth >= (inputs.hard_queue_ceiling / 4).max(4)
        || inputs.witness_rho_ppm >= 600_000;
    let bursty = if queue_pressure {
        (remaining * 700_000) / PPM_SCALE
    } else if inputs.obs.queue_depth >= 2 {
        (remaining * 200_000) / PPM_SCALE
    } else {
        (remaining * 80_000) / PPM_SCALE
    };
    let steady = remaining.saturating_sub(bursty);
    [steady, bursty, io_stall]
}

fn normalize_git_sha(raw: &str, object_format: &str) -> String {
    let expected = if object_format == "sha256" { 64 } else { 40 };
    let lower = raw.to_ascii_lowercase();
    if lower.len() == expected
        && lower
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        lower
    } else {
        "0".repeat(expected)
    }
}

/// Deterministic outcome of cancelling a queued or submitted combiner slot
/// (`AGENTS.md §3.2/§5.2`, `INV-002`).
#[derive(Debug)]
pub enum SlotCancellationOutcome {
    /// Caller cancelled BEFORE the combiner dequeued the slot for authority
    /// submission: the [`PreparedTxnSlot`] obligation is aborted cleanly with
    /// zero canonical mutation.
    CancelledBeforeSubmission {
        /// Cancelled transaction identity.
        tx_id: TxId,
        /// Queue depth after releasing the slot.
        released_queue_depth: u32,
        /// Settled obligation proving zero leaked slot obligations.
        settled_obligation: SettledObligation<PreparedTxnSlot>,
    },
    /// Caller cancelled AFTER authority submission had already begun: the
    /// batch completes cleanly and retains the terminal `TxId` outcome so
    /// client retry reconciles without fabrication or lost writes (`INV-002`).
    SettledPostSubmission {
        /// Transaction identity whose terminal decision must be reconciled.
        tx_id: TxId,
        /// Always `true`: caller retry must reconcile the terminal outcome.
        reconcile_required: bool,
    },
}

/// Per-slot Asupersync cancellation lifecycle tracker enforcing the exact
/// pre-submission vs post-submission boundary (`AGENTS.md §3.2/§5.2`).
#[derive(Debug, Default)]
pub struct SlotLifecycleGate {
    queued: BTreeMap<TxId, (PreparedCapsule, ReservedPreparedSlot)>,
    submitted: BTreeSet<TxId>,
    settled: BTreeSet<TxId>,
}

impl SlotLifecycleGate {
    /// Creates an empty slot lifecycle gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Current number of slots queued prior to authority submission.
    #[must_use]
    pub fn queued_depth(&self) -> u32 {
        u32::try_from(self.queued.len()).unwrap_or(u32::MAX)
    }

    /// Number of slots currently in flight after authority submission.
    #[must_use]
    pub fn submitted_count(&self) -> usize {
        self.submitted.len()
    }

    /// Number of post-submission slots settled and retained for reconciliation.
    #[must_use]
    pub fn settled_count(&self) -> usize {
        self.settled.len()
    }

    /// Enqueues a prepared capsule together with its owned [`ReservedPreparedSlot`].
    pub fn enqueue(&mut self, capsule: PreparedCapsule, slot: ReservedPreparedSlot) {
        let tx_id = capsule.transaction_id();
        self.queued.insert(tx_id, (capsule, slot));
    }

    /// Marks up to `limit` queued slots (in canonical `TxId` order) as dequeued
    /// for authority submission, handing their owned slots to the caller.
    pub fn begin_submission(
        &mut self,
        limit: usize,
    ) -> Vec<(PreparedCapsule, ReservedPreparedSlot)> {
        let keys: Vec<TxId> = self.queued.keys().copied().take(limit).collect();
        let mut out = Vec::with_capacity(keys.len());
        for tx_id in keys {
            if let Some(entry) = self.queued.remove(&tx_id) {
                self.submitted.insert(tx_id);
                out.push(entry);
            }
        }
        out
    }

    /// Records that a previously submitted transaction settled cleanly in authority.
    pub fn mark_settled(&mut self, tx_id: TxId) {
        self.submitted.remove(&tx_id);
        self.settled.insert(tx_id);
    }

    /// Handles cooperative cancellation for `tx_id`:
    /// - If still queued pre-submission -> aborts [`PreparedTxnSlot`] immediately
    ///   with zero canonical mutation.
    /// - If already submitted or settled -> NEVER fabricates rollback; retains
    ///   `tx_id` for idempotent retry reconciliation (`INV-002`).
    pub fn cancel(&mut self, tx_id: TxId) -> Option<SlotCancellationOutcome> {
        if let Some((_capsule, slot)) = self.queued.remove(&tx_id) {
            let settled_obligation = slot.abort_unused(SlotAbandoned {
                reason: NoCandidateReason::Cancelled,
            });
            return Some(SlotCancellationOutcome::CancelledBeforeSubmission {
                tx_id,
                released_queue_depth: self.queued_depth(),
                settled_obligation,
            });
        }
        if self.submitted.contains(&tx_id) || self.settled.contains(&tx_id) {
            return Some(SlotCancellationOutcome::SettledPostSubmission {
                tx_id,
                reconcile_required: true,
            });
        }
        None
    }
}
