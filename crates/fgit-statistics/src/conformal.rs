//! Split conformal bounds, in exact integer arithmetic.
//!
//! Split conformal is the one distribution-free mechanism in section 33's
//! library that needs no floating point at all: the bound *is* an order
//! statistic of the calibration scores, so the only arithmetic is choosing which
//! rank to take. That choice is a ceiling division on integers, and everything
//! after it is a comparison.
//!
//! # The assumption that is usually skipped
//!
//! The rank is `ceil((n + 1) * (1 - alpha))`. When the calibration set is too
//! small for the requested miscoverage level, that rank exceeds `n` — there is
//! no such order statistic, and the honest answer is that no finite bound holds
//! at that level. The textbook convention is to return infinity, which in a
//! system with integer scores becomes "the largest score", and the caller gets a
//! bound that looks finite, looks tight, and guarantees nothing.
//!
//! That is not a corner case. At `alpha = 0.05` it bites for every calibration
//! set below 19, which is exactly the size a first integration reaches for. So
//! [`SplitConformal::new`] refuses the configuration rather than the call: the
//! failure belongs where the level and the set size are chosen, not where a
//! bound is later requested.
//!
//! # Why the caller's scores are not sorted here
//!
//! [`SplitConformal::quantile`] requires ascending input and refuses anything
//! else instead of sorting it. Sorting would be one line and would hide the
//! defect it exists to catch: a caller who passes an unsorted slice has almost
//! always passed the wrong slice — the raw observations rather than the
//! calibration scores, or a set that some earlier step failed to maintain.
//! Silently sorting turns that into a plausible number.

use std::collections::{BTreeMap, VecDeque};

use crate::e_process::{EProcess, EProcessAssumptionFailure, EProcessConfig};
use crate::fallback::{FallbackTrigger, PolicyGate, PolicySelection};
use crate::regime::{AssumptionFailure, Cusum, CusumConfig, Scaled, Shift};

/// Parts per million, the fixed-point scale for the miscoverage level.
const PARTS_PER_MILLION: u64 = 1_000_000;

/// A split conformal configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConformalConfig {
    /// Miscoverage level, in parts per million.
    ///
    /// `50_000` is the familiar `alpha = 0.05`. Integer parts-per-million rather
    /// than a float so the chosen rank is identical on every target.
    pub alpha_parts_per_million: u32,
    /// How many calibration scores will be supplied.
    pub calibration_size: u32,
}

/// Why a conformal configuration cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConformalAssumptionFailure {
    /// `alpha = 0` asks for total coverage, which no finite bound provides.
    AlphaZero,
    /// `alpha >= 1` asks for a bound that need cover nothing.
    AlphaNotBelowOne {
        /// The offered level.
        alpha_parts_per_million: u32,
    },
    /// An empty calibration set has no order statistics.
    CalibrationEmpty,
    /// The calibration set is too small for the requested level.
    ///
    /// The required rank exceeds the number of scores, so no finite bound holds
    /// at this level. Returning the largest score instead — the usual
    /// convention — produces a bound that looks finite and guarantees nothing.
    CalibrationTooSmall {
        /// The rank the level requires.
        required_rank: u64,
        /// How many scores are available.
        available: u32,
    },
}

/// Why a bound could not be computed from the scores offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ConformalRefusal {
    /// The slice length differs from the configured calibration size.
    ///
    /// The rank was chosen for a specific `n`; applying it to a different one
    /// silently changes the coverage level.
    CalibrationSizeMismatch {
        /// The configured size.
        expected: u32,
        /// The size offered.
        observed: usize,
    },
    /// The scores are not in ascending order.
    ScoresUnsorted {
        /// The index whose predecessor was larger.
        index: usize,
    },
}

/// A split conformal bound at a fixed level and calibration size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SplitConformal {
    config: ConformalConfig,
    rank: u32,
}

impl SplitConformal {
    /// Chooses the order statistic for this level, checking it exists.
    ///
    /// # Errors
    ///
    /// Returns the failed assumption. In particular
    /// [`ConformalAssumptionFailure::CalibrationTooSmall`] when the level needs
    /// more calibration scores than will be supplied.
    pub fn new(config: ConformalConfig) -> Result<Self, ConformalAssumptionFailure> {
        if config.alpha_parts_per_million == 0 {
            return Err(ConformalAssumptionFailure::AlphaZero);
        }
        if u64::from(config.alpha_parts_per_million) >= PARTS_PER_MILLION {
            return Err(ConformalAssumptionFailure::AlphaNotBelowOne {
                alpha_parts_per_million: config.alpha_parts_per_million,
            });
        }
        if config.calibration_size == 0 {
            return Err(ConformalAssumptionFailure::CalibrationEmpty);
        }

        // rank = ceil((n + 1) * (1 - alpha)), all in parts per million.
        // `ceil(a / b)` is `(a + b - 1) / b`, exact on integers.
        let keep = PARTS_PER_MILLION - u64::from(config.alpha_parts_per_million);
        let numerator = (u64::from(config.calibration_size) + 1) * keep;
        let rank = numerator.div_ceil(PARTS_PER_MILLION);

        if rank > u64::from(config.calibration_size) {
            return Err(ConformalAssumptionFailure::CalibrationTooSmall {
                required_rank: rank,
                available: config.calibration_size,
            });
        }
        // `rank <= calibration_size` was just proved, so this cannot fail.
        let rank = u32::try_from(rank).unwrap_or(config.calibration_size);
        Ok(Self { config, rank })
    }

    /// The one-based rank of the order statistic this level takes.
    #[must_use]
    pub const fn rank(self) -> u32 {
        self.rank
    }

    /// The configuration this bound was built for.
    #[must_use]
    pub const fn config(self) -> ConformalConfig {
        self.config
    }

    /// The conformal bound: the rank-th smallest calibration score.
    ///
    /// # Errors
    ///
    /// Returns [`ConformalRefusal::CalibrationSizeMismatch`] when the slice is
    /// not the configured length, or [`ConformalRefusal::ScoresUnsorted`] when
    /// it is not ascending. Neither is repaired here — see the module docs.
    pub fn quantile(self, ascending_scores: &[Scaled]) -> Result<Scaled, ConformalRefusal> {
        if ascending_scores.len() != self.config.calibration_size as usize {
            return Err(ConformalRefusal::CalibrationSizeMismatch {
                expected: self.config.calibration_size,
                observed: ascending_scores.len(),
            });
        }
        for index in 1..ascending_scores.len() {
            if ascending_scores[index - 1] > ascending_scores[index] {
                return Err(ConformalRefusal::ScoresUnsorted { index });
            }
        }
        // `rank` is one-based and `new` proved `1 <= rank <= len`.
        Ok(ascending_scores[self.rank as usize - 1])
    }
}

/// Default calibration error ceiling (`50_000 ppm` = `5%` under-coverage excess)
/// above which [`MondrianConformalGuard`] forces conservative fallback.
pub const DEFAULT_MAX_ECE_PPM: u32 = 50_000;

/// Configuration for [`MondrianConformalGuard`] (integer sliding-window
/// Mondrian conformal recalibration coupled to [`Cusum`] and [`EProcess`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MondrianConformalConfig {
    /// Target miscoverage level `alpha` in parts per million (`50_000` = `5%`).
    pub alpha_parts_per_million: u32,
    /// Maximum number of post-shift calibration residuals retained per stratum.
    pub window_size: usize,
    /// Minimum post-shift calibration residuals required before leaving fallback.
    pub min_post_shift_samples: usize,
    /// Maximum tolerated under-coverage calibration error in ppm (`DEFAULT_MAX_ECE_PPM`).
    pub max_ece_ppm: u32,
    /// Conservative bound floor applied whenever fallback is active.
    pub conservative_floor_bound: Scaled,
    /// Two-sided integer CUSUM detector coupled to each stratum's residual stream.
    pub cusum: CusumConfig,
    /// Anytime-valid Bernoulli e-process testing whether miscoverage exceeds `alpha`.
    pub e_process: EProcessConfig,
}

/// Why a [`MondrianConformalConfig`] cannot be constructed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MondrianConformalFailure {
    /// Underlying [`SplitConformal`] assumptions failed at `min_post_shift_samples`.
    Conformal(ConformalAssumptionFailure),
    /// `window_size` must be at least `min_post_shift_samples` and non-zero.
    WindowSmallerThanMinSamples {
        /// Configured sliding window size.
        window_size: usize,
        /// Minimum post-shift samples required.
        min_post_shift_samples: usize,
    },
    /// `min_post_shift_samples` exceeds `u32::MAX`.
    MinSamplesOverflow,
    /// `max_ece_ppm` must be strictly below `1_000_000`.
    InvalidMaxEcePpm(u32),
    /// Coupled [`Cusum`] assumptions failed.
    Cusum(AssumptionFailure),
    /// Coupled [`EProcess`] assumptions failed.
    EProcess(EProcessAssumptionFailure),
}

/// Deterministic decision receipt returned for each Mondrian stratum observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MondrianStepReceipt {
    /// Stratum identifier (for example, service class index).
    pub stratum: u16,
    /// Current post-shift regime epoch for this stratum (`>= 1`).
    pub regime_epoch: u64,
    /// Whether this observation triggered a CUSUM changepoint flush.
    pub changepoint_triggered: bool,
    /// Whether the coupled miscoverage e-process alarmed on this step.
    pub e_process_alarmed: bool,
    /// Whether `residual <= predicted_bound` held for this observation.
    pub observed_covered: bool,
    /// Number of clean post-shift residuals retained in the active window.
    pub post_shift_samples: usize,
    /// Empirical coverage in ppm across the active post-shift window.
    pub empirical_coverage_ppm: u32,
    /// Empirical miscoverage in ppm (`1_000_000 - empirical_coverage_ppm`).
    pub empirical_miscoverage_ppm: u32,
    /// Under-coverage calibration error `max(0, empirical_miscoverage_ppm - alpha_ppm)`.
    pub ece_ppm: u32,
    /// Active policy selection (`Candidate` or deterministic `Fallback`).
    pub selection: PolicySelection,
    /// Next-step active conformal bound (tight quantile in candidate mode,
    /// conservative `max(floor, window_max)` in fallback mode).
    pub active_bound: Scaled,
}

#[derive(Clone, Debug)]
struct StratumState {
    residuals: VecDeque<Scaled>,
    covered_history: VecDeque<bool>,
    cusum: Cusum,
    e_process: EProcess,
    regime_epoch: u64,
    active_bound: Scaled,
    gate: PolicyGate,
    last_shift: Option<Shift>,
    ece_ppm: u32,
}

impl StratumState {
    fn new(config: MondrianConformalConfig) -> Result<Self, MondrianConformalFailure> {
        let cusum = Cusum::new(config.cusum).map_err(MondrianConformalFailure::Cusum)?;
        let e_process =
            EProcess::new(config.e_process).map_err(MondrianConformalFailure::EProcess)?;
        let mut gate = PolicyGate::all_clear();
        gate.set(FallbackTrigger::SupportFailure);
        Ok(Self {
            residuals: VecDeque::with_capacity(config.window_size),
            covered_history: VecDeque::with_capacity(config.window_size),
            cusum,
            e_process,
            regime_epoch: 1,
            active_bound: config.conservative_floor_bound,
            gate,
            last_shift: None,
            ece_ppm: 0,
        })
    }

    fn reset_after_shift(
        &mut self,
        config: MondrianConformalConfig,
        new_target: Scaled,
        shift: Shift,
    ) {
        self.residuals.clear();
        self.covered_history.clear();
        self.regime_epoch = self.regime_epoch.saturating_add(1);
        self.last_shift = Some(shift);
        // Re-center CUSUM on the post-shift baseline when valid, falling back
        // to the original validated config if bounds prevent re-centering.
        let recentered = CusumConfig {
            target: new_target,
            ..config.cusum
        };
        if let Ok(fresh) = Cusum::new(recentered).or_else(|_| Cusum::new(config.cusum)) {
            self.cusum = fresh;
        }
        if let Ok(fresh_ep) = EProcess::new(config.e_process) {
            self.e_process = fresh_ep;
        }
        self.gate = PolicyGate::all_clear();
        self.gate.set(FallbackTrigger::RegimeAlarm);
    }

    fn window_max(&self, floor: Scaled) -> Scaled {
        self.residuals.iter().copied().fold(floor, Scaled::max)
    }
}

/// Integer-only sliding-window Mondrian conformal recalibrator coupled to
/// [`Cusum`] changepoint detection and [`EProcess`] miscoverage monitoring.
///
/// Reconciles the `Conformal x Changepoint (-)` tension: whenever a stratum's
/// residual distribution shifts, pre-shift calibration scores are flushed so
/// stale residuals cannot silently under-cover the new regime, and the stratum
/// falls back deterministically via [`PolicyGate`] until `min_post_shift_samples`
/// restore empirical coverage `>= 1 - alpha` within `max_ece_ppm`.
#[derive(Clone, Debug)]
pub struct MondrianConformalGuard {
    config: MondrianConformalConfig,
    strata: BTreeMap<u16, StratumState>,
}

impl MondrianConformalGuard {
    /// Builds a validated Mondrian conformal recalibrator.
    ///
    /// # Errors
    ///
    /// Returns [`MondrianConformalFailure`] if conformal rank, window size,
    /// ECE ceiling, CUSUM, or E-process assumptions fail.
    pub fn new(config: MondrianConformalConfig) -> Result<Self, MondrianConformalFailure> {
        let min_u32 = u32::try_from(config.min_post_shift_samples)
            .map_err(|_| MondrianConformalFailure::MinSamplesOverflow)?;
        let _ = SplitConformal::new(ConformalConfig {
            alpha_parts_per_million: config.alpha_parts_per_million,
            calibration_size: min_u32,
        })
        .map_err(MondrianConformalFailure::Conformal)?;
        if config.window_size == 0 || config.window_size < config.min_post_shift_samples {
            return Err(MondrianConformalFailure::WindowSmallerThanMinSamples {
                window_size: config.window_size,
                min_post_shift_samples: config.min_post_shift_samples,
            });
        }
        if u64::from(config.max_ece_ppm) >= PARTS_PER_MILLION {
            return Err(MondrianConformalFailure::InvalidMaxEcePpm(
                config.max_ece_ppm,
            ));
        }
        let _ = Cusum::new(config.cusum).map_err(MondrianConformalFailure::Cusum)?;
        let _ = EProcess::new(config.e_process).map_err(MondrianConformalFailure::EProcess)?;
        Ok(Self {
            config,
            strata: BTreeMap::new(),
        })
    }

    /// Returns the configuration in force.
    #[must_use]
    pub const fn config(&self) -> MondrianConformalConfig {
        self.config
    }

    /// Current active bound for `stratum` (conservative floor if unseen).
    #[must_use]
    pub fn current_bound(&self, stratum: u16) -> Scaled {
        self.strata
            .get(&stratum)
            .map_or(self.config.conservative_floor_bound, |s| s.active_bound)
    }

    /// Current regime epoch for `stratum` (`1` if unseen).
    #[must_use]
    pub fn regime_epoch(&self, stratum: u16) -> u64 {
        self.strata.get(&stratum).map_or(1, |s| s.regime_epoch)
    }

    /// Current policy selection for `stratum`.
    #[must_use]
    pub fn selection(&self, stratum: u16) -> PolicySelection {
        self.strata.get(&stratum).map_or(
            PolicySelection::Fallback(FallbackTrigger::SupportFailure),
            |s| s.gate.select(),
        )
    }

    /// Most recently observed under-coverage calibration error in ppm for `stratum`.
    #[must_use]
    pub fn ece_ppm(&self, stratum: u16) -> u32 {
        self.strata.get(&stratum).map_or(0, |s| s.ece_ppm)
    }

    /// Feeds one integer nonconformity residual for `stratum`, evaluating
    /// coverage against the prior active bound, checking CUSUM changepoint +
    /// E-process miscoverage + ECE calibration drift, and updating the active
    /// conformal bound deterministically.
    ///
    /// # Errors
    ///
    /// Returns [`ConformalRefusal`] only if internal sorted-window invariant
    /// validation fails (fail-closed, never silently repaired).
    pub fn observe(
        &mut self,
        stratum: u16,
        residual: Scaled,
    ) -> Result<MondrianStepReceipt, ConformalRefusal> {
        let cfg = self.config;
        let state = match self.strata.entry(stratum) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                // `new()` already proved `config` valid for Cusum & EProcess.
                let fresh = StratumState::new(cfg).unwrap_or_else(|_| {
                    unreachable!("MondrianConformalGuard::new validated config")
                });
                entry.insert(fresh)
            }
        };

        let observed_covered = residual <= state.active_bound;
        let shift = state.cusum.observe(residual);
        let ep_alarmed = match state.e_process.observe(!observed_covered) {
            Ok(step) => step.alarmed(),
            Err(_) => true,
        };

        let changepoint_triggered = shift.is_some();
        if let Some(direction) = shift {
            state.reset_after_shift(cfg, residual, direction);
        }

        if state.residuals.len() == cfg.window_size {
            let _ = state.residuals.pop_front();
            let _ = state.covered_history.pop_front();
        }
        state.residuals.push_back(residual);
        // After a changepoint flush, the first post-shift score seeds the
        // conservative recalibration window rather than contaminating post-shift
        // coverage with the stale pre-shift bound.
        let window_covered = if changepoint_triggered {
            true
        } else {
            observed_covered
        };
        state.covered_history.push_back(window_covered);

        let n = state.residuals.len();
        let covered_count = state.covered_history.iter().filter(|&&c| c).count();
        let empirical_coverage_ppm = u32::try_from(
            (covered_count as u64).saturating_mul(PARTS_PER_MILLION) / (n.max(1) as u64),
        )
        .unwrap_or(1_000_000);
        let empirical_miscoverage_ppm = 1_000_000_u32.saturating_sub(empirical_coverage_ppm);
        let ece_ppm = empirical_miscoverage_ppm.saturating_sub(cfg.alpha_parts_per_million);
        state.ece_ppm = ece_ppm;

        let conservative = state.window_max(cfg.conservative_floor_bound);
        if changepoint_triggered {
            state.gate = PolicyGate::all_clear();
            state.gate.set(FallbackTrigger::RegimeAlarm);
            state.active_bound = conservative;
        } else if n < cfg.min_post_shift_samples {
            state.gate = PolicyGate::all_clear();
            state.gate.set(FallbackTrigger::SupportFailure);
            state.active_bound = conservative;
        } else if ep_alarmed || ece_ppm > cfg.max_ece_ppm {
            state.gate = PolicyGate::all_clear();
            state.gate.set(FallbackTrigger::RegimeAlarm);
            state.active_bound = conservative;
        } else {
            let mut sorted: Vec<Scaled> = state.residuals.iter().copied().collect();
            sorted.sort_unstable();
            let n_u32 = u32::try_from(n).unwrap_or(u32::MAX);
            let sc = SplitConformal::new(ConformalConfig {
                alpha_parts_per_million: cfg.alpha_parts_per_million,
                calibration_size: n_u32,
            })
            .map_err(|_| ConformalRefusal::CalibrationSizeMismatch {
                expected: n_u32,
                observed: n,
            })?;
            state.active_bound = sc.quantile(&sorted)?;
            state.gate = PolicyGate::all_clear();
        }

        Ok(MondrianStepReceipt {
            stratum,
            regime_epoch: state.regime_epoch,
            changepoint_triggered,
            e_process_alarmed: ep_alarmed,
            observed_covered,
            post_shift_samples: n,
            empirical_coverage_ppm,
            empirical_miscoverage_ppm,
            ece_ppm,
            selection: state.gate.select(),
            active_bound: state.active_bound,
        })
    }
}
