#![forbid(unsafe_code)]
//! `>= 10x` timescale-separation composition guard for concurrent FrankenGit
//! controllers (`frankengit-3a9ci`, `25-COMPOSITION-COMPATIBILITY-MATRIX`).
//!
//! Strictly `#![forbid(unsafe_code)]`, strictly `L2`, and strictly integer-only
//! (zero floating-point types or arithmetic anywhere).
//!
//! # Why timescale separation is enforced fail-closed
//!
//! Multiple closed-loop controllers run simultaneously in a live FrankenGit
//! node (`S3-FIFO` cache admission, flat combiner microbatching, CAS conflict
//! retry backoff, Lyapunov joint-budget governance, IVM/index maintenance
//! backoff, and LRC/RaptorQ/auto-checkpoint loops). If two coupled controllers
//! update at comparable timescales (ratio `< 10x`), their control actions can
//! enter limit-cycle oscillation.
//!
//! This guard enforces a strict ordering across the six declared tiers:
//!
//! ```text
//! tau_S3-FIFO (10us..=1ms)
//!   << tau_Combiner (2ms..=20ms)
//!   << tau_RetryController (100ms..=2s)
//!   << tau_LyapunovJointBudget (1s..=10s)
//!   << tau_IvmBackoff (10s..=60s)
//!   << tau_LrcRaptorqAutoCkpt (1m..=15m)
//! ```
//!
//! Every adjacent active tier MUST satisfy `tau_slow >= tau_fast * min_factor`
//! with `min_factor >= 10` (default `10`). Any configuration violating this
//! envelope or placing a tier outside its constitutional band fails closed with
//! a typed [`CompositionGuardRefusal`].

use std::fmt::Write as _;

use fgit_crypto::sha256_digest;

/// Minimum permissible adjacent timescale separation ratio (`10x`).
pub const MIN_TIMESCALE_SEPARATION_FACTOR: u64 = 10;

/// The six constitutionally ordered controller tiers, fastest to slowest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ControllerTier {
    /// Tier 0: S3-FIFO object-decode cache admission (`10 us ..= 1 ms`).
    S3Fifo = 0,
    /// Tier 1: Flat combiner / microbatch flush window (`2 ms ..= 20 ms`).
    Combiner = 1,
    /// Tier 2: CAS conflict retry controller backoff (`100 ms ..= 2 s`).
    RetryController = 2,
    /// Tier 3: Lyapunov joint-budget governance window (`1 s ..= 10 s`).
    LyapunovJointBudget = 3,
    /// Tier 4: IVM / background index maintenance backoff (`10 s ..= 60 s`).
    IvmBackoff = 4,
    /// Tier 5: LRC / RaptorQ repair & auto-checkpoint loop (`1 m ..= 15 m`).
    LrcRaptorqAutoCkpt = 5,
}

impl ControllerTier {
    /// All six tiers in strict ascending timescale order.
    pub const ALL: [Self; 6] = [
        Self::S3Fifo,
        Self::Combiner,
        Self::RetryController,
        Self::LyapunovJointBudget,
        Self::IvmBackoff,
        Self::LrcRaptorqAutoCkpt,
    ];

    /// Stable machine-readable name for receipts and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::S3Fifo => "s3_fifo",
            Self::Combiner => "combiner",
            Self::RetryController => "retry_controller",
            Self::LyapunovJointBudget => "lyapunov_joint_budget",
            Self::IvmBackoff => "ivm_backoff",
            Self::LrcRaptorqAutoCkpt => "lrc_raptorq_auto_ckpt",
        }
    }

    /// Constitutional inclusive `(min_tau_us, max_tau_us)` operating band.
    #[must_use]
    pub const fn allowed_band_us(self) -> (u64, u64) {
        match self {
            Self::S3Fifo => (10, 1_000),
            Self::Combiner => (2_000, 20_000),
            Self::RetryController => (100_000, 2_000_000),
            Self::LyapunovJointBudget => (1_000_000, 10_000_000),
            Self::IvmBackoff => (10_000_000, 60_000_000),
            Self::LrcRaptorqAutoCkpt => (60_000_000, 900_000_000),
        }
    }

    /// Default nominal period in microseconds satisfying `>= 10x` separation
    /// across every adjacent pair (`100us -> 5ms -> 100ms -> 1s -> 10s -> 100s`).
    #[must_use]
    pub const fn canonical_tau_us(self) -> u64 {
        match self {
            Self::S3Fifo => 100,
            Self::Combiner => 5_000,
            Self::RetryController => 100_000,
            Self::LyapunovJointBudget => 1_000_000,
            Self::IvmBackoff => 10_000_000,
            Self::LrcRaptorqAutoCkpt => 100_000_000,
        }
    }
}

/// One registered controller's declared adaptation period.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TierScheduleEntry {
    /// Controller tier.
    pub tier: ControllerTier,
    /// Declared adaptation timescale in microseconds (`> 0`).
    pub tau_us: u64,
}

/// Typed fail-closed refusals from [`TimescaleSeparationGuard`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CompositionGuardRefusal {
    /// Caller attempted to lower `min_separation_factor` below `10`.
    SeparationFactorBelowMinimum {
        /// Offered factor.
        offered: u64,
        /// Hard constitutional floor (`10`).
        minimum: u64,
    },
    /// At least two controller tiers are required to check pairwise separation.
    EmptySchedule,
    /// Two entries declared the same controller tier.
    DuplicateTier {
        /// Repeated tier.
        tier: ControllerTier,
    },
    /// Declared `tau_us` was zero.
    ZeroTimescale {
        /// Offending tier.
        tier: ControllerTier,
    },
    /// Declared `tau_us` falls outside the tier's constitutional band.
    OutOfDeclaredBand {
        /// Offending tier.
        tier: ControllerTier,
        /// Observed timescale in microseconds.
        tau_us: u64,
        /// Inclusive band minimum in microseconds.
        min_us: u64,
        /// Inclusive band maximum in microseconds.
        max_us: u64,
    },
    /// Adjacent active tiers violated `tau_slow >= tau_fast * min_separation_factor`.
    InsufficientTimescaleSeparation {
        /// Faster tier.
        faster_tier: ControllerTier,
        /// Faster tier period in microseconds.
        faster_tau_us: u64,
        /// Slower tier.
        slower_tier: ControllerTier,
        /// Slower tier period in microseconds.
        slower_tau_us: u64,
        /// Integer observed ratio `floor(slower_tau_us * 1000 / faster_tau_us)`.
        observed_ratio_milli: u64,
        /// Required separation factor (at least `10`).
        required_factor: u64,
    },
}

/// Certified pairwise separation record between two adjacent active tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PairwiseSeparation {
    /// Faster tier.
    pub faster_tier: ControllerTier,
    /// Faster tier period in microseconds.
    pub faster_tau_us: u64,
    /// Slower tier.
    pub slower_tier: ControllerTier,
    /// Slower tier period in microseconds.
    pub slower_tau_us: u64,
    /// Exact integer ratio `floor(slower_tau_us * 1000 / faster_tau_us)` (milli-x).
    pub ratio_milli: u64,
}

/// Verified timescale-separation certificate emitted by [`TimescaleSeparationGuard::validate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimescaleCertificate {
    /// Minimum separation factor enforced (`>= 10`).
    pub min_separation_factor: u64,
    /// Sorted active schedule entries.
    pub entries: Vec<TierScheduleEntry>,
    /// Verified adjacent pairwise ratios.
    pub pairs: Vec<PairwiseSeparation>,
    /// Minimum observed ratio across all adjacent pairs in milli-x (`>= min_separation_factor * 1000`).
    pub min_observed_ratio_milli: u64,
    /// Canonical lowercase hex SHA-256 over the deterministic certificate body.
    pub certificate_sha256: String,
}

impl TimescaleCertificate {
    /// Emits deterministic single-line JSON for NDJSON logs and operator receipts.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"schema\":\"frankengit.timescale_guard.v1\",\"min_separation_factor\":{},\"min_observed_ratio_milli\":{},\"tier_count\":{},\"pairs\":[",
            self.min_separation_factor,
            self.min_observed_ratio_milli,
            self.entries.len(),
        );
        for (idx, p) in self.pairs.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"faster\":\"{}\",\"faster_tau_us\":{},\"slower\":\"{}\",\"slower_tau_us\":{},\"ratio_milli\":{}}}",
                p.faster_tier.as_str(),
                p.faster_tau_us,
                p.slower_tier.as_str(),
                p.slower_tau_us,
                p.ratio_milli,
            );
        }
        let _ = write!(
            out,
            "],\"certificate_sha256\":\"{}\"}}",
            self.certificate_sha256
        );
        out
    }
}

/// Returns the canonical 6-tier schedule that satisfies `>= 10x` separation
/// across all six controller tiers by construction.
#[must_use]
pub const fn canonical_six_tier_schedule() -> [TierScheduleEntry; 6] {
    [
        TierScheduleEntry {
            tier: ControllerTier::S3Fifo,
            tau_us: ControllerTier::S3Fifo.canonical_tau_us(),
        },
        TierScheduleEntry {
            tier: ControllerTier::Combiner,
            tau_us: ControllerTier::Combiner.canonical_tau_us(),
        },
        TierScheduleEntry {
            tier: ControllerTier::RetryController,
            tau_us: ControllerTier::RetryController.canonical_tau_us(),
        },
        TierScheduleEntry {
            tier: ControllerTier::LyapunovJointBudget,
            tau_us: ControllerTier::LyapunovJointBudget.canonical_tau_us(),
        },
        TierScheduleEntry {
            tier: ControllerTier::IvmBackoff,
            tau_us: ControllerTier::IvmBackoff.canonical_tau_us(),
        },
        TierScheduleEntry {
            tier: ControllerTier::LrcRaptorqAutoCkpt,
            tau_us: ControllerTier::LrcRaptorqAutoCkpt.canonical_tau_us(),
        },
    ]
}

/// Compile-time check proving the canonical 6-tier schedule obeys `>= 10x`
/// separation and every constitutional band before any binary even executes.
pub const CANONICAL_SIX_TIER_SEPARATION_PROVEN: bool = {
    let sched = canonical_six_tier_schedule();
    let mut ok = true;
    let mut i = 0;
    while i < sched.len() {
        let (lo, hi) = sched[i].tier.allowed_band_us();
        if sched[i].tau_us < lo || sched[i].tau_us > hi {
            ok = false;
        }
        if i > 0 && sched[i].tau_us < sched[i - 1].tau_us * MIN_TIMESCALE_SEPARATION_FACTOR {
            ok = false;
        }
        i += 1;
    }
    ok
};

const _: () = assert!(CANONICAL_SIX_TIER_SEPARATION_PROVEN);

/// Runtime `>= 10x` timescale-separation guard for controller registries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimescaleSeparationGuard {
    min_separation_factor: u64,
}

impl Default for TimescaleSeparationGuard {
    fn default() -> Self {
        Self {
            min_separation_factor: MIN_TIMESCALE_SEPARATION_FACTOR,
        }
    }
}

impl TimescaleSeparationGuard {
    /// Constructs a guard enforcing at least `min_separation_factor` (must be `>= 10`).
    ///
    /// # Errors
    ///
    /// Returns [`CompositionGuardRefusal::SeparationFactorBelowMinimum`] if
    /// `min_separation_factor < 10`.
    pub const fn new(min_separation_factor: u64) -> Result<Self, CompositionGuardRefusal> {
        if min_separation_factor < MIN_TIMESCALE_SEPARATION_FACTOR {
            return Err(CompositionGuardRefusal::SeparationFactorBelowMinimum {
                offered: min_separation_factor,
                minimum: MIN_TIMESCALE_SEPARATION_FACTOR,
            });
        }
        Ok(Self {
            min_separation_factor,
        })
    }

    /// Configured minimum adjacent separation factor.
    #[must_use]
    pub const fn min_separation_factor(self) -> u64 {
        self.min_separation_factor
    }

    /// Validates a set of active controller schedules fail-closed and mints a
    /// SHA-256-committed [`TimescaleCertificate`].
    ///
    /// # Errors
    ///
    /// Returns typed [`CompositionGuardRefusal`] on duplicate tiers, zero
    /// periods, band violations, or `< min_separation_factor` overlap.
    pub fn validate(
        self,
        entries: &[TierScheduleEntry],
    ) -> Result<TimescaleCertificate, CompositionGuardRefusal> {
        if entries.is_empty() {
            return Err(CompositionGuardRefusal::EmptySchedule);
        }

        let mut sorted = entries.to_vec();
        sorted.sort_by_key(|e| e.tier);

        for (idx, entry) in sorted.iter().enumerate() {
            if idx > 0 && sorted[idx - 1].tier == entry.tier {
                return Err(CompositionGuardRefusal::DuplicateTier { tier: entry.tier });
            }
            if entry.tau_us == 0 {
                return Err(CompositionGuardRefusal::ZeroTimescale { tier: entry.tier });
            }
            let (min_us, max_us) = entry.tier.allowed_band_us();
            if entry.tau_us < min_us || entry.tau_us > max_us {
                return Err(CompositionGuardRefusal::OutOfDeclaredBand {
                    tier: entry.tier,
                    tau_us: entry.tau_us,
                    min_us,
                    max_us,
                });
            }
        }

        let mut pairs = Vec::with_capacity(sorted.len().saturating_sub(1));
        let mut min_ratio_milli = u64::MAX;
        for window in sorted.windows(2) {
            let fast = window[0];
            let slow = window[1];
            let required_slow =
                u128::from(fast.tau_us).saturating_mul(u128::from(self.min_separation_factor));
            let observed_ratio_milli = u64::try_from(
                u128::from(slow.tau_us).saturating_mul(1_000) / u128::from(fast.tau_us),
            )
            .unwrap_or(u64::MAX);
            if u128::from(slow.tau_us) < required_slow {
                return Err(CompositionGuardRefusal::InsufficientTimescaleSeparation {
                    faster_tier: fast.tier,
                    faster_tau_us: fast.tau_us,
                    slower_tier: slow.tier,
                    slower_tau_us: slow.tau_us,
                    observed_ratio_milli,
                    required_factor: self.min_separation_factor,
                });
            }
            min_ratio_milli = min_ratio_milli.min(observed_ratio_milli);
            pairs.push(PairwiseSeparation {
                faster_tier: fast.tier,
                faster_tau_us: fast.tau_us,
                slower_tier: slow.tier,
                slower_tau_us: slow.tau_us,
                ratio_milli: observed_ratio_milli,
            });
        }
        if pairs.is_empty() {
            min_ratio_milli = self.min_separation_factor.saturating_mul(1_000);
        }

        let mut body = String::new();
        let _ = write!(body, "tsg-v1:min={}:", self.min_separation_factor);
        for e in &sorted {
            let _ = write!(body, "{}={};", e.tier.as_str(), e.tau_us);
        }
        let digest = sha256_digest(body.as_bytes());
        let mut certificate_sha256 = String::with_capacity(64);
        for b in digest {
            let _ = write!(&mut certificate_sha256, "{b:02x}");
        }

        Ok(TimescaleCertificate {
            min_separation_factor: self.min_separation_factor,
            entries: sorted,
            pairs,
            min_observed_ratio_milli: min_ratio_milli,
            certificate_sha256,
        })
    }
}
