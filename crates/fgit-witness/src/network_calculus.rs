//! Compositional Min-Plus Network Calculus Service-Curve Algebra
//! (`frankengit-u4g6t`, `A9`, Family 11 Compositional Latency Algebras).
//!
//! Models each pipeline stage as a rate-latency service curve
//! `beta_{R,T}(t) = max(0, R * (t - T))` and each arrival stream as a
//! leaky-bucket envelope `alpha_{r,b}(t) = r * t + b`, using strictly
//! integer-only `u64`/`u128` fixed-point arithmetic (nanoseconds, units/sec,
//! and parts-per-million `_ppm`) with zero floating-point operations so every
//! certificate reproduces bit-identically across all targets.
//!
//! # Exact closed forms (Le Boudec & Thiran, Network Calculus)
//!
//! - **Min-plus convolution:** `beta_{R1,T1} ⊗ beta_{R2,T2} = beta_{min(R1, R2), T1 + T2}`
//!   (with optional explicit conservative cross-stage coupling factor in ppm).
//! - **Horizontal delay bound (`r <= R`):** `h(alpha_{r,b}, beta_{R,T}) = T + ceil(b * 10^9 / R)` ns.
//! - **Vertical backlog bound (`r <= R`):** `v(alpha_{r,b}, beta_{R,T}) = b + ceil(r * T / 10^9)` units.
//! - **Instability refusal:** Any arrival envelope violating stability (`r > R`
//!   algebraically, or `r >= R` under operational pipeline certification) returns
//!   [`NetworkCalculusRefusal::UnstableArrival`] rather than fabricating a finite bound.

use std::fmt::{self, Write as _};

/// Exact integer parts-per-million denominator (`1.0 == 1_000_000`).
pub const PPM_SCALE: u64 = 1_000_000;

/// Nanoseconds per second.
pub const NS_PER_SEC: u64 = 1_000_000_000;

/// Pre-allocation ceiling on composed pipeline stages (`A9` contract).
pub const MAX_STAGES: usize = 16;

/// Default end-to-end serving budget for `upload-pack` full-history clones (300 s).
pub const DEFAULT_CLONE_BUDGET_NS: u64 = 300 * NS_PER_SEC;

/// Default end-to-end latency SLO for `receive-pack` pushes (1 s).
pub const DEFAULT_PUSH_SLO_NS: u64 = NS_PER_SEC;

/// Closed enumeration of FrankenGit's certified request pipelines.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PipelineKind {
    /// `upload-pack` clone/fetch pipeline (`beta_clone = closure ⊗ pack ⊗ cache ⊗ wire`).
    UploadPackClone,
    /// `receive-pack` push pipeline (`beta_push = combiner ⊗ fsqlite ⊗ fguv1`).
    ReceivePackPush,
}

impl PipelineKind {
    /// Stable lowercase slug for JSON certificates and NDJSON logs.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::UploadPackClone => "beta_clone",
            Self::ReceivePackPush => "beta_push",
        }
    }

    /// Default end-to-end latency budget in nanoseconds.
    #[must_use]
    pub const fn default_budget_ns(self) -> u64 {
        match self {
            Self::UploadPackClone => DEFAULT_CLONE_BUDGET_NS,
            Self::ReceivePackPush => DEFAULT_PUSH_SLO_NS,
        }
    }
}

impl fmt::Display for PipelineKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.slug())
    }
}

/// Separate per-hash-domain calibration tag (`SHA-1` 20-byte vs `SHA-256` 32-byte OIDs).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum HashDomainTag {
    Sha1,
    Sha256,
}

impl HashDomainTag {
    /// Stable lowercase slug matching `fgit_types::GitHashAlgorithm::as_str`.
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }

    /// Converts from canonical `fgit_types::GitHashAlgorithm`.
    #[must_use]
    pub const fn from_git_hash(alg: fgit_types::GitHashAlgorithm) -> Self {
        match alg {
            fgit_types::GitHashAlgorithm::Sha1 => Self::Sha1,
            fgit_types::GitHashAlgorithm::Sha256 => Self::Sha256,
        }
    }
}

impl fmt::Display for HashDomainTag {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.slug())
    }
}

/// Typed refusals returned by the exact min-plus service-curve algebra.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NetworkCalculusRefusal {
    /// Zero pipeline stages were supplied.
    EmptyStages,
    /// Stage count exceeded [`MAX_STAGES`].
    TooManyStages { observed: usize, max: usize },
    /// A stage declared zero service rate (`R_i == 0`).
    ZeroServiceRate { stage: &'static str },
    /// Arrival envelope declared zero arrival rate when positive rate was required,
    /// or burst/rate overflowed integer bounds.
    InvalidArrivalCurve,
    /// Arrival rate `r` exceeds (or meets under strict certification) composed
    /// service rate `R_e2e`; no finite delay or backlog bound exists.
    UnstableArrival {
        arrival_rate_per_sec: u64,
        service_rate_per_sec: u64,
    },
    /// Exact integer multiplication or addition overflowed `u64`/`u128`.
    ArithmeticOverflow,
}

impl fmt::Display for NetworkCalculusRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyStages => {
                formatter.write_str("min-plus composition requires at least one stage")
            }
            Self::TooManyStages { observed, max } => write!(
                formatter,
                "min-plus stage count {observed} exceeds MAX_STAGES ({max})"
            ),
            Self::ZeroServiceRate { stage } => {
                write!(formatter, "service stage `{stage}` has zero rate_per_sec")
            }
            Self::InvalidArrivalCurve => formatter.write_str("invalid leaky-bucket arrival curve"),
            Self::UnstableArrival {
                arrival_rate_per_sec,
                service_rate_per_sec,
            } => write!(
                formatter,
                "unstable arrival envelope: arrival rate {arrival_rate_per_sec}/s vs composed service rate {service_rate_per_sec}/s"
            ),
            Self::ArithmeticOverflow => {
                formatter.write_str("integer overflow in min-plus network calculus")
            }
        }
    }
}

impl std::error::Error for NetworkCalculusRefusal {}

/// Leaky-bucket arrival envelope `alpha_{r,b}(t) = r * t + b` in exact integers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArrivalCurve {
    /// Long-term arrival rate `r` in work units per second (bytes/s or ops/s).
    pub rate_per_sec: u64,
    /// Maximum instantaneous burst `b` in work units at `t = 0`.
    pub burst: u64,
}

impl ArrivalCurve {
    /// Constructs an arrival curve.
    #[must_use]
    pub const fn new(rate_per_sec: u64, burst: u64) -> Self {
        Self {
            rate_per_sec,
            burst,
        }
    }

    /// Evaluates `alpha_{r,b}(t) = ceil(r * t_ns / 10^9) + b` using checked `u128`.
    pub fn evaluate_work(&self, t_ns: u64) -> Result<u128, NetworkCalculusRefusal> {
        let rate_term = ceil_div_u128(
            u128::from(self.rate_per_sec)
                .checked_mul(u128::from(t_ns))
                .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?,
            u128::from(NS_PER_SEC),
        )?;
        rate_term
            .checked_add(u128::from(self.burst))
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)
    }
}

/// One piecewise-linear rate-latency service stage `beta_{R,T}(t) = max(0, R*(t - T))`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageServiceCurve {
    /// Canonical stage identifier (e.g., `"closure"`, `"pack"`, `"cache"`, `"wire"`).
    pub stage_name: &'static str,
    /// Sustained processing rate `R_i` in work units per second (`> 0`).
    pub rate_per_sec: u64,
    /// Fixed per-stage processing/queue latency offset `T_i` in nanoseconds.
    pub latency_ns: u64,
    /// Optional cross-stage coupling correction factor in ppm (`0` for independent stages).
    /// Conservatively inflates effective latency by `ceil(T_i * c / 10^6)` and
    /// scales effective rate down by `floor(R_i * 10^6 / (10^6 + c))`.
    pub coupling_overhead_ppm: u64,
}

impl StageServiceCurve {
    /// Creates an independent rate-latency stage with zero coupling correction.
    pub const fn try_new(
        stage_name: &'static str,
        rate_per_sec: u64,
        latency_ns: u64,
    ) -> Result<Self, NetworkCalculusRefusal> {
        if rate_per_sec == 0 {
            return Err(NetworkCalculusRefusal::ZeroServiceRate { stage: stage_name });
        }
        Ok(Self {
            stage_name,
            rate_per_sec,
            latency_ns,
            coupling_overhead_ppm: 0,
        })
    }

    /// Attaches an explicit conservative cross-stage coupling overhead factor (ppm).
    #[must_use]
    pub const fn with_coupling_overhead_ppm(mut self, coupling_overhead_ppm: u64) -> Self {
        self.coupling_overhead_ppm = coupling_overhead_ppm;
        self
    }

    /// Effective conservative rate after applying `coupling_overhead_ppm`.
    pub fn effective_rate_per_sec(&self) -> Result<u64, NetworkCalculusRefusal> {
        if self.rate_per_sec == 0 {
            return Err(NetworkCalculusRefusal::ZeroServiceRate {
                stage: self.stage_name,
            });
        }
        if self.coupling_overhead_ppm == 0 {
            return Ok(self.rate_per_sec);
        }
        let denom = u128::from(PPM_SCALE)
            .checked_add(u128::from(self.coupling_overhead_ppm))
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?;
        let num = u128::from(self.rate_per_sec)
            .checked_mul(u128::from(PPM_SCALE))
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?;
        let scaled =
            u64::try_from(num / denom).map_err(|_| NetworkCalculusRefusal::ArithmeticOverflow)?;
        Ok(scaled.max(1))
    }

    /// Effective conservative latency offset after applying `coupling_overhead_ppm`.
    pub fn effective_latency_ns(&self) -> Result<u64, NetworkCalculusRefusal> {
        if self.coupling_overhead_ppm == 0 || self.latency_ns == 0 {
            return Ok(self.latency_ns);
        }
        let extra = ceil_div_u128(
            u128::from(self.latency_ns)
                .checked_mul(u128::from(self.coupling_overhead_ppm))
                .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?,
            u128::from(PPM_SCALE),
        )?;
        let extra_u64 =
            u64::try_from(extra).map_err(|_| NetworkCalculusRefusal::ArithmeticOverflow)?;
        self.latency_ns
            .checked_add(extra_u64)
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)
    }

    /// Evaluates `beta_{R,T}(t) = max(0, floor(R_eff * (t_ns - T_eff) / 10^9))`.
    pub fn evaluate_service(&self, t_ns: u64) -> Result<u128, NetworkCalculusRefusal> {
        let eff_t = self.effective_latency_ns()?;
        if t_ns <= eff_t {
            return Ok(0);
        }
        let eff_r = self.effective_rate_per_sec()?;
        let dt = u128::from(t_ns - eff_t);
        let prod = u128::from(eff_r)
            .checked_mul(dt)
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?;
        Ok(prod / u128::from(NS_PER_SEC))
    }
}

/// Per-stage latency and bottleneck share inside a [`ComposedServiceCurve`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageBudgetShare {
    pub stage_name: &'static str,
    pub effective_rate_per_sec: u64,
    pub effective_latency_ns: u64,
    pub latency_share_ppm: u64,
    pub is_bottleneck_rate: bool,
}

/// Result of exact min-plus convolution `beta_e2e = beta_1 ⊗ beta_2 ⊗ ... ⊗ beta_k`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComposedServiceCurve {
    pub pipeline: PipelineKind,
    pub hash_domain: HashDomainTag,
    /// Bottleneck rate `R_e2e = min_i R_i_eff`.
    pub rate_per_sec: u64,
    /// Composed latency offset `T_e2e = sum_i T_i_eff`.
    pub latency_ns: u64,
    /// Per-stage share breakdown in pipeline order.
    pub stage_shares: Vec<StageBudgetShare>,
}

impl ComposedServiceCurve {
    /// Exact min-plus convolution of `stages` (`1..=MAX_STAGES`).
    pub fn compose(
        pipeline: PipelineKind,
        hash_domain: HashDomainTag,
        stages: &[StageServiceCurve],
    ) -> Result<Self, NetworkCalculusRefusal> {
        if stages.is_empty() {
            return Err(NetworkCalculusRefusal::EmptyStages);
        }
        if stages.len() > MAX_STAGES {
            return Err(NetworkCalculusRefusal::TooManyStages {
                observed: stages.len(),
                max: MAX_STAGES,
            });
        }

        let mut min_rate = u64::MAX;
        let mut total_latency: u64 = 0;
        let mut effective_stages = Vec::with_capacity(stages.len());

        for stage in stages {
            let eff_r = stage.effective_rate_per_sec()?;
            let eff_t = stage.effective_latency_ns()?;
            min_rate = min_rate.min(eff_r);
            total_latency = total_latency
                .checked_add(eff_t)
                .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?;
            effective_stages.push((stage.stage_name, eff_r, eff_t));
        }

        let mut stage_shares = Vec::with_capacity(effective_stages.len());
        for (name, eff_r, eff_t) in effective_stages {
            let latency_share_ppm = if total_latency == 0 {
                0
            } else {
                let scaled = u128::from(eff_t)
                    .checked_mul(u128::from(PPM_SCALE))
                    .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?
                    / u128::from(total_latency);
                u64::try_from(scaled).map_err(|_| NetworkCalculusRefusal::ArithmeticOverflow)?
            };
            stage_shares.push(StageBudgetShare {
                stage_name: name,
                effective_rate_per_sec: eff_r,
                effective_latency_ns: eff_t,
                latency_share_ppm,
                is_bottleneck_rate: eff_r == min_rate,
            });
        }

        Ok(Self {
            pipeline,
            hash_domain,
            rate_per_sec: min_rate,
            latency_ns: total_latency,
            stage_shares,
        })
    }

    /// Binary min-plus convolution `a ⊗ b` of two composed curves on the same pipeline.
    pub fn convolve(&self, other: &Self) -> Result<Self, NetworkCalculusRefusal> {
        let total_stages = self.stage_shares.len() + other.stage_shares.len();
        if total_stages > MAX_STAGES {
            return Err(NetworkCalculusRefusal::TooManyStages {
                observed: total_stages,
                max: MAX_STAGES,
            });
        }
        let mut stages = Vec::with_capacity(total_stages);
        for s in self.stage_shares.iter().chain(other.stage_shares.iter()) {
            stages.push(StageServiceCurve::try_new(
                s.stage_name,
                s.effective_rate_per_sec,
                s.effective_latency_ns,
            )?);
        }
        Self::compose(self.pipeline, self.hash_domain, &stages)
    }

    /// Evaluates composed service `beta_e2e(t) = max(0, floor(R_e2e * (t - T_e2e) / 10^9))`.
    pub fn evaluate_service(&self, t_ns: u64) -> Result<u128, NetworkCalculusRefusal> {
        if t_ns <= self.latency_ns {
            return Ok(0);
        }
        let dt = u128::from(t_ns - self.latency_ns);
        let prod = u128::from(self.rate_per_sec)
            .checked_mul(dt)
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?;
        Ok(prod / u128::from(NS_PER_SEC))
    }

    /// Exact horizontal deviation (worst-case delay bound in nanoseconds):
    /// `h(alpha_{r,b}, beta_{R,T}) = T + ceil(b * 10^9 / R)` for `r <= R`.
    ///
    /// When `strict_stability` is `true`, rejects `r >= R` (`r == R` has zero
    /// queueing headroom under sustained arrivals); when `false`, allows the
    /// exact algebraic boundary `r <= R`.
    pub fn horizontal_delay_bound_ns(
        &self,
        arrival: ArrivalCurve,
        strict_stability: bool,
    ) -> Result<u64, NetworkCalculusRefusal> {
        let unstable = if strict_stability {
            arrival.rate_per_sec >= self.rate_per_sec
        } else {
            arrival.rate_per_sec > self.rate_per_sec
        };
        if unstable {
            return Err(NetworkCalculusRefusal::UnstableArrival {
                arrival_rate_per_sec: arrival.rate_per_sec,
                service_rate_per_sec: self.rate_per_sec,
            });
        }
        let burst_delay = ceil_div_u128(
            u128::from(arrival.burst)
                .checked_mul(u128::from(NS_PER_SEC))
                .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?,
            u128::from(self.rate_per_sec),
        )?;
        let burst_delay_u64 =
            u64::try_from(burst_delay).map_err(|_| NetworkCalculusRefusal::ArithmeticOverflow)?;
        self.latency_ns
            .checked_add(burst_delay_u64)
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)
    }

    /// Exact vertical deviation (worst-case backlog bound in work units):
    /// `v(alpha_{r,b}, beta_{R,T}) = b + ceil(r * T / 10^9)` for `r <= R`.
    pub fn vertical_backlog_bound(
        &self,
        arrival: ArrivalCurve,
        strict_stability: bool,
    ) -> Result<u64, NetworkCalculusRefusal> {
        let unstable = if strict_stability {
            arrival.rate_per_sec >= self.rate_per_sec
        } else {
            arrival.rate_per_sec > self.rate_per_sec
        };
        if unstable {
            return Err(NetworkCalculusRefusal::UnstableArrival {
                arrival_rate_per_sec: arrival.rate_per_sec,
                service_rate_per_sec: self.rate_per_sec,
            });
        }
        let lag_work = ceil_div_u128(
            u128::from(arrival.rate_per_sec)
                .checked_mul(u128::from(self.latency_ns))
                .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)?,
            u128::from(NS_PER_SEC),
        )?;
        let lag_u64 =
            u64::try_from(lag_work).map_err(|_| NetworkCalculusRefusal::ArithmeticOverflow)?;
        arrival
            .burst
            .checked_add(lag_u64)
            .ok_or(NetworkCalculusRefusal::ArithmeticOverflow)
    }

    /// Returns the certified per-stage latency ceiling for `stage_name`, if present.
    #[must_use]
    pub fn stage_latency_bound_ns(&self, stage_name: &str) -> Option<u64> {
        self.stage_shares
            .iter()
            .find(|s| s.stage_name == stage_name)
            .map(|s| s.effective_latency_ns)
    }

    /// Deterministic canonical JSON representation of the composed curve and stage shares.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"pipeline\":\"{}\",\"hash_domain\":\"{}\",\"rate_per_sec\":{},\"latency_ns\":{},\"stages\":[",
            self.pipeline.slug(),
            self.hash_domain.slug(),
            self.rate_per_sec,
            self.latency_ns,
        );
        for (idx, share) in self.stage_shares.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"stage\":\"{}\",\"effective_rate_per_sec\":{},\"effective_latency_ns\":{},\"latency_share_ppm\":{},\"is_bottleneck_rate\":{}}}",
                share.stage_name,
                share.effective_rate_per_sec,
                share.effective_latency_ns,
                share.latency_share_ppm,
                share.is_bottleneck_rate,
            );
        }
        out.push_str("]}");
        out
    }
}

/// Default calibrated `upload-pack` clone pipeline (`beta_clone = closure ⊗ pack ⊗ cache ⊗ wire`).
///
/// Separate SHA-1 (20-byte OID) vs SHA-256 (32-byte OID) calibrations reflect
/// the exact hash-domain serialization and pack-index overhead.
/// Units: KiB/s (work units = KiB).
#[must_use]
pub fn beta_clone_default(hash_domain: HashDomainTag) -> ComposedServiceCurve {
    let stages = match hash_domain {
        HashDomainTag::Sha1 => [
            StageServiceCurve {
                stage_name: "closure",
                rate_per_sec: 120_000,
                latency_ns: 25_000_000,
                coupling_overhead_ppm: 10_000,
            },
            StageServiceCurve {
                stage_name: "pack",
                rate_per_sec: 48_000,
                latency_ns: 80_000_000,
                coupling_overhead_ppm: 25_000,
            },
            StageServiceCurve {
                stage_name: "cache",
                rate_per_sec: 160_000,
                latency_ns: 5_000_000,
                coupling_overhead_ppm: 5_000,
            },
            StageServiceCurve {
                stage_name: "wire",
                rate_per_sec: 90_000,
                latency_ns: 15_000_000,
                coupling_overhead_ppm: 10_000,
            },
        ],
        HashDomainTag::Sha256 => [
            StageServiceCurve {
                stage_name: "closure",
                rate_per_sec: 105_000,
                latency_ns: 30_000_000,
                coupling_overhead_ppm: 12_000,
            },
            StageServiceCurve {
                stage_name: "pack",
                rate_per_sec: 42_000,
                latency_ns: 92_000_000,
                coupling_overhead_ppm: 28_000,
            },
            StageServiceCurve {
                stage_name: "cache",
                rate_per_sec: 148_000,
                latency_ns: 6_000_000,
                coupling_overhead_ppm: 5_000,
            },
            StageServiceCurve {
                stage_name: "wire",
                rate_per_sec: 84_000,
                latency_ns: 17_000_000,
                coupling_overhead_ppm: 10_000,
            },
        ],
    };
    ComposedServiceCurve::compose(PipelineKind::UploadPackClone, hash_domain, &stages)
        .expect("canonical beta_clone_default stages are valid and bounded")
}

/// Default calibrated `receive-pack` write pipeline (`beta_push = combiner ⊗ fsqlite ⊗ fguv1`).
///
/// Separate SHA-1 vs SHA-256 calibrations reflect OID and pack verification cost.
/// Units: pushes/sec (scaled in milli-pushes/s so integer precision is exact down to 0.001 push/s).
#[must_use]
pub fn beta_push_default(hash_domain: HashDomainTag) -> ComposedServiceCurve {
    let stages = match hash_domain {
        HashDomainTag::Sha1 => [
            StageServiceCurve {
                stage_name: "combiner",
                rate_per_sec: 25_000, // 25.0 pushes/s (milli-pushes/s)
                latency_ns: 8_000_000,
                coupling_overhead_ppm: 15_000,
            },
            StageServiceCurve {
                stage_name: "fsqlite",
                rate_per_sec: 6_000, // 6.0 pushes/s (360 pushes/min serialized authority lane)
                latency_ns: 45_000_000,
                coupling_overhead_ppm: 30_000,
            },
            StageServiceCurve {
                stage_name: "fguv1",
                rate_per_sec: 18_000, // 18.0 pushes/s
                latency_ns: 12_000_000,
                coupling_overhead_ppm: 10_000,
            },
        ],
        HashDomainTag::Sha256 => [
            StageServiceCurve {
                stage_name: "combiner",
                rate_per_sec: 23_000,
                latency_ns: 9_000_000,
                coupling_overhead_ppm: 15_000,
            },
            StageServiceCurve {
                stage_name: "fsqlite",
                rate_per_sec: 5_600,
                latency_ns: 50_000_000,
                coupling_overhead_ppm: 32_000,
            },
            StageServiceCurve {
                stage_name: "fguv1",
                rate_per_sec: 16_500,
                latency_ns: 14_000_000,
                coupling_overhead_ppm: 10_000,
            },
        ],
    };
    ComposedServiceCurve::compose(PipelineKind::ReceivePackPush, hash_domain, &stages)
        .expect("canonical beta_push_default stages are valid and bounded")
}

/// Checked exact integer ceiling division `ceil(num / den)`.
pub(crate) const fn ceil_div_u128(num: u128, den: u128) -> Result<u128, NetworkCalculusRefusal> {
    if den == 0 {
        return Err(NetworkCalculusRefusal::ArithmeticOverflow);
    }
    if num == 0 {
        return Ok(0);
    }
    Ok(1 + (num - 1) / den)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_plus_convolution_is_associative_and_monotonic() {
        let s1 = StageServiceCurve::try_new("s1", 10_000, 10_000_000).expect("s1");
        let s2 = StageServiceCurve::try_new("s2", 4_000, 25_000_000).expect("s2");
        let s3 = StageServiceCurve::try_new("s3", 7_500, 15_000_000).expect("s3");

        let c1 = ComposedServiceCurve::compose(
            PipelineKind::UploadPackClone,
            HashDomainTag::Sha1,
            &[s1],
        )
        .unwrap();
        let c2 = ComposedServiceCurve::compose(
            PipelineKind::UploadPackClone,
            HashDomainTag::Sha1,
            &[s2],
        )
        .unwrap();
        let c3 = ComposedServiceCurve::compose(
            PipelineKind::UploadPackClone,
            HashDomainTag::Sha1,
            &[s3],
        )
        .unwrap();

        let left = c1.convolve(&c2).unwrap().convolve(&c3).unwrap();
        let right = c1.convolve(&c2.convolve(&c3).unwrap()).unwrap();
        let direct = ComposedServiceCurve::compose(
            PipelineKind::UploadPackClone,
            HashDomainTag::Sha1,
            &[s1, s2, s3],
        )
        .unwrap();

        assert_eq!(left.rate_per_sec, right.rate_per_sec);
        assert_eq!(left.latency_ns, right.latency_ns);
        assert_eq!(left.rate_per_sec, direct.rate_per_sec);
        assert_eq!(left.latency_ns, direct.latency_ns);
        assert_eq!(direct.rate_per_sec, 4_000);
        assert_eq!(direct.latency_ns, 50_000_000);

        // Monotonicity: slower rate / larger latency curve is pointwise <= faster curve.
        let weaker = StageServiceCurve::try_new("s2_slow", 3_000, 35_000_000).unwrap();
        let c_weak = ComposedServiceCurve::compose(
            PipelineKind::UploadPackClone,
            HashDomainTag::Sha1,
            &[s1, weaker, s3],
        )
        .unwrap();
        for t_ms in [0_u64, 40, 50, 60, 100, 500, 2_000] {
            let t_ns = t_ms * 1_000_000;
            assert!(
                c_weak.evaluate_service(t_ns).unwrap() <= direct.evaluate_service(t_ns).unwrap(),
                "monotonicity violated at t={t_ms}ms"
            );
        }
    }

    #[test]
    fn exact_horizontal_delay_vertical_backlog_and_unstable_arrival_refusal() {
        let s1 = StageServiceCurve::try_new("combiner", 10_000, 10_000_000).unwrap();
        let s2 = StageServiceCurve::try_new("fsqlite", 5_000, 40_000_000).unwrap();
        let composed = ComposedServiceCurve::compose(
            PipelineKind::ReceivePackPush,
            HashDomainTag::Sha256,
            &[s1, s2],
        )
        .unwrap();
        assert_eq!(composed.rate_per_sec, 5_000);
        assert_eq!(composed.latency_ns, 50_000_000);

        // Stable arrival: r = 3_000 < R = 5_000, b = 2_500.
        // h = 50ms + ceil(2_500 * 1e9 / 5_000) = 50ms + 500ms = 550ms.
        // v = 2_500 + ceil(3_000 * 50ms / 1e9) = 2_500 + 150 = 2_650.
        let stable = ArrivalCurve::new(3_000, 2_500);
        assert_eq!(
            composed.horizontal_delay_bound_ns(stable, true).unwrap(),
            550_000_000
        );
        assert_eq!(
            composed.vertical_backlog_bound(stable, true).unwrap(),
            2_650
        );

        // Exact boundary r == R: algebraic non-strict succeeds, strict operational refuses.
        let boundary = ArrivalCurve::new(5_000, 1_000);
        assert_eq!(
            composed.horizontal_delay_bound_ns(boundary, false).unwrap(),
            250_000_000
        );
        assert!(matches!(
            composed.horizontal_delay_bound_ns(boundary, true),
            Err(NetworkCalculusRefusal::UnstableArrival {
                arrival_rate_per_sec: 5_000,
                service_rate_per_sec: 5_000,
            })
        ));

        // Strictly unstable r > R refuses in both modes.
        let unstable = ArrivalCurve::new(5_001, 100);
        assert!(matches!(
            composed.horizontal_delay_bound_ns(unstable, false),
            Err(NetworkCalculusRefusal::UnstableArrival { .. })
        ));
        assert!(matches!(
            composed.vertical_backlog_bound(unstable, false),
            Err(NetworkCalculusRefusal::UnstableArrival { .. })
        ));
    }

    #[test]
    fn enforces_preallocation_stage_bounds_and_dual_hash_calibrations() {
        assert_eq!(
            ComposedServiceCurve::compose(PipelineKind::UploadPackClone, HashDomainTag::Sha1, &[]),
            Err(NetworkCalculusRefusal::EmptyStages)
        );
        let too_many: Vec<_> = (0..=MAX_STAGES)
            .map(|_| StageServiceCurve::try_new("s", 1_000, 1_000).unwrap())
            .collect();
        assert_eq!(
            ComposedServiceCurve::compose(
                PipelineKind::UploadPackClone,
                HashDomainTag::Sha1,
                &too_many
            ),
            Err(NetworkCalculusRefusal::TooManyStages {
                observed: MAX_STAGES + 1,
                max: MAX_STAGES,
            })
        );
        assert_eq!(
            StageServiceCurve::try_new("bad", 0, 10),
            Err(NetworkCalculusRefusal::ZeroServiceRate { stage: "bad" })
        );

        let clone_sha1 = beta_clone_default(HashDomainTag::Sha1);
        let clone_sha256 = beta_clone_default(HashDomainTag::Sha256);
        assert!(clone_sha256.latency_ns > clone_sha1.latency_ns);
        assert!(clone_sha256.rate_per_sec < clone_sha1.rate_per_sec);
        assert!(clone_sha1.to_json().contains("\"pipeline\":\"beta_clone\""));

        let push_sha1 = beta_push_default(HashDomainTag::Sha1);
        let push_sha256 = beta_push_default(HashDomainTag::Sha256);
        assert!(push_sha256.latency_ns > push_sha1.latency_ns);
        assert!(push_sha256.rate_per_sec < push_sha1.rate_per_sec);
        assert!(push_sha256.to_json().contains("\"pipeline\":\"beta_push\""));
    }
}
