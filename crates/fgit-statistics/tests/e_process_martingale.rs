#![forbid(unsafe_code)]
//! Anytime-valid martingale verification for `fgit-statistics::e_process`
//! (`frankengit-15zs`):
//! - 10,000-trajectory deterministic integer Monte Carlo null simulation with
//!   optional peeking at every step `t = 1..=500`, asserting empirical Type-I
//!   false-alarm rate strictly `<= 10_000 ppm` (`<= 100 / 10_000`).
//! - Power proof under `+15%` latency regression crossing `wealth_ppm >= 100_000_000`.
//! - Predictability, directed lower-bound rounding, assumption refusal matrix,
//!   and bit-identical integer replay.

use fgit_statistics::{
    BoundedRatioAssumptionFailure, BoundedRatioEProcess, BoundedRatioEProcessConfig,
    BoundedRatioEProcessRefusal, EProcess, EProcessConfig, mix_e_wealth_ppm,
};

const ALPHA_PPM: u32 = 10_000;
const THRESHOLD_PPM: u128 = 100_000_000;

/// Deterministic integer SplitMix64 PRNG (zero floats, cross-platform exact).
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    const fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform integer in `[0, bound)`.
    const fn next_below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

#[test]
fn ten_thousand_trajectory_null_optional_peeking_respects_type_i_bound() {
    const TRAJECTORIES: usize = 10_000;
    const HORIZON: usize = 500;
    const MAX_ALLOWED_ALARMS: usize = 100; // 10_000 ppm = 1.0%

    let mut rng = SplitMix64::new(0x1525_CAFE_BABE_0001);
    let mut bern_alarms = 0_usize;
    let mut ratio_alarms = 0_usize;
    let mut mix_alarms = 0_usize;

    let bern_cfg = EProcessConfig {
        null_rate_parts_per_million: 500_000,
        bet_parts_per_million: 500_000,
        alarm_alpha_parts_per_million: ALPHA_PPM,
    };
    let ratio_cfg = BoundedRatioEProcessConfig {
        bound_ppm: 2_000_000,
        null_mean_ppm: 1_000_000,
        alarm_alpha_parts_per_million: ALPHA_PPM,
    };
    let mix_bern_cfg = EProcessConfig {
        alarm_alpha_parts_per_million: ALPHA_PPM / 2,
        ..bern_cfg
    };
    let mix_ratio_cfg = BoundedRatioEProcessConfig {
        alarm_alpha_parts_per_million: ALPHA_PPM / 2,
        ..ratio_cfg
    };

    for traj in 0..TRAJECTORIES {
        let mut bern = EProcess::new(bern_cfg).unwrap();
        let mut ratio = BoundedRatioEProcess::new(ratio_cfg).unwrap();
        let mut mix_bern = EProcess::new(mix_bern_cfg).unwrap();
        let mut mix_ratio = BoundedRatioEProcess::new(mix_ratio_cfg).unwrap();
        assert_eq!(bern.alarm_threshold_parts_per_million(), THRESHOLD_PPM);
        assert_eq!(ratio.alarm_threshold_parts_per_million(), THRESHOLD_PPM);

        let mut b_hit = false;
        let mut r_hit = false;
        let mut m_hit = false;

        // Alternate half smooth symmetric null `[700_000, 1_300_000]` (exact mean 1_000_000)
        // and half extreme two-point null `{0, 2_000_000}` (exact mean 1_000_000) to stress
        // both interior and boundary variance regimes under continuous peeking t = 1..=500.
        let extreme_mode = traj % 2 == 1;
        for _ in 0..HORIZON {
            let (obs_ppm, indicator) = if extreme_mode {
                let high = (rng.next_u64() & 1) == 1;
                (if high { 2_000_000_u32 } else { 0_u32 }, high)
            } else {
                // Uniform integer on `[700_000, 1_300_000]` (symmetric around 1_000_000).
                let draw = u32::try_from(rng.next_below(600_001)).unwrap();
                let val = 700_000 + draw;
                (val, val > 1_000_000)
            };

            let b_step = bern.observe(indicator).unwrap();
            let r_step = ratio.observe(obs_ppm).unwrap();
            let mb_step = mix_bern.observe(indicator).unwrap();
            let mr_step = mix_ratio.observe(obs_ppm).unwrap();
            let mix_w = mix_e_wealth_ppm(
                mb_step.wealth_parts_per_million(),
                mr_step.wealth_parts_per_million,
            );

            // Optional stopping check at EVERY step `t = 1..=500`.
            if b_step.alarmed() {
                b_hit = true;
            }
            if r_step.alarmed {
                r_hit = true;
            }
            if mix_w >= THRESHOLD_PPM {
                m_hit = true;
            }
            if b_hit && r_hit && m_hit {
                break;
            }
        }

        if b_hit {
            bern_alarms += 1;
        }
        if r_hit {
            ratio_alarms += 1;
        }
        if m_hit {
            mix_alarms += 1;
        }
    }

    assert!(
        bern_alarms <= MAX_ALLOWED_ALARMS,
        "Bernoulli EProcess Type-I rate {bern_alarms}/{TRAJECTORIES} exceeded 10_000 ppm"
    );
    assert!(
        ratio_alarms <= MAX_ALLOWED_ALARMS,
        "BoundedRatioEProcess Type-I rate {ratio_alarms}/{TRAJECTORIES} exceeded 10_000 ppm"
    );
    assert!(
        mix_alarms <= MAX_ALLOWED_ALARMS,
        "Convex-mixture EProcess Type-I rate {mix_alarms}/{TRAJECTORIES} exceeded 10_000 ppm"
    );
}

#[test]
fn fifteen_percent_regression_alarms_early_for_both_ratio_and_mixture() {
    let mut rng = SplitMix64::new(0x1525_BEEF_0015);
    // Component processes latch at `alpha / 2` (`200x`) so the convex average
    // `floor((W_bern + W_ratio) / 2)` can cross `1 / alpha` (`100x`) as soon as
    // either component accumulates 200x evidence while still guaranteeing
    // `P(exists t: W_mix >= 1 / alpha) <= alpha` exactly.
    let mut bern = EProcess::new(EProcessConfig {
        null_rate_parts_per_million: 500_000,
        bet_parts_per_million: 500_000,
        alarm_alpha_parts_per_million: ALPHA_PPM / 2,
    })
    .unwrap();
    let mut ratio = BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
        bound_ppm: 2_000_000,
        null_mean_ppm: 1_000_000,
        alarm_alpha_parts_per_million: ALPHA_PPM,
    })
    .unwrap();
    let mut mix_ratio = BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
        bound_ppm: 2_000_000,
        null_mean_ppm: 1_000_000,
        alarm_alpha_parts_per_million: ALPHA_PPM / 2,
    })
    .unwrap();

    // Candidate latency is +15% slower on average with +/-5% symmetric jitter
    // (`[1_100_000, 1_200_000]` ppm).
    let mut mix_alarm_step = None;
    let mut ratio_alarm_step = None;
    for step in 1..=250_usize {
        let jitter = u32::try_from(rng.next_below(100_001)).unwrap();
        let obs_ppm = 1_100_000 + jitter;
        let b_step = bern.observe(obs_ppm > 1_000_000).unwrap();
        let r_step = ratio.observe(obs_ppm).unwrap();
        let mr_step = mix_ratio.observe(obs_ppm).unwrap();
        let mix_w = mix_e_wealth_ppm(
            b_step.wealth_parts_per_million(),
            mr_step.wealth_parts_per_million,
        );
        if mix_alarm_step.is_none() && mix_w >= THRESHOLD_PPM {
            mix_alarm_step = Some(step);
        }
        if ratio_alarm_step.is_none() && r_step.alarmed {
            ratio_alarm_step = Some(step);
        }
    }

    assert!(
        mix_alarm_step.is_some_and(|s| s <= 40),
        "convex mixture must alarm early on +15% shift (got {mix_alarm_step:?})"
    );
    assert!(
        ratio_alarm_step.is_some_and(|s| s <= 200),
        "BoundedRatioEProcess alone must alarm on +15% shift (got {ratio_alarm_step:?})"
    );
    assert!(ratio.alarmed());
    assert!(ratio.wealth_parts_per_million() >= THRESHOLD_PPM);
}

#[test]
fn predictable_bet_depends_only_on_past_and_obeys_spec_clamp() {
    let cfg = BoundedRatioEProcessConfig {
        bound_ppm: 2_000_000,
        null_mean_ppm: 1_000_000,
        alarm_alpha_parts_per_million: ALPHA_PPM,
    };
    let mut p1 = BoundedRatioEProcess::new(cfg).unwrap();
    let mut p2 = BoundedRatioEProcess::new(cfg).unwrap();
    let expected_cap = u32::try_from((500_000_u128 * 1_000_000) / 2_000_000).unwrap();
    assert_eq!(p1.max_bet_ppm(), expected_cap);

    // Feed identical prefix of 5 observations.
    for obs in [1_100_000, 1_120_000, 1_050_000, 1_150_000, 1_080_000] {
        let s1 = p1.observe(obs).unwrap();
        let s2 = p2.observe(obs).unwrap();
        assert_eq!(s1, s2);
        assert!(s1.bet_ppm >= 1 && s1.bet_ppm <= expected_cap);
    }

    // At step 6, feed two wildly different observations (0 vs 2_000_000).
    // Strict predictability requires BOTH processes to apply the EXACT SAME bet at step 6!
    let planned_bet = p1.next_predictable_bet_ppm();
    let low_step = p1.observe(0).unwrap();
    let high_step = p2.observe(2_000_000).unwrap();
    assert_eq!(low_step.bet_ppm, planned_bet);
    assert_eq!(high_step.bet_ppm, planned_bet);
    assert!(low_step.wealth_parts_per_million > 0);
    assert!(high_step.wealth_parts_per_million > low_step.wealth_parts_per_million);

    // Out-of-support observation fails closed without mutating wealth.
    let w_before = p1.wealth_parts_per_million();
    assert_eq!(
        p1.observe(2_000_001),
        Err(BoundedRatioEProcessRefusal::ObservationOutOfBounds {
            observed_ppm: 2_000_001,
            bound_ppm: 2_000_000,
        })
    );
    assert_eq!(p1.wealth_parts_per_million(), w_before);
}

#[test]
fn assumption_refusals_and_exact_integer_replay() {
    assert_eq!(
        BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
            bound_ppm: 0,
            null_mean_ppm: 0,
            alarm_alpha_parts_per_million: 10_000,
        }),
        Err(BoundedRatioAssumptionFailure::BoundNotPositive)
    );
    assert_eq!(
        BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
            bound_ppm: 2_000_000,
            null_mean_ppm: 2_000_000,
            alarm_alpha_parts_per_million: 10_000,
        }),
        Err(BoundedRatioAssumptionFailure::NullMeanOutOfSupport {
            null_mean_ppm: 2_000_000,
            bound_ppm: 2_000_000,
        })
    );
    assert_eq!(
        BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
            bound_ppm: 2_000_000,
            null_mean_ppm: 1_000_000,
            alarm_alpha_parts_per_million: 0,
        }),
        Err(
            BoundedRatioAssumptionFailure::AlarmLevelNotInsideUnitInterval {
                alarm_alpha_parts_per_million: 0,
            }
        )
    );

    // Exact cross-platform integer replay.
    let trace = [
        1_050_000_u32,
        950_000,
        1_200_000,
        1_150_000,
        1_300_000,
        900_000,
    ];
    let run_once = || {
        let mut p = BoundedRatioEProcess::new(BoundedRatioEProcessConfig {
            bound_ppm: 2_000_000,
            null_mean_ppm: 1_000_000,
            alarm_alpha_parts_per_million: ALPHA_PPM,
        })
        .unwrap();
        trace
            .iter()
            .map(|&obs| p.observe(obs).unwrap())
            .collect::<Vec<_>>()
    };
    let a = run_once();
    let b = run_once();
    assert_eq!(a, b);
    assert_eq!(a[0].bet_ppm, 62_500);
    assert_eq!(a[0].wealth_parts_per_million, 1_003_125);
}
