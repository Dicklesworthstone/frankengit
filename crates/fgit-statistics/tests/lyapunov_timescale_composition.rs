#![forbid(unsafe_code)]
//! Unit & property tests for `frankengit-3a9ci`:
//! - `>= 10x` timescale-separation guard (`composition_guard`),
//! - integer-only Mondrian sliding-window conformal x changepoint recalibration (`conformal`),
//! - `LyapunovGovernor` progress/drift bounds and bit-identical integer replay.

use fgit_statistics::composition_guard::{
    CANONICAL_SIX_TIER_SEPARATION_PROVEN, CompositionGuardRefusal, ControllerTier,
    MIN_TIMESCALE_SEPARATION_FACTOR, TierScheduleEntry, TimescaleSeparationGuard,
    canonical_six_tier_schedule,
};
use fgit_statistics::conformal::{
    DEFAULT_MAX_ECE_PPM, MondrianConformalConfig, MondrianConformalFailure, MondrianConformalGuard,
};
use fgit_statistics::e_process::EProcessConfig;
use fgit_statistics::fallback::{FallbackTrigger, PolicySelection};
use fgit_statistics::lyapunov::{LyapunovConfig, LyapunovGovernor, ProgressVerdict};
use fgit_statistics::regime::CusumConfig;

const fn test_mondrian_config() -> MondrianConformalConfig {
    MondrianConformalConfig {
        alpha_parts_per_million: 100_000, // 90% coverage -> needs n >= 10
        window_size: 40,
        min_post_shift_samples: 12,
        max_ece_ppm: DEFAULT_MAX_ECE_PPM,
        conservative_floor_bound: 1_000,
        cusum: CusumConfig {
            target: 100,
            slack: 20,
            threshold: 250,
            max_deviation: 2_000,
            max_observations: 10_000,
        },
        e_process: EProcessConfig {
            null_rate_parts_per_million: 100_000,
            bet_parts_per_million: 500_000,
            alarm_alpha_parts_per_million: 10_000,
        },
    }
}

#[test]
fn timescale_guard_certifies_canonical_six_tiers_and_refuses_under_10x_overlap() {
    const { assert!(CANONICAL_SIX_TIER_SEPARATION_PROVEN) };
    let guard = TimescaleSeparationGuard::default();
    assert_eq!(
        guard.min_separation_factor(),
        MIN_TIMESCALE_SEPARATION_FACTOR
    );

    let canonical = canonical_six_tier_schedule();
    let cert_a = guard
        .validate(&canonical)
        .expect("canonical 6-tier schedule must certify");
    let cert_b = guard
        .validate(&canonical)
        .expect("repeated validation must replay bit-identically");
    assert_eq!(cert_a, cert_b);
    assert_eq!(cert_a.to_json(), cert_b.to_json());
    assert_eq!(cert_a.certificate_sha256.len(), 64);
    assert!(cert_a.min_observed_ratio_milli >= 10_000);
    assert_eq!(cert_a.pairs.len(), 5);

    // Lowering the factor below 10 fails closed!
    assert_eq!(
        TimescaleSeparationGuard::new(9),
        Err(CompositionGuardRefusal::SeparationFactorBelowMinimum {
            offered: 9,
            minimum: 10,
        })
    );

    // Adjacent pair with 5x separation (RetryController 200ms vs LyapunovJointBudget 1s)
    // MUST FAIL CLOSED with InsufficientTimescaleSeparation!
    let mut bad_overlap = canonical;
    bad_overlap[2] = TierScheduleEntry {
        tier: ControllerTier::RetryController,
        tau_us: 200_000,
    };
    bad_overlap[3] = TierScheduleEntry {
        tier: ControllerTier::LyapunovJointBudget,
        tau_us: 1_000_000,
    };
    let err = guard
        .validate(&bad_overlap)
        .expect_err("5x overlap between RetryController and LyapunovJointBudget must fail closed");
    assert_eq!(
        err,
        CompositionGuardRefusal::InsufficientTimescaleSeparation {
            faster_tier: ControllerTier::RetryController,
            faster_tau_us: 200_000,
            slower_tier: ControllerTier::LyapunovJointBudget,
            slower_tau_us: 1_000_000,
            observed_ratio_milli: 5_000,
            required_factor: 10,
        }
    );

    // Band violation fails closed!
    let mut bad_band = canonical;
    bad_band[0] = TierScheduleEntry {
        tier: ControllerTier::S3Fifo,
        tau_us: 5, // below 10us floor
    };
    assert!(matches!(
        guard.validate(&bad_band),
        Err(CompositionGuardRefusal::OutOfDeclaredBand {
            tier: ControllerTier::S3Fifo,
            ..
        })
    ));

    // Duplicate tier fails closed!
    let dup = [canonical[0], canonical[0]];
    assert_eq!(
        guard.validate(&dup),
        Err(CompositionGuardRefusal::DuplicateTier {
            tier: ControllerTier::S3Fifo,
        })
    );
}

#[test]
fn mondrian_conformal_recovers_coverage_after_changepoint_and_replays_bit_identically() {
    let cfg = test_mondrian_config();
    let mut g1 = MondrianConformalGuard::new(cfg).expect("valid mondrian config");
    let mut g2 = MondrianConformalGuard::new(cfg).expect("valid mondrian config");

    // 1. Pre-shift regime: residuals in [90..=115] across stratum 0 (foreground).
    for i in 0..24_i64 {
        let r = 90 + (i % 6) * 5;
        let rec1 = g1.observe(0, r).expect("observe pre-shift");
        let rec2 = g2.observe(0, r).expect("observe pre-shift replay");
        assert_eq!(rec1, rec2, "bit-identical receipt at pre-shift step {i}");
        if i + 1 < cfg.min_post_shift_samples as i64 {
            assert_eq!(
                rec1.selection,
                PolicySelection::Fallback(FallbackTrigger::SupportFailure)
            );
        }
    }
    assert_eq!(g1.regime_epoch(0), 1);
    assert_eq!(g1.selection(0), PolicySelection::Candidate);
    let tight_pre_shift_bound = g1.current_bound(0);
    assert!(
        tight_pre_shift_bound <= 120,
        "pre-shift tight conformal bound should track ~115, got {tight_pre_shift_bound}"
    );

    // 2. Regime shift! Residuals jump from ~100 to 500..=525.
    let mut saw_changepoint = false;
    let mut post_shift_candidate_steps = 0_usize;
    let mut post_shift_covered = 0_usize;
    for i in 0..36_i64 {
        let r = 500 + (i % 6) * 5;
        let rec = g1.observe(0, r).expect("observe post-shift");
        let rec_replay = g2.observe(0, r).expect("observe post-shift replay");
        assert_eq!(rec, rec_replay, "bit-identical receipt post-shift step {i}");
        if rec.changepoint_triggered {
            saw_changepoint = true;
            assert_eq!(
                rec.selection,
                PolicySelection::Fallback(FallbackTrigger::RegimeAlarm),
                "changepoint must immediately enter PolicyGate fallback"
            );
            assert!(
                rec.active_bound >= 500,
                "fallback bound must cover the shifted regime immediately"
            );
        } else if rec.selection == PolicySelection::Candidate && rec.regime_epoch >= 2 {
            post_shift_candidate_steps += 1;
            if rec.observed_covered {
                post_shift_covered += 1;
            }
        }
    }

    assert!(
        saw_changepoint,
        "CUSUM must detect 100 -> 500 changepoint shift"
    );
    assert!(
        g1.regime_epoch(0) >= 2,
        "regime epoch must advance after changepoint flush"
    );
    assert_eq!(
        g1.selection(0),
        PolicySelection::Candidate,
        "must exit conservative fallback once min_post_shift_samples restore calibration"
    );
    assert!(
        post_shift_candidate_steps >= 15,
        "expected >= 15 post-shift candidate steps, got {post_shift_candidate_steps}"
    );
    let post_cov_ppm = (post_shift_covered * 1_000_000) / post_shift_candidate_steps;
    assert!(
        post_cov_ppm >= 900_000,
        "post-shift empirical coverage must restore >= 1 - alpha (900_000 ppm), got {post_cov_ppm}"
    );

    // Independent stratum 1 (repair) stays completely isolated from stratum 0's shift!
    assert_eq!(g1.regime_epoch(1), 1);
}

#[test]
fn mondrian_conformal_forces_fallback_on_ece_drift_and_rejects_bad_configs() {
    // Reject window_size < min_post_shift_samples and invalid max_ece_ppm.
    let mut bad = test_mondrian_config();
    bad.window_size = 5;
    assert!(matches!(
        MondrianConformalGuard::new(bad),
        Err(MondrianConformalFailure::WindowSmallerThanMinSamples { .. })
    ));

    let mut bad_ece = test_mondrian_config();
    bad_ece.max_ece_ppm = 1_000_000;
    assert!(matches!(
        MondrianConformalGuard::new(bad_ece),
        Err(MondrianConformalFailure::InvalidMaxEcePpm(1_000_000))
    ));

    // Slowly creeping drift below CUSUM slack that breaks conformal coverage ->
    // empirical miscoverage exceeds alpha + max_ece_ppm -> MUST enter fallback!
    let mut cfg = test_mondrian_config();
    cfg.cusum.threshold = 1_000_000; // suppress CUSUM so ECE/EProcess path is isolated
    let mut guard = MondrianConformalGuard::new(cfg).expect("valid config");
    for _ in 0..12 {
        let _ = guard.observe(2, 100).expect("warm up");
    }
    assert_eq!(guard.selection(2), PolicySelection::Candidate);
    // Feed strictly increasing values above the prior bound so every step is uncovered
    // until ECE > 50_000 ppm triggers RegimeAlarm fallback within 1 window!
    let mut triggered_fallback = false;
    for step in 1..=10_i64 {
        let rec = guard.observe(2, 100 + step * 10).expect("drift step");
        if rec.ece_ppm > cfg.max_ece_ppm || rec.e_process_alarmed {
            assert_eq!(
                rec.selection,
                PolicySelection::Fallback(FallbackTrigger::RegimeAlarm)
            );
            triggered_fallback = true;
            break;
        }
    }
    assert!(
        triggered_fallback,
        "ECE > 50_000 ppm or EProcess alarm must trigger deterministic fallback"
    );
}

#[test]
fn lyapunov_governor_detects_growing_backlog_and_permits_draining_queue() {
    let mut gov = LyapunovGovernor::new(LyapunovConfig {
        drift_bound: 16,
        required_decrease: 2,
        congestion_threshold: 20,
    })
    .expect("valid lyapunov config");

    assert_eq!(gov.observe(5).unwrap(), ProgressVerdict::Initialized);
    assert!(matches!(
        gov.observe(18).unwrap(),
        ProgressVerdict::WithinBoundedRegion { drift: 13 }
    ));
    // Jump above congestion threshold (25), then fail to drain (25 -> 26) -> violation!
    assert!(matches!(
        gov.observe(25).unwrap(),
        ProgressVerdict::WithinBoundedRegion { drift: 7 }
    ));
    let stall = gov.observe(26).unwrap();
    assert!(stall.is_violation());
    assert!(matches!(
        stall,
        ProgressVerdict::InsufficientDecrease {
            drift: 1,
            required: 2
        }
    ));

    // Now drain by >= 2 -> Progressing!
    let drain = gov.observe(22).unwrap();
    assert!(!drain.is_violation());
    assert_eq!(drain, ProgressVerdict::Progressing { drift: -4 });
}
