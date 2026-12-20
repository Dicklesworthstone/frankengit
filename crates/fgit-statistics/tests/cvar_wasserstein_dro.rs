#![forbid(unsafe_code)]

//! Unit and property tests for integer-only `CVaR_0.99` and Posterior-Centered
//! 1-Wasserstein DRO tail-budget gating (`frankengit-7mfqd`).

use fgit_statistics::tail_budget::{
    DEFAULT_CVAR_ALPHA_PPM, PosteriorRadiusSpec, TailBudgetConfig, TailBudgetRefusal,
    TailBudgetVerdict, TailEvidenceIdentity, TailFallbackReason, TailGateMode,
    evaluate_tail_budget, exact_cvar_us, wasserstein_dro_penalty_us,
};
use fgit_types::AsciiSlug;

fn test_identity(domain: &str) -> TailEvidenceIdentity {
    let pop = if domain == "sha1" {
        AsciiSlug::from_static("tail-budget-sha1")
    } else {
        AsciiSlug::from_static("tail-budget-sha256")
    };
    TailEvidenceIdentity::new(
        pop,
        AsciiSlug::from_static("arrival-ordered-trace"),
        format!("frankengit-7mfqd-{domain}"),
    )
}

#[test]
fn exact_integer_cvar_matches_analytical_distributions_and_replays_bit_identically() {
    // 1. Uniform 100 samples: 99 at 10_000 us, 1 at 8_000_000 us -> CVaR_0.99 = 8_000_000 us.
    let mut spike = vec![10_000_u64; 99];
    spike.push(8_000_000);
    assert_eq!(exact_cvar_us(&spike, DEFAULT_CVAR_ALPHA_PPM), Ok(8_000_000));

    // 2. 200 samples: top 2 are 400_000 and 200_000 -> CVaR_0.99 = (400_000 + 200_000)/2 = 300_000.
    let mut two_tail = vec![5_000_u64; 198];
    two_tail.push(200_000);
    two_tail.push(400_000);
    assert_eq!(
        exact_cvar_us(&two_tail, DEFAULT_CVAR_ALPHA_PPM),
        Ok(300_000)
    );

    // 3. Fractional tail count: n = 150, alpha = 0.99 -> top 1.5 samples:
    //    (1.0 * 900_000 + 0.5 * 300_000) / 1.5 = (2 * 900_000 + 300_000) / 3 = 700_000.
    let mut frac = vec![10_000_u64; 148];
    frac.push(300_000);
    frac.push(900_000);
    assert_eq!(exact_cvar_us(&frac, DEFAULT_CVAR_ALPHA_PPM), Ok(700_000));

    // 4. Conservative ceiling rounding on indivisible sum:
    //    n = 200, top 2 are 101 and 100 -> ceil(201 / 2) = 101.
    let mut odd = vec![10_u64; 198];
    odd.push(100);
    odd.push(101);
    assert_eq!(exact_cvar_us(&odd, DEFAULT_CVAR_ALPHA_PPM), Ok(101));

    // 5. Bit-exact replay determinism across repeated evaluations (SHA-1 & SHA-256).
    for domain in ["sha1", "sha256"] {
        let cfg = TailBudgetConfig::new(500_000);
        let rad = PosteriorRadiusSpec::default();
        let id = test_identity(domain);
        let e1 = evaluate_tail_budget(&two_tail, cfg, rad, &id).expect("eval 1");
        let e2 = evaluate_tail_budget(&two_tail, cfg, rad, &id).expect("eval 2");
        assert_eq!(e1.card.to_json(), e2.card.to_json());
        assert_eq!(e1.card.card_sha256, e2.card.card_sha256);
        assert_eq!(e1.evidence_sha256, e2.evidence_sha256);
    }
}

#[test]
fn wasserstein_dro_bound_is_monotone_in_radius_and_anneals_with_sample_count() {
    let samples = vec![20_000_u64; 100];
    let cfg = TailBudgetConfig::new(2_000_000);
    let id = test_identity("sha256");

    let mut prev_bound = 0_u64;
    for eps in [0_u64, 1, 100, 1_000, 5_000, 10_000] {
        let eval = evaluate_tail_budget(&samples, cfg, PosteriorRadiusSpec::fixed(eps), &id)
            .expect("eval monotone");
        assert!(
            eval.card.cvar_dro_us >= prev_bound,
            "Wasserstein DRO bound must be monotone: eps={eps} bound={} < prev={prev_bound}",
            eval.card.cvar_dro_us
        );
        // At alpha = 0.99 (tail mass = 1%), penalty = 100 * eps exactly!
        assert_eq!(
            wasserstein_dro_penalty_us(eps, DEFAULT_CVAR_ALPHA_PPM),
            Ok(eps * 100)
        );
        assert_eq!(eval.card.cvar_dro_us, 20_000 + eps * 100);
        prev_bound = eval.card.cvar_dro_us;
    }

    // Posterior radius annealing: larger n strictly reduces prior radius contribution.
    let spec = PosteriorRadiusSpec {
        prior_radius_us: 10_000,
        prior_strength: 20,
        empirical_calibration_error_us: 500,
        calibration_error_ppm: 10_000,
    };
    let r_small = spec.effective_radius_us(20).expect("r20");
    let r_large = spec.effective_radius_us(200).expect("r200");
    assert!(r_small > r_large, "annealed radius must shrink as n grows");
    assert!(r_large >= 500, "empirical calibration floor preserved");
}

#[test]
fn planted_one_percent_tail_spike_fails_closed_while_median_and_p95_stay_green() {
    // 99 fast requests at 12 ms (12_000 us), 1 stalled request at 8_000 ms (8_000_000 us).
    // Median = 12 ms, p95 = 12 ms, p99 (index 98 of 100) = 12 ms!
    // Yet CVaR_0.99 = 8_000 ms -> MUST FAIL CLOSED against 500 ms budget in BOTH SHA-1 & SHA-256!
    let mut trace = vec![12_000_u64; 99];
    trace.push(8_000_000);

    for domain in ["sha1", "sha256"] {
        let id = test_identity(domain);
        let cfg = TailBudgetConfig::new(500_000);
        let eval = evaluate_tail_budget(&trace, cfg, PosteriorRadiusSpec::fixed(1_000), &id)
            .expect("eval");
        assert_eq!(eval.card.p50_us, 12_000);
        assert_eq!(eval.card.p95_us, 12_000);
        assert_eq!(eval.card.p99_us, 12_000);
        assert_eq!(eval.card.cvar_99_us, 8_000_000);
        assert_eq!(eval.card.cvar_dro_us, 8_100_000);
        assert_eq!(
            eval.card.verdict,
            TailBudgetVerdict::RefusedTailBudgetExceeded
        );
        assert!(!eval.card.verdict.is_admitted());
        assert_eq!(eval.card.verdict.exit_code(), 1);
        assert_eq!(eval.card.fallback_reason, TailFallbackReason::None);

        // Explicit rollback `--tail-gate fixed-p99` shows why p99 alone was blind to the 1% cliff!
        let mut rb_cfg = cfg;
        rb_cfg.mode = TailGateMode::FixedP99;
        let rb = evaluate_tail_budget(&trace, rb_cfg, PosteriorRadiusSpec::fixed(1_000), &id)
            .expect("rollback eval");
        assert_eq!(
            rb.card.fallback_reason,
            TailFallbackReason::RollbackFixedP99
        );
        assert_eq!(rb.card.verdict, TailBudgetVerdict::FallbackAdmitted);
    }
}

#[test]
fn insufficient_support_and_calibration_drift_trigger_deterministic_conservative_fallback() {
    let id = test_identity("sha256");

    // 1. n = 10 < n_min = 20 -> InsufficientTailSupportFallback uses conservative max + eps.
    let small = vec![40_000_u64; 10];
    let cfg = TailBudgetConfig::new(50_000);
    let eval_ok = evaluate_tail_budget(&small, cfg, PosteriorRadiusSpec::fixed(5_000), &id)
        .expect("fallback admit");
    assert_eq!(
        eval_ok.card.fallback_reason,
        TailFallbackReason::InsufficientTailSupportFallback {
            observed: 10,
            required: 20,
        }
    );
    assert_eq!(eval_ok.card.gated_metric_us, 45_000);
    assert_eq!(eval_ok.card.verdict, TailBudgetVerdict::FallbackAdmitted);

    let eval_refuse = evaluate_tail_budget(&small, cfg, PosteriorRadiusSpec::fixed(15_000), &id)
        .expect("fallback refuse");
    assert_eq!(eval_refuse.card.gated_metric_us, 55_000);
    assert_eq!(
        eval_refuse.card.verdict,
        TailBudgetVerdict::FallbackRefusedTailBudgetExceeded
    );

    // 2. Calibration drift > 100_000 ppm -> RadiusCalibrationDegraded fallback.
    let steady = vec![40_000_u64; 40];
    let drifted = PosteriorRadiusSpec {
        prior_radius_us: 0,
        prior_strength: 20,
        empirical_calibration_error_us: 20_000,
        calibration_error_ppm: 150_000,
    };
    let eval_drift = evaluate_tail_budget(&steady, cfg, drifted, &id).expect("drift fallback");
    assert_eq!(
        eval_drift.card.fallback_reason,
        TailFallbackReason::RadiusCalibrationDegraded {
            calibration_error_ppm: 150_000,
            max_ppm: 100_000,
        }
    );
    assert_eq!(
        eval_drift.card.verdict,
        TailBudgetVerdict::FallbackRefusedTailBudgetExceeded
    );
}

#[test]
fn invalid_inputs_fail_closed_with_typed_refusals() {
    let id = test_identity("sha1");
    let rad = PosteriorRadiusSpec::default();
    assert_eq!(
        evaluate_tail_budget(&[], TailBudgetConfig::new(1000), rad, &id),
        Err(TailBudgetRefusal::EmptySamples)
    );
    let mut bad_alpha = TailBudgetConfig::new(1000);
    bad_alpha.alpha_ppm = 1_000_000;
    assert_eq!(
        evaluate_tail_budget(&[100], bad_alpha, rad, &id),
        Err(TailBudgetRefusal::InvalidAlphaPpm(1_000_000))
    );
    assert_eq!(
        evaluate_tail_budget(&[100], TailBudgetConfig::new(0), rad, &id),
        Err(TailBudgetRefusal::ZeroTailBudget)
    );
}
