#![forbid(unsafe_code)]

//! Integration tests verifying `fgit-slo` (`L4`) wiring into `fgit-statistics`
//! (`L2`) integer-only `CVaR_0.99` + 1-Wasserstein DRO tail-budget gating
//! (`frankengit-7mfqd`).

use fgit_slo::evaluate_slo_tail_budget;
use fgit_statistics::tail_budget::{
    PosteriorRadiusSpec, TailBudgetConfig, TailBudgetVerdict, TailFallbackReason, TailGateMode,
};
use fgit_types::AsciiSlug;

#[test]
fn slo_tail_budget_gate_preserves_arrival_order_and_fails_closed_on_one_percent_cliff() {
    // Arrival-ordered nanosecond trace: 99 fast 15 ms calls + 1 stalled 8_000 ms call.
    let mut arrival_ns = vec![15_000_000_u128; 99];
    arrival_ns.insert(42, 8_000_000_000_u128);
    let snapshot = arrival_ns.clone();

    for domain in ["sha1", "sha256"] {
        let pop = if domain == "sha1" {
            AsciiSlug::from_static("slo-cell-read-sha1")
        } else {
            AsciiSlug::from_static("slo-cell-read-sha256")
        };
        let cfg = TailBudgetConfig::new(500_000);
        let eval = evaluate_slo_tail_budget(
            &arrival_ns,
            cfg,
            PosteriorRadiusSpec::fixed(500),
            pop.clone(),
            format!("fgit-slo-{domain}"),
        )
        .expect("tail budget evaluation");

        assert_eq!(
            arrival_ns, snapshot,
            "evaluate_slo_tail_budget must preserve arrival order"
        );
        assert_eq!(eval.card.p50_us, 15_000);
        assert_eq!(eval.card.p95_us, 15_000);
        assert_eq!(eval.card.cvar_99_us, 8_000_000);
        assert_eq!(eval.card.cvar_dro_us, 8_050_000);
        assert_eq!(
            eval.card.verdict,
            TailBudgetVerdict::RefusedTailBudgetExceeded
        );
        assert!(
            eval.card
                .to_json()
                .contains("frankengit.galaxy_brain.tail_risk.v1")
        );

        // Clean healthy trace passes under the exact same 500 ms tail budget.
        let healthy_ns = vec![15_000_000_u128; 100];
        let clean = evaluate_slo_tail_budget(
            &healthy_ns,
            cfg,
            PosteriorRadiusSpec::fixed(500),
            pop.clone(),
            format!("fgit-slo-{domain}"),
        )
        .expect("clean tail eval");
        assert_eq!(clean.card.cvar_dro_us, 65_000);
        assert_eq!(clean.card.verdict, TailBudgetVerdict::Admitted);
        assert_eq!(clean.card.fallback_reason, TailFallbackReason::None);

        // Explicit rollback comparator (`fixed-p99`) marks RollbackFixedP99.
        let mut rb_cfg = cfg;
        rb_cfg.mode = TailGateMode::FixedP99;
        let rb = evaluate_slo_tail_budget(
            &arrival_ns,
            rb_cfg,
            PosteriorRadiusSpec::fixed(500),
            pop,
            format!("fgit-slo-{domain}"),
        )
        .expect("rollback eval");
        assert_eq!(
            rb.card.fallback_reason,
            TailFallbackReason::RollbackFixedP99
        );
    }
}
