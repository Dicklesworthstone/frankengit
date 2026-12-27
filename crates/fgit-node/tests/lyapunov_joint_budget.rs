#![forbid(unsafe_code)]
//! Integration & property tests for `frankengit-3a9ci`:
//! - Live `LyapunovGovernor` activation in `crates/fgit-node/src/joint_budget.rs`
//!   across SHA-1 and SHA-256 (bounded backlog, foreground SLO protection,
//!   deterministic ECE fallback, `--budget-controller static` rollback twin),
//! - Crash/cancel zero-leaked-permit quiescence,
//! - Live `fgit-witness` (`CasWitnessCoordinator`, `RetryController`,
//!   `ladder::climb`, `sketch::prove_disjoint`, `voi::decide`) integration.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_node::{
    BudgetControllerMode, CasWitnessCoordinator, NodeConfig, OneNode, ServiceClass,
    cas_witness_telemetry_snapshot, reset_cas_witness_telemetry,
};
use fgit_resource::{Grade, JointBudgetProfile, JointBudgetRefusal, ResourceVector};
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};
use fgit_witness::footprint::{Footprint, Scope};
use fgit_witness::ladder::{Observations, Rung};
use fgit_witness::retry::{Action, EscalationTrigger, PriorityClass, STARVATION_ATTEMPTS};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_storage(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("fgit-3a9ci-{label}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp storage");
    root
}

fn open_node(label: &str, fmt: GitHashAlgorithm, mode: BudgetControllerMode) -> (PathBuf, OneNode) {
    let root = temp_storage(label);
    let tenant = TenantId::from_bytes([0x31; 16]);
    let repo = RepositoryId::from_bytes([0x32; 16]);
    let cfg = NodeConfig::new(root.clone(), tenant, repo)
        .with_object_format(fmt)
        .with_joint_budget_profile(JointBudgetProfile::default_node_profile())
        .with_budget_controller_mode(mode);
    let (node, _) = OneNode::init(cfg).expect("init OneNode");
    (root, node)
}

#[test]
fn lyapunov_governor_protects_foreground_and_supports_static_rollback_in_sha1_and_sha256() {
    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let (root_lyap, node_lyap) =
            open_node(&format!("lyap-{tag}"), fmt, BudgetControllerMode::Lyapunov);
        let init_snap = node_lyap.lyapunov_budget_snapshot();
        assert_eq!(init_snap.configured_mode, BudgetControllerMode::Lyapunov);
        assert!(init_snap.timescale_guard_ok);
        assert!(init_snap.min_timescale_ratio_milli >= 10_000);
        assert_eq!(init_snap.timescale_certificate_sha256.len(), 64);
        assert!(!init_snap.fallback_active);

        // Warm healthy step below congestion threshold: no throttling.
        let (throttled_0, snap_0) =
            node_lyap.observe_lyapunov_governance_step(ServiceClass::Foreground, 0, 1, 0, 0, 5_000);
        assert!(!throttled_0);
        assert!(!snap_0.fallback_active);

        // Backlog jumps above congestion_threshold (8): fg_waiters=1, fg_inflight=2, bg_inflight=2 -> V=28.
        let (_, _snap_1) =
            node_lyap.observe_lyapunov_governance_step(ServiceClass::Repair, 1, 2, 2, 0, 5_000);
        // Next step fails to decrease (V=28 -> V=30): Lyapunov InsufficientDecrease violation!
        // Background Repair MUST be throttled immediately to protect Foreground!
        let (throttled_bg, snap_2) =
            node_lyap.observe_lyapunov_governance_step(ServiceClass::Repair, 1, 2, 2, 2, 5_000);
        assert!(
            throttled_bg,
            "background repair must be throttled on Lyapunov violation under foreground pressure ({tag})"
        );
        assert!(snap_2.fallback_active);
        assert_eq!(snap_2.fallback_reason, "lyapunov_drift_violation");
        assert!(snap_2.lyapunov_violations >= 1);
        assert!(snap_2.background_throttled_count >= 1);
        assert!(snap_2.foreground_protected_count >= 1);

        // Foreground itself is NEVER throttled even while fallback is active!
        let (throttled_fg, _) =
            node_lyap.observe_lyapunov_governance_step(ServiceClass::Foreground, 1, 2, 0, 0, 5_000);
        assert!(
            !throttled_fg,
            "foreground pushes must never be throttled by background shedder ({tag})"
        );

        // Once queue drains back below congestion threshold (V=4 <= 8), controller recovers!
        let (throttled_rec, snap_rec) =
            node_lyap.observe_lyapunov_governance_step(ServiceClass::Repair, 0, 1, 0, 0, 5_000);
        assert!(!throttled_rec);
        assert!(!snap_rec.fallback_active);
        assert_eq!(snap_rec.active_mode, "lyapunov");

        // NDJSON receipt encodes cleanly and deterministically.
        let json_a = snap_rec.to_ndjson_json();
        let json_b = node_lyap.lyapunov_budget_snapshot().to_ndjson_json();
        assert_eq!(json_a, json_b);
        assert!(json_a.contains("\"kind\":\"joint_budget_lyapunov\""));

        node_lyap.shutdown().expect("shutdown lyapunov node");
        let _ = std::fs::remove_dir_all(&root_lyap);

        // Explicit --budget-controller static rollback twin!
        let (root_static, node_static) =
            open_node(&format!("static-{tag}"), fmt, BudgetControllerMode::Static);
        let (throttled_static, snap_static) =
            node_static.observe_lyapunov_governance_step(ServiceClass::Repair, 2, 2, 2, 2, 5_000);
        assert!(!throttled_static);
        assert_eq!(snap_static.configured_mode, BudgetControllerMode::Static);
        assert!(snap_static.fallback_active);
        assert_eq!(snap_static.fallback_reason, "rollback_static");
        node_static.shutdown().expect("shutdown static node");
        let _ = std::fs::remove_dir_all(&root_static);
    }
}

#[test]
fn foreground_pressure_defers_background_bursts_but_never_the_guaranteed_share() {
    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        for mode in [BudgetControllerMode::Lyapunov, BudgetControllerMode::Static] {
            let label = format!("floor-{}-{tag}", mode.as_str());
            let (root, node) = open_node(&label, fmt, mode);
            let one_slot = ResourceVector::single(Grade::FailureDomainSlots, 1);
            let floor = |class| {
                JointBudgetProfile::default_node_profile()
                    .policy(class)
                    .service_floor
                    .get(Grade::FailureDomainSlots)
            };
            let take = |class| node.try_acquire_joint_permit(class, one_slot);
            let throttled = || node.lyapunov_budget_snapshot().background_throttled_count;

            // The load only grows from here on, which the governor answers with its fallback.
            let pressure: Vec<_> = (0..4)
                .map(|_| take(ServiceClass::Foreground).expect("foreground permit"))
                .collect();
            for class in [
                ServiceClass::Repair,
                ServiceClass::Checkpoint,
                ServiceClass::Outbox,
            ] {
                let before = throttled();
                let guaranteed: Vec<_> = (0..floor(class))
                    .map(|slot| {
                        take(class).unwrap_or_else(|error| {
                            panic!("{label}: {class} slot {slot} of its own share: {error}")
                        })
                    })
                    .collect();
                assert_eq!(throttled(), before, "{label}: nothing was held back");

                // The pool still has shared headroom, so only the governor can say no.
                let burst = take(class);
                if mode == BudgetControllerMode::Lyapunov {
                    let error = burst.expect_err("a burst waits for the foreground");
                    assert_eq!(error, JointBudgetRefusal::BurstDeferred { class });
                    assert!(error.is_retryable());
                    let text = error.to_string();
                    assert!(text.contains("guaranteed share"), "{text}");
                    assert_eq!(throttled(), before + 1);
                } else {
                    burst
                        .expect("static floors allow the burst")
                        .complete_full();
                }
                for permit in guaranteed {
                    permit.complete_full();
                }
            }
            for permit in pressure {
                permit.complete_full();
            }

            // Without foreground work a burst is welcome again.
            let idle: Vec<_> = (0..=floor(ServiceClass::Checkpoint))
                .map(|_| take(ServiceClass::Checkpoint).expect("a burst into an idle pool"))
                .collect();
            drop(idle);
            let after = node.joint_budget_diagnostics();
            assert_eq!(after.total_outstanding_permits, 0, "{label}");
            assert!(after.pool_conserved, "{label}");
            node.shutdown().expect("clean shutdown");
            let _ = std::fs::remove_dir_all(&root);
        }
    }
}

#[test]
fn ece_calibration_drift_and_changepoint_trigger_deterministic_fallback() {
    let (root, node) = open_node(
        "ece-fallback",
        GitHashAlgorithm::Sha256,
        BudgetControllerMode::Lyapunov,
    );
    // Feed 14 calm observations around 5_000 us so Mondrian enters Candidate mode.
    for _ in 0..14 {
        let _ = node.observe_lyapunov_governance_step(ServiceClass::Foreground, 0, 1, 0, 0, 5_000);
    }
    // Inject sudden massive latency regime shift (5_000 -> 90_000 us) triggering CUSUM/ECE fallback!
    let mut saw_fallback = false;
    for _ in 0..10 {
        let (_, snap) =
            node.observe_lyapunov_governance_step(ServiceClass::Foreground, 0, 1, 0, 0, 90_000);
        if snap.fallback_active
            && (snap.fallback_reason == "changepoint_regime_shift"
                || snap.fallback_reason == "ece_calibration_drift"
                || snap.fallback_reason == "e_process_alarm")
        {
            saw_fallback = true;
            assert!(snap.regime_epoch >= 2 || snap.ece_ppm > snap.max_ece_ppm);
            break;
        }
    }
    assert!(
        saw_fallback,
        "regime shift / ECE drift must trigger deterministic fallback within one window"
    );
    node.shutdown().expect("shutdown ece node");
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cancelled_and_dropped_permits_drain_zero_outstanding_in_sha1_and_sha256() {
    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let (root, node) = open_node(&format!("drain-{tag}"), fmt, BudgetControllerMode::Lyapunov);
        let one_slot = ResourceVector::single(Grade::FailureDomainSlots, 1);

        {
            let p_fg = node
                .try_acquire_joint_permit(ServiceClass::Foreground, one_slot)
                .expect("acquire foreground permit");
            let p_rep = node
                .try_acquire_joint_permit(ServiceClass::Repair, one_slot)
                .expect("acquire repair permit");
            let p_ckpt = node
                .try_acquire_joint_permit(ServiceClass::Checkpoint, one_slot)
                .expect("acquire checkpoint permit");

            let mid = node.joint_budget_diagnostics();
            assert_eq!(mid.total_outstanding_permits, 3);
            assert!(mid.pool_conserved);

            // Settle one via complete, one via cancel, and drop one mid-flight (simulating async cancel)!
            p_fg.complete_full();
            p_rep.cancel(ResourceVector::ZERO);
            drop(p_ckpt);
        }

        let after = node.joint_budget_diagnostics();
        assert_eq!(
            after.total_outstanding_permits, 0,
            "zero permits may remain outstanding after drop/cancel ({tag})"
        );
        assert!(after.pool_conserved);
        node.shutdown()
            .expect("clean shutdown with zero leaked permits");
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn cas_witness_coordinator_emits_deterministic_ladder_and_retry_receipts() {
    reset_cas_witness_telemetry();
    let tx_fp = Footprint::from_scopes([Scope::ExactRef(b"refs/heads/main".to_vec())]);
    let disjoint = Footprint::from_scopes([Scope::ExactRef(b"refs/heads/other".to_vec())]);
    let overlap = Footprint::from_scopes([Scope::ExactRef(b"refs/heads/main".to_vec())]);

    let mut c1 =
        CasWitnessCoordinator::new(tx_fp.clone(), PriorityClass::Foreground, b"node-3a9ci");
    let mut c2 = CasWitnessCoordinator::new(tx_fp, PriorityClass::Foreground, b"node-3a9ci");

    let capsule = b"capsule-v1".to_vec();
    let obs_1 = Observations::from_pairs([(
        Scope::ExactRef(b"refs/heads/main".to_vec()),
        b"head-1".to_vec(),
    )]);
    let obs_2 = Observations::from_pairs([(
        Scope::ExactRef(b"refs/heads/main".to_vec()),
        b"head-2".to_vec(),
    )]);

    let r1 = c1.on_cas_loss(1, &capsule, &obs_1, &obs_1, &disjoint);
    let r2 = c2.on_cas_loss(1, &capsule, &obs_1, &obs_1, &disjoint);
    assert_eq!(r1, r2);
    assert_eq!(r1.ladder_rung, Rung::ExactRevalidation);
    assert!(r1.capsule_reused_unchanged);
    assert!(r1.disjointness_proof.is_some());

    let r_esc = c1.on_cas_loss(STARVATION_ATTEMPTS, &capsule, &obs_1, &obs_2, &overlap);
    assert_eq!(
        r_esc.retry_decision.action,
        Action::EscalateToSerialized {
            trigger: EscalationTrigger::AttemptCount,
        }
    );

    let snap = cas_witness_telemetry_snapshot();
    assert!(snap.cas_losses_observed >= 3);
    assert!(snap.ladder_evaluations >= 3);
    assert!(snap.retry_decisions >= 3);
    assert!(snap.starvation_escalations >= 1);
    assert!(
        snap.to_json()
            .contains("\"schema\":\"frankengit.cas_witness_telemetry.v1\"")
    );
}
