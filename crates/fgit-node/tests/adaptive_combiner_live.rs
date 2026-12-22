#![forbid(unsafe_code)]
//! Live `OneNode` integration tests for the Mondrian CRC + Ramdas E-Process +
//! CUSUM + `fgit-witness` adaptive microbatch coordinator (`frankengit-x3lm`, `A6`).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_node::{CombinerWindowMode, NodeConfig, OneNode, SharedAdaptiveCombiner};
use fgit_txn::adaptive_window::{
    AdaptiveCombinerController, AdaptiveWindowConfig, CombinerRegime, OverloadShedReason,
};
use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_storage(label: &str) -> PathBuf {
    let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("fgit-x3lm-{label}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("create temp storage");
    root
}

fn sha_for(alg: GitHashAlgorithm) -> String {
    match alg {
        GitHashAlgorithm::Sha1 => "a".repeat(40),
        GitHashAlgorithm::Sha256 => "b".repeat(64),
    }
}

#[test]
fn one_node_adaptive_combiner_calibrates_sheds_recovers_and_persists_telemetry_dual_hash() {
    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let root = temp_storage(&format!("node-{tag}"));
        let mut cfg = AdaptiveWindowConfig::default_for(fmt);
        cfg.hard_queue_ceiling = 4;
        let shared = Arc::new(SharedAdaptiveCombiner::from_controller(
            AdaptiveCombinerController::new(cfg).expect("valid controller"),
        ));
        let node_cfg = NodeConfig::new(
            root.clone(),
            TenantId::from_bytes([0x61; 16]),
            RepositoryId::from_bytes([0x62; 16]),
        )
        .with_object_format(fmt)
        .with_shared_adaptive_combiner(Arc::clone(&shared));
        let (node, _) = OneNode::init(node_cfg).expect("init OneNode");

        // 1. Steady calibration enters Steady regime (B=32, window=10ms) and persists telemetry.
        for step in 0..28_u64 {
            let guard = node.adaptive_combiner().try_enter().expect("admit steady");
            assert_eq!(guard.entered_depth(), 1);
            let rec = node
                .adaptive_combiner()
                .record_commit_with_interarrival(
                    &root,
                    fmt,
                    8_192,
                    4,
                    1,
                    12_000 + (step % 5) * 400,
                    40_000,
                    sha_for(fmt),
                )
                .expect("receipt emitted");
            rec.conformal_budget_card
                .verify_digest()
                .expect("conformal_budget card valid");
            drop(guard);
        }
        assert_eq!(node.adaptive_combiner().regime(), CombinerRegime::Steady);
        assert_eq!(
            node.adaptive_combiner()
                .active_batch_bounds()
                .max_decisions(),
            32
        );

        let telemetry_path = root.join("maintenance").join("adaptive-combiner.json");
        assert!(
            telemetry_path.is_file(),
            "derived telemetry JSON must be persisted ({tag})"
        );
        let telemetry = std::fs::read_to_string(&telemetry_path).expect("read telemetry");
        assert!(telemetry.contains("\"schema\":\"frankengit.adaptive-combiner-telemetry.v1\""));
        assert!(telemetry.contains("\"regime\":\"steady\""));
        assert!(telemetry.contains("\"batch_limit\":32"));

        // 2. Concurrent hard queue ceiling triggers typed `fgit-witness` overload shedding,
        //    and dropping guards restores queue depth to 0 cleanly (cancellation-safe RAII).
        let g1 = node.adaptive_combiner().try_enter().expect("slot 1");
        let g2 = node.adaptive_combiner().try_enter().expect("slot 2");
        let g3 = node.adaptive_combiner().try_enter().expect("slot 3");
        let shed = node
            .adaptive_combiner()
            .try_enter()
            .expect_err("slot 4 hits hard_queue_ceiling=4 -> MUST shed");
        assert_eq!(shed.reason, OverloadShedReason::HardQueueCeilingExceeded);
        assert!(shed.retry_after_ms >= 250);
        assert_eq!(node.adaptive_combiner().shed_count(), 1);
        drop((g1, g2, g3));
        // After RAII drop, slot 1 enters cleanly again!
        let g_after = node
            .adaptive_combiner()
            .try_enter()
            .expect("recovered slot");
        assert_eq!(g_after.entered_depth(), 1);
        drop(g_after);

        // 3. Injected 10x fsync stall latches ConservativeFallback (B=1, w=0) and emits
        //    regime_transition Galaxy-Brain card.
        let mut saw_transition = false;
        for _ in 0..12 {
            let rec = node
                .adaptive_combiner()
                .record_commit_with_interarrival(
                    &root,
                    fmt,
                    8_192,
                    4,
                    2,
                    420_000,
                    20_000,
                    sha_for(fmt),
                )
                .expect("stall receipt");
            if let Some(card) = rec.regime_transition_card {
                card.verify_digest().expect("transition card valid");
                saw_transition = true;
            }
        }
        assert!(saw_transition);
        assert_eq!(
            node.adaptive_combiner().regime(),
            CombinerRegime::ConservativeFallback
        );
        assert_eq!(
            node.adaptive_combiner()
                .active_batch_bounds()
                .max_decisions(),
            1
        );

        // 4. Instant static rollback toggle works without node restart.
        node.adaptive_combiner()
            .set_mode(CombinerWindowMode::Static);
        assert_eq!(
            node.adaptive_combiner().regime(),
            CombinerRegime::StaticRollback
        );
        assert!(
            node.adaptive_combiner_snapshot_json()
                .contains("\"mode\":\"static_rollback\"")
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn shared_combiner_try_enter_never_sheds_lone_push_after_12_slow_commits_and_still_sheds_concurrent_twin()
 {
    for (tag, fmt) in [
        ("sha1", GitHashAlgorithm::Sha1),
        ("sha256", GitHashAlgorithm::Sha256),
    ] {
        let root = temp_storage(&format!("lone-push-{tag}"));
        let mut cfg = AdaptiveWindowConfig::default_for(fmt);
        cfg.hard_queue_ceiling = 6;
        let shared = Arc::new(SharedAdaptiveCombiner::from_controller(
            AdaptiveCombinerController::new(cfg).expect("valid adaptive controller"),
        ));
        let node_cfg = NodeConfig::new(
            root.clone(),
            TenantId::from_bytes([0x63; 16]),
            RepositoryId::from_bytes([0x64; 16]),
        )
        .with_object_format(fmt)
        .with_shared_adaptive_combiner(Arc::clone(&shared));
        let (node, _) = OneNode::init(node_cfg).expect("init OneNode");

        // Record 12 slow commits (1.5 s each, > 250 ms SLO) raising CUSUM/e-process alarms.
        let mut saw_alarm = false;
        for _ in 0..12_u32 {
            let rec = node
                .adaptive_combiner()
                .record_commit_with_interarrival(
                    &root,
                    fmt,
                    8_192,
                    1,
                    1,
                    1_500_000,
                    1_600_000,
                    sha_for(fmt),
                )
                .expect("slow commit receipt");
            if rec.cusum_alarmed || rec.e_process_alarmed {
                saw_alarm = true;
            }
        }
        assert!(saw_alarm, "12 x 1.5 s commits must raise alarms ({tag})");
        assert_eq!(
            node.adaptive_combiner().regime(),
            CombinerRegime::ConservativeFallback
        );

        // AC 1: With nothing else in flight, try_enter succeeds 100 times in a row.
        for attempt in 0..100_u32 {
            let guard = node
                .adaptive_combiner()
                .try_enter()
                .unwrap_or_else(|shed| {
                    panic!(
                        "lone push must never be shed after slow commits ({tag}, attempt={attempt}): {shed:?}"
                    )
                });
            assert_eq!(guard.entered_depth(), 1);
            drop(guard);
        }
        assert_eq!(node.adaptive_combiner().shed_count(), 0);

        // AC 2: With the same history, a second push arriving while one is in flight
        // is still refused under the saturation backpressure rule, fallback backlog
        // refuses at ceiling/2 (3), and the hard queue ceiling (6) still refuses even
        // in Static mode.
        let g1 = node
            .adaptive_combiner()
            .try_enter()
            .expect("first in-flight push succeeds");
        let shed_second = node
            .adaptive_combiner()
            .try_enter()
            .expect_err("second concurrent push while stalled must shed");
        assert_eq!(
            shed_second.reason,
            OverloadShedReason::WitnessSaturationEnvelopeBreached
        );
        assert!(shed_second.retry_after_ms >= 250);

        let g2 = node
            .adaptive_combiner()
            .try_enter()
            .expect("probe push 2 succeeds after one-shot shed below ceiling/2=3");
        let shed_fallback = node
            .adaptive_combiner()
            .try_enter()
            .expect_err("3rd concurrent push hits ConservativeFallbackBackpressure at ceiling/2=3");
        assert_eq!(
            shed_fallback.reason,
            OverloadShedReason::ConservativeFallbackBackpressure
        );

        // Switching to Static mode still enforces the hard queue ceiling (6).
        node.adaptive_combiner()
            .set_mode(CombinerWindowMode::Static);
        let g3 = node.adaptive_combiner().try_enter().expect("slot 3");
        let g4 = node.adaptive_combiner().try_enter().expect("slot 4");
        let g5 = node.adaptive_combiner().try_enter().expect("slot 5");
        let shed_hard = node
            .adaptive_combiner()
            .try_enter()
            .expect_err("6th concurrent push hits hard_queue_ceiling=6");
        assert_eq!(
            shed_hard.reason,
            OverloadShedReason::HardQueueCeilingExceeded
        );
        drop((g1, g2, g3, g4, g5));

        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn default_node_config_uses_static_combiner_mode_with_hard_queue_ceiling() {
    let root = temp_storage("default-static-combiner");
    let cfg = NodeConfig::new(
        root.clone(),
        TenantId::from_bytes([0x65; 16]),
        RepositoryId::from_bytes([0x66; 16]),
    );
    assert_eq!(cfg.combiner_window_mode(), CombinerWindowMode::Static);
    let (node, _) = OneNode::init(cfg).expect("init OneNode");
    assert_eq!(
        node.adaptive_combiner().regime(),
        CombinerRegime::StaticRollback
    );
    let guard = node
        .adaptive_combiner()
        .try_enter()
        .expect("static default admits lone push");
    assert_eq!(guard.entered_depth(), 1);
    drop(guard);
    let _ = std::fs::remove_dir_all(&root);
}
