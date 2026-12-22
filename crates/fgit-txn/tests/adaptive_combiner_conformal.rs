#![forbid(unsafe_code)]
//! Comprehensive integration tests for the Mondrian CRC + Ramdas E-Process
//! Bridged CUSUM Tail-Safe Microbatch Controller (`frankengit-x3lm`, `A6`).
//!
//! Proves:
//! 1. Mondrian CRC finite-sample coverage, `(hash_alg, payload_bucket, batch_bucket)`
//!    stratum isolation (large JSONL pushes never contaminate small PR intervals),
//!    deterministic fine -> coarse -> global merge fallback under bucket starvation,
//!    and SHA-256-committed `conformal_budget` + `regime_transition` Galaxy-Brain cards
//!    across BOTH SHA-1 and SHA-256.
//! 2. Anytime-valid Ramdas e-process bridge + two-sided integer CUSUM detects an
//!    injected `10x` disk-fsync regime shift cleanly, latches `ConservativeFallback`
//!    (`B = 1`, `window = 0`), engages `fgit-witness` overload shedding, avoids false
//!    alarms under optional-stopping null draws, and smoothly recovers after spike
//!    clearance.
//! 3. `>= 10x` timescale separation (`TimescaleSeparationGuard`) enforced fail-closed
//!    at construction AND live multi-controller interference microbench composed
//!    simultaneously with `fgit_statistics::RetryBackoffController` proves zero
//!    limit-cycle oscillation.
//! 4. Deterministic `FlatCombiner::combine_adaptive` preserves bit-identical `TxId`
//!    ordering and conflict graphs across batch sizes `1..=64` and `StaticRollback`.
//! 5. Per-slot Asupersync cancellation (`SlotLifecycleGate`) aborts pre-submission
//!    slots cleanly with zero leaked `PreparedTxnSlot` obligations and settles
//!    post-submission slots with exact `TxId` reconciliation (`INV-002`).

use std::collections::BTreeSet;

use fgit_resource::kinds::{LaneSlot, PreparedTxnSlot};
use fgit_resource::{
    Grade, LeakDisposition, ObligationLedger, RegionId, ReservedObligation, ResourceVector,
};
use fgit_statistics::authority::AdvisoryDecision;
use fgit_statistics::controller::{ControllerConfig, RetryBackoffController};
use fgit_statistics::regime::CusumConfig;
use fgit_txn::adaptive_window::{
    AdaptiveCombinerController, AdaptiveCombinerMode, AdaptiveWindowConfig, AdaptiveWindowRefusal,
    BatchSizeBucket, CombinerRegime, CombinerStratumKey, CommitObservation, OverloadShedReason,
    PayloadSizeBucket, SlotCancellationOutcome, SlotLifecycleGate,
};
use fgit_txn::combiner::{BatchBounds, FlatCombiner};
use fgit_txn::lanes::{
    ConflictWitness, LaneCapacity, LaneId, PreparedCapsule, PriorityClass, WitnessDomain,
    WritableLane,
};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::identity::{PreparedTxnCapsuleId, TxId};
use fgit_types::{CANONICAL_CODEC_VERSION, GitHashAlgorithm};

const FIXTURE_ALG: u16 = 0xfff1;

fn fixture_tx(tag: u8) -> TxId {
    TxId::from_digest(
        DigestAlgorithmId::try_new(FIXTURE_ALG).expect("non-zero fixture algorithm"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag; 32]).expect("32-byte digest"),
    )
}

fn fixture_capsule(tag: u8, witness_key: &[u8], ready_at_tick: u64) -> PreparedCapsule {
    let cid = PreparedTxnCapsuleId::from_digest(
        DigestAlgorithmId::try_new(FIXTURE_ALG).expect("non-zero fixture algorithm"),
        CANONICAL_CODEC_VERSION,
        DigestBytes::try_new(&[tag.wrapping_add(0x40); 32]).expect("32-byte digest"),
    );
    let witness = ConflictWitness::try_new(WitnessDomain::Reference, witness_key.to_vec())
        .expect("non-empty witness key");
    PreparedCapsule::try_new(
        cid,
        fixture_tx(tag),
        PriorityClass::Interactive,
        ready_at_tick,
        vec![tag; 64],
        BTreeSet::from([witness]),
    )
    .expect("valid prepared capsule")
}

fn reserve_slot(
    ledger: &ObligationLedger,
    lane: LaneId,
    tx: TxId,
) -> ReservedObligation<PreparedTxnSlot> {
    let grant = ledger
        .grant(ResourceVector::single(Grade::MemoryBytes, 1))
        .expect("budget available");
    ledger
        .reserve::<PreparedTxnSlot>(
            LaneSlot {
                lane: lane.get(),
                transaction: tx,
            },
            grant,
        )
        .expect("slot reservation succeeds")
}

fn sha_for_format(alg: GitHashAlgorithm) -> String {
    match alg {
        GitHashAlgorithm::Sha1 => "1".repeat(40),
        GitHashAlgorithm::Sha256 => "2".repeat(64),
    }
}

fn make_obs(
    alg: GitHashAlgorithm,
    payload_bytes: u64,
    batch_size: u32,
    observed_commit_us: u64,
    interarrival_us: u64,
    queue_depth: u32,
    step: usize,
) -> CommitObservation {
    CommitObservation {
        stratum: CombinerStratumKey::classify(alg, payload_bytes, batch_size),
        observed_commit_us,
        interarrival_us,
        batch_size,
        queue_depth,
        payload_bytes,
        git_sha: sha_for_format(alg),
        trace_id: format!("trace-x3lm-{step}"),
    }
}

#[test]
fn mondrian_crc_stratum_isolation_merge_fallback_and_galaxy_brain_cards_dual_hash() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut ctrl = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(alg))
            .expect("default config validates");

        // 1. Calibrate small PR single/small commits (<= 64 KiB, ~12-18 ms steady latency).
        let mut last_small = None;
        for step in 0..32_usize {
            let latency_us = 12_000 + u64::try_from((step % 7) * 800).unwrap_or(0);
            let obs = make_obs(alg, 8_192, 4, latency_us, 40_000, 1, step);
            let rec = ctrl.observe_and_select(&obs).expect("observe succeeds");
            rec.conformal_budget_card
                .verify_digest()
                .expect("conformal_budget card SHA-256 verifies");
            assert_eq!(rec.posterior_ppm.iter().sum::<u64>(), 1_000_000);
            last_small = Some(rec);
        }
        let small_calibrated = last_small.expect("32 observations ran");
        assert_eq!(small_calibrated.regime, CombinerRegime::Steady);
        assert_eq!(small_calibrated.selected_action_name, "batch_large");
        assert_eq!(small_calibrated.batch_bounds.max_decisions(), 32);
        assert!(small_calibrated.conformal_upper_us <= 25_000);
        assert!(small_calibrated.empirical_coverage_ppm >= 900_000);
        assert!(!small_calibrated.stratum_merge_level.merged_to_coarse());
        assert!(!small_calibrated.stratum_merge_level.merged_to_global());

        // 2. Bucket-starvation deterministic merge fallback: brand-new fine bucket
        //    (SmallPr, LargeBatch) with 1 observation merges cleanly to coarse (SmallPr)
        //    instead of starving or falling back to global!
        let cold_fine_obs = make_obs(alg, 4_096, 32, 14_000, 40_000, 1, 100);
        assert_eq!(
            cold_fine_obs.stratum.payload_bucket,
            PayloadSizeBucket::SmallPr
        );
        assert_eq!(
            cold_fine_obs.stratum.batch_bucket,
            BatchSizeBucket::LargeBatch
        );
        let merged_rec = ctrl
            .observe_and_select(&cold_fine_obs)
            .expect("cold fine stratum merges cleanly");
        assert!(
            merged_rec.stratum_merge_level.merged_to_coarse(),
            "must merge to coarse stratum"
        );
        assert!(
            !merged_rec.stratum_merge_level.merged_to_global(),
            "coarse SmallPr stratum already has 32 samples, must not collapse to global"
        );
        assert!(merged_rec.conformal_upper_us <= 25_000);

        // 3. Stratum isolation: inject 49 MiB LargeJsonl high-latency commits (180 ms)
        //    and verify SmallPr's conformal interval remains strictly uncontaminated!
        for step in 0..16_usize {
            let big_obs = make_obs(alg, 49 * 1024 * 1024, 2, 180_000, 250_000, 1, 200 + step);
            assert_eq!(
                big_obs.stratum.payload_bucket,
                PayloadSizeBucket::LargeJsonl
            );
            let _ = ctrl.observe_and_select(&big_obs).expect("large jsonl obs");
        }
        let small_after_big = ctrl
            .observe_and_select(&make_obs(alg, 8_192, 4, 14_500, 40_000, 1, 300))
            .expect("small PR observation after large JSONL burst");
        assert!(
            small_after_big.conformal_upper_us <= 25_000,
            "49 MiB LargeJsonl commits must NEVER contaminate SmallPr conformal bound: got {}",
            small_after_big.conformal_upper_us
        );

        // 4. Galaxy-Brain card determinism: exact same observation sequence on a
        //    twin controller produces bit-identical card SHA-256 and JSON.
        let mut twin_a = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(alg))
            .expect("twin a");
        let mut twin_b = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(alg))
            .expect("twin b");
        let probe = make_obs(alg, 8_192, 4, 13_000, 40_000, 1, 999);
        let rec_a = twin_a.observe_and_select(&probe).expect("rec a");
        let rec_b = twin_b.observe_and_select(&probe).expect("rec b");
        assert_eq!(
            rec_a.conformal_budget_card.card_sha256,
            rec_b.conformal_budget_card.card_sha256
        );
        assert_eq!(
            rec_a.conformal_budget_card.to_canonical_json(),
            rec_b.conformal_budget_card.to_canonical_json()
        );
        assert!(
            twin_a
                .snapshot_json()
                .contains("frankengit.adaptive-combiner-telemetry.v1")
        );
    }
}

#[test]
fn ramdas_e_process_bridged_cusum_fsync_spike_shedding_and_recovery() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut ctrl = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(alg))
            .expect("default config");

        // 1. Optional-stopping safety under 120 steady in-regime draws (zero false alarms).
        for step in 0..120_usize {
            let latency_us = 13_000 + u64::try_from((step % 5) * 600).unwrap_or(0);
            let obs = make_obs(alg, 8_192, 4, latency_us, 40_000, 1, step);
            let rec = ctrl.observe_and_select(&obs).expect("steady step");
            assert!(
                !rec.e_process_alarmed,
                "optional-stopping steady draws must not trigger e-process false alarm at step {step}: wealth={}",
                rec.mixed_e_wealth_ppm
            );
        }
        assert_eq!(ctrl.regime(), CombinerRegime::Steady);
        assert!(ctrl.check_admission(4).is_ok());

        // 2. Inject a 10x disk-fsync latency regime shift (420 ms > 250 ms SLO).
        let mut saw_cusum_or_e_alarm = false;
        let mut saw_transition_card = false;
        for step in 0..16_usize {
            let obs = make_obs(alg, 8_192, 4, 420_000, 20_000, 18, 500 + step);
            let rec = ctrl.observe_and_select(&obs).expect("spike step");
            if rec.cusum_alarmed || rec.e_process_alarmed {
                saw_cusum_or_e_alarm = true;
            }
            if let Some(card) = &rec.regime_transition_card {
                card.verify_digest()
                    .expect("regime_transition card SHA-256 verifies");
                saw_transition_card = true;
            }
        }
        assert!(
            saw_cusum_or_e_alarm,
            "CUSUM or Ramdas e-process MUST trigger on 10x fsync spike"
        );
        assert!(
            saw_transition_card,
            "regime_transition Galaxy-Brain card MUST be emitted"
        );
        assert_eq!(ctrl.regime(), CombinerRegime::ConservativeFallback);
        assert_eq!(ctrl.select_batch_bounds().max_decisions(), 1);
        assert_eq!(ctrl.active_window_us(), 0);

        // 3. Under ConservativeFallback + backlog (and at hard queue ceiling),
        //    `fgit-witness` overload shedding refuses fail-closed instead of queuing into collapse!
        let shed_hard = ctrl
            .check_admission(ctrl.config().hard_queue_ceiling)
            .expect_err("hard queue ceiling MUST shed");
        assert_eq!(
            shed_hard.reason,
            OverloadShedReason::HardQueueCeilingExceeded
        );
        assert!(shed_hard.retry_after_ms >= 250);

        let shed_stall = ctrl
            .check_admission(20)
            .expect_err("backlog under ConservativeFallback MUST shed");
        assert!(matches!(
            shed_stall.reason,
            OverloadShedReason::WitnessSaturationEnvelopeBreached
                | OverloadShedReason::ConservativeFallbackBackpressure
        ));
        assert!(ctrl.shed_count() >= 2);

        // 4. Spike clears: steady low-latency commits recover cleanly past cooldown.
        for step in 0..32_usize {
            let obs = make_obs(alg, 8_192, 4, 14_000, 60_000, 1, 700 + step);
            let _ = ctrl.observe_and_select(&obs).expect("recovery step");
        }
        assert_eq!(
            ctrl.regime(),
            CombinerRegime::Steady,
            "controller must smoothly recover to Steady after fsync spike clears"
        );
        assert_eq!(ctrl.select_batch_bounds().max_decisions(), 32);
    }
}

#[test]
fn timescale_separation_refusal_and_retry_backoff_zero_oscillation_microbench() {
    // 1. Construction MUST fail closed when Tier 1 window exceeds 50 ms OR violates >= 10x vs Tier 2.
    let mut bad_ceiling = AdaptiveWindowConfig::default_for(GitHashAlgorithm::Sha1);
    bad_ceiling.max_window_us = 60_000;
    assert!(matches!(
        AdaptiveCombinerController::new(bad_ceiling),
        Err(AdaptiveWindowRefusal::WindowExceedsHardCeiling { .. })
    ));

    let mut bad_sep = AdaptiveWindowConfig::default_for(GitHashAlgorithm::Sha256);
    bad_sep.max_window_us = 20_000;
    bad_sep.retry_backoff_min_us = 100_000; // 5x < 10x -> MUST refuse!
    assert!(matches!(
        AdaptiveCombinerController::new(bad_sep),
        Err(AdaptiveWindowRefusal::TimescaleViolation(_))
    ));

    // 2. Composition / interference microbench with `RetryBackoffController` across 120 rounds.
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut combiner = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(alg))
            .expect("valid combiner");
        assert!(
            combiner.timescale_certificate().min_observed_ratio_milli >= 10_000,
            "certified timescale separation must be >= 10x (10_000 milli)"
        );

        let mut retry = RetryBackoffController::new(ControllerConfig {
            cusum: CusumConfig {
                target: 100_000,
                slack: 50_000,
                threshold: 400_000,
                max_deviation: 1_000_000,
                max_observations: 10_000,
            },
            base_backoff_micros: 250_000,
            pinned_fallback_micros: 300_000,
            max_retained_observations: 1_000,
        })
        .expect("valid RetryBackoffController");

        let mut regime_changes = 0_u32;
        let mut prev_regime = combiner.regime();
        let mut retry_completions = 0_u32;
        for round in 0..120_usize {
            let cas_loss = round % 9 == 0;
            let retry_step = retry
                .observe(
                    u64::try_from(round + 1).unwrap_or(1),
                    if cas_loss { 250_000 } else { 80_000 },
                )
                .expect("retry step");
            let retry_backoff_us = match retry_step.decision {
                AdvisoryDecision::RetryBackoff { micros } => micros,
                other => panic!("expected RetryBackoff, got {other:?}"),
            };
            // Tier 2 retry backoff ALWAYS stays >= 250 ms >= 10x Tier 1 (<= 10 ms).
            assert!(
                retry_backoff_us >= combiner.config().max_window_us * 10,
                "Tier 2 backoff {retry_backoff_us}us must be >= 10x Tier 1 {}us",
                combiner.config().max_window_us
            );
            if !cas_loss {
                retry_completions += 1;
            }
            let latency_us = if cas_loss { 28_000 } else { 14_000 };
            let rec = combiner
                .observe_and_select(&make_obs(alg, 16_384, 8, latency_us, 35_000, 2, round))
                .expect("combiner step");
            if rec.regime != prev_regime {
                regime_changes += 1;
                prev_regime = rec.regime;
            }
        }
        assert!(
            retry_completions >= 100,
            "monotonic retry completion required"
        );
        assert!(
            regime_changes <= 4,
            "zero limit-cycle oscillation: expected <= 4 regime transitions over 120 rounds, observed {regime_changes}"
        );
    }
}

#[test]
fn flat_combiner_txid_ordering_invariance_and_instant_static_rollback() {
    let lane_id = LaneId::new(1);
    let cap = LaneCapacity::try_new(16, 16 * 1024).expect("capacity");
    let tags = [9_u8, 2, 7, 1, 5, 3, 8, 4];

    let run_with_bounds = |ctrl: &AdaptiveCombinerController| -> Vec<TxId> {
        let ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            ResourceVector::single(Grade::MemoryBytes, 64),
        );
        let mut writable = WritableLane::new(lane_id, cap);
        let mut slots = Vec::with_capacity(tags.len());
        for &t in &tags {
            let cap_item = fixture_capsule(t, format!("refs/heads/b-{t}").as_bytes(), 10);
            slots.push(reserve_slot(&ledger, lane_id, cap_item.transaction_id()));
            writable.append(cap_item).expect("append");
        }
        let sealed = writable.seal(slots).expect("seal");
        let combining = sealed.begin_combining();
        let combo = FlatCombiner::combine_adaptive(combining, 12, ctrl).expect("combine");

        let mut all_txs: Vec<TxId> = Vec::new();
        if let Some(batch) = combo.batch() {
            // Combined batch MUST be strictly sorted by canonical TxId!
            let batch_ids: Vec<TxId> = batch
                .capsules()
                .map(PreparedCapsule::transaction_id)
                .collect();
            let mut expected_sorted = batch_ids.clone();
            expected_sorted.sort_unstable();
            assert_eq!(batch_ids, expected_sorted);
            all_txs.extend(batch_ids);
        }
        for bp in combo.bypasses() {
            all_txs.push(bp.attempt().capsule().transaction_id());
        }
        all_txs.sort_unstable();
        let cancelled = combo.cancel();
        assert_eq!(cancelled.settled_slots().len(), tags.len());
        assert!(ledger.close().is_quiescent(), "zero leaked obligations");
        all_txs
    };

    let mut ctrl = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(
        GitHashAlgorithm::Sha256,
    ))
    .expect("ctrl");
    // 1. Cold-start ConservativeFallback (B = 1).
    let order_b1 = run_with_bounds(&ctrl);
    // 2. Calibrated Steady (B = 32).
    for i in 0..24_usize {
        let _ = ctrl
            .observe_and_select(&make_obs(
                GitHashAlgorithm::Sha256,
                4_096,
                8,
                12_000,
                40_000,
                1,
                i,
            ))
            .expect("calibrate");
    }
    assert_eq!(ctrl.select_batch_bounds().max_decisions(), 32);
    let order_b32 = run_with_bounds(&ctrl);
    // 3. Instant StaticRollback (B = 4).
    let static_bounds = BatchBounds::try_new(4, 1024 * 1024, 5).expect("static bounds");
    ctrl.set_mode(AdaptiveCombinerMode::StaticRollback {
        bounds: static_bounds,
    });
    assert_eq!(ctrl.regime(), CombinerRegime::StaticRollback);
    assert_eq!(ctrl.select_batch_bounds(), static_bounds);
    let order_static = run_with_bounds(&ctrl);

    assert_eq!(order_b1, order_b32);
    assert_eq!(order_b1, order_static);
    assert_eq!(order_b1.len(), tags.len());
}

#[test]
fn per_slot_asupersync_cancellation_pre_and_post_submission_preserves_obligations() {
    let lane_id = LaneId::new(2);
    let ledger = ObligationLedger::root(
        RegionId::new(2),
        LeakDisposition::RecordAndContinue,
        ResourceVector::single(Grade::MemoryBytes, 16),
    );
    let mut gate = SlotLifecycleGate::new();

    let cap_pre = fixture_capsule(11, b"refs/heads/pre-cancel", 1);
    let tx_pre = cap_pre.transaction_id();
    let slot_pre = reserve_slot(&ledger, lane_id, tx_pre);
    gate.enqueue(cap_pre, slot_pre);

    let cap_post = fixture_capsule(22, b"refs/heads/post-cancel", 1);
    let tx_post = cap_post.transaction_id();
    let slot_post = reserve_slot(&ledger, lane_id, tx_post);
    gate.enqueue(cap_post, slot_post);
    assert_eq!(gate.queued_depth(), 2);

    // 1. Cancel `tx_pre` BEFORE submission -> CancelledBeforeSubmission, queue decremented,
    //    PreparedTxnSlot settled cleanly with zero canonical mutation.
    match gate.cancel(tx_pre) {
        Some(SlotCancellationOutcome::CancelledBeforeSubmission {
            tx_id,
            released_queue_depth,
            settled_obligation: _,
        }) => {
            assert_eq!(tx_id, tx_pre);
            assert_eq!(released_queue_depth, 1);
        }
        other => panic!("expected CancelledBeforeSubmission, got {other:?}"),
    }

    // 2. Dequeue `tx_post` for authority submission.
    let submitted = gate.begin_submission(4);
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].0.transaction_id(), tx_post);
    assert_eq!(gate.queued_depth(), 0);
    assert_eq!(gate.submitted_count(), 1);

    // 3. Cancel `tx_post` AFTER submission began -> MUST NOT fabricate rollback;
    //    returns SettledPostSubmission with reconcile_required = true (`INV-002`).
    match gate.cancel(tx_post) {
        Some(SlotCancellationOutcome::SettledPostSubmission {
            tx_id,
            reconcile_required,
        }) => {
            assert_eq!(tx_id, tx_post);
            assert!(reconcile_required);
        }
        other => panic!("expected SettledPostSubmission, got {other:?}"),
    }

    // 4. Authority completes & settles `tx_post`; close obligation ledger cleanly (0 leaks!).
    for (_cap, slot) in submitted {
        let _settled = slot.abort_unused(fgit_resource::kinds::SlotAbandoned {
            reason: fgit_resource::kinds::NoCandidateReason::Cancelled,
        });
    }
    gate.mark_settled(tx_post);
    assert_eq!(gate.submitted_count(), 0);
    assert_eq!(gate.settled_count(), 1);
    assert!(
        ledger.close().is_quiescent(),
        "zero leaked PreparedTxnSlot obligations"
    );
}

#[test]
fn lone_push_never_shed_after_slow_commits_while_concurrent_push_still_sheds() {
    for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut ctrl = AdaptiveCombinerController::new(AdaptiveWindowConfig::default_for(alg))
            .expect("default adaptive config");

        // Feed 12 slow commits (1.5 s each, > 250 ms SLO) so CUSUM/e-process alarms fire.
        let mut saw_alarm = false;
        for step in 0..12_usize {
            let obs = make_obs(alg, 8_192, 1, 1_500_000, 1_600_000, 1, step);
            let rec = ctrl.observe_and_select(&obs).expect("slow step");
            if rec.cusum_alarmed || rec.e_process_alarmed {
                saw_alarm = true;
            }
            assert!(
                rec.shed_recommendation.is_none(),
                "a lone push (queue_depth=1) must not emit a load-shed recommendation"
            );
        }
        assert!(
            saw_alarm,
            "12 observations of 1.5 s must raise regime alarms"
        );
        assert_eq!(ctrl.regime(), CombinerRegime::ConservativeFallback);

        // AC 1: With nothing else in flight (queue_depth == 1), admission succeeds
        // 100 times in a row (fails on parent commit at iteration 0).
        for attempt in 0..100_u32 {
            assert!(
                ctrl.check_admission(1).is_ok(),
                "lone push must never be shed for load (alg={alg:?}, attempt={attempt})"
            );
        }
        assert_eq!(ctrl.shed_count(), 0);

        // AC 2: With the same history, a second concurrent push (queue_depth == 2)
        // is still refused under the saturation backpressure rule, and the hard
        // ceiling still refuses.
        let shed_concurrent = ctrl
            .check_admission(2)
            .expect_err("second concurrent push while stalled must still shed");
        assert_eq!(
            shed_concurrent.reason,
            OverloadShedReason::WitnessSaturationEnvelopeBreached
        );
        assert!(shed_concurrent.retry_after_ms >= 250);

        let shed_hard = ctrl
            .check_admission(ctrl.config().hard_queue_ceiling)
            .expect_err("hard queue ceiling must still shed");
        assert_eq!(
            shed_hard.reason,
            OverloadShedReason::HardQueueCeilingExceeded
        );
        assert!(shed_hard.retry_after_ms >= 250);
    }
}
