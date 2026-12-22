#![forbid(unsafe_code)]
//! Comprehensive unit & 100-seed synthetic-SCM verification suite for
//! `fgit-statistics::causal_scm` (`frankengit-gbvi9`, Contract A16).

use fgit_statistics::causal_scm::{
    CAUSAL_DIAGNOSIS_SCHEMA, CausalIdentifiability, CausalIntervention, CausalMode, CausalNode,
    CausalNodeSignals, CausalObservation, CausalOutcome, CausalScmConfig, CausalScmRefusal,
    InterventionStatus, SubsystemCausalDag, diagnose_causal_latency,
    parse_causal_observations_ndjson,
};
use fgit_statistics::off_policy::{OffPolicyConfig, OpeAssumptionFailure};

/// Deterministic SplitMix64 integer PRNG (zero floating point).
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Returns true with probability `ppm / 1_000_000`.
    const fn bernoulli_ppm(&mut self, ppm: u64) -> bool {
        (self.next_u64() % 1_000_000) < ppm
    }

    /// Symmetric integer noise in `[-bound, +bound]`.
    fn signed_noise(&mut self, bound: i64) -> i64 {
        let span = u64::try_from(bound * 2 + 1).unwrap_or(1);
        let draw = i64::try_from(self.next_u64() % span).unwrap_or(0);
        draw - bound
    }
}

/// Generates a synthetic confounded evidence ledger where:
/// - `ArrivalRate` burst strongly confounds BOTH `CacheMisses` (`82%` vs `18%`)
///   AND `PushP99` (via `PackWork -> CpuPressure -> PushP99`, `+42_000 us`),
///   while `CacheMisses` itself has negligible true causal effect (`+150 us`).
/// - `IndexMaintLoad` is the TRUE root cause (`+18_000 us` via `FsyncQueue` +
///   `CpuPressure`), with positive overlap across every `(ArrivalRate, RepoSize)` stratum.
///
/// Naive associative ranking is fooled by the `ArrivalRate` confounder and
/// mis-ranks `do(switch_s3_fifo)` #1, whereas Pearl backdoor IPS via
/// `OffPolicyEvaluator` ranks `do(shed_index_maint)` #1 cleanly.
fn generate_confounded_index_maint_trace(seed: u64, n: usize) -> Vec<CausalObservation> {
    let mut rng = SplitMix64::new(seed);
    let mut rows = Vec::with_capacity(n);

    for seq in 0..n {
        let arrival_rate_high = rng.bernoulli_ppm(500_000);
        let repo_size_large = rng.bernoulli_ppm(500_000);
        // PackWork driven by ArrivalRate (+ mild RepoSize) with full overlap.
        let pack_ppm = if arrival_rate_high { 800_000 } else { 200_000 };
        let pack_work_high = rng.bernoulli_ppm(pack_ppm);

        // True root cause: IndexMaintLoad has clean overlap across strata.
        let index_maint_ppm = if arrival_rate_high { 550_000 } else { 450_000 };
        let index_maint_active = rng.bernoulli_ppm(index_maint_ppm);

        // CombinerBatch mildly active with small effect.
        let combiner_ppm = if arrival_rate_high { 520_000 } else { 480_000 };
        let combiner_window_high = rng.bernoulli_ppm(combiner_ppm);

        // RepairLoad mildly active with small effect.
        let repair_active = rng.bernoulli_ppm(350_000);

        // Confounded mediator: CacheMisses strongly driven by ArrivalRate (+ PackWork)!
        let cache_miss_ppm = match (arrival_rate_high, pack_work_high) {
            (true, true) => 850_000,
            (true, false) => 750_000,
            (false, true) => 250_000,
            (false, false) => 150_000,
        };
        let cache_misses_high = rng.bernoulli_ppm(cache_miss_ppm);

        // Mediators driven by mechanisms (stochastic so FsyncQueue also has overlap).
        let fsync_ppm = if index_maint_active { 780_000 } else { 220_000 };
        let fsync_queue_high = rng.bernoulli_ppm(fsync_ppm);

        let cpu_ppm = match (arrival_rate_high || pack_work_high, index_maint_active) {
            (true, true) => 850_000,
            (true, false) => 750_000,
            (false, true) => 700_000,
            (false, false) => 150_000,
        };
        let cpu_pressure_high = rng.bernoulli_ppm(cpu_ppm);

        // Structural equation for PushP99 (microseconds):
        // - Massive confounding from ArrivalRate + PackWork (+42_000 us combined!)
        // - True root-cause impact from IndexMaintLoad (+11_000 direct/CPU + +7_000 via fsync = +18_000 us)
        // - Negligible true causal effect from CacheMisses (+150 us)
        // - Mild effects from CombinerBatch (+1_500 us) and RepairLoad (+900 us)
        let mut push_p99_us: i64 = 2_500;
        if arrival_rate_high {
            push_p99_us += 28_000;
        }
        if pack_work_high {
            push_p99_us += 14_000;
        }
        if repo_size_large {
            push_p99_us += 1_200;
        }
        if index_maint_active {
            push_p99_us += 11_000;
        }
        if fsync_queue_high {
            push_p99_us += 6_000;
        }
        if cpu_pressure_high {
            push_p99_us += 2_000;
        }
        if combiner_window_high {
            push_p99_us += 1_500;
        }
        if repair_active {
            push_p99_us += 900;
        }
        if cache_misses_high {
            push_p99_us += 150;
        }
        push_p99_us += rng.signed_noise(400);

        let clone_duration_us = 15_000
            + if repo_size_large { 20_000 } else { 0 }
            + if cache_misses_high { 1_000 } else { 0 }
            + rng.signed_noise(300);

        rows.push(CausalObservation {
            seq: seq as u64,
            active_nodes: CausalNodeSignals::EMPTY
                .with(CausalNode::ArrivalRate, arrival_rate_high)
                .with(CausalNode::RepoSize, repo_size_large)
                .with(CausalNode::PackWork, pack_work_high)
                .with(CausalNode::CombinerBatch, combiner_window_high)
                .with(CausalNode::IndexMaintLoad, index_maint_active)
                .with(CausalNode::RepairLoad, repair_active)
                .with(CausalNode::CpuPressure, cpu_pressure_high)
                .with(CausalNode::FsyncQueue, fsync_queue_high)
                .with(CausalNode::CacheMisses, cache_misses_high),
            push_p99_us,
            clone_duration_us,
            sheaf_obstruction_rank: 0,
            lyapunov_throttled_background: u64::from(index_maint_active),
            cas_retries: u64::from(arrival_rate_high),
        });
    }
    rows
}

#[test]
fn subsystem_dag_verifies_acyclicity_backdoor_and_rejects_invalid_adjustment_sets() {
    let dag = SubsystemCausalDag::canonical();
    assert!(dag.is_acyclic(), "G_fg must be strictly acyclic");
    assert_eq!(dag.edge_count(), 26);

    // All 5 canonical operator interventions pass Pearl's backdoor criterion on PushP99 & CloneDuration.
    for outcome in [CausalOutcome::PushP99, CausalOutcome::CloneDuration] {
        for intervention in CausalIntervention::ALL {
            let cert = dag
                .verify_backdoor_set(
                    intervention.treatment_node(),
                    outcome,
                    intervention.canonical_backdoor_mask(),
                )
                .expect("canonical backdoor set must verify cleanly");
            assert!(cert.verified);
            assert!(cert.mutilated_edges_removed > 0);
        }
    }

    // Empty adjustment set MUST FAIL for IndexMaintLoad -> PushP99 because
    // IndexMaintLoad <- ArrivalRate -> PackWork -> PushP99 is an open backdoor path!
    let unblocked = dag.verify_backdoor_set(CausalNode::IndexMaintLoad, CausalOutcome::PushP99, 0);
    assert!(matches!(
        unblocked,
        Err(CausalScmRefusal::BackdoorPathUnblocked {
            treatment: CausalNode::IndexMaintLoad,
            ..
        })
    ));

    // Conditioning on a descendant (FsyncQueue is a descendant of IndexMaintLoad) MUST FAIL!
    let descendant_err = dag.verify_backdoor_set(
        CausalNode::IndexMaintLoad,
        CausalOutcome::PushP99,
        CausalNode::ArrivalRate.bit() | CausalNode::RepoSize.bit() | CausalNode::FsyncQueue.bit(),
    );
    assert!(matches!(
        descendant_err,
        Err(CausalScmRefusal::BackdoorContainsDescendant {
            treatment: CausalNode::IndexMaintLoad,
            descendant: CausalNode::FsyncQueue,
        })
    ));

    // Conditioning on treatment or outcome itself MUST FAIL!
    let self_err = dag.verify_backdoor_set(
        CausalNode::CombinerBatch,
        CausalOutcome::PushP99,
        CausalNode::CombinerBatch.bit(),
    );
    assert!(matches!(
        self_err,
        Err(CausalScmRefusal::BackdoorContainsTreatmentOrOutcome { .. })
    ));

    // Collider activation sanity check: ArrivalRate -> PackWork <- RepoSize is
    // d-separated given Z = empty (wait: ArrivalRate and RepoSize share multiple
    // colliders PackWork, IndexMaintLoad, RepairLoad, CacheMisses — none observed!),
    // and becomes UN-d-separated once we condition on collider PackWork!
    assert!(dag.d_separated(CausalNode::ArrivalRate, CausalNode::RepoSize, 0));
    assert!(!dag.d_separated(
        CausalNode::ArrivalRate,
        CausalNode::RepoSize,
        CausalNode::PackWork.bit()
    ));
}

#[test]
fn confounded_hundred_seed_scm_ranks_true_root_cause_above_spurious_cache_correlation() {
    let scm_cfg = CausalScmConfig::default();
    let assoc_cfg = CausalScmConfig {
        mode: CausalMode::Associative,
        ..CausalScmConfig::default()
    };

    let mut scm_correct_count = 0usize;
    let mut assoc_fooled_count = 0usize;
    const SEEDS: usize = 100;

    for seed in 1..=(SEEDS as u64) {
        let trace =
            generate_confounded_index_maint_trace(seed.wrapping_mul(0x517c_c1b7_2722_0a95), 360);

        let scm_report =
            diagnose_causal_latency(&trace, scm_cfg).expect("SCM diagnosis must succeed");
        assert_eq!(scm_report.schema, CAUSAL_DIAGNOSIS_SCHEMA);
        assert!(!scm_report.auto_repaired, "must be strictly read-only");
        assert_eq!(
            scm_report.causal_identifiability,
            CausalIdentifiability::IdentifiedBackdoorIps
        );
        assert!(!scm_report.fallback_triggered);

        let top_scm = scm_report.top_intervention().expect("ranked interventions");
        if top_scm.intervention == CausalIntervention::ShedIndexMaint {
            scm_correct_count += 1;
        }

        // Verify CacheMisses causal delta is small once ArrivalRate/PackWork are adjusted for!
        let cache_entry = scm_report
            .ranked_interventions
            .iter()
            .find(|e| e.intervention == CausalIntervention::SwitchS3Fifo)
            .expect("switch_s3_fifo entry");
        let index_entry = scm_report
            .ranked_interventions
            .iter()
            .find(|e| e.intervention == CausalIntervention::ShedIndexMaint)
            .expect("shed_index_maint entry");
        assert!(
            index_entry.delta_p99_us > cache_entry.delta_p99_us,
            "seed {seed}: causal index_maint ({}) must exceed confounded cache_misses ({})",
            index_entry.delta_p99_us,
            cache_entry.delta_p99_us
        );

        let assoc_report =
            diagnose_causal_latency(&trace, assoc_cfg).expect("associative rollback must succeed");
        assert_eq!(
            assoc_report.causal_identifiability,
            CausalIdentifiability::AssociativeRollbackRequested
        );
        assert!(assoc_report.fallback_triggered);
        if assoc_report
            .top_intervention()
            .is_some_and(|e| e.intervention == CausalIntervention::SwitchS3Fifo)
        {
            assoc_fooled_count += 1;
        }
    }

    assert!(
        scm_correct_count >= 95,
        "SCM backdoor IPS must rank do(shed_index_maint) #1 in >=95/100 seeds (got {scm_correct_count}/100)"
    );
    assert!(
        assoc_fooled_count >= 95,
        "naive associative correlation must be fooled by ArrivalRate confounder in >=95/100 seeds (got {assoc_fooled_count}/100)"
    );
}

#[test]
fn insufficient_overlap_missing_positivity_and_low_samples_trigger_deterministic_fallback() {
    let cfg = CausalScmConfig::default();

    // Case 1: Structural positivity violation — IndexMaintLoad = 1 in 100% of samples
    // (zero control observations -> OffPolicyEvaluator returns OutsideSupport!).
    let no_control: Vec<CausalObservation> = (0..40)
        .map(|seq| CausalObservation {
            seq,
            active_nodes: CausalNodeSignals::EMPTY
                .with(CausalNode::ArrivalRate, seq % 2 == 0)
                .with(CausalNode::PackWork, seq % 2 == 0)
                .with(CausalNode::IndexMaintLoad, true)
                .with(CausalNode::CpuPressure, true)
                .with(CausalNode::FsyncQueue, true),
            push_p99_us: 25_000,
            clone_duration_us: 10_000,
            sheaf_obstruction_rank: 0,
            lyapunov_throttled_background: 1,
            cas_retries: 0,
        })
        .collect();

    let report_no_ctrl =
        diagnose_causal_latency(&no_control, cfg).expect("positivity failure must fall back");
    assert_eq!(
        report_no_ctrl.causal_identifiability,
        CausalIdentifiability::InsufficientOverlapAssociativeOnly
    );
    assert!(report_no_ctrl.fallback_triggered);
    assert!(!report_no_ctrl.auto_repaired);
    assert_eq!(report_no_ctrl.identified_count, 0);
    assert!(report_no_ctrl.ope_refusal_count >= 1);
    let idx_entry = report_no_ctrl
        .ranked_interventions
        .iter()
        .find(|e| e.intervention == CausalIntervention::ShedIndexMaint)
        .expect("shed_index_maint");
    assert!(matches!(
        idx_entry.status,
        InterventionStatus::InsufficientOverlap(_)
    ));
    assert_eq!(idx_entry.ope_refusal, Some("outside_support"));
    assert_eq!(
        idx_entry.delta_p99_us, 0,
        "never fabricate causal delta on positivity refusal"
    );
    assert_eq!(idx_entry.counterfactual_p99_us, None);

    // Case 2: Stratum-specific positivity violation — IndexMaintLoad = 1 ONLY when
    // ArrivalRate = 1 and NEVER when ArrivalRate = 0 (P(X=0 | Arrival=1) = 0!).
    let stratum_missing_overlap: Vec<CausalObservation> = (0..40)
        .map(|seq| {
            let burst = seq % 2 == 0;
            CausalObservation {
                seq,
                active_nodes: CausalNodeSignals::EMPTY
                    .with(CausalNode::ArrivalRate, burst)
                    .with(CausalNode::PackWork, burst)
                    .with(CausalNode::IndexMaintLoad, burst) // collinear with ArrivalRate -> zero overlap!
                    .with(CausalNode::CpuPressure, burst)
                    .with(CausalNode::FsyncQueue, burst)
                    .with(CausalNode::CacheMisses, burst),
                push_p99_us: if burst { 30_000 } else { 3_000 },
                clone_duration_us: 12_000,
                sheaf_obstruction_rank: 0,
                lyapunov_throttled_background: 0,
                cas_retries: 0,
            }
        })
        .collect();
    let report_collinear = diagnose_causal_latency(&stratum_missing_overlap, cfg)
        .expect("collinear strata must fall back");
    assert_eq!(
        report_collinear.causal_identifiability,
        CausalIdentifiability::InsufficientOverlapAssociativeOnly
    );
    assert!(report_collinear.fallback_triggered);
    assert_eq!(report_collinear.identified_count, 0);

    // Case 3: Sample count below min_samples -> fail-closed associative-only fallback.
    let too_few = generate_confounded_index_maint_trace(42, 6);
    let report_few =
        diagnose_causal_latency(&too_few, cfg).expect("low sample count must fall back");
    assert_eq!(
        report_few.causal_identifiability,
        CausalIdentifiability::InsufficientOverlapAssociativeOnly
    );
    assert!(report_few.fallback_triggered);
    assert_eq!(report_few.identified_count, 0);

    // Case 4: Invalid OffPolicyConfig surfaces OpeAssumptionFailure fail-closed.
    let bad_cfg = CausalScmConfig {
        ope_config: OffPolicyConfig {
            min_behavior_parts_per_million: 0,
            max_behavior_parts_per_million: 950_000,
            min_effective_sample_size: 8,
        },
        ..CausalScmConfig::default()
    };
    assert_eq!(
        diagnose_causal_latency(&too_few, bad_cfg),
        Err(CausalScmRefusal::InvalidOpeConfig(
            OpeAssumptionFailure::SupportFloorZero
        ))
    );
}

#[test]
fn ndjson_parser_and_canonical_json_replay_are_bit_identical_and_fail_closed() {
    let ndjson = "\
{\"seq\":1,\"arrival_rate_high\":false,\"repo_size_large\":false,\"combiner_window_high\":false,\"index_maint_active\":false,\"push_p99_us\":2000,\"clone_duration_us\":8000}\n\
{\"seq\":2,\"arrival_rate_high\":false,\"repo_size_large\":false,\"combiner_window_high\":true,\"index_maint_active\":false,\"push_p99_us\":28000,\"clone_duration_us\":9000}\n\
{\"seq\":3,\"arrival_rate_high\":true,\"repo_size_large\":false,\"combiner_window_high\":false,\"index_maint_active\":false,\"push_p99_us\":5000,\"clone_duration_us\":10000}\n\
{\"seq\":4,\"arrival_rate_high\":true,\"repo_size_large\":false,\"combiner_window_high\":true,\"index_maint_active\":false,\"push_p99_us\":31000,\"clone_duration_us\":11000}\n";
    let mut repeated = String::new();
    for _ in 0..8 {
        repeated.push_str(ndjson);
    }

    let obs_a = parse_causal_observations_ndjson(&repeated).expect("parse valid ndjson");
    let obs_b = parse_causal_observations_ndjson(&repeated).expect("parse replay ndjson");
    assert_eq!(obs_a.len(), 32);

    let rep_a = diagnose_causal_latency(&obs_a, CausalScmConfig::default()).expect("diag a");
    let rep_b = diagnose_causal_latency(&obs_b, CausalScmConfig::default()).expect("diag b");
    assert_eq!(rep_a.to_canonical_json(), rep_b.to_canonical_json());
    assert_eq!(rep_a.report_sha256, rep_b.report_sha256);
    assert_eq!(rep_a.report_sha256.len(), 64);
    assert_eq!(
        rep_a.top_intervention().expect("top").intervention,
        CausalIntervention::ShrinkCombinerWindow
    );

    // Malformed NDJSON line missing push_p99_us MUST fail closed.
    let bad = "{\"seq\":1,\"arrival_rate_high\":true}\n";
    assert!(matches!(
        parse_causal_observations_ndjson(bad),
        Err(CausalScmRefusal::MalformedLedgerLine { line: 1, .. })
    ));
}
