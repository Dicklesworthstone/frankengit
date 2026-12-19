#![forbid(unsafe_code)]

//! Companion E2E & Adversarial-Arrival Campaign for `A9` (`frankengit-hnola`):
//! - Steady & bursty envelope compliance across `beta_clone` (`UploadPackClone`,
//!   Kingman G/G/c) and `beta_push` (`ReceivePackPush`, Pollaczek-Khinchine M/G/1)
//!   in BOTH `SHA-1` and `SHA-256` (`rho < 0.70`, Little's Law residual within
//!   tolerance, stage shares summing to `PPM_SCALE`, cold-start `WarmingUpConservative`
//!   guard for `n < 16`, A/A stability control, bit-exact offline replay, M/G/1 vs
//!   M/M/1 heavy-tail control, and one-flag rollback toggle).
//! - Planted single-stage bottleneck localization: stalling strictly `"fsqlite"`
//!   on `beta_push` and strictly `"pack"` on `beta_clone` localizes the exact
//!   offending stage and fires `BudgetEnvelopeBreached` + `503 Retry-After`.
//! - Adversarial overload burst (`r >= R_e2e` / `rho > 0.85`), malformed inputs
//!   (zero service rate, `> MAX_STAGES`, unstable arrival, `u64::MAX` saturation,
//!   monotonic clock clamp), and `MAX_WINDOW_SAMPLES = 512` cap under 2,000-sample
//!   burst replay.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fgit_witness::{
    ArrivalCurve, BreachReason, COLD_START_MIN_SAMPLES, CertificateStatus, ComposedServiceCurve,
    HashDomainTag, MAX_STAGES, MAX_WINDOW_SAMPLES, NS_PER_SEC, NetworkCalculusRefusal, PPM_SCALE,
    PipelineKind, QueueMonitorConfig, QueueObservation, QueueSaturationMonitor, SheddingAction,
    StageServiceCurve, beta_clone_default, beta_push_default,
};

fn append_ndjson(out_dir: Option<&Path>, line: &str) {
    if let Some(dir) = out_dir {
        fs::create_dir_all(dir).expect("mkdir out dir");
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("a9t_metrics.ndjson"))
            .expect("open a9t_metrics.ndjson");
        writeln!(f, "{line}").expect("write ndjson");
    }
}

fn steady_clone_obs(idx: usize) -> QueueObservation {
    // Interarrival = 100 ms (lambda = 10 req/s), service = 80 ms, 4 workers => rho = 0.20 < 0.70.
    // Little's Law: L = lambda * W = 10 * 0.08 = 0.8 -> observed_in_flight alternates 0/1 (mean ~0.8).
    let in_flight = u64::from(!idx.is_multiple_of(5));
    QueueObservation {
        interarrival_ns: 100_000_000,
        service_time_ns: 80_000_000,
        sojourn_time_ns: 80_000_000,
        observed_in_flight: in_flight,
        stage_latencies_ns: vec![
            ("closure", 15_000_000),
            ("pack", 50_000_000),
            ("cache", 4_000_000),
            ("wire", 11_000_000),
        ],
    }
}

fn steady_push_obs(idx: usize) -> QueueObservation {
    // Interarrival = 100 ms (lambda = 10 req/s), service = 40 ms (mu = 25 req/s), c = 1 => rho = 0.40 < 0.70.
    // Little's Law: L = lambda * W = 10 * 0.04 = 0.4 -> observed_in_flight = 1 on 2/5 samples (mean = 0.4).
    let in_flight = u64::from(idx % 5 < 2);
    QueueObservation {
        interarrival_ns: 100_000_000,
        service_time_ns: 40_000_000,
        sojourn_time_ns: 40_000_000,
        observed_in_flight: in_flight,
        stage_latencies_ns: vec![
            ("combiner", 5_000_000),
            ("fsqlite", 27_000_000),
            ("fguv1", 8_000_000),
        ],
    }
}

#[test]
fn steady_bursty_compliance_aa_stability_offline_replay_mg1_control_and_rollback() {
    let out_dir = std::env::var_os("FGIT_A9T_OUT_DIR").map(PathBuf::from);
    for domain in [HashDomainTag::Sha1, HashDomainTag::Sha256] {
        // 1. beta_clone (UploadPackClone) + beta_push (ReceivePackPush) steady runs + A/A stability + offline replay.
        for pipeline in [PipelineKind::UploadPackClone, PipelineKind::ReceivePackPush] {
            let curve = match pipeline {
                PipelineKind::UploadPackClone => beta_clone_default(domain),
                PipelineKind::ReceivePackPush => beta_push_default(domain),
            };
            let shares = &curve.stage_shares;
            let sum_shares: u64 = shares.iter().map(|s| s.latency_share_ppm).sum();
            assert!(
                (PPM_SCALE - 10..=PPM_SCALE + 10).contains(&sum_shares),
                "stage latency shares must sum near 1_000_000 ppm, got {sum_shares}"
            );

            let arrival = ArrivalCurve::new(curve.rate_per_sec / 4, 256);

            let run_pass = || {
                let cfg = match pipeline {
                    PipelineKind::UploadPackClone => QueueMonitorConfig::for_clone(domain, 4),
                    PipelineKind::ReceivePackPush => QueueMonitorConfig::for_push(domain),
                };
                let mut mon = QueueSaturationMonitor::new(cfg);
                let mut recorded_obs = Vec::new();
                let mut last_cert = None;
                for i in 0..24usize {
                    let obs = match pipeline {
                        PipelineKind::UploadPackClone => steady_clone_obs(i),
                        PipelineKind::ReceivePackPush => steady_push_obs(i),
                    };
                    recorded_obs.push(obs.clone());
                    let cert = mon.record(obs, &curve, arrival);
                    if i + 1 < COLD_START_MIN_SAMPLES {
                        assert_eq!(
                            cert.status,
                            CertificateStatus::WarmingUpConservative,
                            "cold-start n={} must NOT emit premature Certified",
                            i + 1
                        );
                        assert_eq!(cert.shedding, SheddingAction::Admit);
                    }
                    last_cert = Some(cert);
                }
                (last_cert.expect("cert produced"), recorded_obs)
            };

            let (cert_a1, raw_samples) = run_pass();
            let (cert_a2, _) = run_pass();

            // Certified steady state, within h(alpha, beta_e2e), Little's Law residual small!
            assert_eq!(cert_a1.status, CertificateStatus::Certified);
            assert_eq!(cert_a1.shedding, SheddingAction::Admit);
            assert!(cert_a1.metrics.rho_ppm < 700_000);
            assert!(
                cert_a1.observed_delay_ns <= cert_a1.certified_delay_ns.expect("finite bound"),
                "observed delay {} exceeded certified bound {:?}",
                cert_a1.observed_delay_ns,
                cert_a1.certified_delay_ns
            );
            assert!(
                cert_a1.metrics.littles_residual_ppm <= 100_000,
                "Little's Law residual {} ppm exceeded 10% tolerance",
                cert_a1.metrics.littles_residual_ppm
            );

            // A/A stability control: two identical steady runs emit bit-identical certificates!
            assert_eq!(cert_a1.to_json(), cert_a2.to_json());
            assert_eq!(
                cert_a1.to_e2e_ndjson("replay-a9t"),
                cert_a2.to_e2e_ndjson("replay-a9t")
            );

            // Bit-exact offline replay from raw samples into a brand-new monitor!
            let replay_cfg = match pipeline {
                PipelineKind::UploadPackClone => QueueMonitorConfig::for_clone(domain, 4),
                PipelineKind::ReceivePackPush => QueueMonitorConfig::for_push(domain),
            };
            let mut replay_mon = QueueSaturationMonitor::new(replay_cfg);
            let mut replayed = None;
            for obs in raw_samples {
                replayed = Some(replay_mon.record(obs, &curve, arrival));
            }
            assert_eq!(replayed.unwrap().to_json(), cert_a1.to_json());

            append_ndjson(
                out_dir.as_deref(),
                &cert_a1.to_e2e_ndjson("bash scripts/e2e/suites/benchmark/network_calculus_e2e.sh"),
            );
        }

        // 2. Heavy-tailed M/G/1 vs naive M/M/1 control on beta_push!
        let push_curve = beta_push_default(domain);
        let push_arrival = ArrivalCurve::new(push_curve.rate_per_sec / 4, 64);
        let mut mg1_mon = QueueSaturationMonitor::new(QueueMonitorConfig::for_push(domain));
        let mut mg1_cert = None;
        for i in 0..24usize {
            // Heavy-tailed bimodal fsync times: 22 fast (5 ms) + 2 slow spikes (200 ms) -> C_s^2 >> 1!
            let svc = if i.is_multiple_of(12) {
                200_000_000
            } else {
                5_000_000
            };
            mg1_cert = Some(mg1_mon.record(
                QueueObservation {
                    interarrival_ns: 60_000_000,
                    service_time_ns: svc,
                    sojourn_time_ns: svc,
                    observed_in_flight: 1,
                    stage_latencies_ns: vec![("combiner", 1_000_000), ("fsqlite", 4_000_000)],
                },
                &push_curve,
                push_arrival,
            ));
        }
        let mg1_cert = mg1_cert.unwrap();
        assert!(
            mg1_cert.metrics.c_s_squared_ppm > PPM_SCALE,
            "heavy-tailed bimodal fsync must have C_s^2 > 1.0, got {}",
            mg1_cert.metrics.c_s_squared_ppm
        );
        assert!(
            mg1_cert.metrics.predicted_wait_ns > mg1_cert.metrics.mm1_baseline_wait_ns,
            "Pollaczek-Khinchine M/G/1 wait ({}) must exceed naive M/M/1 ({}) under heavy tail",
            mg1_cert.metrics.predicted_wait_ns,
            mg1_cert.metrics.mm1_baseline_wait_ns
        );

        // 3. One-flag rollback (`enabled = false`) disables shedding cleanly!
        let mut disabled_cfg = QueueMonitorConfig::for_push(domain);
        disabled_cfg.enabled = false;
        let mut disabled_mon = QueueSaturationMonitor::new(disabled_cfg);
        let overload_arrival = ArrivalCurve::new(push_curve.rate_per_sec + 500, 100);
        let mut disabled_cert = None;
        for _ in 0..20 {
            disabled_cert = Some(disabled_mon.record(
                QueueObservation {
                    interarrival_ns: 1_000_000,
                    service_time_ns: 500_000_000,
                    sojourn_time_ns: 900_000_000,
                    observed_in_flight: 100,
                    stage_latencies_ns: vec![("fsqlite", 500_000_000)],
                },
                &push_curve,
                overload_arrival,
            ));
        }
        let disabled_cert = disabled_cert.unwrap();
        assert_eq!(disabled_cert.status, CertificateStatus::DisabledRollback);
        assert_eq!(disabled_cert.shedding, SheddingAction::Admit);
    }
}

#[test]
fn planted_single_stage_bottleneck_localization_both_pipelines_and_formats() {
    let out_dir = std::env::var_os("FGIT_A9T_OUT_DIR").map(PathBuf::from);
    for domain in [HashDomainTag::Sha1, HashDomainTag::Sha256] {
        // 1. Planted delay strictly in `fsqlite` on beta_push!
        let push_curve = beta_push_default(domain);
        let push_arrival = ArrivalCurve::new(push_curve.rate_per_sec / 5, 64);
        let mut push_mon = QueueSaturationMonitor::new(QueueMonitorConfig::for_push(domain));
        for i in 0..16usize {
            let _ = push_mon.record(steady_push_obs(i), &push_curve, push_arrival);
        }
        let fsqlite_bound = push_curve
            .stage_latency_bound_ns("fsqlite")
            .expect("fsqlite stage bound");
        let mut breach_push = None;
        for _ in 0..3 {
            let stalled = QueueObservation {
                interarrival_ns: 100_000_000,
                service_time_ns: 40_000_000,
                sojourn_time_ns: fsqlite_bound + 25_000_000,
                observed_in_flight: 1,
                stage_latencies_ns: vec![
                    ("combiner", 2_000_000),
                    ("fsqlite", fsqlite_bound + 20_000_000),
                    ("fguv1", 3_000_000),
                ],
            };
            breach_push = Some(push_mon.record(stalled, &push_curve, push_arrival));
        }
        let breach_push = breach_push.unwrap();
        match breach_push.shedding {
            SheddingAction::ShedWith503 {
                retry_after_secs,
                witness,
            } => {
                assert!(retry_after_secs >= 1);
                assert_eq!(witness.stage, "fsqlite");
                assert_eq!(witness.reason, BreachReason::StageLatencyCurveBreached);
            }
            other => panic!("expected ShedWith503 localizing fsqlite, got {other:?}"),
        }

        // 2. Planted delay strictly in `pack` on beta_clone!
        let clone_curve = beta_clone_default(domain);
        let clone_arrival = ArrivalCurve::new(clone_curve.rate_per_sec / 5, 128);
        let mut clone_mon = QueueSaturationMonitor::new(QueueMonitorConfig::for_clone(domain, 4));
        for i in 0..16usize {
            let _ = clone_mon.record(steady_clone_obs(i), &clone_curve, clone_arrival);
        }
        let pack_bound = clone_curve
            .stage_latency_bound_ns("pack")
            .expect("pack stage bound");
        let mut breach_clone = None;
        for _ in 0..3 {
            let stalled = QueueObservation {
                interarrival_ns: 100_000_000,
                service_time_ns: 80_000_000,
                sojourn_time_ns: pack_bound + 40_000_000,
                observed_in_flight: 1,
                stage_latencies_ns: vec![
                    ("closure", 5_000_000),
                    ("pack", pack_bound + 35_000_000),
                    ("cache", 1_000_000),
                    ("wire", 5_000_000),
                ],
            };
            breach_clone = Some(clone_mon.record(stalled, &clone_curve, clone_arrival));
        }
        let breach_clone = breach_clone.unwrap();
        match breach_clone.shedding {
            SheddingAction::ShedWith503 {
                retry_after_secs,
                witness,
            } => {
                assert!(retry_after_secs >= 1);
                assert_eq!(witness.stage, "pack");
                assert_eq!(witness.reason, BreachReason::StageLatencyCurveBreached);
            }
            other => panic!("expected ShedWith503 localizing pack, got {other:?}"),
        }

        append_ndjson(
            out_dir.as_deref(),
            &format!(
                "{{\"kind\":\"stage_localization\",\"hash_domain\":\"{}\",\"push_localized_stage\":\"fsqlite\",\"clone_localized_stage\":\"pack\",\"status\":\"pass\"}}",
                domain.slug()
            ),
        );
    }
}

#[test]
fn adversarial_overload_shedding_malformed_samples_and_preallocation_caps() {
    let out_dir = std::env::var_os("FGIT_A9T_OUT_DIR").map(PathBuf::from);

    // 1. Zero-rate stage refusal (R == 0).
    assert_eq!(
        StageServiceCurve::try_new("bad_zero", 0, 1_000),
        Err(NetworkCalculusRefusal::ZeroServiceRate { stage: "bad_zero" })
    );

    // 2. MAX_STAGES = 16 pre-allocation ceiling refusal (17 stages).
    let mut too_many = Vec::with_capacity(MAX_STAGES + 1);
    for _ in 0..=MAX_STAGES {
        too_many.push(StageServiceCurve::try_new("stage", 10_000, 1_000_000).unwrap());
    }
    assert_eq!(
        ComposedServiceCurve::compose(
            PipelineKind::ReceivePackPush,
            HashDomainTag::Sha256,
            &too_many,
        ),
        Err(NetworkCalculusRefusal::TooManyStages {
            observed: MAX_STAGES + 1,
            max: MAX_STAGES,
        })
    );

    // 3. Unstable arrival refusal (r >= R_e2e) + u64::MAX saturation safety!
    let push_curve = beta_push_default(HashDomainTag::Sha256);
    let unstable = ArrivalCurve::new(push_curve.rate_per_sec, 100);
    assert!(matches!(
        push_curve.horizontal_delay_bound_ns(unstable, true),
        Err(NetworkCalculusRefusal::UnstableArrival { .. })
    ));
    let extreme_burst = ArrivalCurve::new(1, u64::MAX);
    let _ = push_curve.horizontal_delay_bound_ns(extreme_burst, true);
    let _ = push_curve.vertical_backlog_bound(extreme_burst, true);

    // 4. Adversarial overload burst (rho > 0.85) triggers 503 Retry-After while
    //    parallel in-budget lane continues admitting!
    let mut overload_mon =
        QueueSaturationMonitor::new(QueueMonitorConfig::for_push(HashDomainTag::Sha1));
    let mut healthy_mon =
        QueueSaturationMonitor::new(QueueMonitorConfig::for_push(HashDomainTag::Sha1));
    let steady_arr = ArrivalCurve::new(push_curve.rate_per_sec / 4, 32);
    let mut shed_triggered = false;
    for i in 0..24usize {
        // Overload burst: interarrival 10 ms, service 9.5 ms -> rho = 0.95 > 0.85!
        let burst_obs = QueueObservation {
            interarrival_ns: 10_000_000,
            service_time_ns: 9_500_000,
            sojourn_time_ns: 45_000_000,
            observed_in_flight: 5,
            stage_latencies_ns: vec![("combiner", 1_000_000), ("fsqlite", 7_000_000)],
        };
        let c_over = overload_mon.record(burst_obs, &push_curve, steady_arr);
        let c_ok = healthy_mon.record(steady_push_obs(i), &push_curve, steady_arr);
        if i + 1 >= COLD_START_MIN_SAMPLES {
            assert_eq!(c_ok.shedding, SheddingAction::Admit);
            if matches!(c_over.shedding, SheddingAction::ShedWith503 { .. }) {
                shed_triggered = true;
            }
        }
    }
    assert!(
        shed_triggered,
        "overload burst rho=0.95 must trigger typed ShedWith503"
    );

    // 5. Monotonic clock clamp (0 ns reversed/equal timestamps) + u64::MAX sample +
    //    MAX_WINDOW_SAMPLES = 512 hard cap under 2,000-sample burst replay!
    let t_now = Instant::now();
    let clamped_ns = t_now.saturating_duration_since(t_now).as_nanos() as u64;
    let mut cap_cfg = QueueMonitorConfig::for_clone(HashDomainTag::Sha256, 4);
    cap_cfg.window_size = 2_000;
    let mut cap_mon = QueueSaturationMonitor::new(cap_cfg);
    let clone_curve = beta_clone_default(HashDomainTag::Sha256);
    let clone_arr = ArrivalCurve::new(clone_curve.rate_per_sec / 4, 64);
    for i in 0..2_000usize {
        let obs = if i == 0 {
            QueueObservation {
                interarrival_ns: clamped_ns, // 0 ns clamped cleanly to 1 ns (zero divide-by-zero!)
                service_time_ns: 0,
                sojourn_time_ns: u64::MAX,
                observed_in_flight: u64::MAX,
                stage_latencies_ns: vec![("closure", u64::MAX); MAX_STAGES + 4],
            }
        } else {
            steady_clone_obs(i)
        };
        let _ = cap_mon.record(obs, &clone_curve, clone_arr);
    }
    assert_eq!(
        cap_mon.sample_count(),
        MAX_WINDOW_SAMPLES,
        "sliding window must remain strictly capped at MAX_WINDOW_SAMPLES (512)"
    );
    let cert_cap = cap_mon.certify(&clone_curve, clone_arr);
    assert_eq!(cert_cap.metrics.sample_count, MAX_WINDOW_SAMPLES);
    assert!(
        cert_cap
            .to_json()
            .contains("frankengit.pipeline-budget-cert.v1")
    );

    // Reset containment on shutdown.
    cap_mon.reset();
    assert_eq!(cap_mon.sample_count(), 0);

    append_ndjson(
        out_dir.as_deref(),
        &format!(
            "{{\"kind\":\"adversarial\",\"overload_shed_503\":true,\"zero_rate_refused\":true,\"max_stages_cap\":{},\"max_window_cap\":{},\"clock_clamp_safe\":true,\"ns_per_sec\":{}}}",
            MAX_STAGES, MAX_WINDOW_SAMPLES, NS_PER_SEC
        ),
    );
}
