#![forbid(unsafe_code)]
//! Integration tests for `fgit-benchmark::e_process_gate` and the
//! `fgit-benchmark e-process-gate` CLI subcommand (`frankengit-15zs`).

use std::fmt::Write as _;
use std::fs;
use std::process::Command;

use fgit_benchmark::e_process_gate::{
    DEFAULT_ALPHA_PPM, PairedLatencySample, PerfEProcessGateConfig, PerfGateMetadata,
    PerfGateVerdict, evaluate_paired_perf_gate,
};
use fgit_evidence::galaxy_brain::{CardKind, GalaxyBrainCard};
use fgit_statistics::fallback::{FallbackTrigger, PolicySelection};

fn meta(object_format: &str) -> PerfGateMetadata {
    let git_sha = if object_format == "sha256" {
        "a".repeat(64)
    } else {
        "b".repeat(40)
    };
    PerfGateMetadata {
        population: format!("perf_paired_{object_format}"),
        selection: "interleaved_ab".to_owned(),
        claim_id: "CLAIM-006".to_owned(),
        evidence_id: format!("ev-eprocess-{object_format}"),
        trace_id: format!("trace-eprocess-{object_format}"),
        git_sha,
        object_format: object_format.to_owned(),
        toolchain_fingerprint: "rust-toolchain-toml:x86_64-unknown-linux-gnu".to_owned(),
    }
}

#[test]
fn interleaved_aa_control_admits_with_expected_loss_and_valid_efdr_card() {
    let mut samples = Vec::with_capacity(64);
    for i in 0..64_u64 {
        let (b, c) = if i % 2 == 0 {
            (10_000 + (i % 7) * 50, 10_000 + ((i + 1) % 7) * 50)
        } else {
            (10_000 + ((i + 1) % 7) * 50, 10_000 + (i % 7) * 50)
        };
        samples.push(PairedLatencySample {
            baseline_us: b,
            candidate_us: c,
        });
    }

    for fmt in ["sha1", "sha256"] {
        let cfg = PerfEProcessGateConfig::default();
        let m = meta(fmt);
        let r1 = evaluate_paired_perf_gate(cfg, &samples, &m).unwrap();
        let r2 = evaluate_paired_perf_gate(cfg, &samples, &m).unwrap();

        assert!(
            matches!(r1.verdict, PerfGateVerdict::Admitted { wealth_ppm, threshold_ppm }
                if wealth_ppm < threshold_ppm && threshold_ppm == 100_000_000),
            "A/A control must admit cleanly: {:?}",
            r1.verdict
        );
        assert_eq!(r1.policy_selection, PolicySelection::Candidate);
        assert_eq!(r1.alarm_step, None);
        assert_eq!(r1.galaxy_brain_card.card_kind, CardKind::EFdr);
        r1.galaxy_brain_card.verify_digest().unwrap();
        GalaxyBrainCard::verify_replay_match(
            &r1.galaxy_brain_card.id,
            &r1.galaxy_brain_card.card_sha256,
            &r2.galaxy_brain_card,
        )
        .unwrap();

        let comp = r1
            .expected_loss_comparison
            .expect("compare_ppm must be populated on 64 samples");
        assert!(comp.sums_to_one_million());

        // Exact cross-run bit-identical replay of evidence bytes and canonical JSON.
        assert_eq!(r1.evidence_body_bytes, r2.evidence_body_bytes);
        assert_eq!(r1.evidence_body_sha256, r2.evidence_body_sha256);
        assert_eq!(r1.to_canonical_json(), r2.to_canonical_json());
    }
}

#[test]
fn planted_fifteen_percent_regression_triggers_fail_closed_alarm_and_expected_loss() {
    let mut samples = Vec::with_capacity(60);
    for i in 0..60_u64 {
        let base = 10_000 + (i % 5) * 100;
        let cand = (base * 115) / 100; // +15% regression
        samples.push(PairedLatencySample {
            baseline_us: base,
            candidate_us: cand,
        });
    }

    let report =
        evaluate_paired_perf_gate(PerfEProcessGateConfig::default(), &samples, &meta("sha1"))
            .unwrap();
    match report.verdict {
        PerfGateVerdict::RegressionDetected {
            alarm_step,
            wealth_ppm,
            threshold_ppm,
        } => {
            assert_eq!(threshold_ppm, 100_000_000);
            assert!(wealth_ppm >= threshold_ppm);
            assert!(
                alarm_step <= 40,
                "expected early stop on +15% shift, got step {alarm_step}"
            );
        }
        other => panic!("expected RegressionDetected, got {other:?}"),
    }
    assert_eq!(report.verdict.exit_code(), 3);
    assert_eq!(report.policy_selection, PolicySelection::Candidate);
    let b_gt_a = report
        .expected_loss_b_exceeds_a_ppm
        .expect("unanimous regression posterior must populate probability_b_exceeds_a_ppm");
    assert!(
        b_gt_a > 990_000,
        "expected overwhelming regression posterior, got {b_gt_a} ppm"
    );
    report.galaxy_brain_card.verify_digest().unwrap();

    // Realistic noisy +15% shift (45/60 regression pairs) keeps both tails above 2^-96,
    // exercising `compare_ppm` end-to-end as well as the e-process regression alarm.
    let mut noisy = Vec::with_capacity(60);
    for i in 0..60_u64 {
        let base = 10_000 + (i % 5) * 100;
        let cand = if i % 4 == 0 {
            (base * 97) / 100
        } else {
            (base * 120) / 100
        };
        noisy.push(PairedLatencySample {
            baseline_us: base,
            candidate_us: cand,
        });
    }
    let noisy_report =
        evaluate_paired_perf_gate(PerfEProcessGateConfig::default(), &noisy, &meta("sha256"))
            .unwrap();
    assert!(
        matches!(
            noisy_report.verdict,
            PerfGateVerdict::RegressionDetected { .. }
        ),
        "noisy shift should alarm: {:?}",
        noisy_report.verdict
    );
    let comp = noisy_report
        .expected_loss_comparison
        .expect("45/60 regression pairs must keep both Beta tails representable in compare_ppm");
    assert!(comp.sums_to_one_million());
    assert!(comp.b_exceeds_a_ppm() > 990_000);
    assert_eq!(
        noisy_report.expected_loss_b_exceeds_a_ppm,
        Some(comp.b_exceeds_a_ppm())
    );
    noisy_report.galaxy_brain_card.verify_digest().unwrap();
}

#[test]
fn policy_gate_selects_deterministic_fallback_on_insufficient_or_zero_samples() {
    let too_few = vec![
        PairedLatencySample {
            baseline_us: 10_000,
            candidate_us: 12_000,
        };
        7
    ];
    let r_few =
        evaluate_paired_perf_gate(PerfEProcessGateConfig::default(), &too_few, &meta("sha1"))
            .unwrap();
    assert_eq!(
        r_few.verdict,
        PerfGateVerdict::InsufficientSupportFallback {
            trigger: FallbackTrigger::EvidenceGap
        }
    );
    assert_eq!(r_few.verdict.exit_code(), 4);
    assert_eq!(
        r_few.policy_selection,
        PolicySelection::Fallback(FallbackTrigger::EvidenceGap)
    );
    r_few.galaxy_brain_card.verify_digest().unwrap();

    let mut with_zero = vec![
        PairedLatencySample {
            baseline_us: 10_000,
            candidate_us: 10_100,
        };
        12
    ];
    with_zero[5].baseline_us = 0;
    let r_zero = evaluate_paired_perf_gate(
        PerfEProcessGateConfig::default(),
        &with_zero,
        &meta("sha256"),
    )
    .unwrap();
    assert_eq!(
        r_zero.verdict,
        PerfGateVerdict::InsufficientSupportFallback {
            trigger: FallbackTrigger::SupportFailure
        }
    );
    assert_eq!(r_zero.verdict.exit_code(), 4);
}

#[test]
fn cli_e_process_gate_subcommand_enforces_exit_codes_and_emits_canonical_json() {
    let bin = env!("CARGO_BIN_EXE_fgit-benchmark");
    let scratch = std::env::temp_dir().join(format!(
        "fgit-bench-eproc-cli-{}-{}",
        std::process::id(),
        DEFAULT_ALPHA_PPM
    ));
    fs::create_dir_all(&scratch).unwrap();

    // 1. Interleaved A/A -> exit 0 (admitted)
    let aa_tsv = scratch.join("aa.tsv");
    let aa_out = scratch.join("aa.json");
    let mut aa_buf = String::from("# baseline_us\tcandidate_us\n");
    for i in 0..32_u64 {
        let (b, c) = if i % 2 == 0 {
            (10_000, 10_050)
        } else {
            (10_050, 10_000)
        };
        let _ = writeln!(aa_buf, "{b}\t{c}");
    }
    fs::write(&aa_tsv, aa_buf).unwrap();

    let sha1_hex = "1".repeat(40);
    let aa_status = Command::new(bin)
        .args([
            "e-process-gate",
            "--pairs-tsv",
            aa_tsv.to_str().unwrap(),
            "--out",
            aa_out.to_str().unwrap(),
            "--git-sha",
            &sha1_hex,
            "--object-format",
            "sha1",
        ])
        .output()
        .unwrap();
    assert_eq!(aa_status.status.code(), Some(0), "{:?}", aa_status);
    let aa_json = fs::read_to_string(&aa_out).unwrap();
    assert!(aa_json.contains("\"verdict\":\"admitted\""));
    assert!(aa_json.contains("\"card_kind\":\"e_fdr\""));

    // 2. Planted +20% regression -> exit 3 (regression_detected)
    let reg_tsv = scratch.join("reg.tsv");
    let reg_out = scratch.join("reg.json");
    let mut reg_buf = String::new();
    for _ in 0..40 {
        reg_buf.push_str("10000\t12000\n");
    }
    fs::write(&reg_tsv, reg_buf).unwrap();

    let sha256_hex = "2".repeat(64);
    let reg_status = Command::new(bin)
        .args([
            "e-process-gate",
            "--pairs-tsv",
            reg_tsv.to_str().unwrap(),
            "--out",
            reg_out.to_str().unwrap(),
            "--git-sha",
            &sha256_hex,
            "--object-format",
            "sha256",
        ])
        .output()
        .unwrap();
    assert_eq!(reg_status.status.code(), Some(3), "{:?}", reg_status);
    let reg_json = fs::read_to_string(&reg_out).unwrap();
    assert!(reg_json.contains("\"verdict\":\"regression_detected\""));

    // 3. Insufficient support (n = 4 < 8) -> exit 4 (insufficient_support_fallback)
    let few_tsv = scratch.join("few.tsv");
    let few_out = scratch.join("few.json");
    fs::write(
        &few_tsv,
        "10000\t10000\n10000\t10000\n10000\t10000\n10000\t10000\n",
    )
    .unwrap();
    let few_status = Command::new(bin)
        .args([
            "e-process-gate",
            "--pairs-tsv",
            few_tsv.to_str().unwrap(),
            "--out",
            few_out.to_str().unwrap(),
            "--git-sha",
            &sha1_hex,
            "--object-format",
            "sha1",
        ])
        .output()
        .unwrap();
    assert_eq!(few_status.status.code(), Some(4), "{:?}", few_status);
    let few_json = fs::read_to_string(&few_out).unwrap();
    assert!(few_json.contains("\"verdict\":\"insufficient_support_fallback\""));

    let _ = fs::remove_dir_all(&scratch);
}
