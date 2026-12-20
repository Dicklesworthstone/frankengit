#![forbid(unsafe_code)]
//! Command-line driver for the benchmark harness's checked-in self-test.

use std::{
    collections::BTreeMap,
    env,
    path::{Path, PathBuf},
};

use fgit_authority::StoreInstanceId;
use fgit_benchmark::{
    BenchmarkPlan, BenchmarkRefusal, BenchmarkRunner, BenchmarkWorkload, EnvironmentFingerprint,
    MIN_SAMPLES_PER_VARIANT, OptimizationAdmission, OracleReceipt, StorageClasses, SystemMetrics,
    WorkloadDescriptor,
    authority::{AuthorityPublicationConfig, AuthorityPublicationWorkload},
    transport::{CacheState, Operation, ServerKind, TransportConfig, TransportWorkload},
};
use fgit_types::TenantId;

fn main() {
    match run() {
        Ok(code) => {
            if code != 0 {
                std::process::exit(i32::from(code));
            }
        }
        Err(error) => {
            eprintln!("fgit-benchmark: {error}");
            std::process::exit(2);
        }
    }
}

fn run() -> Result<u8, BenchmarkRefusal> {
    let mut arguments = env::args().skip(1);
    match arguments.next().as_deref() {
        Some("self-test") => {
            let output = parse_output(arguments)?;
            let root = workspace_root()?;
            let plan = self_test_plan(&root)?;
            let runner = BenchmarkRunner::new(plan)?;
            let mut baseline = KnownCost::new(25_000, 0);
            // Same logical result, intentionally more work: the checked-in
            // self-test must exercise the automatic negative-evidence path,
            // never make a speedup claim from scheduler noise.
            let mut candidate = KnownCost::new(25_000, 1_000_000);
            let artifact = runner.run(&mut baseline, &mut candidate)?;
            let written = artifact.write_to(&output)?;
            println!("artifact={}", written.evidence_path.display());
            println!("replay={}", written.replay_path.display());
            if let Some(ledger) = written.negative_evidence_path {
                println!("negative_evidence={}", ledger.display());
            }
            Ok(0)
        }
        Some("transport-baseline") => {
            let output = parse_output(arguments)?;
            let root = workspace_root()?;
            let config = transport_config_from_environment()?;
            let samples = transport_samples()?;
            let plan = transport_plan(&root, &config, samples)?;
            let runner = BenchmarkRunner::new(plan)?;
            // Baseline is upstream, candidate is this project. The runner reuses
            // the baseline subject for the A/A pass, so the noise floor is
            // measured on the same arm rather than assumed.
            let mut baseline =
                TransportWorkload::new(config.clone(), ServerKind::UpstreamGitDaemon);
            let mut candidate = TransportWorkload::new(config, ServerKind::FgitNode);
            let artifact = runner.run(&mut baseline, &mut candidate)?;
            let written = artifact.write_to(&output)?;
            println!("artifact={}", written.evidence_path.display());
            println!("replay={}", written.replay_path.display());
            println!("samples_per_variant={samples}");
            // Nearest-rank p99 over n samples is the maximum whenever n < 100.
            // Printing the caveat next to the number keeps a reader from taking
            // "p99" as a hundred-sample tail estimate.
            if samples < 100 {
                println!(
                    "p99_caveat=nearest-rank p99 over {samples} samples is the observed maximum, not a 99th-percentile estimate"
                );
            }
            if let Some(ledger) = written.negative_evidence_path {
                println!("negative_evidence={}", ledger.display());
            }
            Ok(0)
        }
        Some("authority-baseline") => {
            let output = parse_output(arguments)?;
            let root = workspace_root()?;
            let samples = transport_samples()?;
            let batched = authority_batch_size()?;
            let store_root = PathBuf::from(required_var("FG_BENCH_AUTHORITY_STORE_ROOT")?);
            let plan = authority_plan(&root, batched, samples)?;
            let runner = BenchmarkRunner::new(plan)?;
            // The differential is BATCHING, not two implementations. Nothing
            // upstream publishes a decision batch under a compare-and-exchange,
            // so there is no second system to compare against; what the scope
            // line is really asking is what batching buys, and this project can
            // answer that against itself.
            let mut baseline =
                AuthorityPublicationWorkload::open(authority_config(&store_root, "baseline", 1))
                    .map_err(|detail| BenchmarkRefusal::Io {
                        operation: "open the single-decision authority store",
                        detail,
                    })?;
            let mut candidate = AuthorityPublicationWorkload::open(authority_config(
                &store_root,
                "candidate",
                batched,
            ))
            .map_err(|detail| BenchmarkRefusal::Io {
                operation: "open the batched authority store",
                detail,
            })?;
            let artifact = runner.run(&mut baseline, &mut candidate)?;
            let written = artifact.write_to(&output)?;
            println!("artifact={}", written.evidence_path.display());
            println!("replay={}", written.replay_path.display());
            println!("samples_per_variant={samples}");
            println!("decisions_per_cas_baseline=1");
            println!("decisions_per_cas_candidate={batched}");
            if samples < 100 {
                println!(
                    "p99_caveat=nearest-rank p99 over {samples} samples is the observed maximum, not a 99th-percentile estimate"
                );
            }
            if let Some(ledger) = written.negative_evidence_path {
                println!("negative_evidence={}", ledger.display());
            }
            Ok(0)
        }
        Some("delta-prototype") => {
            run_delta_prototype(arguments)?;
            Ok(0)
        }
        Some("e-process-gate") => run_e_process_gate(arguments),
        Some("tail-budget-gate") => run_tail_budget_gate(arguments),
        _ => Err(BenchmarkRefusal::MissingRequiredField(
            "command: self-test | transport-baseline | authority-baseline | delta-prototype | e-process-gate | tail-budget-gate",
        )),
    }
}

fn default_toolchain_fingerprint() -> String {
    const TOOLCHAIN_TOML: &str = include_str!("../../../rust-toolchain.toml");
    for line in TOOLCHAIN_TOML.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("channel")
            && let Some((_, rhs)) = rest.split_once('=')
        {
            let channel = rhs.trim().trim_matches('"');
            if !channel.is_empty() {
                return format!(
                    "{channel}:{}-{}",
                    std::env::consts::ARCH,
                    std::env::consts::OS
                );
            }
        }
    }
    format!(
        "{}-{}:{}-{}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION"),
        std::env::consts::ARCH,
        std::env::consts::OS
    )
}

fn run_tail_budget_gate(
    mut arguments: impl Iterator<Item = String>,
) -> Result<u8, BenchmarkRefusal> {
    use fgit_benchmark::tail_budget_gate::{TailGateMetadata, evaluate_benchmark_tail_gate};
    use fgit_statistics::tail_budget::{PosteriorRadiusSpec, TailBudgetConfig, TailGateMode};

    const MAX_SAMPLES_FILE_BYTES: u64 = 8 * 1024 * 1024;
    const MAX_SAMPLES_COUNT: usize = 200_000;

    let mut samples_file: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut tail_budget_us: Option<u64> = None;
    let mut alpha_ppm: u32 = fgit_statistics::tail_budget::DEFAULT_CVAR_ALPHA_PPM;
    let mut min_samples: usize = fgit_statistics::tail_budget::DEFAULT_MIN_TAIL_SAMPLES;
    let mut mode = TailGateMode::CvarDro;
    let mut fixed_radius_us: Option<u64> = None;
    let mut empirical_cal_us: u64 = 0;
    let mut cal_error_ppm: u32 = 0;
    let mut population = "tail-budget".to_owned();
    let mut selection = "arrival-ordered".to_owned();
    let mut claim_id = "CLAIM-006".to_owned();
    let mut evidence_id = "tail-budget-gate-run".to_owned();
    let mut trace_id = "tail-budget-gate-trace".to_owned();
    let mut git_sha: Option<String> = None;
    let mut object_format = "sha1".to_owned();
    let mut toolchain = default_toolchain_fingerprint();

    while let Some(flag) = arguments.next() {
        let mut next_val = |name: &'static str| -> Result<String, BenchmarkRefusal> {
            arguments
                .next()
                .ok_or(BenchmarkRefusal::MissingRequiredField(name))
        };
        match flag.as_str() {
            "--samples-file" => samples_file = Some(PathBuf::from(next_val("--samples-file")?)),
            "--out" => out_path = Some(PathBuf::from(next_val("--out")?)),
            "--tail-budget-us" => {
                let raw = next_val("--tail-budget-us")?;
                tail_budget_us =
                    Some(raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                        field: "--tail-budget-us",
                        detail: format!("invalid u64: {raw}"),
                    })?);
            }
            "--alpha-ppm" => {
                let raw = next_val("--alpha-ppm")?;
                alpha_ppm = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--alpha-ppm",
                    detail: format!("invalid u32: {raw}"),
                })?;
            }
            "--min-samples" => {
                let raw = next_val("--min-samples")?;
                min_samples = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--min-samples",
                    detail: format!("invalid usize: {raw}"),
                })?;
            }
            "--tail-gate" => {
                let raw = next_val("--tail-gate")?;
                mode = TailGateMode::parse(&raw).map_err(|detail| {
                    BenchmarkRefusal::InvalidMetric {
                        field: "--tail-gate",
                        detail: detail.to_owned(),
                    }
                })?;
            }
            "--wasserstein-radius-us" => {
                let raw = next_val("--wasserstein-radius-us")?;
                fixed_radius_us =
                    Some(raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                        field: "--wasserstein-radius-us",
                        detail: format!("invalid u64: {raw}"),
                    })?);
            }
            "--empirical-cal-us" => {
                let raw = next_val("--empirical-cal-us")?;
                empirical_cal_us = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--empirical-cal-us",
                    detail: format!("invalid u64: {raw}"),
                })?;
            }
            "--cal-error-ppm" => {
                let raw = next_val("--cal-error-ppm")?;
                cal_error_ppm = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--cal-error-ppm",
                    detail: format!("invalid u32: {raw}"),
                })?;
            }
            "--population" => population = next_val("--population")?,
            "--selection" => selection = next_val("--selection")?,
            "--claim-id" => claim_id = next_val("--claim-id")?,
            "--evidence-id" => evidence_id = next_val("--evidence-id")?,
            "--trace-id" => trace_id = next_val("--trace-id")?,
            "--git-sha" => git_sha = Some(next_val("--git-sha")?),
            "--object-format" => object_format = next_val("--object-format")?,
            "--toolchain" => toolchain = next_val("--toolchain")?,
            other => {
                return Err(BenchmarkRefusal::InvalidMetric {
                    field: "flag",
                    detail: format!("unknown tail-budget-gate option: {other}"),
                });
            }
        }
    }

    let samples_path =
        samples_file.ok_or(BenchmarkRefusal::MissingRequiredField("--samples-file"))?;
    let budget =
        tail_budget_us.ok_or(BenchmarkRefusal::MissingRequiredField("--tail-budget-us"))?;
    let git_sha = git_sha.ok_or(BenchmarkRefusal::MissingRequiredField("--git-sha"))?;

    let meta_fs = std::fs::metadata(&samples_path).map_err(|e| BenchmarkRefusal::Io {
        operation: "stat --samples-file",
        detail: e.to_string(),
    })?;
    if meta_fs.len() > MAX_SAMPLES_FILE_BYTES {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "--samples-file",
            detail: format!(
                "samples file exceeds {} byte ceiling",
                MAX_SAMPLES_FILE_BYTES
            ),
        });
    }
    let raw_text = std::fs::read_to_string(&samples_path).map_err(|e| BenchmarkRefusal::Io {
        operation: "read --samples-file",
        detail: e.to_string(),
    })?;
    let mut samples_us = Vec::new();
    for line in raw_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if samples_us.len() >= MAX_SAMPLES_COUNT {
            return Err(BenchmarkRefusal::InvalidMetric {
                field: "--samples-file",
                detail: format!("samples count exceeds {} ceiling", MAX_SAMPLES_COUNT),
            });
        }
        let val: u64 = trimmed
            .parse()
            .map_err(|_| BenchmarkRefusal::InvalidMetric {
                field: "--samples-file",
                detail: format!("invalid u64 microsecond sample: {trimmed}"),
            })?;
        samples_us.push(val);
    }

    let mut config = TailBudgetConfig::new(budget);
    config.alpha_ppm = alpha_ppm;
    config.min_samples = min_samples;
    config.mode = mode;

    let radius_spec = if let Some(eps) = fixed_radius_us {
        PosteriorRadiusSpec {
            prior_radius_us: 0,
            prior_strength: 1,
            empirical_calibration_error_us: eps,
            calibration_error_ppm: cal_error_ppm,
        }
    } else {
        PosteriorRadiusSpec {
            empirical_calibration_error_us: empirical_cal_us,
            calibration_error_ppm: cal_error_ppm,
            ..PosteriorRadiusSpec::default()
        }
    };

    let meta = TailGateMetadata {
        population,
        selection,
        claim_id,
        evidence_id,
        trace_id,
        git_sha,
        object_format,
        toolchain_fingerprint: toolchain,
    };

    let receipt = evaluate_benchmark_tail_gate(&samples_us, config, radius_spec, &meta)?;
    let rendered = format!("{}\n", receipt.to_json());
    if let Some(out_file) = out_path {
        std::fs::write(&out_file, rendered.as_bytes()).map_err(|e| BenchmarkRefusal::Io {
            operation: "write tail-budget-gate JSON report",
            detail: e.to_string(),
        })?;
    }
    print!("{rendered}");
    Ok(receipt.exit_code())
}

fn run_e_process_gate(mut arguments: impl Iterator<Item = String>) -> Result<u8, BenchmarkRefusal> {
    use fgit_benchmark::e_process_gate::{
        PairedLatencySample, PerfEProcessGateConfig, PerfGateMetadata, evaluate_paired_perf_gate,
    };

    const MAX_PAIRS_FILE_BYTES: u64 = 8 * 1024 * 1024;
    const MAX_PAIRS_COUNT: usize = 100_000;

    let mut pairs_tsv: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut config = PerfEProcessGateConfig::default();
    let mut population = "perf_paired".to_owned();
    let mut selection = "interleaved_ab".to_owned();
    let mut claim_id = "CLAIM-006".to_owned();
    let mut evidence_id = "e-process-gate-run".to_owned();
    let mut trace_id = "e-process-gate-trace".to_owned();
    let mut git_sha: Option<String> = None;
    let mut object_format = "sha1".to_owned();
    let mut toolchain = default_toolchain_fingerprint();

    while let Some(flag) = arguments.next() {
        let mut next_val = |name: &'static str| -> Result<String, BenchmarkRefusal> {
            arguments
                .next()
                .ok_or(BenchmarkRefusal::MissingRequiredField(name))
        };
        match flag.as_str() {
            "--pairs-tsv" => pairs_tsv = Some(PathBuf::from(next_val("--pairs-tsv")?)),
            "--out" => out_path = Some(PathBuf::from(next_val("--out")?)),
            "--population" => population = next_val("--population")?,
            "--selection" => selection = next_val("--selection")?,
            "--claim-id" => claim_id = next_val("--claim-id")?,
            "--evidence-id" => evidence_id = next_val("--evidence-id")?,
            "--trace-id" => trace_id = next_val("--trace-id")?,
            "--git-sha" => git_sha = Some(next_val("--git-sha")?),
            "--object-format" => object_format = next_val("--object-format")?,
            "--toolchain" => toolchain = next_val("--toolchain")?,
            "--alpha-ppm" => {
                let raw = next_val("--alpha-ppm")?;
                config.alpha_ppm = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--alpha-ppm",
                    detail: format!("invalid u32: {raw}"),
                })?;
            }
            "--delta0-ppm" => {
                let raw = next_val("--delta0-ppm")?;
                config.delta_0_ppm = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--delta0-ppm",
                    detail: format!("invalid u32: {raw}"),
                })?;
            }
            "--bound-ppm" => {
                let raw = next_val("--bound-ppm")?;
                config.bound_ppm = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--bound-ppm",
                    detail: format!("invalid u32: {raw}"),
                })?;
            }
            "--min-samples" => {
                let raw = next_val("--min-samples")?;
                config.min_samples = raw.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                    field: "--min-samples",
                    detail: format!("invalid usize: {raw}"),
                })?;
            }
            other => {
                return Err(BenchmarkRefusal::InvalidMetric {
                    field: "flag",
                    detail: format!("unknown e-process-gate option: {other}"),
                });
            }
        }
    }

    let pairs_path = pairs_tsv.ok_or(BenchmarkRefusal::MissingRequiredField("--pairs-tsv"))?;
    let out_file = out_path.ok_or(BenchmarkRefusal::MissingRequiredField("--out"))?;
    let git_sha = git_sha.ok_or(BenchmarkRefusal::MissingRequiredField("--git-sha"))?;

    let meta_fs = std::fs::metadata(&pairs_path).map_err(|e| BenchmarkRefusal::Io {
        operation: "stat --pairs-tsv",
        detail: e.to_string(),
    })?;
    if meta_fs.len() > MAX_PAIRS_FILE_BYTES {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "--pairs-tsv",
            detail: format!("input exceeds {MAX_PAIRS_FILE_BYTES} bytes"),
        });
    }
    let raw = std::fs::read_to_string(&pairs_path).map_err(|e| BenchmarkRefusal::Io {
        operation: "read --pairs-tsv",
        detail: e.to_string(),
    })?;
    let mut samples = Vec::new();
    for (line_idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if samples.len() >= MAX_PAIRS_COUNT {
            return Err(BenchmarkRefusal::InvalidMetric {
                field: "--pairs-tsv",
                detail: format!("exceeded max paired samples ({MAX_PAIRS_COUNT})"),
            });
        }
        let mut parts = trimmed.split_whitespace();
        let b_str = parts
            .next()
            .ok_or_else(|| BenchmarkRefusal::InvalidMetric {
                field: "--pairs-tsv",
                detail: format!("line {}: missing baseline_us", line_idx + 1),
            })?;
        let c_str = parts
            .next()
            .ok_or_else(|| BenchmarkRefusal::InvalidMetric {
                field: "--pairs-tsv",
                detail: format!("line {}: missing candidate_us", line_idx + 1),
            })?;
        if parts.next().is_some() {
            return Err(BenchmarkRefusal::InvalidMetric {
                field: "--pairs-tsv",
                detail: format!("line {}: unexpected extra columns", line_idx + 1),
            });
        }
        let baseline_us = b_str
            .parse::<u64>()
            .map_err(|_| BenchmarkRefusal::InvalidMetric {
                field: "--pairs-tsv",
                detail: format!("line {}: invalid baseline_us '{b_str}'", line_idx + 1),
            })?;
        let candidate_us = c_str
            .parse::<u64>()
            .map_err(|_| BenchmarkRefusal::InvalidMetric {
                field: "--pairs-tsv",
                detail: format!("line {}: invalid candidate_us '{c_str}'", line_idx + 1),
            })?;
        samples.push(PairedLatencySample {
            baseline_us,
            candidate_us,
        });
    }

    let meta = PerfGateMetadata {
        population,
        selection,
        claim_id,
        evidence_id,
        trace_id,
        git_sha,
        object_format,
        toolchain_fingerprint: toolchain,
    };
    let report = evaluate_paired_perf_gate(config, &samples, &meta)?;
    if let Some(parent) = out_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| BenchmarkRefusal::Io {
            operation: "create --out parent directory",
            detail: e.to_string(),
        })?;
    }
    let mut json = report.to_canonical_json();
    json.push('\n');
    std::fs::write(&out_file, json).map_err(|e| BenchmarkRefusal::Io {
        operation: "write e-process-gate JSON report",
        detail: e.to_string(),
    })?;

    println!("verdict={}", report.verdict.as_str());
    println!("wealth_ppm={}", report.wealth_ppm);
    println!("threshold_ppm={}", report.threshold_ppm);
    println!("sample_count={}", report.sample_count);
    println!("evidence_body_sha256={}", report.evidence_body_sha256);
    println!("card_sha256={}", report.galaxy_brain_card.card_sha256);
    Ok(report.verdict.exit_code())
}

// The output is written after the read-only digest. Check the closest
// existing parent before creating any directories, including on a retry.
fn check_delta_output(source: &Path, path: &Path) -> Result<(), BenchmarkRefusal> {
    let io_error = |e: std::io::Error| BenchmarkRefusal::Io {
        operation: "resolve delta-prototype output",
        detail: e.to_string(),
    };
    let source = source.canonicalize().map_err(io_error)?;
    let absolute = std::env::current_dir().map_err(io_error)?.join(path);
    for ancestor in absolute.ancestors().skip(1) {
        match ancestor.canonicalize() {
            Ok(dir) if dir.starts_with(&source) => break,
            Ok(_) => return Ok(()),
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound && ancestor.file_name().is_some() => {}
            Err(e) => return Err(io_error(e)),
        }
    }
    Err(BenchmarkRefusal::InvalidMetric {
        field: "--out",
        detail: "expected a fresh path outside the read-only input".into(),
    })
}

fn run_delta_prototype(
    mut arguments: impl Iterator<Item = String>,
) -> Result<(), BenchmarkRefusal> {
    use fgit_benchmark::delta_prototype::{
        PrototypeRunConfig, recursive_tree_digest_hex, result_to_ndjson_line, run_all_candidates,
        source::ObjectCorpus,
    };

    let mut git_mirror: Option<PathBuf> = None;
    let mut fg_root: Option<PathBuf> = None;
    let mut packed_bytes_override: Option<u64> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut sha = "unknown".to_owned();
    let mut repo = "unknown".to_owned();
    let mut corpus_class = "unknown".to_owned();
    let mut commit = "unknown".to_owned();
    let mut threads: usize = 8;
    let mut aa_passes: usize = 2;
    let mut check_readonly_digest = false;

    while let Some(flag) = arguments.next() {
        let mut next_val = |name: &'static str| -> Result<String, BenchmarkRefusal> {
            arguments
                .next()
                .ok_or(BenchmarkRefusal::MissingRequiredField(name))
        };
        match flag.as_str() {
            "--git-mirror" => git_mirror = Some(PathBuf::from(next_val("--git-mirror")?)),
            "--fg-root" => fg_root = Some(PathBuf::from(next_val("--fg-root")?)),
            "--packed-bytes" => {
                let raw = next_val("--packed-bytes")?;
                packed_bytes_override =
                    Some(
                        raw.parse::<u64>()
                            .map_err(|_| BenchmarkRefusal::InvalidMetric {
                                field: "--packed-bytes",
                                detail: "must be an unsigned integer".to_owned(),
                            })?,
                    );
            }
            "--out" => out_path = Some(PathBuf::from(next_val("--out")?)),
            "--sha" => sha = next_val("--sha")?,
            "--repo" => repo = next_val("--repo")?,
            "--corpus-class" => corpus_class = next_val("--corpus-class")?,
            "--commit" => commit = next_val("--commit")?,
            "--threads" => {
                let raw = next_val("--threads")?;
                threads = raw
                    .parse::<usize>()
                    .map_err(|_| BenchmarkRefusal::InvalidMetric {
                        field: "--threads",
                        detail: "must be a positive integer".to_owned(),
                    })?;
            }
            "--aa-passes" => {
                let raw = next_val("--aa-passes")?;
                aa_passes = raw
                    .parse::<usize>()
                    .map_err(|_| BenchmarkRefusal::InvalidMetric {
                        field: "--aa-passes",
                        detail: "must be a positive integer".to_owned(),
                    })?;
            }
            "--verify-readonly-digest" => check_readonly_digest = true,
            other => {
                return Err(BenchmarkRefusal::InvalidMetric {
                    field: "delta-prototype flag",
                    detail: format!("unknown flag `{other}`"),
                });
            }
        }
    }

    if threads == 0 {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "--threads",
            detail: "must be positive".into(),
        });
    }
    if aa_passes < 2 {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "--aa-passes",
            detail: "A/A requires at least two passes".into(),
        });
    }
    let source_path = match (&git_mirror, &fg_root) {
        (Some(p), None) | (None, Some(p)) => p.clone(),
        _ => {
            return Err(BenchmarkRefusal::MissingRequiredField(
                "specify exactly one of --git-mirror <dir> or --fg-root <dir>",
            ));
        }
    };
    if !matches!(
        (&fg_root, packed_bytes_override),
        (None, None) | (Some(_), Some(1..))
    ) {
        return Err(BenchmarkRefusal::InvalidMetric {
            field: "--packed-bytes",
            detail: "required and positive for --fg-root, measured directly for --git-mirror"
                .into(),
        });
    }
    if let Some(path) = &out_path {
        check_delta_output(&source_path, path)?;
    }
    let digest_before = if check_readonly_digest {
        Some(
            recursive_tree_digest_hex(&source_path).map_err(|detail| BenchmarkRefusal::Io {
                operation: "digest source tree before run",
                detail,
            })?,
        )
    } else {
        None
    };

    let corpus = match (&git_mirror, &fg_root) {
        (Some(path), None) => ObjectCorpus::open_git_mirror(path),
        (None, Some(path)) => ObjectCorpus::open_fg_root(path, packed_bytes_override),
        _ => unreachable!(),
    }
    .map_err(|detail| BenchmarkRefusal::Io {
        operation: "open object corpus",
        detail,
    })?;

    let config = PrototypeRunConfig {
        sha,
        repo,
        corpus_class,
        commit,
        threads,
        aa_passes,
    };
    let results = run_all_candidates(&corpus, &config).map_err(|detail| {
        BenchmarkRefusal::WorkloadFailed {
            variant: fgit_benchmark::Variant::Candidate,
            detail,
        }
    })?;

    if let Some(before) = digest_before {
        let after =
            recursive_tree_digest_hex(&source_path).map_err(|detail| BenchmarkRefusal::Io {
                operation: "digest source tree after run",
                detail,
            })?;
        if before != after {
            return Err(BenchmarkRefusal::OracleFailed {
                variant: fgit_benchmark::Variant::Candidate,
                sample: 0,
                detail: format!(
                    "read-only invariance violated on {}: before={before} after={after}",
                    source_path.display()
                ),
            });
        }
        eprintln!(
            "{{\"type\":\"delta_prototype_readonly_verified\",\"path\":\"{}\",\"sha256\":\"{after}\"}}",
            source_path.display()
        );
    }

    let mut ndjson = String::new();
    for res in &results {
        ndjson.push_str(&result_to_ndjson_line(&config, res));
        ndjson.push('\n');
    }
    if let Some(path) = out_path {
        use std::io::Write as _;

        check_delta_output(&source_path, &path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| BenchmarkRefusal::Io {
                operation: "create output parent",
                detail: e.to_string(),
            })?;
        }
        std::fs::File::create_new(&path)
            .and_then(|mut file| file.write_all(ndjson.as_bytes()))
            .map_err(|e| BenchmarkRefusal::Io {
                operation: "write fresh delta-prototype ndjson",
                detail: e.to_string(),
            })?;
    } else {
        print!("{ndjson}");
    }
    Ok(())
}

/// Reads the transport experiment's inputs from the environment.
///
/// Every path is required and explicit. Nothing falls back to a `PATH` lookup:
/// an ambient `git` would make the differential unpinned, and a defaulted `fg`
/// could measure a stale binary from an earlier build.
fn transport_config_from_environment() -> Result<TransportConfig, BenchmarkRefusal> {
    Ok(TransportConfig {
        fg_binary: required_path("FG_BENCH_FG_BINARY")?,
        git_binary: required_path("FG_BENCH_GIT_BINARY")?,
        git_exec_path: required_path("FG_BENCH_GIT_EXEC_PATH")?,
        empty_template_dir: required_path("FG_BENCH_TEMPLATE_DIR")?,
        storage_root: required_path("FG_BENCH_STORAGE_ROOT")?,
        upstream_base_path: required_path("FG_BENCH_UPSTREAM_BASE_PATH")?,
        tenant: required_var("FG_BENCH_TENANT")?,
        repository: required_var("FG_BENCH_REPOSITORY")?,
        work_root: required_path("FG_BENCH_WORK_ROOT")?,
        port_base: required_var("FG_BENCH_PORT_BASE")?.parse().map_err(|_| {
            BenchmarkRefusal::InvalidMetric {
                field: "FG_BENCH_PORT_BASE",
                detail: "must be a u16 port number".to_owned(),
            }
        })?,
        expected_head: required_var("FG_BENCH_EXPECTED_HEAD")?,
        expected_commits: required_var("FG_BENCH_EXPECTED_COMMITS")?
            .parse()
            .map_err(|_| BenchmarkRefusal::InvalidMetric {
                field: "FG_BENCH_EXPECTED_COMMITS",
                detail: "must be a commit count".to_owned(),
            })?,
        operation: match required_var("FG_BENCH_OPERATION")?.as_str() {
            "clone" => Operation::Clone,
            "fetch" => Operation::Fetch,
            _ => {
                return Err(BenchmarkRefusal::InvalidMetric {
                    field: "FG_BENCH_OPERATION",
                    detail: "must be exactly \"clone\" or \"fetch\"".to_owned(),
                });
            }
        },
        stale_root: required_path("FG_BENCH_STALE_ROOT")?,
        fetch_refspec: required_var("FG_BENCH_FETCH_REFSPEC")?,
        cache_state: match required_var("FG_BENCH_CACHE_STATE")?.as_str() {
            "warm" => CacheState::Warm,
            "cold" => CacheState::ColdPageCache,
            _ => {
                return Err(BenchmarkRefusal::InvalidMetric {
                    field: "FG_BENCH_CACHE_STATE",
                    detail: "must be exactly \"warm\" or \"cold\"".to_owned(),
                });
            }
        },
        python_binary: required_path("FG_BENCH_PYTHON")?,
        logical_reachable_bytes: required_var("FG_BENCH_LOGICAL_BYTES")?
            .parse()
            .map_err(|_| BenchmarkRefusal::InvalidMetric {
                field: "FG_BENCH_LOGICAL_BYTES",
                detail: "must be the corpus's reachable byte count".to_owned(),
            })?,
    })
}

/// Decisions the candidate arm packs into one compare-and-exchange.
fn authority_batch_size() -> Result<usize, BenchmarkRefusal> {
    match env::var("FG_BENCH_AUTHORITY_DECISIONS") {
        Ok(value) => {
            let parsed: usize = value.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
                field: "FG_BENCH_AUTHORITY_DECISIONS",
                detail: "must be a decision count".to_owned(),
            })?;
            if parsed < 2 {
                // A candidate of one IS the baseline, so the run would compare
                // an arm against itself and report it as a batching result.
                return Err(BenchmarkRefusal::InvalidMetric {
                    field: "FG_BENCH_AUTHORITY_DECISIONS",
                    detail: "must be at least 2: the baseline arm is one decision per CAS"
                        .to_owned(),
                });
            }
            Ok(parsed)
        }
        Err(_) => Ok(8),
    }
}

fn authority_config(
    store_root: &Path,
    arm: &str,
    decisions_per_batch: usize,
) -> AuthorityPublicationConfig {
    let mut store_path = store_root.to_path_buf();
    store_path.push(format!("{arm}.sqlite3"));
    AuthorityPublicationConfig {
        store_path,
        decisions_per_batch,
        // Fixed rather than configurable: the tenant scopes the outcome index,
        // and differing tenants would put the arms in different index
        // namespaces -- a difference the artifact would not show.
        tenant_id: TenantId::from_bytes([0x11; 16]),
        instance_id: StoreInstanceId::from_raw(1),
    }
}

fn authority_plan(
    root: &Path,
    batched: usize,
    samples: usize,
) -> Result<BenchmarkPlan, BenchmarkRefusal> {
    Ok(BenchmarkPlan {
        fingerprint: EnvironmentFingerprint::from_workspace(
            root,
            required_var("FG_BENCH_SOURCE_REVISION")?,
            required_var("FG_BENCH_SOURCE_TREE")?,
            cpu_model(),
            env::var("TARGET").unwrap_or_else(|_| std::env::consts::ARCH.to_owned()),
            env::var("PROFILE").unwrap_or_else(|_| "release".to_owned()),
        )?,
        workload: WorkloadDescriptor {
            dataset: format!(
                "synthetic decision batches: {batched} terminal decisions per publication, \
                 against one per publication on an identical store"
            ),
            workload: format!(
                "authority publication through publish_decisions_async against a file-backed \
                 FsqliteAuthorityStore. Baseline publishes 1 terminal decision per \
                 compare-and-exchange, candidate publishes {batched}. Every round also \
                 republishes from the token the round opened with, already replaced by the \
                 first publication, so each sample carries one committing CAS and one losing \
                 CAS. NOT steady-state publication throughput: this is a per-round measurement \
                 on a store the run itself created. This arm reports no storage amplification: \
                 an authority publication has no git object graph, so that ratio is null \
                 rather than zero."
            ),
            thermal_state: "one store per arm, created by the run and never reused".to_owned(),
            cache_state: "warm: each store is opened once and stays open across its samples"
                .to_owned(),
            commands: vec![
                "cargo run --release -p fgit-benchmark -- authority-baseline --out <directory>"
                    .to_owned(),
            ],
            environment_allowlist: BTreeMap::from([
                (
                    "FG_BENCH_AUTHORITY_DECISIONS".to_owned(),
                    batched.to_string(),
                ),
                ("FG_BENCH_SAMPLES".to_owned(), samples.to_string()),
            ]),
        },
        admission: OptimizationAdmission {
            equivalence_obligation:
                "every measured round must publish exactly the decisions its batch carried and \
                 must lose exactly one compare-and-exchange to the deliberately stale \
                 republication; a round that published a different count, or replayed an \
                 existing transaction instead of publishing, is a failed sample rather than a \
                 fast one"
                    .to_owned(),
            oracle_name: "published-count equals batch size, with one losing CAS per round"
                .to_owned(),
            replay_command:
                "cargo run --release -p fgit-benchmark -- authority-baseline --out <directory> \
                 (FG_BENCH_AUTHORITY_STORE_ROOT, FG_BENCH_AUTHORITY_DECISIONS, FG_BENCH_SAMPLES)"
                    .to_owned(),
            rollback_artifact:
                "delete the generated evidence directory and the store root; the experiment \
                 mutates no repository state outside stores it created"
                    .to_owned(),
            hypothesis:
                "ANCHOR, NOT A SPEEDUP CLAIM. Both arms are the same code path at different \
                 batch sizes, so speedup_admissible reads as: packing more decisions into one \
                 compare-and-exchange beat the one-decision arm by more than this host A/A \
                 noise. That is a statement about batching economics rather than about an \
                 optimization, and a false value is an honest outcome."
                    .to_owned(),
        },
        samples_per_variant: samples,
    })
}

fn transport_samples() -> Result<usize, BenchmarkRefusal> {
    let samples = match env::var("FG_BENCH_SAMPLES") {
        Ok(value) => value.parse().map_err(|_| BenchmarkRefusal::InvalidMetric {
            field: "FG_BENCH_SAMPLES",
            detail: "must be a sample count".to_owned(),
        })?,
        Err(_) => MIN_SAMPLES_PER_VARIANT,
    };
    if samples < MIN_SAMPLES_PER_VARIANT {
        return Err(BenchmarkRefusal::InsufficientSamples {
            configured: samples,
            minimum: MIN_SAMPLES_PER_VARIANT,
        });
    }
    Ok(samples)
}

fn required_var(name: &'static str) -> Result<String, BenchmarkRefusal> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or(BenchmarkRefusal::MissingRequiredField(name))
}

fn required_path(name: &'static str) -> Result<PathBuf, BenchmarkRefusal> {
    required_var(name).map(PathBuf::from)
}

fn transport_plan(
    root: &Path,
    config: &TransportConfig,
    samples: usize,
) -> Result<BenchmarkPlan, BenchmarkRefusal> {
    let candidate = TransportWorkload::new(config.clone(), ServerKind::FgitNode);
    Ok(BenchmarkPlan {
        fingerprint: EnvironmentFingerprint::from_workspace(
            root,
            required_var("FG_BENCH_SOURCE_REVISION")?,
            required_var("FG_BENCH_SOURCE_TREE")?,
            cpu_model(),
            env::var("TARGET").unwrap_or_else(|_| std::env::consts::ARCH.to_owned()),
            env::var("PROFILE").unwrap_or_else(|_| "release".to_owned()),
        )?,
        workload: WorkloadDescriptor {
            dataset: required_var("FG_BENCH_DATASET")?,
            workload: candidate.workload_line(),
            thermal_state: format!(
                "{}; one cold server process per sample",
                config.cache_state.as_str()
            ),
            cache_state: match config.cache_state {
                CacheState::Warm => "warm: the corpus is left page-cached between samples, so \
                     both arms see the same warm filesystem"
                    .to_owned(),
                CacheState::ColdPageCache => "cold: the served corpus is evicted with \
                     posix_fadvise(POSIX_FADV_DONTNEED) before EVERY sample and before the \
                     server starts; a sample that evicts nothing is refused rather than \
                     reported as cold"
                    .to_owned(),
            },
            commands: vec![
                "fg init <storage> <tenant> <repository>".to_owned(),
                "git init <stale>; git fetch <src> <older-sha>:refs/heads/main  (fetch runs only)"
                    .to_owned(),
                "fg import <storage> <tenant> <repository> <principal> <key> <source>".to_owned(),
                "git clone --bare <source> <upstream-base>/<repository>.git".to_owned(),
                "<run-local fgit-benchmark copy> transport-baseline --out <directory>".to_owned(),
            ],
            environment_allowlist: transport_allowlist(config, samples)?,
        },
        admission: OptimizationAdmission {
            equivalence_obligation:
                "every measured clone must resolve HEAD to the corpus tip and carry the corpus \
                 commit count; a well-formed clone of a different history is a failed sample, \
                 not a fast one"
                    .to_owned(),
            oracle_name: "clone-tip-and-commit-count equality against the pinned corpus".to_owned(),
            replay_command:
                "scripts/e2e/suites/benchmark/perf_baseline.sh (sets every FG_BENCH_* input)"
                    .to_owned(),
            rollback_artifact:
                "delete the generated evidence directory; the experiment mutates no repository \
                 state outside its own scratch tree"
                    .to_owned(),
            hypothesis:
                "ANCHOR, NOT A SPEEDUP CLAIM: this run records where fgit-node stands against \
                 upstream git daemon on one corpus and one host. Baseline is upstream, candidate \
                 is fgit-node, so `speedup_admissible` reads as 'fgit-node beat upstream p95 by \
                 more than this host's A/A noise'. A false value is the expected and honest \
                 outcome for a pre-optimization anchor."
                    .to_owned(),
        },
        samples_per_variant: samples,
    })
}

fn transport_allowlist(
    config: &TransportConfig,
    samples: usize,
) -> Result<BTreeMap<String, String>, BenchmarkRefusal> {
    let mut allowlist = BTreeMap::from([
        (
            "FG_BENCH_FG_BINARY".to_owned(),
            config.fg_binary.display().to_string(),
        ),
        (
            "FG_BENCH_GIT_BINARY".to_owned(),
            config.git_binary.display().to_string(),
        ),
        (
            "FG_BENCH_GIT_EXEC_PATH".to_owned(),
            config.git_exec_path.display().to_string(),
        ),
        ("FG_BENCH_TENANT".to_owned(), config.tenant.clone()),
        ("FG_BENCH_REPOSITORY".to_owned(), config.repository.clone()),
        (
            "FG_BENCH_EXPECTED_HEAD".to_owned(),
            config.expected_head.clone(),
        ),
        (
            "FG_BENCH_EXPECTED_COMMITS".to_owned(),
            config.expected_commits.to_string(),
        ),
        ("FG_BENCH_SAMPLES".to_owned(), samples.to_string()),
        (
            "FG_BENCH_OPERATION".to_owned(),
            config.operation.as_str().to_owned(),
        ),
        (
            "FG_BENCH_CACHE_STATE".to_owned(),
            config.cache_state.as_str().to_owned(),
        ),
        (
            "FG_BENCH_PORT_BASE".to_owned(),
            config.port_base.to_string(),
        ),
    ]);

    // The shell copies the exact candidate and benchmark-driver images into
    // its run-local artifact directory before either matched arm begins. Keep
    // their digests plus the stale-fetch and pinned-Git provenance in each
    // artifact, rather than trusting caller-injected source labels alone.
    for name in [
        "FG_BENCH_FG_BINARY_SHA256",
        "FG_BENCH_DRIVER_BINARY",
        "FG_BENCH_DRIVER_BINARY_SHA256",
        "FG_BENCH_GIT_PROVENANCE",
        "FG_BENCH_GIT_BINARY_SHA256",
        "FG_BENCH_STALE_BASE",
        "FG_BENCH_STALE_BEHIND",
    ] {
        allowlist.insert(name.to_owned(), required_var(name)?);
    }
    Ok(allowlist)
}

fn parse_output(mut arguments: impl Iterator<Item = String>) -> Result<PathBuf, BenchmarkRefusal> {
    match (arguments.next().as_deref(), arguments.next()) {
        (Some("--out"), Some(path)) if arguments.next().is_none() => Ok(PathBuf::from(path)),
        _ => Err(BenchmarkRefusal::MissingRequiredField("self-test --out")),
    }
}

fn workspace_root() -> Result<PathBuf, BenchmarkRefusal> {
    let mut directory = env::current_dir().map_err(|error| BenchmarkRefusal::Io {
        operation: "read current directory",
        detail: error.to_string(),
    })?;
    loop {
        if directory.join("Cargo.lock").is_file() && directory.join("rust-toolchain.toml").is_file()
        {
            return Ok(directory);
        }
        if !directory.pop() {
            return Err(BenchmarkRefusal::MissingRequiredField("workspace root"));
        }
    }
}

fn self_test_plan(root: &Path) -> Result<BenchmarkPlan, BenchmarkRefusal> {
    Ok(BenchmarkPlan {
        fingerprint: EnvironmentFingerprint::from_workspace(
            root,
            env::var("FG_BENCH_SOURCE_REVISION").unwrap_or_else(|_| "self-test".to_owned()),
            env::var("FG_BENCH_SOURCE_TREE").unwrap_or_else(|_| "self-test".to_owned()),
            cpu_model(),
            env::var("TARGET").unwrap_or_else(|_| std::env::consts::ARCH.to_owned()),
            env::var("PROFILE").unwrap_or_else(|_| "debug".to_owned()),
        )?,
        workload: WorkloadDescriptor {
            dataset: "fgit-benchmark-known-cost-v1".to_owned(),
            workload: "deterministic arithmetic accumulation".to_owned(),
            thermal_state: "synthetic-known-cost".to_owned(),
            cache_state: "not-applicable; no external cache".to_owned(),
            commands: vec!["cargo run -p fgit-benchmark -- self-test --out <directory>".to_owned()],
            environment_allowlist: BTreeMap::from([
                (
                    "FG_BENCH_SOURCE_REVISION".to_owned(),
                    env::var("FG_BENCH_SOURCE_REVISION").unwrap_or_else(|_| "self-test".to_owned()),
                ),
                (
                    "FG_BENCH_SOURCE_TREE".to_owned(),
                    env::var("FG_BENCH_SOURCE_TREE").unwrap_or_else(|_| "self-test".to_owned()),
                ),
            ]),
        },
        admission: OptimizationAdmission {
            equivalence_obligation: "all known-cost sums are exact and checked".to_owned(),
            oracle_name: "known-cost sum oracle".to_owned(),
            replay_command: "cargo run -p fgit-benchmark -- self-test --out <directory>".to_owned(),
            rollback_artifact: "remove generated evidence directory".to_owned(),
            hypothesis: "self-test validates evidence capture rather than claiming a speedup"
                .to_owned(),
        },
        samples_per_variant: MIN_SAMPLES_PER_VARIANT,
    })
}

fn cpu_model() -> String {
    if let Ok(value) = env::var("FG_BENCH_CPU_MODEL") {
        return value;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(cpu_info) = std::fs::read_to_string("/proc/cpuinfo")
            && let Some(model) = cpu_info
                .lines()
                .find_map(|line| line.strip_prefix("model name\t: "))
        {
            return model.to_owned();
        }
    }
    "unavailable; set FG_BENCH_CPU_MODEL".to_owned()
}

struct KnownCost {
    input: u32,
    padding: u32,
}

impl KnownCost {
    const fn new(input: u32, padding: u32) -> Self {
        Self { input, padding }
    }
}

impl BenchmarkWorkload for KnownCost {
    type Output = u64;

    fn measure(&mut self) -> Result<(Self::Output, SystemMetrics), String> {
        let mut sum = 0_u64;
        for value in 0..self.input {
            sum = sum.wrapping_add(u64::from(value).wrapping_mul(3));
        }
        let mut padding = 0_u64;
        for value in 0..self.padding {
            padding = padding.wrapping_add(u64::from(value).wrapping_mul(7));
        }
        std::hint::black_box(padding);
        Ok((
            sum,
            SystemMetrics {
                cpu_ns: u64::from(self.input).saturating_add(u64::from(self.padding)),
                memory_bytes: 64,
                object_requests: 0,
                object_request_bytes: 0,
                egress_bytes: 0,
                decisions: 1,
                cas_attempts: 1,
                storage: StorageClasses {
                    canonical_bytes: 1,
                    repair_bytes: 0,
                    replica_bytes: 0,
                    retained_derived_bytes: 0,
                    logical_reachable_git_bytes: 1,
                },
                ..SystemMetrics::default()
            },
        ))
    }

    fn verify(&mut self, output: &Self::Output) -> Result<OracleReceipt, String> {
        let expected = u64::from(self.input)
            .saturating_sub(1)
            .saturating_mul(u64::from(self.input))
            .checked_div(2)
            .unwrap_or(0)
            .saturating_mul(3);
        if *output != expected {
            return Err("known-cost sum mismatch".to_owned());
        }
        Ok(OracleReceipt {
            receipt: format!("known-cost-sum-{output}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_output_cannot_create_files_inside_the_measured_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let nested = root
            .join("delta_prototype")
            .join("reports")
            .join("data.ndjson");
        assert!(matches!(
            check_delta_output(&root, &nested),
            Err(BenchmarkRefusal::InvalidMetric { field: "--out", .. })
        ));
        assert!(check_delta_output(&root, &root.join("../reports/data.ndjson")).is_ok());
    }

    #[test]
    fn invalid_delta_controls_refuse_before_reading_a_source() {
        for (source, extra, expected) in [
            ("--git-mirror", vec!["--aa-passes", "0"], "--aa-passes"),
            ("--git-mirror", vec!["--aa-passes", "1"], "--aa-passes"),
            ("--git-mirror", vec!["--threads", "0"], "--threads"),
            (
                "--git-mirror",
                vec!["--packed-bytes", "123"],
                "--packed-bytes",
            ),
            ("--fg-root", vec!["--packed-bytes", "0"], "--packed-bytes"),
            ("--fg-root", vec![], "--packed-bytes"),
        ] {
            let args = [source, "absent-corpus", "--verify-readonly-digest"]
                .into_iter()
                .chain(extra)
                .map(str::to_owned);
            let error = run_delta_prototype(args).expect_err("unsupported measurement");
            assert!(
                matches!(error, BenchmarkRefusal::InvalidMetric { field, .. } if field == expected)
            );
        }
    }
}
