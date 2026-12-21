//! `fg witness` CLI subcommand and shared `--explain` / `--galaxy-brain`
//! transparency card renderer (`frankengit-gj1zu`, `A11`).
//!
//! Collapsed/off by default so non-interactive scripts stay compact; passing
//! `--explain` or `--galaxy-brain` emits either canonical JSON (`--json`) or a
//! Unicode math box (`Σ Π α β λ ≤ ≥`) backed by `fgit-statistics::decision_core`
//! and `fgit-evidence::galaxy_brain`.

use std::fmt::Write as _;

use fgit_evidence::galaxy_brain::{
    ArtifactGraphLinks, CardKind, GalaxyBrainCard, GalaxyBrainRefusal,
};
use fgit_statistics::decision_core::{
    ALL_COMPILED_MATRICES, CompiledLossMatrix, DecisionDomain, DecisionInput, PPM_SCALE,
    compiled_matrix,
};
use fgit_statistics::fallback::{FallbackTrigger, PolicySelection};

/// Top-level usage text for `fg witness`.
pub const WITNESS_USAGE: &str = "\
usage:
  fg witness matrices [--json]
  fg witness decide --domain <policy_delivery|ivm_maintenance|s3_fifo_admission|combiner_batching|storage_repair> \\
    --posterior <p0,p1,...> [--calibration-samples <u64>] [--min-calibration-samples <u64>] \\
    [--fallback-trigger <evidence_gap|support_failure|regime_alarm|numeric_bound_violation|stale_window>] \\
    [--card-kind <posterior_core|conformal_budget|e_fdr|obstruction_witness|regime_transition|rewrite_cert|info_budget|voi>] \\
    [--claim-id <id>] [--evidence-id <id>] [--trace-id <id>] \\
    [--git-sha <40-or-64-hex>] [--object-format <sha1|sha256>] [--json] [--explain|--galaxy-brain]
  fg witness verify-card --domain <slug> --posterior <p0,p1,...> \\
    --expected-card-id <id> --expected-card-sha256 <64-hex> [same decide options] [--json]";

const DEFAULT_SHA1_ZERO: &str = "0000000000000000000000000000000000000000";
const DEFAULT_SHA256_ZERO: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Strips optional `--explain` / `--galaxy-brain` flags from a subcommand argv,
/// returning the cleaned arguments and whether explanation rendering was requested.
#[must_use]
pub fn strip_explain_flags(args: &[String]) -> (Vec<String>, bool) {
    let mut cleaned = Vec::with_capacity(args.len());
    let mut explain = false;
    for arg in args {
        if arg == "--explain" || arg == "--galaxy-brain" {
            explain = true;
        } else {
            cleaned.push(arg.clone());
        }
    }
    (cleaned, explain)
}

/// Dispatches `fg witness ...`, returning `(exit_code, stdout_output)`.
pub fn run_witness(args: &[String]) -> Result<(u8, String), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(WITNESS_USAGE.to_owned());
    };
    match sub {
        "--help" | "-h" | "help" => Ok((0, format!("{WITNESS_USAGE}\n"))),
        "matrices" => run_matrices(&args[1..]),
        "decide" => run_decide(&args[1..], false),
        "verify-card" => run_decide(&args[1..], true),
        other => Err(format!(
            "unknown `fg witness` subcommand {other:?}\n{WITNESS_USAGE}"
        )),
    }
}

/// Builds a signed [`GalaxyBrainCard`] summarizing a `fg doctor` result through
/// the compiled [`STORAGE_REPAIR_MATRIX`] when `--explain` / `--galaxy-brain` is enabled.
pub fn build_doctor_explain_card(
    doctor_exit_code: u8,
    object_format: &str,
    git_sha: &str,
    trace_id: &str,
) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
    let matrix = compiled_matrix(DecisionDomain::StorageRepair);
    let posterior: [u64; 3] = match doctor_exit_code {
        0 => [PPM_SCALE, 0, 0],
        1 => [0, 750_000, 250_000],
        _ => [0, 0, PPM_SCALE],
    };
    let outcome = matrix.evaluate(DecisionInput::calibrated(&posterior, 16, 1));
    let resolved_sha = if git_sha.is_empty() {
        default_zero_sha(object_format)
    } else {
        git_sha
    };
    let links = ArtifactGraphLinks::try_new(
        "CLM-DOCTOR-REPAIR",
        format!("doctor-exit-{doctor_exit_code}"),
        outcome.policy_id_hex(),
        trace_id,
        resolved_sha,
        object_format,
    )?;
    GalaxyBrainCard::from_decision_outcome(
        CardKind::ObstructionWitness,
        &outcome,
        &posterior,
        links,
        &["doctor_read_only_diagnostic_advisory_only"],
    )
}

/// Builds a signed [`GalaxyBrainCard`] summarizing a `fg compat-ledger` verdict
/// through [`POLICY_DELIVERY_MATRIX`] when `--explain` / `--galaxy-brain` is enabled.
pub fn build_compat_ledger_explain_card(
    passed_rows: u64,
    failed_rows: u64,
    object_format: &str,
    git_sha: &str,
    trace_id: &str,
) -> Result<GalaxyBrainCard, GalaxyBrainRefusal> {
    let matrix = compiled_matrix(DecisionDomain::PolicyDelivery);
    let total = passed_rows.saturating_add(failed_rows);
    let (posterior, cal_samples) = if total == 0 {
        ([0u64, 0, PPM_SCALE], 0u64)
    } else {
        let p_clean = (u128::from(passed_rows) * u128::from(PPM_SCALE) / u128::from(total)) as u64;
        let p_degraded = PPM_SCALE.saturating_sub(p_clean);
        ([p_clean, 0, p_degraded], total)
    };
    let outcome = matrix.evaluate(DecisionInput::calibrated(&posterior, cal_samples, 1));
    let resolved_sha = if git_sha.is_empty() {
        default_zero_sha(object_format)
    } else {
        git_sha
    };
    let links = ArtifactGraphLinks::try_new(
        "CLM-COMPAT-LEDGER",
        format!("compat-pass-{passed_rows}-fail-{failed_rows}"),
        outcome.policy_id_hex(),
        trace_id,
        resolved_sha,
        object_format,
    )?;
    GalaxyBrainCard::from_decision_outcome(
        CardKind::EFdr,
        &outcome,
        &posterior,
        links,
        &["compat_ledger_verdict_is_advisory_gate_evidence"],
    )
}

fn run_matrices(args: &[String]) -> Result<(u8, String), String> {
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => as_json = true,
            "--help" | "-h" => return Ok((0, format!("{WITNESS_USAGE}\n"))),
            other => return Err(format!("unknown flag for `fg witness matrices`: {other}")),
        }
    }

    if as_json {
        let mut out = String::from(
            "{\"schema_version\":1,\"type\":\"compiled_loss_matrices\",\"matrices\":[",
        );
        for (idx, m) in ALL_COMPILED_MATRICES.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_matrix_json(&mut out, m);
        }
        out.push_str("]}\n");
        Ok((0, out))
    } else {
        let mut out = String::new();
        for m in ALL_COMPILED_MATRICES {
            let _ = writeln!(
                out,
                "{}\tpolicy_id={}\tconservative={}\tstates={}\tactions={}",
                m.domain.slug(),
                m.policy_id_hex(),
                m.conservative_action_name(),
                m.state_names.join(","),
                m.action_names.join(","),
            );
        }
        Ok((0, out))
    }
}

fn run_decide(args: &[String], verify_mode: bool) -> Result<(u8, String), String> {
    let mut domain_raw: Option<String> = None;
    let mut posterior_raw: Option<String> = None;
    let mut calibration_samples: u64 = 32;
    let mut min_calibration_samples: u64 = 1;
    let mut fallback_trigger: Option<FallbackTrigger> = None;
    let mut card_kind = CardKind::PosteriorCore;
    let mut claim_id = "CLM-DECISION-CORE".to_owned();
    let mut evidence_id = "ev-witness-cli".to_owned();
    let mut trace_id = "trace-witness-cli".to_owned();
    let mut object_format = "sha1".to_owned();
    let mut git_sha: Option<String> = None;
    let mut expected_card_id: Option<String> = None;
    let mut expected_card_sha256: Option<String> = None;
    let mut as_json = false;
    let mut explain = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => return Ok((0, format!("{WITNESS_USAGE}\n"))),
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--explain" | "--galaxy-brain" => {
                explain = true;
                i += 1;
            }
            "--domain" => {
                domain_raw = Some(take_value(args, &mut i, "--domain")?);
            }
            "--posterior" => {
                posterior_raw = Some(take_value(args, &mut i, "--posterior")?);
            }
            "--calibration-samples" => {
                let raw = take_value(args, &mut i, "--calibration-samples")?;
                calibration_samples = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --calibration-samples {raw:?}"))?;
            }
            "--min-calibration-samples" => {
                let raw = take_value(args, &mut i, "--min-calibration-samples")?;
                min_calibration_samples = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --min-calibration-samples {raw:?}"))?;
            }
            "--fallback-trigger" => {
                let raw = take_value(args, &mut i, "--fallback-trigger")?;
                fallback_trigger = Some(parse_fallback_trigger(&raw)?);
            }
            "--card-kind" => {
                let raw = take_value(args, &mut i, "--card-kind")?;
                card_kind =
                    CardKind::parse(&raw).ok_or_else(|| format!("unknown --card-kind {raw:?}"))?;
            }
            "--claim-id" => {
                claim_id = take_value(args, &mut i, "--claim-id")?;
            }
            "--evidence-id" => {
                evidence_id = take_value(args, &mut i, "--evidence-id")?;
            }
            "--trace-id" => {
                trace_id = take_value(args, &mut i, "--trace-id")?;
            }
            "--object-format" => {
                object_format = take_value(args, &mut i, "--object-format")?;
            }
            "--git-sha" => {
                git_sha = Some(take_value(args, &mut i, "--git-sha")?);
            }
            "--expected-card-id" => {
                expected_card_id = Some(take_value(args, &mut i, "--expected-card-id")?);
            }
            "--expected-card-sha256" => {
                expected_card_sha256 = Some(take_value(args, &mut i, "--expected-card-sha256")?);
            }
            other => return Err(format!("unknown flag {other:?}\n{WITNESS_USAGE}")),
        }
    }

    let domain_str = domain_raw.ok_or_else(|| format!("--domain is required\n{WITNESS_USAGE}"))?;
    let domain = DecisionDomain::parse_slug(&domain_str)
        .ok_or_else(|| format!("unknown --domain {domain_str:?}"))?;
    let posterior_str =
        posterior_raw.ok_or_else(|| format!("--posterior is required\n{WITNESS_USAGE}"))?;
    let posterior = parse_posterior(&posterior_str)?;

    let matrix = compiled_matrix(domain);
    let mut input =
        DecisionInput::calibrated(&posterior, calibration_samples, min_calibration_samples);
    if let Some(trigger) = fallback_trigger {
        input = input.with_policy_selection(PolicySelection::Fallback(trigger));
    }
    let outcome = matrix.evaluate(input);

    let resolved_sha = git_sha.unwrap_or_else(|| default_zero_sha(&object_format).to_owned());
    let links = ArtifactGraphLinks::try_new(
        claim_id,
        evidence_id,
        outcome.policy_id_hex(),
        trace_id,
        resolved_sha,
        object_format,
    )
    .map_err(|err| err.to_string())?;

    let card = GalaxyBrainCard::from_decision_outcome(card_kind, &outcome, &posterior, links, &[])
        .map_err(|err| err.to_string())?;
    card.verify_digest().map_err(|err| err.to_string())?;

    if verify_mode {
        let exp_id = expected_card_id
            .ok_or_else(|| "--expected-card-id is required for verify-card".to_owned())?;
        let exp_sha = expected_card_sha256
            .ok_or_else(|| "--expected-card-sha256 is required for verify-card".to_owned())?;
        match GalaxyBrainCard::verify_replay_match(&exp_id, &exp_sha, &card) {
            Ok(()) => {
                if as_json {
                    let out = format!(
                        "{{\"schema_version\":1,\"type\":\"witness_card_verify\",\"verified\":true,\"card_id\":\"{}\",\"card_sha256\":\"{}\"}}\n",
                        card.id, card.card_sha256
                    );
                    return Ok((0, out));
                }
                return Ok((
                    0,
                    format!(
                        "verified=true card_id={} card_sha256={}\n",
                        card.id, card.card_sha256
                    ),
                ));
            }
            Err(err) => {
                if as_json {
                    let out = format!(
                        "{{\"schema_version\":1,\"type\":\"witness_card_verify\",\"verified\":false,\"refusal\":{:?},\"rebuilt_card_id\":\"{}\",\"rebuilt_card_sha256\":\"{}\"}}\n",
                        err.to_string(),
                        card.id,
                        card.card_sha256
                    );
                    return Ok((3, out));
                }
                return Ok((
                    3,
                    format!(
                        "verified=false refusal={} rebuilt_card_id={} rebuilt_card_sha256={}\n",
                        err, card.id, card.card_sha256
                    ),
                ));
            }
        }
    }

    if as_json {
        let mut out = String::with_capacity(512);
        let _ = write!(
            out,
            "{{\"schema_version\":1,\"type\":\"witness_decision\",\"domain\":\"{}\",\"policy_id\":\"{}\",\"action\":\"{}\",\"action_index\":{},\"margin_ppm\":{},\"fallback_triggered\":{},\"fallback_reason\":{},\"card_id\":\"{}\",\"card_sha256\":\"{}\"",
            domain.slug(),
            outcome.policy_id_hex(),
            outcome.action_name,
            outcome.action_index,
            outcome.margin_ppm,
            outcome.fallback_triggered,
            outcome
                .fallback_reason
                .map_or_else(|| "null".to_owned(), |r| format!("\"{}\"", r.code())),
            card.id,
            card.card_sha256,
        );
        if explain {
            out.push_str(",\"galaxy_brain_card\":");
            out.push_str(&card.to_canonical_json());
        }
        out.push_str("}\n");
        Ok((0, out))
    } else {
        let mut out = format!(
            "decision={} domain={} policy_id={} fallback={} card_id={}\n",
            outcome.action_name,
            domain.slug(),
            &outcome.policy_id_hex()[..16],
            outcome.fallback_triggered,
            card.id,
        );
        if explain {
            out.push_str(&card.render_unicode_box());
        }
        Ok((0, out))
    }
}

fn default_zero_sha(object_format: &str) -> &'static str {
    if object_format == "sha256" {
        DEFAULT_SHA256_ZERO
    } else {
        DEFAULT_SHA1_ZERO
    }
}

fn take_value(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    let next = *index + 1;
    let Some(val) = args.get(next) else {
        return Err(format!("missing value for {flag}"));
    };
    *index += 2;
    Ok(val.clone())
}

fn parse_posterior(raw: &str) -> Result<Vec<u64>, String> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut vals = Vec::new();
    for tok in raw.split(',') {
        let trimmed = tok.trim();
        let parsed = trimmed
            .parse::<u64>()
            .map_err(|_| format!("invalid integer ppm weight {trimmed:?} in --posterior"))?;
        vals.push(parsed);
    }
    Ok(vals)
}

fn parse_fallback_trigger(raw: &str) -> Result<FallbackTrigger, String> {
    match raw {
        "evidence_gap" | "evidence-gap" => Ok(FallbackTrigger::EvidenceGap),
        "support_failure" | "support-failure" => Ok(FallbackTrigger::SupportFailure),
        "regime_alarm" | "regime-alarm" => Ok(FallbackTrigger::RegimeAlarm),
        "numeric_bound_violation" | "numeric-bound-violation" => {
            Ok(FallbackTrigger::NumericBoundViolation)
        }
        "stale_window" | "stale-window" => Ok(FallbackTrigger::StaleWindow),
        other => Err(format!("unknown --fallback-trigger {other:?}")),
    }
}

fn write_matrix_json(out: &mut String, m: &CompiledLossMatrix) {
    let _ = write!(
        out,
        "{{\"domain\":\"{}\",\"schema_version\":{},\"policy_id\":\"{}\",\"conservative_action\":\"{}\",\"states\":[",
        m.domain.slug(),
        m.schema_version,
        m.policy_id_hex(),
        m.conservative_action_name()
    );
    for (i, s) in m.state_names.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{s}\"");
    }
    out.push_str("],\"actions\":[");
    for (i, a) in m.action_names.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "\"{a}\"");
    }
    out.push_str("],\"losses\":[");
    for (r_idx, row) in m.losses.iter().enumerate() {
        if r_idx > 0 {
            out.push(',');
        }
        out.push('[');
        for (c_idx, w) in row.iter().enumerate() {
            if c_idx > 0 {
                out.push(',');
            }
            let _ = write!(out, "{w}");
        }
        out.push(']');
    }
    out.push_str("]}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn witness_matrices_lists_all_five_in_text_and_json() {
        let (rc, text) = run_witness(&vec_s(&["matrices"])).expect("matrices text");
        assert_eq!(rc, 0);
        for slug in [
            "policy_delivery",
            "ivm_maintenance",
            "s3_fifo_admission",
            "combiner_batching",
            "storage_repair",
        ] {
            assert!(text.contains(slug), "missing {slug}");
        }

        let (rc_j, json) = run_witness(&vec_s(&["matrices", "--json"])).expect("matrices json");
        assert_eq!(rc_j, 0);
        assert!(json.contains("\"type\":\"compiled_loss_matrices\""));
        assert!(json.contains("\"storage_repair\""));
    }

    #[test]
    fn witness_decide_compact_by_default_and_renders_unicode_or_json_on_explain() {
        // Default compact text output (no Unicode box)
        let (rc, compact) = run_witness(&vec_s(&[
            "decide",
            "--domain",
            "policy_delivery",
            "--posterior",
            "1000000,0,0",
        ]))
        .expect("decide compact");
        assert_eq!(rc, 0);
        assert!(compact.contains("decision=promote"));
        assert!(
            !compact.contains('╭'),
            "box must stay collapsed without --explain"
        );

        // With --explain: renders Unicode box with math glyphs
        let (rc_e, explained) = run_witness(&vec_s(&[
            "decide",
            "--domain",
            "policy_delivery",
            "--posterior",
            "1000000,0,0",
            "--explain",
        ]))
        .expect("decide explain");
        assert_eq!(rc_e, 0);
        assert!(explained.contains('╭') && explained.contains('╰'));
        assert!(explained.contains('Σ'));

        // With --json --galaxy-brain in SHA-256 context
        let sha256 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let (rc_g, json_out) = run_witness(&vec_s(&[
            "decide",
            "--domain",
            "ivm_maintenance",
            "--posterior",
            "0,0,1000000",
            "--object-format",
            "sha256",
            "--git-sha",
            sha256,
            "--card-kind",
            "e_fdr",
            "--json",
            "--galaxy-brain",
        ]))
        .expect("decide json galaxy-brain");
        assert_eq!(rc_g, 0);
        assert!(json_out.contains("\"action\":\"full_rebuild\""));
        assert!(json_out.contains("\"galaxy_brain_card\":{"));
        assert!(json_out.contains(sha256));
    }

    #[test]
    fn witness_verify_card_passes_exact_replay_and_refuses_tamper() {
        let (rc, json_out) = run_witness(&vec_s(&[
            "decide",
            "--domain",
            "combiner_batching",
            "--posterior",
            "0,1000000,0",
            "--json",
            "--galaxy-brain",
        ]))
        .expect("decide");
        assert_eq!(rc, 0);
        let card_id = extract_json_str(&json_out, "card_id");
        let card_sha = extract_json_str(&json_out, "card_sha256");

        let (rc_ok, out_ok) = run_witness(&vec_s(&[
            "verify-card",
            "--domain",
            "combiner_batching",
            "--posterior",
            "0,1000000,0",
            "--expected-card-id",
            &card_id,
            "--expected-card-sha256",
            &card_sha,
            "--json",
        ]))
        .expect("verify ok");
        assert_eq!(rc_ok, 0);
        assert!(out_ok.contains("\"verified\":true"));

        // Different posterior MUST fail replay verification with exit 3!
        let (rc_bad, out_bad) = run_witness(&vec_s(&[
            "verify-card",
            "--domain",
            "combiner_batching",
            "--posterior",
            "0,0,1000000",
            "--expected-card-id",
            &card_id,
            "--expected-card-sha256",
            &card_sha,
            "--json",
        ]))
        .expect("verify tamper");
        assert_eq!(rc_bad, 3);
        assert!(out_bad.contains("\"verified\":false"));
    }

    #[test]
    fn doctor_and_compat_ledger_explain_cards_verify_in_sha1_and_sha256() {
        let doc_card = build_doctor_explain_card(0, "sha1", "", "trace-doc-1").expect("doc card");
        doc_card.verify_digest().expect("doc digest");
        assert_eq!(doc_card.card_kind, CardKind::ObstructionWitness);

        let compat_card = build_compat_ledger_explain_card(57, 0, "sha256", "", "trace-compat-1")
            .expect("compat card");
        compat_card.verify_digest().expect("compat digest");
        assert_eq!(compat_card.card_kind, CardKind::EFdr);
    }

    fn extract_json_str(json: &str, key: &str) -> String {
        let needle = format!("\"{key}\":\"");
        let start = json.find(&needle).expect("find key") + needle.len();
        let rest = &json[start..];
        let end = rest.find('"').expect("closing quote");
        rest[..end].to_owned()
    }
}
