//! CLI surface for certified FG-095 Workflow DAG Dead-Step & Duplicate-Capsule
//! Fusion (`fg workflow fuse-dag` and `fg workflow verify-fusion`, `frankengit-a2e66`).
//!
//! Zero external JSON dependencies, `#![forbid(unsafe_code)]`, bounded regular
//! file I/O via [`crate::bounded_file::read_regular_bytes`], and strict fail-closed
//! certificate verification via [`fgit_admission::workflow_fusion`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use fgit_admission::workflow_fusion::{
    DagFusionMode, FusionProofOp, FusionProofStep, MAX_FUSION_PROOF_STEPS, MAX_FUSION_STEPS,
    WorkflowFusionCertificate, WorkflowFusionConfig, WorkflowFusionDag,
    WorkflowFusionFallbackReason, WorkflowFusionOutcome, WorkflowFusionStep,
    fuse_workflow_dag_certified, verify_workflow_fusion_certificate,
};
use fgit_policy::{PolicyQueryExpr, RewriteCertificate, RewriteRuleId, RewriteStep};
use fgit_runner::{
    BuildCommand, BuildInputCapsule, Commitment, DeterminismDeclaration, EnvironmentBinding,
    RunnerText, SourceObject, TrustDomain,
};

use super::quote;

const MAX_DAG_FILE_BYTES: usize = 1_048_576;
const MAX_CERT_FILE_BYTES: usize = 2_097_152;

const FUSE_USAGE: &str = "usage: fg workflow fuse-dag --dag <regular-file>
  [--dag-fusion certified|off]
  [--max-steps <1..1024>] [--max-proof-steps <1..2048>]
  [--write-fused <output-file>] [--write-cert <output-file>]

Runs bounded FG-095 workflow DAG guard certification, duplicate-capsule fusion,
and dead-step elimination, independently verifying every SHA-256 certificate
before returning. --dag-fusion off bypasses fusion instantaneously and returns
the unrewritten canonical DAG.

Exit 0: fusion completed (certified, bypassed_off, or clean fallback_unrewritten).
Exit 2: malformed DAG, invalid flag/mode, I/O error, or refusal.";

const VERIFY_USAGE: &str = "usage: fg workflow verify-fusion
  --orig-dag <regular-file> --fused-dag <regular-file> --cert <regular-file>

Independently replays every proof step and guard RewriteCertificate against
--orig-dag and --fused-dag. Trusts nothing from the optimizer and fails closed
with exit 2 on any tampered hash, forged guard rewrite, or unsound fusion.";

#[derive(Clone, Debug)]
struct StepCapsuleSpec {
    source_tag: String,
    toolchain: String,
    program: String,
    cmd_arg: String,
}

#[derive(Clone, Debug)]
struct ParsedDag {
    dag: WorkflowFusionDag,
    capsule_specs: BTreeMap<String, StepCapsuleSpec>,
}

pub(super) fn run_fuse(args: &[String]) -> Result<u8, String> {
    if args == ["fuse-dag", "--help"] || args == ["fuse-dag", "-h"] {
        writeln!(std::io::stdout().lock(), "{FUSE_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let mut dag_path: Option<PathBuf> = None;
    let mut mode = DagFusionMode::Certified;
    let mut max_steps = MAX_FUSION_STEPS;
    let mut max_proof_steps = MAX_FUSION_PROOF_STEPS;
    let mut write_fused: Option<PathBuf> = None;
    let mut write_cert: Option<PathBuf> = None;
    let mut seen = BTreeSet::new();

    let mut cursor = 1;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        cursor += 1;
        if !seen.insert(flag) {
            return Err(format!("duplicate option {flag}"));
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag {
            "--dag" => dag_path = Some(PathBuf::from(value)),
            "--dag-fusion" => {
                mode = DagFusionMode::parse(value).map_err(|e| e.to_string())?;
            }
            "--max-steps" => {
                max_steps = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-steps {value:?}"))?;
            }
            "--max-proof-steps" => {
                max_proof_steps = value
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-proof-steps {value:?}"))?;
            }
            "--write-fused" => write_fused = Some(PathBuf::from(value)),
            "--write-cert" => write_cert = Some(PathBuf::from(value)),
            other => return Err(format!("unknown fuse-dag option {other:?}\n{FUSE_USAGE}")),
        }
    }

    let dag_path = dag_path.ok_or_else(|| format!("missing --dag\n{FUSE_USAGE}"))?;
    let parsed = load_dag_file(&dag_path)?;
    let config = WorkflowFusionConfig {
        max_steps,
        max_proof_steps,
        ..WorkflowFusionConfig::default()
    };
    let outcome = fuse_workflow_dag_certified(&parsed.dag, mode, config, &mut || true)
        .map_err(|e| format!("workflow DAG fusion refused: {e}"))?;

    let json = match &outcome {
        WorkflowFusionOutcome::BypassedOff { dag, dag_sha256 } => {
            if let Some(path) = &write_fused {
                write_dag_file(path, dag, &parsed.capsule_specs)?;
            }
            if write_cert.is_some() {
                return Err("--write-cert requires --dag-fusion certified".to_owned());
            }
            render_fusion_json(
                mode,
                "bypassed_off",
                *dag_sha256,
                *dag_sha256,
                dag,
                None,
                None,
            )
        }
        WorkflowFusionOutcome::FallbackUnrewritten {
            dag,
            dag_sha256,
            reason,
        } => {
            if let Some(path) = &write_fused {
                write_dag_file(path, dag, &parsed.capsule_specs)?;
            }
            let reason_label = match reason {
                WorkflowFusionFallbackReason::StepBudgetExceeded { .. } => "step_budget_exceeded",
                WorkflowFusionFallbackReason::ProofBudgetExceeded { .. } => "proof_budget_exceeded",
                WorkflowFusionFallbackReason::CertificateVerificationFailed(_) => {
                    "certificate_verification_failed"
                }
            };
            render_fusion_json(
                mode,
                "fallback_unrewritten",
                *dag_sha256,
                *dag_sha256,
                dag,
                None,
                Some(reason_label),
            )
        }
        WorkflowFusionOutcome::Certified {
            fused_dag,
            certificate,
        } => {
            if let Some(path) = &write_fused {
                write_dag_file(path, fused_dag, &parsed.capsule_specs)?;
            }
            if let Some(path) = &write_cert {
                write_cert_file(path, certificate)?;
            }
            render_fusion_json(
                mode,
                "certified",
                certificate.orig_dag_sha256,
                certificate.fused_dag_sha256,
                fused_dag,
                Some(certificate),
                None,
            )
        }
    };

    writeln!(std::io::stdout().lock(), "{json}").map_err(|e| e.to_string())?;
    Ok(0)
}

pub(super) fn run_verify(args: &[String]) -> Result<u8, String> {
    if args == ["verify-fusion", "--help"] || args == ["verify-fusion", "-h"] {
        writeln!(std::io::stdout().lock(), "{VERIFY_USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let mut orig_path: Option<PathBuf> = None;
    let mut fused_path: Option<PathBuf> = None;
    let mut cert_path: Option<PathBuf> = None;
    let mut seen = BTreeSet::new();

    let mut cursor = 1;
    while cursor < args.len() {
        let flag = args[cursor].as_str();
        cursor += 1;
        if !seen.insert(flag) {
            return Err(format!("duplicate option {flag}"));
        }
        let value = args
            .get(cursor)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        cursor += 1;
        match flag {
            "--orig-dag" => orig_path = Some(PathBuf::from(value)),
            "--fused-dag" => fused_path = Some(PathBuf::from(value)),
            "--cert" => cert_path = Some(PathBuf::from(value)),
            other => {
                return Err(format!(
                    "unknown verify-fusion option {other:?}\n{VERIFY_USAGE}"
                ));
            }
        }
    }

    let orig = load_dag_file(
        orig_path
            .as_deref()
            .ok_or_else(|| format!("missing --orig-dag\n{VERIFY_USAGE}"))?,
    )?;
    let fused = load_dag_file(
        fused_path
            .as_deref()
            .ok_or_else(|| format!("missing --fused-dag\n{VERIFY_USAGE}"))?,
    )?;
    let cert = load_cert_file(
        cert_path
            .as_deref()
            .ok_or_else(|| format!("missing --cert\n{VERIFY_USAGE}"))?,
    )?;

    verify_workflow_fusion_certificate(&orig.dag, &fused.dag, &cert)
        .map_err(|e| format!("workflow fusion certificate rejected: {e}"))?;

    let json = format!(
        "{{\"verified\":true,\"orig_dag_sha256\":{},\"fused_dag_sha256\":{},\"steps_before\":{},\"steps_after\":{},\"guard_rewrites_certified\":{},\"dead_steps_eliminated\":{},\"duplicate_capsules_fused\":{},\"proof_steps_count\":{},\"cert_sha256\":{}}}",
        quote(&hex32(&cert.orig_dag_sha256)),
        quote(&hex32(&cert.fused_dag_sha256)),
        cert.steps_before,
        cert.steps_after,
        cert.guard_rewrites_certified,
        cert.dead_steps_eliminated,
        cert.duplicate_capsules_fused,
        cert.proof_steps.len(),
        quote(&hex32(&cert.cert_sha256)),
    );
    writeln!(std::io::stdout().lock(), "{json}").map_err(|e| e.to_string())?;
    Ok(0)
}

fn load_dag_file(path: &Path) -> Result<ParsedDag, String> {
    let raw =
        fgit_node::bounded_file::read_regular_bytes(path, MAX_DAG_FILE_BYTES, "workflow DAG")?;
    let text = String::from_utf8(raw).map_err(|_| "workflow DAG file must be valid UTF-8")?;
    let mut steps = BTreeMap::new();
    let mut capsule_specs = BTreeMap::new();
    let mut goal_steps = BTreeSet::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.first().copied() {
            Some("step") => {
                if cols.len() != 12 {
                    return Err(format!(
                        "line {line_no}: step record requires 12 tab-separated fields, found {}",
                        cols.len()
                    ));
                }
                let step_id = cols[1].to_owned();
                let job_id = cols[2].to_owned();
                let source_tag = cols[3].to_owned();
                let toolchain = cols[4].to_owned();
                let program = cols[5].to_owned();
                let cmd_arg = cols[6].to_owned();
                let trust_domain_name = cols[7];
                let determinism = match cols[8] {
                    "deterministic" => DeterminismDeclaration::DeclaredDeterministic,
                    "nondeterministic" => DeterminismDeclaration::DeclaredNondeterministic,
                    other => {
                        return Err(format!(
                            "line {line_no}: invalid determinism {other:?}; expected deterministic|nondeterministic"
                        ));
                    }
                };
                let side_effect_free = match cols[9] {
                    "pure" => true,
                    "effectful" => false,
                    other => {
                        return Err(format!(
                            "line {line_no}: invalid effect class {other:?}; expected pure|effectful"
                        ));
                    }
                };
                let depends_on = if cols[10] == "-" || cols[10].is_empty() {
                    BTreeSet::new()
                } else {
                    cols[10]
                        .split(',')
                        .map(|d| d.trim().to_owned())
                        .filter(|d| !d.is_empty())
                        .collect()
                };
                let guard_expr = parse_policy_expr(cols[11])
                    .map_err(|e| format!("line {line_no}: invalid guard_expr: {e}"))?;

                let capsule_spec = StepCapsuleSpec {
                    source_tag,
                    toolchain,
                    program,
                    cmd_arg,
                };
                let capsule_id = build_capsule_id(&capsule_spec)
                    .map_err(|e| format!("line {line_no}: invalid capsule fields: {e}"))?;
                let trust_domain = TrustDomain::new(
                    RunnerText::parse("trust_domain", trust_domain_name)
                        .map_err(|e| format!("line {line_no}: invalid trust_domain: {e}"))?,
                );

                if steps.contains_key(&step_id) {
                    return Err(format!("line {line_no}: duplicate step_id {step_id:?}"));
                }
                capsule_specs.insert(step_id.clone(), capsule_spec);
                steps.insert(
                    step_id.clone(),
                    WorkflowFusionStep {
                        step_id,
                        job_id,
                        depends_on,
                        capsule_id,
                        trust_domain,
                        determinism,
                        side_effect_free,
                        guard_expr,
                    },
                );
            }
            Some("goal") => {
                if cols.len() != 2 || cols[1].is_empty() {
                    return Err(format!("line {line_no}: goal record requires 2 fields"));
                }
                goal_steps.insert(cols[1].to_owned());
            }
            Some(kind) => {
                return Err(format!("line {line_no}: unknown DAG record kind {kind:?}"));
            }
            None => {}
        }
    }

    Ok(ParsedDag {
        dag: WorkflowFusionDag { steps, goal_steps },
        capsule_specs,
    })
}

fn build_capsule_id(spec: &StepCapsuleSpec) -> Result<fgit_runner::CapsuleId, String> {
    let head = Commitment::of_bytes(format!("head:{}", spec.source_tag).as_bytes());
    let src = SourceObject::new(
        Commitment::of_bytes(format!("src:{}", spec.source_tag).as_bytes()),
        128,
    );
    let dep_lock = Commitment::of_bytes(b"lock-v1");
    let tc = RunnerText::parse("toolchain", &spec.toolchain).map_err(|e| e.to_string())?;
    let cmd = BuildCommand::new(
        RunnerText::parse("program", &spec.program).map_err(|e| e.to_string())?,
        vec![RunnerText::parse("arg0", &spec.cmd_arg).map_err(|e| e.to_string())?],
    )
    .map_err(|e| e.to_string())?;
    let env = vec![
        EnvironmentBinding::new(
            RunnerText::parse("env_k", "FGIT_FUSION_PROFILE").map_err(|e| e.to_string())?,
            RunnerText::parse("env_v", "canonical").map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?,
    ];
    BuildInputCapsule::new(head, vec![src], dep_lock, tc, cmd, env)
        .map(|cap| cap.id())
        .map_err(|e| e.to_string())
}

fn write_dag_file(
    path: &Path,
    dag: &WorkflowFusionDag,
    specs: &BTreeMap<String, StepCapsuleSpec>,
) -> Result<(), String> {
    let mut out = String::new();
    for (step_id, step) in &dag.steps {
        let spec = specs
            .get(step_id)
            .ok_or_else(|| format!("missing capsule spec for surviving step {step_id:?}"))?;
        let det = match step.determinism {
            DeterminismDeclaration::DeclaredDeterministic => "deterministic",
            DeterminismDeclaration::DeclaredNondeterministic => "nondeterministic",
        };
        let eff = if step.side_effect_free {
            "pure"
        } else {
            "effectful"
        };
        let deps = if step.depends_on.is_empty() {
            "-".to_owned()
        } else {
            step.depends_on
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        };
        let guard = format_policy_expr(&step.guard_expr);
        let _ = writeln!(
            out,
            "step\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            step.step_id,
            step.job_id,
            spec.source_tag,
            spec.toolchain,
            spec.program,
            spec.cmd_arg,
            step.trust_domain.name().as_str(),
            det,
            eff,
            deps,
            guard
        );
    }
    for goal in &dag.goal_steps {
        let _ = writeln!(out, "goal\t{goal}");
    }
    fs::write(path, out.as_bytes()).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn write_cert_file(path: &Path, cert: &WorkflowFusionCertificate) -> Result<(), String> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "header\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        hex32(&cert.orig_dag_sha256),
        hex32(&cert.fused_dag_sha256),
        cert.steps_before,
        cert.steps_after,
        cert.guard_rewrites_certified,
        cert.dead_steps_eliminated,
        cert.duplicate_capsules_fused,
        hex32(&cert.cert_sha256),
    );
    for ps in &cert.proof_steps {
        let before = hex32(&ps.before_dag_sha256);
        let after = hex32(&ps.after_dag_sha256);
        match &ps.op {
            FusionProofOp::CertifyGuardRewrite {
                step_id,
                new_guard,
                guard_cert,
            } => {
                let steps_enc = if guard_cert.steps.is_empty() {
                    "-".to_owned()
                } else {
                    guard_cert
                        .steps
                        .iter()
                        .map(|s| {
                            let pos = if s.position.is_empty() {
                                "root".to_owned()
                            } else {
                                s.position
                                    .iter()
                                    .map(usize::to_string)
                                    .collect::<Vec<_>>()
                                    .join(",")
                            };
                            format!(
                                "{}@{}@{}@{}",
                                s.rule_id.as_str(),
                                pos,
                                hex32(&s.before_hash),
                                hex32(&s.after_hash),
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(";")
                };
                let _ = writeln!(
                    out,
                    "proof_guard\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                    before,
                    after,
                    step_id,
                    format_policy_expr(new_guard),
                    hex32(&guard_cert.orig_ast_hash),
                    hex32(&guard_cert.opt_ast_hash),
                    guard_cert.orig_cost,
                    guard_cert.opt_cost,
                    hex32(&guard_cert.cert_hash),
                    guard_cert.egraph_nodes,
                    guard_cert.iterations,
                    guard_cert.fallback_triggered,
                    guard_cert.elapsed_us,
                    steps_enc,
                );
            }
            FusionProofOp::EliminateDeadStep { step_id } => {
                let _ = writeln!(out, "proof_dead\t{before}\t{after}\t{step_id}");
            }
            FusionProofOp::FuseDuplicateCapsule { keeper, victim } => {
                let _ = writeln!(out, "proof_fuse\t{before}\t{after}\t{keeper}\t{victim}");
            }
        }
    }
    for (victim, keeper) in &cert.redirect_map {
        let _ = writeln!(out, "redirect\t{victim}\t{keeper}");
    }
    fs::write(path, out.as_bytes()).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn load_cert_file(path: &Path) -> Result<WorkflowFusionCertificate, String> {
    let raw = fgit_node::bounded_file::read_regular_bytes(
        path,
        MAX_CERT_FILE_BYTES,
        "workflow fusion certificate",
    )?;
    let text = String::from_utf8(raw).map_err(|_| "certificate file must be valid UTF-8")?;

    let mut header_seen = false;
    let mut orig_dag_sha256 = [0_u8; 32];
    let mut fused_dag_sha256 = [0_u8; 32];
    let mut steps_before = 0_usize;
    let mut steps_after = 0_usize;
    let mut guard_rewrites_certified = 0_usize;
    let mut dead_steps_eliminated = 0_usize;
    let mut duplicate_capsules_fused = 0_usize;
    let mut cert_sha256 = [0_u8; 32];
    let mut proof_steps = Vec::new();
    let mut redirect_map = BTreeMap::new();

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line_no = line_idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.first().copied() {
            Some("header") => {
                if header_seen || cols.len() != 9 {
                    return Err(format!("line {line_no}: invalid certificate header"));
                }
                header_seen = true;
                orig_dag_sha256 = parse_hex32(cols[1])?;
                fused_dag_sha256 = parse_hex32(cols[2])?;
                steps_before = cols[3].parse().map_err(|_| "invalid steps_before")?;
                steps_after = cols[4].parse().map_err(|_| "invalid steps_after")?;
                guard_rewrites_certified = cols[5]
                    .parse()
                    .map_err(|_| "invalid guard_rewrites_certified")?;
                dead_steps_eliminated = cols[6]
                    .parse()
                    .map_err(|_| "invalid dead_steps_eliminated")?;
                duplicate_capsules_fused = cols[7]
                    .parse()
                    .map_err(|_| "invalid duplicate_capsules_fused")?;
                cert_sha256 = parse_hex32(cols[8])?;
            }
            Some("proof_guard") => {
                if cols.len() != 15 {
                    return Err(format!("line {line_no}: invalid proof_guard record"));
                }
                let before_dag_sha256 = parse_hex32(cols[1])?;
                let after_dag_sha256 = parse_hex32(cols[2])?;
                let step_id = cols[3].to_owned();
                let new_guard = parse_policy_expr(cols[4])
                    .map_err(|e| format!("line {line_no}: invalid new_guard: {e}"))?;
                let orig_ast_hash = parse_hex32(cols[5])?;
                let opt_ast_hash = parse_hex32(cols[6])?;
                let orig_cost = cols[7].parse().map_err(|_| "invalid orig_cost")?;
                let opt_cost = cols[8].parse().map_err(|_| "invalid opt_cost")?;
                let cert_hash = parse_hex32(cols[9])?;
                let egraph_nodes = cols[10].parse().map_err(|_| "invalid egraph_nodes")?;
                let iterations = cols[11].parse().map_err(|_| "invalid iterations")?;
                let fallback_triggered = match cols[12] {
                    "true" => true,
                    "false" => false,
                    _ => return Err("invalid fallback_triggered".to_owned()),
                };
                let elapsed_us = cols[13].parse().map_err(|_| "invalid elapsed_us")?;
                let steps = if cols[14] == "-" {
                    Vec::new()
                } else {
                    let mut parsed_steps = Vec::new();
                    for item in cols[14].split(';') {
                        let parts: Vec<&str> = item.split('@').collect();
                        if parts.len() != 4 {
                            return Err(format!("line {line_no}: malformed guard rewrite step"));
                        }
                        let rule_id = parse_rule_id(parts[0])?;
                        let position = if parts[1] == "root" {
                            Vec::new()
                        } else {
                            let mut pos = Vec::new();
                            for p in parts[1].split(',') {
                                pos.push(p.parse::<usize>().map_err(|_| "invalid step position")?);
                            }
                            pos
                        };
                        parsed_steps.push(RewriteStep {
                            rule_id,
                            position,
                            before_hash: parse_hex32(parts[2])?,
                            after_hash: parse_hex32(parts[3])?,
                        });
                    }
                    parsed_steps
                };
                proof_steps.push(FusionProofStep {
                    before_dag_sha256,
                    op: FusionProofOp::CertifyGuardRewrite {
                        step_id,
                        new_guard,
                        guard_cert: RewriteCertificate {
                            orig_ast_hash,
                            opt_ast_hash,
                            orig_cost,
                            opt_cost,
                            steps,
                            cert_hash,
                            egraph_nodes,
                            iterations,
                            fallback_triggered,
                            fallback_reason: None,
                            elapsed_us,
                        },
                    },
                    after_dag_sha256,
                });
            }
            Some("proof_dead") => {
                if cols.len() != 4 {
                    return Err(format!("line {line_no}: invalid proof_dead record"));
                }
                proof_steps.push(FusionProofStep {
                    before_dag_sha256: parse_hex32(cols[1])?,
                    op: FusionProofOp::EliminateDeadStep {
                        step_id: cols[3].to_owned(),
                    },
                    after_dag_sha256: parse_hex32(cols[2])?,
                });
            }
            Some("proof_fuse") => {
                if cols.len() != 5 {
                    return Err(format!("line {line_no}: invalid proof_fuse record"));
                }
                proof_steps.push(FusionProofStep {
                    before_dag_sha256: parse_hex32(cols[1])?,
                    op: FusionProofOp::FuseDuplicateCapsule {
                        keeper: cols[3].to_owned(),
                        victim: cols[4].to_owned(),
                    },
                    after_dag_sha256: parse_hex32(cols[2])?,
                });
            }
            Some("redirect") => {
                if cols.len() != 3 {
                    return Err(format!("line {line_no}: invalid redirect record"));
                }
                redirect_map.insert(cols[1].to_owned(), cols[2].to_owned());
            }
            Some(other) => {
                return Err(format!(
                    "line {line_no}: unknown certificate record {other:?}"
                ));
            }
            None => {}
        }
    }
    if !header_seen {
        return Err("certificate file missing header record".to_owned());
    }

    Ok(WorkflowFusionCertificate {
        orig_dag_sha256,
        fused_dag_sha256,
        steps_before,
        steps_after,
        proof_steps,
        redirect_map,
        guard_rewrites_certified,
        dead_steps_eliminated,
        duplicate_capsules_fused,
        cert_sha256,
    })
}

fn render_fusion_json(
    mode: DagFusionMode,
    status: &str,
    orig_sha: [u8; 32],
    fused_sha: [u8; 32],
    dag: &WorkflowFusionDag,
    cert: Option<&WorkflowFusionCertificate>,
    fallback_reason: Option<&str>,
) -> String {
    let remaining_steps = dag
        .steps
        .keys()
        .map(|s| quote(s))
        .collect::<Vec<_>>()
        .join(",");
    let remaining_goals = dag
        .goal_steps
        .iter()
        .map(|s| quote(s))
        .collect::<Vec<_>>()
        .join(",");
    let (steps_before, steps_after, guard_cnt, dead_cnt, dup_cnt, proof_cnt, cert_hex, redirects) =
        if let Some(c) = cert {
            let redir = c
                .redirect_map
                .iter()
                .map(|(k, v)| format!("{}:{}", quote(k), quote(v)))
                .collect::<Vec<_>>()
                .join(",");
            (
                c.steps_before,
                c.steps_after,
                c.guard_rewrites_certified,
                c.dead_steps_eliminated,
                c.duplicate_capsules_fused,
                c.proof_steps.len(),
                quote(&hex32(&c.cert_sha256)),
                redir,
            )
        } else {
            (
                dag.steps.len(),
                dag.steps.len(),
                0,
                0,
                0,
                0,
                "null".to_owned(),
                String::new(),
            )
        };
    let fb = fallback_reason.map_or_else(|| "null".to_owned(), quote);
    format!(
        "{{\"mode\":{},\"status\":{},\"orig_dag_sha256\":{},\"fused_dag_sha256\":{},\"steps_before\":{},\"steps_after\":{},\"guard_rewrites_certified\":{},\"dead_steps_eliminated\":{},\"duplicate_capsules_fused\":{},\"proof_steps_count\":{},\"cert_sha256\":{},\"fallback_reason\":{},\"remaining_steps\":[{}],\"remaining_goals\":[{}],\"redirect_map\":{{{}}}}}",
        quote(mode.as_str()),
        quote(status),
        quote(&hex32(&orig_sha)),
        quote(&hex32(&fused_sha)),
        steps_before,
        steps_after,
        guard_cnt,
        dead_cnt,
        dup_cnt,
        proof_cnt,
        cert_hex,
        fb,
        remaining_steps,
        remaining_goals,
        redirects,
    )
}

fn parse_policy_expr(input: &str) -> Result<PolicyQueryExpr, String> {
    let s = input.trim();
    if s == "allow" {
        return Ok(PolicyQueryExpr::Allow);
    }
    if s == "deny" {
        return Ok(PolicyQueryExpr::Deny);
    }
    if let Some(inner) = strip_call(s, "epoch") {
        let val = inner
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid epoch integer {inner:?}"))?;
        return Ok(PolicyQueryExpr::EpochAtLeast(val));
    }
    if let Some(inner) = strip_call(s, "role") {
        return Ok(PolicyQueryExpr::HasRole(inner.trim().to_owned()));
    }
    if let Some(inner) = strip_call(s, "ref") {
        return Ok(PolicyQueryExpr::RefMatches(inner.trim().to_owned()));
    }
    if let Some(inner) = strip_call(s, "caveat") {
        return Ok(PolicyQueryExpr::CaveatHolds(inner.trim().to_owned()));
    }
    if let Some(inner) = strip_call(s, "pushdown") {
        let args = split_top_level_args(inner)?;
        if args.len() != 2 {
            return Err("pushdown requires exactly 2 arguments".to_owned());
        }
        let pred = parse_policy_expr(args[1])?;
        return Ok(PolicyQueryExpr::FilterPushdown {
            relation: args[0].trim().to_owned(),
            predicate: Box::new(pred),
        });
    }
    if let Some(inner) = strip_call(s, "and") {
        if inner.trim().is_empty() {
            return Ok(PolicyQueryExpr::And(Vec::new()));
        }
        let mut items = Vec::new();
        for arg in split_top_level_args(inner)? {
            items.push(parse_policy_expr(arg)?);
        }
        return Ok(PolicyQueryExpr::And(items));
    }
    if let Some(inner) = strip_call(s, "or") {
        if inner.trim().is_empty() {
            return Ok(PolicyQueryExpr::Or(Vec::new()));
        }
        let mut items = Vec::new();
        for arg in split_top_level_args(inner)? {
            items.push(parse_policy_expr(arg)?);
        }
        return Ok(PolicyQueryExpr::Or(items));
    }
    Err(format!("unrecognized policy expression {s:?}"))
}

fn format_policy_expr(expr: &PolicyQueryExpr) -> String {
    match expr {
        PolicyQueryExpr::Deny => "deny".to_owned(),
        PolicyQueryExpr::Allow => "allow".to_owned(),
        PolicyQueryExpr::EpochAtLeast(v) => format!("epoch({v})"),
        PolicyQueryExpr::HasRole(r) => format!("role({r})"),
        PolicyQueryExpr::RefMatches(r) => format!("ref({r})"),
        PolicyQueryExpr::CaveatHolds(c) => format!("caveat({c})"),
        PolicyQueryExpr::FilterPushdown {
            relation,
            predicate,
        } => format!("pushdown({relation},{})", format_policy_expr(predicate)),
        PolicyQueryExpr::And(items) => format!(
            "and({})",
            items
                .iter()
                .map(format_policy_expr)
                .collect::<Vec<_>>()
                .join(",")
        ),
        PolicyQueryExpr::Or(items) => format!(
            "or({})",
            items
                .iter()
                .map(format_policy_expr)
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn strip_call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(name)?;
    let rest = rest.strip_prefix('(')?;
    rest.strip_suffix(')')
}

fn split_top_level_args(s: &str) -> Result<Vec<&str>, String> {
    let mut args = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err("unbalanced ')' in policy expression".to_owned());
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                args.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err("unbalanced '(' in policy expression".to_owned());
    }
    args.push(&s[start..]);
    Ok(args)
}

fn parse_rule_id(raw: &str) -> Result<RewriteRuleId, String> {
    match raw {
        "flatten_and" => Ok(RewriteRuleId::FlattenAnd),
        "flatten_or" => Ok(RewriteRuleId::FlattenOr),
        "sort_and_operands" => Ok(RewriteRuleId::SortAndOperands),
        "sort_or_operands" => Ok(RewriteRuleId::SortOrOperands),
        "dedup_and" => Ok(RewriteRuleId::DedupAnd),
        "dedup_or" => Ok(RewriteRuleId::DedupOr),
        "deny_absorbs_and" => Ok(RewriteRuleId::DenyAbsorbsAnd),
        "allow_absorbs_or" => Ok(RewriteRuleId::AllowAbsorbsOr),
        "drop_allow_in_and" => Ok(RewriteRuleId::DropAllowInAnd),
        "drop_deny_in_or" => Ok(RewriteRuleId::DropDenyInOr),
        "singleton_or_empty_and" => Ok(RewriteRuleId::SingletonOrEmptyAnd),
        "singleton_or_empty_or" => Ok(RewriteRuleId::SingletonOrEmptyOr),
        "absorb_and_over_or" => Ok(RewriteRuleId::AbsorbAndOverOr),
        "absorb_or_over_and" => Ok(RewriteRuleId::AbsorbOrOverAnd),
        "tighten_and_epochs" => Ok(RewriteRuleId::TightenAndEpochs),
        "merge_or_epochs" => Ok(RewriteRuleId::MergeOrEpochs),
        "fuse_filter_pushdown_and" => Ok(RewriteRuleId::FuseFilterPushdownAnd),
        "collapse_filter_pushdown_const" => Ok(RewriteRuleId::CollapseFilterPushdownConst),
        "factor_common_and_in_or" => Ok(RewriteRuleId::FactorCommonAndInOr),
        other => Err(format!("unknown rewrite rule_id {other:?}")),
    }
}

fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn parse_hex32(raw: &str) -> Result<[u8; 32], String> {
    let bytes = super::unhex(raw, 32)?;
    bytes
        .try_into()
        .map_err(|_| format!("expected 64 lowercase hex chars, got {}", raw.len()))
}
