#![forbid(unsafe_code)]
//! Bounded, read-only CLI for cross-repository dependency and artifact impact
//! explanations at a pinned organization snapshot (`frankengit-9zbb`).
//!
//! Emits canonical, deterministic explanations with explicit generation-vector
//! bindings, pre-exploration authorization filtering, checkpointed
//! interrupt/resume, latency tail summaries, and an immutable
//! `ArchitectureAdvisoryFence::AdvisoryOnly` fence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::process::ExitCode;
use std::time::Instant;

use fgit_crypto::{IdentityDomain, internal_algorithm_id};
use fgit_graph::{
    ArchitectureGraphShape, BuilderProfileId, GraphAuthorityClass, GraphGenerationId, ImpactEdge,
    ImpactEdgeKind, ImpactEvidenceClass, ImpactNodeKey, ImpactOmission, InvalidationReason,
    OrgAuthorizationView, OrgImpactCheckpoint, OrgImpactEngine, OrgImpactExecutionOutcome,
    OrgImpactRefusal, OrgImpactRequest, OrgImpactSnapshot, OrgImpactStepOutcome,
    OrgImpactWorkBudget, OrgLiveState, RepoLiveAuthority, RepoSnapshotBinding,
};
use fgit_types::{
    CodecVersion, Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PolicyEpoch,
    PrincipalId, PrincipalSnapshotId, RepositoryAuthorityHeadId, RepositoryCommitId, RepositoryId,
    RepositoryIncarnationId, TenantId,
};

const MAX_INPUT_FILE_BYTES: u64 = 4 * 1024 * 1024;

struct CliArgs {
    manifest_path: String,
    live_path: String,
    auth_path: String,
    seed_spec: String,
    budget: OrgImpactWorkBudget,
    max_edges_per_step: Option<u64>,
    checkpoint_in: Option<String>,
    checkpoint_out: Option<String>,
    repeat: u32,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] != "query" {
        eprintln!(
            "usage: fg-org-impact query --manifest <file> --live <file> --auth <file> --seed <spec> [options]"
        );
        return ExitCode::from(2);
    }
    let parsed = match parse_args(&args[1..]) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("status=invalid_args reason={msg}");
            return ExitCode::from(2);
        }
    };
    match execute(parsed) {
        Ok(code) => code,
        Err(ExecFailure::Input(msg)) => {
            eprintln!("status=invalid_input reason={msg}");
            ExitCode::from(2)
        }
        Err(ExecFailure::Refusal(refusal)) => {
            let kind = refusal_kind(&refusal);
            println!("status=refused");
            println!("refusal_kind={kind}");
            println!("authority_fence=AdvisoryOnly");
            eprintln!("status=refused refusal_kind={kind} detail={refusal}");
            ExitCode::from(20)
        }
    }
}

enum ExecFailure {
    Input(String),
    Refusal(OrgImpactRefusal),
}

impl From<OrgImpactRefusal> for ExecFailure {
    fn from(value: OrgImpactRefusal) -> Self {
        Self::Refusal(value)
    }
}

fn execute(cli: CliArgs) -> Result<ExitCode, ExecFailure> {
    let manifest_text = read_bounded_text(&cli.manifest_path)?;
    let live_text = read_bounded_text(&cli.live_path)?;
    let auth_text = read_bounded_text(&cli.auth_path)?;

    let snapshot = parse_manifest(&manifest_text)?;
    let live = parse_live(&live_text)?;
    let auth = parse_auth(&auth_text)?;
    let seed = parse_node_spec(&cli.seed_spec)?;
    let request = OrgImpactRequest {
        seed,
        budget: cli.budget,
    };

    if let Some(cp_in_path) = &cli.checkpoint_in {
        let raw = read_bounded_bytes(cp_in_path)?;
        let cp = OrgImpactCheckpoint::decode_bytes(&raw)?;
        if cp.seed != request.seed {
            return Err(ExecFailure::Refusal(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint seed does not match --seed",
            )));
        }
        if cp.budget != request.budget {
            return Err(ExecFailure::Refusal(OrgImpactRefusal::InvalidCheckpoint(
                "checkpoint budget does not match requested work budget",
            )));
        }
        let step_cap = cli
            .max_edges_per_step
            .unwrap_or_else(|| cli.budget.max_total_visited_edges.saturating_add(1).max(1));
        let outcome = OrgImpactEngine::resume_checkpoint(&snapshot, &auth, &live, cp, step_cap)?;
        return emit_step_outcome(outcome, cli.checkpoint_out.as_deref());
    }

    if let Some(step_cap) = cli.max_edges_per_step {
        let mut session = OrgImpactEngine::begin_query(&snapshot, &auth, &live, &request)?;
        let outcome = session.step(&live, step_cap)?;
        return emit_step_outcome(outcome, cli.checkpoint_out.as_deref());
    }

    let mut durations_us = Vec::with_capacity(usize::try_from(cli.repeat).unwrap_or(1));
    let mut final_outcome = None;
    for _ in 0..cli.repeat {
        let started = Instant::now();
        let outcome = OrgImpactEngine::run_query(&snapshot, &auth, &live, &request)?;
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        durations_us.push(elapsed_us);
        final_outcome = Some(outcome);
    }

    let outcome =
        final_outcome.ok_or_else(|| ExecFailure::Input("repeat must be >= 1".to_owned()))?;
    emit_execution_outcome(&outcome);
    if cli.repeat > 1 {
        durations_us.sort_unstable();
        let min_us = durations_us[0];
        let max_us = durations_us[durations_us.len() - 1];
        let p50_us = percentile(&durations_us, 50);
        let p95_us = percentile(&durations_us, 95);
        let p99_us = percentile(&durations_us, 99);
        println!(
            "latency_samples={} min_us={} p50_us={} p95_us={} p99_us={} max_us={}",
            durations_us.len(),
            min_us,
            p50_us,
            p95_us,
            p99_us,
            max_us
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn emit_step_outcome(
    outcome: OrgImpactStepOutcome,
    checkpoint_out: Option<&str>,
) -> Result<ExitCode, ExecFailure> {
    match outcome {
        OrgImpactStepOutcome::Suspended(cp) => {
            let encoded = cp.encode_bytes()?;
            let out_path = checkpoint_out.ok_or_else(|| {
                ExecFailure::Input(
                    "query suspended but --checkpoint-out was not specified".to_owned(),
                )
            })?;
            fs::write(out_path, &encoded)
                .map_err(|err| ExecFailure::Input(format!("failed writing checkpoint: {err}")))?;
            println!("status=suspended");
            println!("authority_fence=AdvisoryOnly");
            println!(
                "snapshot_vector_digest={}",
                hex_bytes(cp.snapshot_vector_digest.bytes().as_bytes())
            );
            println!("steps_executed={}", cp.steps_executed);
            println!("visited_edges={}", cp.visited_edges);
            println!("checkpoint_bytes={}", encoded.len());
            Ok(ExitCode::from(10))
        }
        OrgImpactStepOutcome::Completed(exec) => {
            emit_execution_outcome(&exec);
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn emit_execution_outcome(outcome: &OrgImpactExecutionOutcome) {
    match outcome {
        OrgImpactExecutionOutcome::SeedNotDisclosable { counters, witness } => {
            println!("status=seed_not_disclosable");
            println!("authority_fence=AdvisoryOnly");
            println!(
                "snapshot_vector_digest={}",
                hex_bytes(witness.snapshot_vector_digest.bytes().as_bytes())
            );
            println!(
                "decision_path_root={}",
                hex_bytes(witness.decision_path_root.bytes().as_bytes())
            );
            println!(
                "result_root={}",
                hex_bytes(witness.result_root.bytes().as_bytes())
            );
            println!("bound_repositories={}", witness.bound_repositories.len());
            println!("total_authorized_nodes={}", counters.total_authorized_nodes);
            println!("total_authorized_edges={}", counters.total_authorized_edges);
            println!("visited_edges={}", counters.visited_edges);
            println!("truncated_paths={}", counters.truncated_paths);
            println!("cycle_back_edges={}", counters.cycle_back_edges);
            println!("output_bytes={}", counters.output_bytes);
            println!("witness_bytes={}", counters.witness_bytes);
            println!("estimated_memory_bytes={}", counters.estimated_memory_bytes);
            println!("path_count=0");
            println!("tie_group_count=0");
            println!("omission_count=0");
        }
        OrgImpactExecutionOutcome::Explained(report) => {
            println!("status=explained");
            println!("authority_fence={:?}", report.authority_fence());
            println!(
                "snapshot_vector_digest={}",
                hex_bytes(report.witness.snapshot_vector_digest.bytes().as_bytes())
            );
            println!(
                "decision_path_root={}",
                hex_bytes(report.witness.decision_path_root.bytes().as_bytes())
            );
            println!(
                "result_root={}",
                hex_bytes(report.witness.result_root.bytes().as_bytes())
            );
            println!(
                "bound_repositories={}",
                report.witness.bound_repositories.len()
            );
            println!("tie_break_policy={}", report.witness.tie_break_policy);
            println!(
                "total_authorized_nodes={}",
                report.counters.total_authorized_nodes
            );
            println!(
                "total_authorized_edges={}",
                report.counters.total_authorized_edges
            );
            println!("visited_edges={}", report.counters.visited_edges);
            println!("truncated_paths={}", report.counters.truncated_paths);
            println!("cycle_back_edges={}", report.counters.cycle_back_edges);
            println!("output_bytes={}", report.counters.output_bytes);
            println!("witness_bytes={}", report.counters.witness_bytes);
            println!(
                "estimated_memory_bytes={}",
                report.counters.estimated_memory_bytes
            );
            println!("arch_max_core={}", report.architecture.max_core_number);
            match &report.architecture.shape {
                ArchitectureGraphShape::Acyclic {
                    retained_edges,
                    redundant_edges,
                    ..
                } => {
                    println!(
                        "arch_shape=acyclic retained_edges={retained_edges} redundant_edges={redundant_edges}"
                    );
                }
                ArchitectureGraphShape::Cyclic {
                    minimum_feedback_edges,
                    ..
                } => {
                    println!(
                        "arch_shape=cyclic feedback_edges={}",
                        minimum_feedback_edges
                            .map_or_else(|| "bounded".to_owned(), |v| v.to_string())
                    );
                }
            }
            println!("path_count={}", report.ordered_paths.len());
            println!("tie_group_count={}", report.ties.len());
            println!("omission_count={}", report.omissions.len());
            for (idx, path) in report.ordered_paths.iter().enumerate() {
                let nodes_str: Vec<String> = path.nodes.iter().map(format_node).collect();
                let edges_str: Vec<&str> = path.edges.iter().map(|e| e.kind.label()).collect();
                let sup_str: Vec<String> = path
                    .superseded_artifacts
                    .iter()
                    .map(|(n, rep)| {
                        format!("{}=>{}", format_node(n), hex_bytes(rep.bytes().as_bytes()))
                    })
                    .collect();
                println!(
                    "path[{idx}]=hops={} nodes={} edges={} superseded={}",
                    path.hops,
                    nodes_str.join("->"),
                    edges_str.join(","),
                    if sup_str.is_empty() {
                        "none".to_owned()
                    } else {
                        sup_str.join(";")
                    }
                );
            }
            for (idx, group) in report.ties.iter().enumerate() {
                println!(
                    "tie[{idx}]=target={} hops={} count={} policy={}",
                    format_node(&group.target),
                    group.hops,
                    group.tied_paths.len(),
                    group.tie_break_policy
                );
            }
            for (idx, om) in report.omissions.iter().enumerate() {
                println!("omission[{idx}]={}", format_omission(om));
            }
        }
    }
}

fn format_node(node: &ImpactNodeKey) -> String {
    match node {
        ImpactNodeKey::SourceCommit { repo, oid } => {
            let alg = match oid.algorithm() {
                GitHashAlgorithm::Sha1 => "sha1",
                GitHashAlgorithm::Sha256 => "sha256",
            };
            format!("commit:{repo}:{alg}:{}", hex_bytes(oid.as_bytes()))
        }
        ImpactNodeKey::BuildCapsule { repo, digest } => {
            format!("capsule:{repo}:{}", hex_bytes(digest.bytes().as_bytes()))
        }
        ImpactNodeKey::Artifact {
            repo,
            artifact_id,
            label,
        } => {
            format!(
                "artifact:{repo}:{}:{label}",
                hex_bytes(artifact_id.bytes().as_bytes())
            )
        }
        ImpactNodeKey::PackageDependency {
            repo,
            package_name,
            artifact_id,
        } => {
            format!(
                "package:{repo}:{package_name}:{}",
                hex_bytes(artifact_id.bytes().as_bytes())
            )
        }
        ImpactNodeKey::ReleaseManifest { repo, digest } => {
            format!("release:{repo}:{}", hex_bytes(digest.bytes().as_bytes()))
        }
    }
}

fn format_omission(om: &ImpactOmission) -> String {
    match om {
        ImpactOmission::CycleBackEdgePruned { from, to } => {
            format!("cycle_back_edge:{}->{}", format_node(from), format_node(to))
        }
        ImpactOmission::MaxDepthReached { at_node, depth } => {
            format!("max_depth:{}:{}", format_node(at_node), depth)
        }
        ImpactOmission::MaxPathsReached { limit } => format!("max_paths:{limit}"),
        ImpactOmission::MaxVisitedEdgesReached { limit } => format!("max_visited_edges:{limit}"),
        ImpactOmission::MaxOutputBytesReached { limit } => format!("max_output_bytes:{limit}"),
    }
}

const fn refusal_kind(refusal: &OrgImpactRefusal) -> &'static str {
    match refusal {
        OrgImpactRefusal::EmptySnapshotVector => "empty_snapshot_vector",
        OrgImpactRefusal::RepositoryBindingKeyMismatch { .. } => "repository_binding_key_mismatch",
        OrgImpactRefusal::HashDomainMismatch { .. } => "hash_domain_mismatch",
        OrgImpactRefusal::MixedGeneration { .. } => "mixed_generation",
        OrgImpactRefusal::OrganizationMismatch { .. } => "organization_mismatch",
        OrgImpactRefusal::SnapshotInvalidated(reason) => match reason {
            InvalidationReason::ForcePushDetected { .. } => "invalidated_force_push",
            InvalidationReason::RetainedGenerationLost { .. } => {
                "invalidated_retained_generation_lost"
            }
            InvalidationReason::MembershipChanged { .. } => "invalidated_membership_changed",
            InvalidationReason::PolicySnapshotChanged { .. } => {
                "invalidated_policy_snapshot_changed"
            }
            InvalidationReason::IncarnationChanged { .. } => "invalidated_incarnation_changed",
            InvalidationReason::DecisionRootChanged { .. } => "invalidated_decision_root_changed",
        },
        OrgImpactRefusal::ResourceLimit { .. } => "resource_limit",
        OrgImpactRefusal::InvalidLabel { .. } => "invalid_label",
        OrgImpactRefusal::InvalidCheckpoint(_) => "invalid_checkpoint",
        OrgImpactRefusal::GraphBuilder(_) => "graph_builder",
        OrgImpactRefusal::Architecture(_) => "architecture",
        OrgImpactRefusal::Codec(_) => "codec",
        OrgImpactRefusal::ArithmeticOverflow => "arithmetic_overflow",
    }
}

const fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted[idx]
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut manifest_path = None;
    let mut live_path = None;
    let mut auth_path = None;
    let mut seed_spec = None;
    let mut budget = OrgImpactWorkBudget::default();
    let mut max_edges_per_step = None;
    let mut checkpoint_in = None;
    let mut checkpoint_out = None;
    let mut repeat = 1_u32;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag {
            "--manifest" => manifest_path = Some(next(&mut i)?),
            "--live" => live_path = Some(next(&mut i)?),
            "--auth" => auth_path = Some(next(&mut i)?),
            "--seed" => seed_spec = Some(next(&mut i)?),
            "--max-depth" => {
                budget.max_depth = next(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-depth".to_owned())?;
            }
            "--max-paths" => {
                budget.max_paths = next(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-paths".to_owned())?;
            }
            "--max-edges" => {
                budget.max_total_visited_edges = next(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-edges".to_owned())?;
            }
            "--max-output-bytes" => {
                budget.max_output_bytes = next(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-output-bytes".to_owned())?;
            }
            "--max-edges-per-step" => {
                max_edges_per_step = Some(
                    next(&mut i)?
                        .parse()
                        .map_err(|_| "invalid --max-edges-per-step".to_owned())?,
                );
            }
            "--checkpoint-in" => checkpoint_in = Some(next(&mut i)?),
            "--checkpoint-out" => checkpoint_out = Some(next(&mut i)?),
            "--repeat" => {
                repeat = next(&mut i)?
                    .parse()
                    .map_err(|_| "invalid --repeat".to_owned())?;
                if repeat == 0 {
                    return Err("--repeat must be >= 1".to_owned());
                }
            }
            other => return Err(format!("unknown argument {other}")),
        }
        i += 1;
    }

    Ok(CliArgs {
        manifest_path: manifest_path.ok_or_else(|| "missing --manifest".to_owned())?,
        live_path: live_path.ok_or_else(|| "missing --live".to_owned())?,
        auth_path: auth_path.ok_or_else(|| "missing --auth".to_owned())?,
        seed_spec: seed_spec.ok_or_else(|| "missing --seed".to_owned())?,
        budget,
        max_edges_per_step,
        checkpoint_in,
        checkpoint_out,
        repeat,
    })
}

fn read_bounded_bytes(path: &str) -> Result<Vec<u8>, ExecFailure> {
    let meta = fs::metadata(path)
        .map_err(|err| ExecFailure::Input(format!("cannot stat input file: {err}")))?;
    if meta.len() > MAX_INPUT_FILE_BYTES {
        return Err(ExecFailure::Input(
            "input file exceeds 4 MiB bound".to_owned(),
        ));
    }
    fs::read(path).map_err(|err| ExecFailure::Input(format!("cannot read input file: {err}")))
}

fn read_bounded_text(path: &str) -> Result<String, ExecFailure> {
    let raw = read_bounded_bytes(path)?;
    String::from_utf8(raw)
        .map_err(|_| ExecFailure::Input("input file is not valid UTF-8".to_owned()))
}

fn parse_manifest(text: &str) -> Result<OrgImpactSnapshot, ExecFailure> {
    let mut organization = None;
    let mut policy_snapshot = None;
    let mut policy_epoch = None;
    let mut membership_epoch = None;
    let mut repositories = BTreeMap::new();
    let mut nodes = Vec::new();
    let mut edges = Vec::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "org" if parts.len() == 2 => {
                if organization.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "line {}: duplicate org",
                        line_no + 1
                    )));
                }
                organization = Some(TenantId::from_hex(parts[1]).map_err(|_| {
                    ExecFailure::Input(format!("line {}: bad org id", line_no + 1))
                })?);
            }
            "policy_snapshot" if parts.len() == 2 => {
                if policy_snapshot.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "line {}: duplicate policy_snapshot",
                        line_no + 1
                    )));
                }
                policy_snapshot = Some(parse_principal_snapshot_hex(parts[1])?);
            }
            "policy_epoch" if parts.len() == 2 => {
                if policy_epoch.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "line {}: duplicate policy_epoch",
                        line_no + 1
                    )));
                }
                let v: u64 = parts[1].parse().map_err(|_| {
                    ExecFailure::Input(format!("line {}: bad policy_epoch", line_no + 1))
                })?;
                policy_epoch = Some(PolicyEpoch::try_new(v).map_err(|_| {
                    ExecFailure::Input(format!("line {}: zero policy_epoch", line_no + 1))
                })?);
            }
            "membership_epoch" if parts.len() == 2 => {
                if membership_epoch.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "line {}: duplicate membership_epoch",
                        line_no + 1
                    )));
                }
                membership_epoch = Some(parts[1].parse::<u64>().map_err(|_| {
                    ExecFailure::Input(format!("line {}: bad membership_epoch", line_no + 1))
                })?);
            }
            "repo" if parts.len() == 12 => {
                let repo_id = RepositoryId::from_hex(parts[1]).map_err(|_| {
                    ExecFailure::Input(format!("line {}: bad repo_id", line_no + 1))
                })?;
                let incarnation_id = RepositoryIncarnationId::from_hex(parts[2]).map_err(|_| {
                    ExecFailure::Input(format!("line {}: bad incarnation_id", line_no + 1))
                })?;
                let hash_algorithm = parse_hash_alg(parts[3])?;
                let head_oid = parse_git_oid_auto(parts[4])?;
                let authority_head_id = parse_authority_head_hex(parts[5])?;
                let decision_root = parse_rcr_hex(parts[6])?;
                let graph_generation_id = parse_gen_hex(parts[7])?;
                let graph_authority_class = parse_authority_class(parts[8])?;
                let extraction_profile =
                    BuilderProfileId::try_new(parts[9].as_bytes()).map_err(|_| {
                        ExecFailure::Input(format!("line {}: bad extraction_profile", line_no + 1))
                    })?;
                let force_push_epoch: u64 = parts[10].parse().map_err(|_| {
                    ExecFailure::Input(format!("line {}: bad force_push_epoch", line_no + 1))
                })?;
                let retained_generation = parse_bool(parts[11])?;
                if repositories
                    .insert(
                        repo_id,
                        RepoSnapshotBinding {
                            repository_id: repo_id,
                            incarnation_id,
                            hash_algorithm,
                            head_oid,
                            authority_head_id,
                            decision_root,
                            graph_generation_id,
                            graph_authority_class,
                            extraction_profile,
                            force_push_epoch,
                            retained_generation,
                        },
                    )
                    .is_some()
                {
                    return Err(ExecFailure::Input(format!(
                        "line {}: duplicate repo binding",
                        line_no + 1
                    )));
                }
            }
            "node" if parts.len() == 2 => {
                nodes.push(parse_node_spec(parts[1])?);
            }
            "edge" if parts.len() == 8 => {
                let from = parse_node_spec(parts[1])?;
                let to = parse_node_spec(parts[2])?;
                let kind = parse_edge_kind(parts[3])?;
                let evidence_class = parse_evidence_class(parts[4])?;
                let provenance_digest = parse_sha256_digest_hex(parts[5])?;
                let source_generation = parse_gen_hex(parts[6])?;
                let target_generation = parse_gen_hex(parts[7])?;
                edges.push(ImpactEdge {
                    from,
                    to,
                    kind,
                    evidence_class,
                    provenance_digest,
                    source_generation,
                    target_generation,
                });
            }
            _ => {
                return Err(ExecFailure::Input(format!(
                    "line {}: malformed manifest record",
                    line_no + 1
                )));
            }
        }
    }

    Ok(OrgImpactSnapshot {
        organization: organization
            .ok_or_else(|| ExecFailure::Input("manifest missing org".to_owned()))?,
        policy_snapshot: policy_snapshot
            .ok_or_else(|| ExecFailure::Input("manifest missing policy_snapshot".to_owned()))?,
        policy_epoch: policy_epoch
            .ok_or_else(|| ExecFailure::Input("manifest missing policy_epoch".to_owned()))?,
        membership_epoch: membership_epoch
            .ok_or_else(|| ExecFailure::Input("manifest missing membership_epoch".to_owned()))?,
        repositories,
        nodes,
        edges,
    })
}

fn parse_live(text: &str) -> Result<OrgLiveState, ExecFailure> {
    let mut organization = None;
    let mut policy_snapshot = None;
    let mut policy_epoch = None;
    let mut membership_epoch = None;
    let mut repositories = BTreeMap::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "org" if parts.len() == 2 => {
                if organization.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "live line {}: duplicate org",
                        line_no + 1
                    )));
                }
                organization = Some(TenantId::from_hex(parts[1]).map_err(|_| {
                    ExecFailure::Input(format!("live line {}: bad org", line_no + 1))
                })?);
            }
            "policy_snapshot" if parts.len() == 2 => {
                if policy_snapshot.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "live line {}: duplicate policy_snapshot",
                        line_no + 1
                    )));
                }
                policy_snapshot = Some(parse_principal_snapshot_hex(parts[1])?);
            }
            "policy_epoch" if parts.len() == 2 => {
                if policy_epoch.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "live line {}: duplicate policy_epoch",
                        line_no + 1
                    )));
                }
                let v: u64 = parts[1].parse().map_err(|_| {
                    ExecFailure::Input(format!("live line {}: bad policy_epoch", line_no + 1))
                })?;
                policy_epoch = Some(PolicyEpoch::try_new(v).map_err(|_| {
                    ExecFailure::Input(format!("live line {}: zero policy_epoch", line_no + 1))
                })?);
            }
            "membership_epoch" if parts.len() == 2 => {
                if membership_epoch.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "live line {}: duplicate membership_epoch",
                        line_no + 1
                    )));
                }
                membership_epoch = Some(parts[1].parse::<u64>().map_err(|_| {
                    ExecFailure::Input(format!("live line {}: bad membership_epoch", line_no + 1))
                })?);
            }
            "live_repo" if parts.len() == 8 => {
                let repo_id = RepositoryId::from_hex(parts[1]).map_err(|_| {
                    ExecFailure::Input(format!("live line {}: bad repo_id", line_no + 1))
                })?;
                let incarnation_id = RepositoryIncarnationId::from_hex(parts[2]).map_err(|_| {
                    ExecFailure::Input(format!("live line {}: bad incarnation_id", line_no + 1))
                })?;
                let decision_root = parse_rcr_hex(parts[3])?;
                let graph_generation_id = parse_gen_hex(parts[4])?;
                let force_push_epoch: u64 = parts[5].parse().map_err(|_| {
                    ExecFailure::Input(format!("live line {}: bad force_push_epoch", line_no + 1))
                })?;
                let retained_generation = parse_bool(parts[6])?;
                let active_member = parse_bool(parts[7])?;
                if repositories
                    .insert(
                        repo_id,
                        RepoLiveAuthority {
                            incarnation_id,
                            decision_root,
                            graph_generation_id,
                            force_push_epoch,
                            retained_generation,
                            active_member,
                        },
                    )
                    .is_some()
                {
                    return Err(ExecFailure::Input(format!(
                        "live line {}: duplicate live_repo",
                        line_no + 1
                    )));
                }
            }
            _ => {
                return Err(ExecFailure::Input(format!(
                    "live line {}: malformed record",
                    line_no + 1
                )));
            }
        }
    }

    Ok(OrgLiveState {
        organization: organization
            .ok_or_else(|| ExecFailure::Input("live missing org".to_owned()))?,
        policy_snapshot: policy_snapshot
            .ok_or_else(|| ExecFailure::Input("live missing policy_snapshot".to_owned()))?,
        policy_epoch: policy_epoch
            .ok_or_else(|| ExecFailure::Input("live missing policy_epoch".to_owned()))?,
        membership_epoch: membership_epoch
            .ok_or_else(|| ExecFailure::Input("live missing membership_epoch".to_owned()))?,
        repositories,
    })
}

fn parse_auth(text: &str) -> Result<OrgAuthorizationView, ExecFailure> {
    let mut principal = None;
    let mut policy_snapshot = None;
    let mut policy_epoch = None;
    let mut authorized_repos = BTreeSet::new();

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts[0] {
            "principal" if parts.len() == 2 => {
                if principal.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "auth line {}: duplicate principal",
                        line_no + 1
                    )));
                }
                principal = Some(PrincipalId::from_hex(parts[1]).map_err(|_| {
                    ExecFailure::Input(format!("auth line {}: bad principal", line_no + 1))
                })?);
            }
            "policy_snapshot" if parts.len() == 2 => {
                if policy_snapshot.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "auth line {}: duplicate policy_snapshot",
                        line_no + 1
                    )));
                }
                policy_snapshot = Some(parse_principal_snapshot_hex(parts[1])?);
            }
            "policy_epoch" if parts.len() == 2 => {
                if policy_epoch.is_some() {
                    return Err(ExecFailure::Input(format!(
                        "auth line {}: duplicate policy_epoch",
                        line_no + 1
                    )));
                }
                let v: u64 = parts[1].parse().map_err(|_| {
                    ExecFailure::Input(format!("auth line {}: bad policy_epoch", line_no + 1))
                })?;
                policy_epoch = Some(PolicyEpoch::try_new(v).map_err(|_| {
                    ExecFailure::Input(format!("auth line {}: zero policy_epoch", line_no + 1))
                })?);
            }
            "allow_repo" if parts.len() == 2 => {
                let repo_id = RepositoryId::from_hex(parts[1]).map_err(|_| {
                    ExecFailure::Input(format!("auth line {}: bad repo_id", line_no + 1))
                })?;
                authorized_repos.insert(repo_id);
            }
            _ => {
                return Err(ExecFailure::Input(format!(
                    "auth line {}: malformed record",
                    line_no + 1
                )));
            }
        }
    }

    Ok(OrgAuthorizationView {
        principal: principal
            .ok_or_else(|| ExecFailure::Input("auth missing principal".to_owned()))?,
        policy_snapshot: policy_snapshot
            .ok_or_else(|| ExecFailure::Input("auth missing policy_snapshot".to_owned()))?,
        policy_epoch: policy_epoch
            .ok_or_else(|| ExecFailure::Input("auth missing policy_epoch".to_owned()))?,
        authorized_repos,
    })
}

fn parse_node_spec(spec: &str) -> Result<ImpactNodeKey, ExecFailure> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        ["commit", repo_hex, alg_str, oid_hex] => {
            let repo = RepositoryId::from_hex(repo_hex)
                .map_err(|_| ExecFailure::Input("bad commit repo id".to_owned()))?;
            let alg = parse_hash_alg(alg_str)?;
            let oid = GitOid::from_hex(alg, oid_hex)
                .map_err(|_| ExecFailure::Input("bad commit oid".to_owned()))?;
            Ok(ImpactNodeKey::SourceCommit { repo, oid })
        }
        ["capsule", repo_hex, digest_hex] => Ok(ImpactNodeKey::BuildCapsule {
            repo: RepositoryId::from_hex(repo_hex)
                .map_err(|_| ExecFailure::Input("bad capsule repo id".to_owned()))?,
            digest: parse_sha256_digest_hex(digest_hex)?,
        }),
        ["artifact", repo_hex, digest_hex, label] => Ok(ImpactNodeKey::Artifact {
            repo: RepositoryId::from_hex(repo_hex)
                .map_err(|_| ExecFailure::Input("bad artifact repo id".to_owned()))?,
            artifact_id: parse_sha256_digest_hex(digest_hex)?,
            label: (*label).to_owned(),
        }),
        ["package", repo_hex, pkg_name, digest_hex] => Ok(ImpactNodeKey::PackageDependency {
            repo: RepositoryId::from_hex(repo_hex)
                .map_err(|_| ExecFailure::Input("bad package repo id".to_owned()))?,
            package_name: (*pkg_name).to_owned(),
            artifact_id: parse_sha256_digest_hex(digest_hex)?,
        }),
        ["release", repo_hex, digest_hex] => Ok(ImpactNodeKey::ReleaseManifest {
            repo: RepositoryId::from_hex(repo_hex)
                .map_err(|_| ExecFailure::Input("bad release repo id".to_owned()))?,
            digest: parse_sha256_digest_hex(digest_hex)?,
        }),
        _ => Err(ExecFailure::Input(format!("invalid node spec: {spec}"))),
    }
}

fn parse_hash_alg(s: &str) -> Result<GitHashAlgorithm, ExecFailure> {
    match s {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        _ => Err(ExecFailure::Input(format!("invalid hash algorithm: {s}"))),
    }
}

fn parse_git_oid_auto(hex: &str) -> Result<GitOid, ExecFailure> {
    match hex.len() {
        40 => GitOid::from_hex(GitHashAlgorithm::Sha1, hex)
            .map_err(|_| ExecFailure::Input("invalid sha1 oid".to_owned())),
        64 => GitOid::from_hex(GitHashAlgorithm::Sha256, hex)
            .map_err(|_| ExecFailure::Input("invalid sha256 oid".to_owned())),
        _ => Err(ExecFailure::Input(format!(
            "invalid git oid length {}",
            hex.len()
        ))),
    }
}

fn parse_authority_class(s: &str) -> Result<GraphAuthorityClass, ExecFailure> {
    match s {
        "exact" => Ok(GraphAuthorityClass::Exact),
        "deterministic_derived" => Ok(GraphAuthorityClass::DeterministicDerived),
        "statistical" => Ok(GraphAuthorityClass::Statistical),
        _ => Err(ExecFailure::Input(format!("invalid authority class: {s}"))),
    }
}

fn parse_edge_kind(s: &str) -> Result<ImpactEdgeKind, ExecFailure> {
    match s {
        "builds_artifact" => Ok(ImpactEdgeKind::BuildsArtifact),
        "publishes_release" => Ok(ImpactEdgeKind::PublishesRelease),
        "consumes_artifact" => Ok(ImpactEdgeKind::ConsumesArtifact),
        "supersedes_artifact" => Ok(ImpactEdgeKind::SupersedesArtifact),
        "depends_on_commit" => Ok(ImpactEdgeKind::DependsOnCommit),
        "depends_on_package" => Ok(ImpactEdgeKind::DependsOnPackage),
        _ => Err(ExecFailure::Input(format!("invalid edge kind: {s}"))),
    }
}

fn parse_evidence_class(s: &str) -> Result<ImpactEvidenceClass, ExecFailure> {
    match s {
        "E1" | "E1_deterministic_derivation" => Ok(ImpactEvidenceClass::E1DeterministicDerivation),
        "E2" | "E2_measured_usage" => Ok(ImpactEvidenceClass::E2MeasuredUsage),
        "E3" | "E3_differential_oracle" => Ok(ImpactEvidenceClass::E3DifferentialOracle),
        "E4" | "E4_signed_attestation" => Ok(ImpactEvidenceClass::E4SignedAttestation),
        _ => Err(ExecFailure::Input(format!("invalid evidence class: {s}"))),
    }
}

fn parse_bool(s: &str) -> Result<bool, ExecFailure> {
    match s {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ExecFailure::Input(format!("invalid bool: {s}"))),
    }
}

fn parse_hex_32(hex: &str) -> Result<[u8; 32], ExecFailure> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(ExecFailure::Input(format!(
            "expected 64 hex chars, got {}",
            raw.len()
        )));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, ExecFailure> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(ExecFailure::Input(format!("non-lowercase-hex byte {b}"))),
    }
}

fn parse_sha256_digest_hex(hex: &str) -> Result<Digest, ExecFailure> {
    let arr = parse_hex_32(hex)?;
    let bytes = DigestBytes::try_new(&arr)
        .map_err(|_| ExecFailure::Input("invalid digest length".to_owned()))?;
    let alg = DigestAlgorithmId::try_new(2)
        .map_err(|_| ExecFailure::Input("invalid digest algorithm".to_owned()))?;
    Ok(Digest::new(alg, bytes))
}

fn parse_principal_snapshot_hex(hex: &str) -> Result<PrincipalSnapshotId, ExecFailure> {
    let arr = parse_hex_32(hex)?;
    let bytes = DigestBytes::try_new(&arr)
        .map_err(|_| ExecFailure::Input("invalid principal snapshot bytes".to_owned()))?;
    Ok(PrincipalSnapshotId::from_digest(
        internal_algorithm_id(IdentityDomain::PrincipalSnapshot),
        CodecVersion::new(1, 0),
        bytes,
    ))
}

fn parse_authority_head_hex(hex: &str) -> Result<RepositoryAuthorityHeadId, ExecFailure> {
    let arr = parse_hex_32(hex)?;
    let bytes = DigestBytes::try_new(&arr)
        .map_err(|_| ExecFailure::Input("invalid authority head bytes".to_owned()))?;
    Ok(RepositoryAuthorityHeadId::from_digest(
        internal_algorithm_id(IdentityDomain::RepositoryAuthorityHead),
        CodecVersion::new(1, 0),
        bytes,
    ))
}

fn parse_rcr_hex(hex: &str) -> Result<RepositoryCommitId, ExecFailure> {
    let arr = parse_hex_32(hex)?;
    let bytes = DigestBytes::try_new(&arr)
        .map_err(|_| ExecFailure::Input("invalid decision root bytes".to_owned()))?;
    Ok(RepositoryCommitId::from_digest(
        internal_algorithm_id(IdentityDomain::RepositoryCommitRecord),
        CodecVersion::new(1, 0),
        bytes,
    ))
}

fn parse_gen_hex(hex: &str) -> Result<GraphGenerationId, ExecFailure> {
    let arr = parse_hex_32(hex)?;
    let bytes = DigestBytes::try_new(&arr)
        .map_err(|_| ExecFailure::Input("invalid generation bytes".to_owned()))?;
    Ok(GraphGenerationId::from_digest(
        internal_algorithm_id(IdentityDomain::Generation),
        CodecVersion::new(1, 0),
        bytes,
    ))
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}
