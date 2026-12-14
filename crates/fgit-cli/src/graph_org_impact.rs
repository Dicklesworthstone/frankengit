//! Operator CLI for live `OneNode`-backed cross-repository dependency and
//! artifact impact analysis (`fg graph org-impact`, `frankengit-9zbb`).
//!
//! Reads canonical organisation membership, repository access, authenticated
//! `RepositoryAuthorityHead`s, retained `GRAPH-001` generations (`FG-031`),
//! canonical releases/assets (`FG-060`), and committed `.frankengit/dependencies.json`
//! manifests strictly from `fg`'s own storage — zero caller-supplied manifest,
//! live, or authorization files.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use fgit_forge::aggregate::OrganisationNumber;
use fgit_node::org_impact::{
    ArchitectureGraphShape, ImpactEdge, ImpactEvidencePath, ImpactNodeKey, ImpactOmission,
    ImpactTieGroup, InvalidationReason, NodeOrgImpactConfig, NodeOrgImpactOutcome,
    NodeOrgImpactQuery, NodeOrgImpactRefusal, OrgImpactExecutionOutcome, OrgImpactRefusal,
    OrgImpactReport, OrgImpactWorkBudget, OrgRepoSpec, RepoSnapshotBinding,
    execute_org_impact_from_storage, resume_org_impact_from_storage,
};
use fgit_types::{
    Digest, DigestAlgorithmId, DigestBytes, GitHashAlgorithm, GitOid, PrincipalId, RepositoryId,
    TenantId,
};

use crate::publication_support::{quote, set_once};

const MAX_CHECKPOINT_FILE_BYTES: u64 = 16 * 1024 * 1024;

const USAGE: &str = "usage:
  fg graph org-impact <identity-storage-root> <tenant-id> <identity-repository-id> --trusted-local
      --org <1..> --principal <32hex>
      --repo <repo-id>[=<storage-dir>][:<sha1|sha256>] [--repo ...]
      [--repo-storage-root <dir>] [--identity-object-format sha1|sha256]
      (--seed <node-spec> | --checkpoint-in <path>)
      [--max-depth <n>] [--max-paths <n>] [--max-visited-edges <n>] [--max-output-bytes <n>]
      [--max-edges-per-step <n>] [--checkpoint-out <path>] [--repeat <1..200>]
      [--allow-unindexed]

Node specs for --seed:
  commit:<repo-32hex>:<sha1|sha256>:<oid-hex>
  artifact:<repo-32hex>:<64hex-sha256>:<label>
  package:<repo-32hex>:<pkg-name>:<64hex-sha256>
  release:<repo-32hex>:<64hex-sha256>

Read-only advisory cross-repository impact query bound to live fg canonical state
(RepositoryAuthorityHead, GRAPH-001 retained generation, FG-060 release provenance,
committed dependency manifests, and canonical repository access + org membership).
Never grants access or mutates repository state.
Exit 0: completed or paused; 3: snapshot invalidated; 2: error or typed refusal.";

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.to_owned());
    }

    let identity_storage_root = PathBuf::from(&args[0]);
    let tenant_id = TenantId::from_hex(&args[1]).map_err(|e| format!("invalid tenant id: {e}"))?;
    let identity_repository_id = RepositoryId::from_hex(&args[2])
        .map_err(|e| format!("invalid identity repository id: {e}"))?;

    let mut trusted_local = false;
    let mut identity_object_format = None;
    let mut default_repo_storage: Option<PathBuf> = None;
    let mut org_number: Option<OrganisationNumber> = None;
    let mut principal: Option<PrincipalId> = None;
    let mut raw_repos: Vec<String> = Vec::new();
    let mut seed: Option<ImpactNodeKey> = None;
    let mut checkpoint_in: Option<PathBuf> = None;
    let mut checkpoint_out: Option<PathBuf> = None;
    let mut budget = OrgImpactWorkBudget::default();
    let mut max_edges_per_step: Option<u64> = None;
    let mut repeat: Option<usize> = None;
    let mut require_retained_generation = true;

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted_local {
                    return Err("duplicate --trusted-local".to_owned());
                }
                trusted_local = true;
            }
            "--allow-unindexed" => {
                require_retained_generation = false;
            }
            "--identity-object-format" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --identity-object-format")?;
                idx += 1;
                set_once(&mut identity_object_format, parse_format(value)?, flag)?;
            }
            "--repo-storage-root" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --repo-storage-root")?;
                idx += 1;
                set_once(&mut default_repo_storage, PathBuf::from(value), flag)?;
            }
            "--org" => {
                let value = args.get(idx).ok_or("missing value for --org")?;
                idx += 1;
                let n: u64 = value
                    .parse()
                    .map_err(|_| format!("invalid --org '{value}'"))?;
                let num = OrganisationNumber::try_new(n)
                    .ok_or_else(|| "--org must be >= 1".to_owned())?;
                set_once(&mut org_number, num, flag)?;
            }
            "--principal" => {
                let value = args.get(idx).ok_or("missing value for --principal")?;
                idx += 1;
                let p = PrincipalId::from_hex(value)
                    .map_err(|e| format!("invalid --principal '{value}': {e}"))?;
                set_once(&mut principal, p, flag)?;
            }
            "--repo" => {
                let value = args.get(idx).ok_or("missing value for --repo")?;
                idx += 1;
                raw_repos.push(value.clone());
            }
            "--seed" => {
                let value = args.get(idx).ok_or("missing value for --seed")?;
                idx += 1;
                set_once(&mut seed, parse_node_spec(value)?, flag)?;
            }
            "--checkpoint-in" => {
                let value = args.get(idx).ok_or("missing value for --checkpoint-in")?;
                idx += 1;
                set_once(&mut checkpoint_in, PathBuf::from(value), flag)?;
            }
            "--checkpoint-out" => {
                let value = args.get(idx).ok_or("missing value for --checkpoint-out")?;
                idx += 1;
                set_once(&mut checkpoint_out, PathBuf::from(value), flag)?;
            }
            "--max-depth" => {
                let value = args.get(idx).ok_or("missing value for --max-depth")?;
                idx += 1;
                budget.max_depth = value
                    .parse()
                    .map_err(|_| format!("invalid --max-depth '{value}'"))?;
            }
            "--max-paths" => {
                let value = args.get(idx).ok_or("missing value for --max-paths")?;
                idx += 1;
                budget.max_paths = value
                    .parse()
                    .map_err(|_| format!("invalid --max-paths '{value}'"))?;
            }
            "--max-visited-edges" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --max-visited-edges")?;
                idx += 1;
                budget.max_total_visited_edges = value
                    .parse()
                    .map_err(|_| format!("invalid --max-visited-edges '{value}'"))?;
            }
            "--max-output-bytes" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --max-output-bytes")?;
                idx += 1;
                budget.max_output_bytes = value
                    .parse()
                    .map_err(|_| format!("invalid --max-output-bytes '{value}'"))?;
            }
            "--max-edges-per-step" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --max-edges-per-step")?;
                idx += 1;
                let parsed: u64 = value
                    .parse()
                    .map_err(|_| format!("invalid --max-edges-per-step '{value}'"))?;
                set_once(&mut max_edges_per_step, parsed, flag)?;
            }
            "--repeat" => {
                let value = args.get(idx).ok_or("missing value for --repeat")?;
                idx += 1;
                let parsed: usize = value
                    .parse()
                    .map_err(|_| format!("invalid --repeat '{value}'"))?;
                if parsed == 0 || parsed > 200 {
                    return Err("--repeat must be in 1..=200".to_owned());
                }
                set_once(&mut repeat, parsed, flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }

    if !trusted_local {
        return Err("missing required --trusted-local".to_owned());
    }
    let organisation_number = org_number.ok_or("missing required --org")?;
    let principal = principal.ok_or("missing required --principal")?;
    if raw_repos.is_empty() {
        return Err("at least one --repo specification is required".to_owned());
    }
    let fallback_root = default_repo_storage
        .as_deref()
        .unwrap_or(identity_storage_root.as_path());
    let mut repositories = Vec::with_capacity(raw_repos.len());
    for spec_str in &raw_repos {
        repositories.push(parse_repo_spec(spec_str, fallback_root)?);
    }

    let config = NodeOrgImpactConfig {
        tenant_id,
        identity_storage_root,
        identity_repository_id,
        identity_object_format: identity_object_format.unwrap_or(GitHashAlgorithm::Sha1),
        organisation_number,
        principal,
        repositories,
        require_retained_generation,
    };

    if let Some(cp_in_path) = checkpoint_in {
        if seed.is_some() {
            return Err("cannot specify --seed alongside --checkpoint-in".to_owned());
        }
        let bundle_bytes = read_bounded_bytes(&cp_in_path)?;
        let step_budget = max_edges_per_step.unwrap_or(budget.max_total_visited_edges);
        let outcome = match resume_org_impact_from_storage(&config, &bundle_bytes, step_budget) {
            Ok(out) => out,
            Err(err) => return emit_refusal(&err),
        };
        return emit_outcome(outcome, checkpoint_out.as_deref(), None);
    }

    let seed = seed.ok_or("missing required --seed (or --checkpoint-in)")?;
    let query = NodeOrgImpactQuery {
        seed,
        budget,
        max_edges_per_step,
    };

    let runs = repeat.unwrap_or(1);
    if runs > 1 && checkpoint_out.is_some() {
        return Err("--repeat > 1 cannot be combined with --checkpoint-out".to_owned());
    }

    let mut latency_samples = Vec::with_capacity(runs);
    let mut last_outcome = None;
    for _ in 0..runs {
        let out = match execute_org_impact_from_storage(&config, &query) {
            Ok(out) => out,
            Err(err) => return emit_refusal(&err),
        };
        let elapsed = match &out {
            NodeOrgImpactOutcome::Completed { elapsed_us, .. }
            | NodeOrgImpactOutcome::Paused { elapsed_us, .. } => *elapsed_us,
        };
        latency_samples.push(elapsed);
        last_outcome = Some(out);
    }

    let outcome = last_outcome.ok_or("no query executions completed")?;
    let emitted_samples = repeat.map(|_| latency_samples.as_slice());
    emit_outcome(outcome, checkpoint_out.as_deref(), emitted_samples)
}

fn emit_refusal(err: &NodeOrgImpactRefusal) -> Result<u8, String> {
    match err {
        NodeOrgImpactRefusal::Engine(OrgImpactRefusal::SnapshotInvalidated(reason)) => {
            let mut out = String::new();
            out.push_str("{\"type\":\"graph_org_impact\",\"schema_version\":1,\"status\":\"invalidated\",\"invalidation\":");
            push_invalidation_json(&mut out, reason);
            out.push_str(",\"detail\":");
            out.push_str(&quote(&err.to_string()));
            out.push('}');
            writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
            Ok(3)
        }
        NodeOrgImpactRefusal::Engine(OrgImpactRefusal::MixedGeneration {
            repository_id,
            pinned,
            observed,
        }) => {
            let mut out = String::new();
            let _ = write!(
                out,
                "{{\"type\":\"graph_org_impact\",\"schema_version\":1,\"status\":\"invalidated\",\"invalidation\":{{\"kind\":\"mixed_generation\",\"repository_id\":{},\"pinned\":{},\"observed\":{}}},\"detail\":{}}}",
                quote(&repository_id.to_string()),
                quote(&hex_bytes(
                    pinned.as_internal_object_id().digest().as_bytes()
                )),
                quote(&hex_bytes(
                    observed.as_internal_object_id().digest().as_bytes()
                )),
                quote(&err.to_string()),
            );
            writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
            Ok(3)
        }
        _ => {
            let mut out = String::new();
            out.push_str("{\"type\":\"graph_org_impact\",\"schema_version\":1,\"status\":\"refused\",\"detail\":");
            out.push_str(&quote(&err.to_string()));
            out.push('}');
            writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
            Ok(2)
        }
    }
}

fn emit_outcome(
    outcome: NodeOrgImpactOutcome,
    checkpoint_out: Option<&Path>,
    latency_samples: Option<&[u64]>,
) -> Result<u8, String> {
    match outcome {
        NodeOrgImpactOutcome::Completed {
            outcome: exec_outcome,
            bound_repositories,
            elapsed_us: _,
        } => {
            let fence_str = match exec_outcome.authority_fence() {
                fgit_node::org_impact::ArchitectureAdvisoryFence::AdvisoryOnly => "advisory_only",
            };
            match exec_outcome {
                OrgImpactExecutionOutcome::Explained(report) => {
                    let json = render_completed_json(&report, fence_str, latency_samples);
                    writeln!(std::io::stdout().lock(), "{json}").map_err(|e| e.to_string())?;
                    Ok(0)
                }
                OrgImpactExecutionOutcome::SeedNotDisclosable { counters, witness } => {
                    let mut out = String::new();
                    out.push_str("{\"type\":\"graph_org_impact\",\"schema_version\":1,\"status\":\"completed\",\"seed_not_disclosable\":true,\"advisory_fence\":");
                    out.push_str(&quote(fence_str));
                    out.push_str(",\"bound_repositories\":");
                    push_bound_repos_json(&mut out, &witness.bound_repositories);
                    out.push_str(",\"paths\":[],\"ties\":[],\"omissions\":[],\"witness\":");
                    push_witness_json(&mut out, &witness);
                    out.push_str(",\"counters\":");
                    push_counters_json(&mut out, &counters, 0, 0);
                    if let Some(samples) = latency_samples {
                        out.push_str(",\"latency_us\":");
                        push_latency_json(&mut out, samples);
                    }
                    out.push('}');
                    let _ = bound_repositories;
                    writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
                    Ok(0)
                }
            }
        }
        NodeOrgImpactOutcome::Paused {
            bundle,
            bound_repositories,
            elapsed_us: _,
        } => {
            let cp_path = checkpoint_out
                .ok_or("query paused mid-step but no --checkpoint-out path was provided")?;
            let encoded = bundle.encode_bytes().map_err(|e| e.to_string())?;
            write_atomic_file(cp_path, &encoded)?;
            let mut out = String::new();
            let _ = write!(
                out,
                "{{\"type\":\"graph_org_impact\",\"schema_version\":1,\"status\":\"paused\",\"checkpoint_path\":{},\"checkpoint_bytes\":{},\"steps_executed\":{},\"visited_edges\":{},\"bound_repositories\":",
                quote(&cp_path.display().to_string()),
                encoded.len(),
                bundle.checkpoint.steps_executed,
                bundle.checkpoint.visited_edges,
            );
            push_bound_repos_json(&mut out, &bound_repositories);
            out.push('}');
            writeln!(std::io::stdout().lock(), "{out}").map_err(|e| e.to_string())?;
            Ok(0)
        }
    }
}

fn render_completed_json(
    report: &OrgImpactReport,
    fence_str: &str,
    latency_samples: Option<&[u64]>,
) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("{\"type\":\"graph_org_impact\",\"schema_version\":1,\"status\":\"completed\",\"seed_not_disclosable\":false,\"advisory_fence\":");
    out.push_str(&quote(fence_str));
    out.push_str(",\"seed\":");
    out.push_str(&quote(&format_node_key(&report.seed)));
    out.push_str(",\"bound_repositories\":");
    push_bound_repos_json(&mut out, &report.witness.bound_repositories);
    out.push_str(",\"paths\":[");
    for (idx, path) in report.ordered_paths.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_path_json(&mut out, path);
    }
    out.push_str("],\"ties\":[");
    for (idx, tie) in report.ties.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_tie_json(&mut out, tie);
    }
    out.push_str("],\"omissions\":[");
    for (idx, omission) in report.omissions.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_omission_json(&mut out, omission);
    }
    out.push_str("],\"architecture\":");
    push_architecture_json(&mut out, &report.architecture, fence_str);
    out.push_str(",\"witness\":");
    push_witness_json(&mut out, &report.witness);
    out.push_str(",\"counters\":");
    push_counters_json(
        &mut out,
        &report.counters,
        report.ordered_paths.len(),
        report.ties.len(),
    );
    if let Some(samples) = latency_samples {
        out.push_str(",\"latency_us\":");
        push_latency_json(&mut out, samples);
    }
    out.push('}');
    out
}

fn push_bound_repos_json(out: &mut String, repos: &[RepoSnapshotBinding]) {
    out.push('[');
    for (idx, repo) in repos.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"repository_id\":{},\"incarnation_id\":{},\"hash_algorithm\":{},\"head_oid\":{},\"authority_head_id\":{},\"decision_root\":{},\"graph_generation_id\":{},\"graph_authority_class\":{},\"extraction_profile\":{},\"force_push_epoch\":{},\"retained_generation\":{}}}",
            quote(&repo.repository_id.to_string()),
            quote(&repo.incarnation_id.to_string()),
            quote(repo.hash_algorithm.as_str()),
            quote(&repo.head_oid.to_string()),
            quote(&hex_bytes(
                repo.authority_head_id
                    .as_internal_object_id()
                    .digest()
                    .as_bytes()
            )),
            quote(&hex_bytes(
                repo.decision_root
                    .as_internal_object_id()
                    .digest()
                    .as_bytes()
            )),
            quote(&hex_bytes(
                repo.graph_generation_id
                    .as_internal_object_id()
                    .digest()
                    .as_bytes()
            )),
            quote(authority_class_str(repo.graph_authority_class)),
            quote(&String::from_utf8_lossy(repo.extraction_profile.as_bytes())),
            repo.force_push_epoch,
            repo.retained_generation,
        );
    }
    out.push(']');
}

fn push_path_json(out: &mut String, path: &ImpactEvidencePath) {
    let _ = write!(out, "{{\"hops\":{},\"nodes\":[", path.hops);
    for (idx, node) in path.nodes.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&quote(&format_node_key(node)));
    }
    out.push_str("],\"edges\":[");
    for (idx, edge) in path.edges.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_edge_json(out, edge);
    }
    out.push_str("],\"superseded_artifacts\":[");
    for (idx, (node, replaced_by)) in path.superseded_artifacts.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"artifact\":{},\"replaced_by\":{}}}",
            quote(&format_node_key(node)),
            quote(&hex_bytes(replaced_by.bytes().as_bytes())),
        );
    }
    out.push_str("]}");
}

fn push_edge_json(out: &mut String, edge: &ImpactEdge) {
    let _ = write!(
        out,
        "{{\"from\":{},\"to\":{},\"kind\":{},\"evidence_class\":{},\"provenance_digest\":{}}}",
        quote(&format_node_key(&edge.from)),
        quote(&format_node_key(&edge.to)),
        quote(edge.kind.label()),
        quote(edge.evidence_class.label()),
        quote(&hex_bytes(edge.provenance_digest.bytes().as_bytes())),
    );
}

fn push_tie_json(out: &mut String, tie: &ImpactTieGroup) {
    let _ = write!(
        out,
        "{{\"target\":{},\"hops\":{},\"count\":{}}}",
        quote(&format_node_key(&tie.target)),
        tie.hops,
        tie.tied_paths.len(),
    );
}

fn push_omission_json(out: &mut String, omission: &ImpactOmission) {
    match omission {
        ImpactOmission::CycleBackEdgePruned { from, to } => {
            let _ = write!(
                out,
                "{{\"kind\":\"cycle_back_edge_pruned\",\"from\":{},\"to\":{}}}",
                quote(&format_node_key(from)),
                quote(&format_node_key(to)),
            );
        }
        ImpactOmission::MaxDepthReached { at_node, depth } => {
            let _ = write!(
                out,
                "{{\"kind\":\"max_depth_reached\",\"at_node\":{},\"depth\":{depth}}}",
                quote(&format_node_key(at_node)),
            );
        }
        ImpactOmission::MaxPathsReached { limit } => {
            let _ = write!(out, "{{\"kind\":\"max_paths_reached\",\"limit\":{limit}}}");
        }
        ImpactOmission::MaxVisitedEdgesReached { limit } => {
            let _ = write!(
                out,
                "{{\"kind\":\"max_visited_edges_reached\",\"limit\":{limit}}}"
            );
        }
        ImpactOmission::MaxOutputBytesReached { limit } => {
            let _ = write!(
                out,
                "{{\"kind\":\"max_output_bytes_reached\",\"limit\":{limit}}}"
            );
        }
    }
}

fn push_architecture_json(
    out: &mut String,
    arch: &fgit_node::org_impact::OrgArchitectureSummary,
    fence_str: &str,
) {
    let (shape_kind, shape_edges) = match &arch.shape {
        ArchitectureGraphShape::Acyclic { retained_edges, .. } => {
            ("acyclic_reduction", *retained_edges)
        }
        ArchitectureGraphShape::Cyclic {
            minimum_feedback_edges,
            ..
        } => ("cyclic_feedback", minimum_feedback_edges.unwrap_or(0)),
    };
    let _ = write!(
        out,
        "{{\"derived_generation_id\":{},\"preserved_authority_class\":{},\"max_core_number\":{},\"core_witness_root\":{},\"shape\":{},\"shape_edges\":{},\"advisory_fence\":{}}}",
        quote(&hex_bytes(
            arch.derived_generation_id
                .as_internal_object_id()
                .digest()
                .as_bytes()
        )),
        quote(authority_class_str(arch.preserved_authority_class)),
        arch.max_core_number,
        quote(&hex_bytes(arch.core_witness_root.bytes().as_bytes())),
        quote(shape_kind),
        shape_edges,
        quote(fence_str),
    );
}

fn push_witness_json(out: &mut String, witness: &fgit_node::org_impact::OrgImpactWitness) {
    let _ = write!(
        out,
        "{{\"policy_snapshot\":{},\"policy_epoch\":{},\"membership_epoch\":{},\"snapshot_vector_digest\":{},\"tie_break_policy\":{},\"decision_path_root\":{},\"result_root\":{},\"witness_bytes\":{}}}",
        quote(&hex_bytes(
            witness
                .policy_snapshot
                .as_internal_object_id()
                .digest()
                .as_bytes()
        )),
        witness.policy_epoch.get(),
        witness.membership_epoch,
        quote(&hex_bytes(
            witness.snapshot_vector_digest.bytes().as_bytes()
        )),
        quote(witness.tie_break_policy),
        quote(&hex_bytes(witness.decision_path_root.bytes().as_bytes())),
        quote(&hex_bytes(witness.result_root.bytes().as_bytes())),
        witness.witness_bytes,
    );
}

fn push_counters_json(
    out: &mut String,
    c: &fgit_node::org_impact::OrgImpactResourceCounters,
    emitted_paths: usize,
    tie_groups: usize,
) {
    let _ = write!(
        out,
        "{{\"total_authorized_nodes\":{},\"total_authorized_edges\":{},\"visited_edges\":{},\"emitted_paths\":{},\"tie_groups\":{},\"cycle_back_edges\":{},\"truncated_paths\":{},\"output_bytes\":{},\"witness_bytes\":{},\"peak_frontier_nodes\":{},\"estimated_memory_bytes\":{},\"steps_executed\":{}}}",
        c.total_authorized_nodes,
        c.total_authorized_edges,
        c.visited_edges,
        emitted_paths,
        tie_groups,
        c.cycle_back_edges,
        c.truncated_paths,
        c.output_bytes,
        c.witness_bytes,
        c.peak_frontier_nodes,
        c.estimated_memory_bytes,
        c.steps_executed,
    );
}

fn push_latency_json(out: &mut String, samples: &[u64]) {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let pct = |num: usize, den: usize| -> u64 {
        if n == 0 {
            return 0;
        }
        let idx = ((n * num).saturating_add(den - 1) / den).saturating_sub(1);
        sorted[idx.min(n - 1)]
    };
    let min_v = sorted.first().copied().unwrap_or(0);
    let max_v = sorted.last().copied().unwrap_or(0);
    let _ = write!(
        out,
        "{{\"samples\":{},\"min\":{},\"p50\":{},\"p95\":{},\"p99\":{},\"max\":{}}}",
        n,
        min_v,
        pct(50, 100),
        pct(95, 100),
        pct(99, 100),
        max_v,
    );
}

fn push_invalidation_json(out: &mut String, reason: &InvalidationReason) {
    match reason {
        InvalidationReason::ForcePushDetected {
            repository_id,
            pinned_epoch,
            observed_epoch,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"force_push_detected\",\"repository_id\":{},\"pinned_epoch\":{},\"observed_epoch\":{}}}",
                quote(&repository_id.to_string()),
                pinned_epoch,
                observed_epoch,
            );
        }
        InvalidationReason::RetainedGenerationLost {
            repository_id,
            generation_id,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"retained_generation_lost\",\"repository_id\":{},\"generation_id\":{}}}",
                quote(&repository_id.to_string()),
                quote(&hex_bytes(
                    generation_id.as_internal_object_id().digest().as_bytes()
                )),
            );
        }
        InvalidationReason::MembershipChanged {
            pinned_epoch,
            observed_epoch,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"membership_changed\",\"pinned_epoch\":{},\"observed_epoch\":{}}}",
                pinned_epoch, observed_epoch,
            );
        }
        InvalidationReason::PolicySnapshotChanged {
            pinned_epoch,
            observed_epoch,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"policy_snapshot_changed\",\"pinned_epoch\":{},\"observed_epoch\":{}}}",
                pinned_epoch.get(),
                observed_epoch.get(),
            );
        }
        InvalidationReason::IncarnationChanged {
            repository_id,
            pinned,
            observed,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"incarnation_changed\",\"repository_id\":{},\"pinned\":{},\"observed\":{}}}",
                quote(&repository_id.to_string()),
                quote(&pinned.to_string()),
                quote(&observed.to_string()),
            );
        }
        InvalidationReason::DecisionRootChanged {
            repository_id,
            pinned,
            observed,
        } => {
            let _ = write!(
                out,
                "{{\"kind\":\"decision_root_changed\",\"repository_id\":{},\"pinned\":{},\"observed\":{}}}",
                quote(&repository_id.to_string()),
                quote(&hex_bytes(
                    pinned.as_internal_object_id().digest().as_bytes()
                )),
                quote(&hex_bytes(
                    observed.as_internal_object_id().digest().as_bytes()
                )),
            );
        }
    }
}

fn parse_repo_spec(raw: &str, default_storage: &Path) -> Result<OrgRepoSpec, String> {
    let (body, format) = if let Some(prefix) = raw.strip_suffix(":sha256") {
        (prefix, GitHashAlgorithm::Sha256)
    } else if let Some(prefix) = raw.strip_suffix(":sha1") {
        (prefix, GitHashAlgorithm::Sha1)
    } else {
        (raw, GitHashAlgorithm::Sha1)
    };
    let (repo_hex, storage_root) = match body.split_once('=') {
        Some((id, path)) => {
            if path.is_empty() {
                return Err(format!("empty storage path in --repo '{raw}'"));
            }
            (id, PathBuf::from(path))
        }
        None => (body, default_storage.to_path_buf()),
    };
    let repository_id = RepositoryId::from_hex(repo_hex)
        .map_err(|e| format!("invalid repository id in --repo '{raw}': {e}"))?;
    Ok(OrgRepoSpec {
        repository_id,
        storage_root,
        object_format: format,
    })
}

fn parse_format(value: &str) -> Result<GitHashAlgorithm, String> {
    match value {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        _ => Err("object format must be sha1 or sha256".to_owned()),
    }
}

fn parse_node_spec(spec: &str) -> Result<ImpactNodeKey, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        ["commit", repo_hex, alg_str, oid_hex] => {
            let repo = RepositoryId::from_hex(repo_hex)
                .map_err(|e| format!("invalid seed commit repo id: {e}"))?;
            let alg = parse_format(alg_str)?;
            let oid = GitOid::from_hex(alg, oid_hex)
                .map_err(|e| format!("invalid seed commit oid: {e}"))?;
            Ok(ImpactNodeKey::SourceCommit { repo, oid })
        }
        ["artifact", repo_hex, digest_hex, label] => {
            let repo = RepositoryId::from_hex(repo_hex)
                .map_err(|e| format!("invalid seed artifact repo id: {e}"))?;
            let artifact_id = parse_sha256_digest(digest_hex)?;
            Ok(ImpactNodeKey::Artifact {
                repo,
                artifact_id,
                label: (*label).to_owned(),
            })
        }
        ["package", repo_hex, pkg_name, digest_hex] => {
            let repo = RepositoryId::from_hex(repo_hex)
                .map_err(|e| format!("invalid seed package repo id: {e}"))?;
            let artifact_id = parse_sha256_digest(digest_hex)?;
            Ok(ImpactNodeKey::PackageDependency {
                repo,
                package_name: (*pkg_name).to_owned(),
                artifact_id,
            })
        }
        ["release", repo_hex, digest_hex] => {
            let repo = RepositoryId::from_hex(repo_hex)
                .map_err(|e| format!("invalid seed release repo id: {e}"))?;
            let digest = parse_sha256_digest(digest_hex)?;
            Ok(ImpactNodeKey::ReleaseManifest { repo, digest })
        }
        _ => Err(format!("invalid --seed node spec '{spec}'")),
    }
}

fn format_node_key(node: &ImpactNodeKey) -> String {
    match node {
        ImpactNodeKey::SourceCommit { repo, oid } => {
            format!("commit:{repo}:{}:{oid}", oid.algorithm().as_str())
        }
        ImpactNodeKey::BuildCapsule { repo, digest } => {
            format!("capsule:{repo}:{}", hex_bytes(digest.bytes().as_bytes()))
        }
        ImpactNodeKey::Artifact {
            repo,
            artifact_id,
            label,
        } => format!(
            "artifact:{repo}:{}:{label}",
            hex_bytes(artifact_id.bytes().as_bytes())
        ),
        ImpactNodeKey::PackageDependency {
            repo,
            package_name,
            artifact_id,
        } => format!(
            "package:{repo}:{package_name}:{}",
            hex_bytes(artifact_id.bytes().as_bytes())
        ),
        ImpactNodeKey::ReleaseManifest { repo, digest } => {
            format!("release:{repo}:{}", hex_bytes(digest.bytes().as_bytes()))
        }
    }
}

const fn authority_class_str(class: fgit_node::org_impact::GraphAuthorityClass) -> &'static str {
    match class {
        fgit_node::org_impact::GraphAuthorityClass::Exact => "exact",
        fgit_node::org_impact::GraphAuthorityClass::DeterministicDerived => "deterministic_derived",
        fgit_node::org_impact::GraphAuthorityClass::Statistical => "statistical",
    }
}

fn parse_sha256_digest(hex: &str) -> Result<Digest, String> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(format!(
            "expected 64 lowercase hex chars, got {}",
            raw.len()
        ));
    }
    let mut arr = [0_u8; 32];
    for (idx, chunk) in raw.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        arr[idx] = (hi << 4) | lo;
    }
    let bytes = DigestBytes::try_new(&arr).map_err(|_| "invalid digest length".to_owned())?;
    let alg = DigestAlgorithmId::try_new(2).map_err(|_| "invalid digest algorithm".to_owned())?;
    Ok(Digest::new(alg, bytes))
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(format!("invalid lowercase hex byte {b}")),
    }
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

fn read_bounded_bytes(path: &Path) -> Result<Vec<u8>, String> {
    let link_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat checkpoint file {}: {e}", path.display()))?;
    if !link_meta.file_type().is_file() {
        return Err(format!(
            "checkpoint path {} must be a regular file",
            path.display()
        ));
    }
    let file = fs::File::open(path)
        .map_err(|e| format!("cannot open checkpoint file {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat open checkpoint file {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "checkpoint path {} must be a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_CHECKPOINT_FILE_BYTES {
        return Err(format!(
            "checkpoint file {} exceeds {MAX_CHECKPOINT_FILE_BYTES} bytes",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    std::io::Read::take(file, MAX_CHECKPOINT_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read checkpoint file {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_CHECKPOINT_FILE_BYTES {
        return Err(format!(
            "checkpoint file {} exceeds {MAX_CHECKPOINT_FILE_BYTES} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

fn write_atomic_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("create temp checkpoint {}: {e}", tmp.display()))?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write temp checkpoint {}: {err}", tmp.display()));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename checkpoint {}: {e}", path.display())
    })
}
