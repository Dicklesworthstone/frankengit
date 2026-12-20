//! Operator CLI for persistent derived `GRAPH-001` commit ancestry indexing
//! (`fg graph ancestry build|status|check-ancestor|merge-base|verify`).
//!
//! `GRAPH-001` is a deterministic-derived accelerator bound to one immutable
//! `RepositoryAuthorityHead` and selected closure root. Deleting its derived
//! file on disk changes timing only; canonical queries fall back to the exact
//! object walk.

#[path = "graph_org_impact.rs"]
mod org_impact;
#[path = "graph_views.rs"]
mod views;

use std::io::Write;
use std::path::PathBuf;

use fgit_node::graph_ancestry::{GraphAncestryQueryOptions, GraphAncestryRefusal};
use fgit_node::graph_views::{JoinBudgets, JoinEngineMode};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{GitHashAlgorithm, GitOid, HeadGeneration, RepositoryId, TenantId};

use super::fsck::head_token;
use super::publication_support::{quote, set_once};

const USAGE: &str = "usage:
  fg graph ancestry build <storage-root> <tenant-id> <repository-id> --trusted-local
      [--object-format sha1|sha256] [--source-git-dir <path>]
  fg graph ancestry status <storage-root> <tenant-id> <repository-id> --trusted-local
      [--object-format sha1|sha256]
  fg graph ancestry check-ancestor <storage-root> <tenant-id> <repository-id> --trusted-local
      --ancestor <oid> --tip <oid> [--object-format sha1|sha256] [--verify-oracle] [--skip-index]
  fg graph ancestry merge-base <storage-root> <tenant-id> <repository-id> --trusted-local
      --left <oid> --right <oid> [--object-format sha1|sha256] [--verify-oracle] [--skip-index]
  fg graph ancestry verify <storage-root> <tenant-id> <repository-id> --trusted-local
      [--object-format sha1|sha256]
  fg graph org-impact <identity-storage-root> <tenant-id> <identity-repository-id> --trusted-local
      --org <1..> --principal <32hex> --repo <repo-id>[=<storage-dir>][:<sha1|sha256>] ...
      (--seed <node-spec> | --checkpoint-in <path>) [options]
  fg graph view <storage-root> <tenant-id> <repository-id> --trusted-local
      --view <graph-002|graph-003|graph-004|graph-005|graph-006|graph-007|graph-008|graph-009> [options]

Maintains and verifies the derived GRAPH-001 commit ancestry index bound to the
current authenticated RepositoryAuthorityHead. Refuses refs/replace/* and Git
graft files. Deleting the derived index file changes timing only.
Exit 0: ok; 3: disagreement detected or verification failed; 2: error or refusal.";

/// Shared by GRAPH-007 and fresh org-impact queries. Only the seek and
/// tuple ceilings can be narrowed. The CLI never opts into a partial scan.
#[derive(Default)]
struct JoinOptions {
    engine: Option<JoinEngineMode>,
    seeks: Option<u64>,
    tuples: Option<usize>,
    witnesses: bool,
}

impl JoinOptions {
    fn specified(&self) -> bool {
        self.engine.is_some() || self.seeks.is_some() || self.tuples.is_some() || self.witnesses
    }

    fn parse_option(
        &mut self,
        flag: &str,
        args: &[String],
        idx: &mut usize,
    ) -> Result<bool, String> {
        let required = || {
            args.get(*idx)
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        let defaults = JoinBudgets::default();
        match flag {
            "--join-witnesses" => {
                if self.witnesses {
                    return Err(format!("duplicate {flag}"));
                }
                self.witnesses = true;
                return Ok(true);
            }
            "--join-engine" => {
                let value = required()?;
                let engine = JoinEngineMode::parse(value).ok_or_else(|| {
                    format!("invalid {flag} '{value}', expected leapfrog or pairwise_reference")
                })?;
                set_once(&mut self.engine, engine, flag)?;
            }
            "--max-join-seeks" => {
                let limit = defaults.max_seeks;
                let seeks = required()?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=limit).contains(n))
                    .ok_or_else(|| format!("{flag} must be within 1..={limit}"))?;
                set_once(&mut self.seeks, seeks, flag)?;
            }
            "--max-join-tuples" => {
                let limit = defaults.max_output_tuples;
                let tuples = required()?
                    .parse::<usize>()
                    .ok()
                    .filter(|n| (1..=limit).contains(n))
                    .ok_or_else(|| format!("{flag} must be within 1..={limit}"))?;
                set_once(&mut self.tuples, tuples, flag)?;
            }
            _ => return Ok(false),
        }
        *idx += 1;
        Ok(true)
    }

    fn budgets(&self) -> JoinBudgets {
        let defaults = JoinBudgets::default();
        JoinBudgets {
            max_seeks: self.seeks.unwrap_or(defaults.max_seeks),
            max_output_tuples: self.tuples.unwrap_or(defaults.max_output_tuples),
            ..defaults
        }
    }
}

fn open_service_node(
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
) -> Result<OneNode, String> {
    let mut node = OneNode::open_existing(
        NodeConfig::new(storage, tenant, repository)
            .with_object_format(format)
            .with_persistent_graph_ancestry(true),
    )
    .map_err(|e| e.to_string())?;
    let generation = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .map_err(|e| e.to_string())?
        .receipt()
        .generation();
    node.bring_into_service(generation.max(HeadGeneration::FIRST))
        .map_err(|e| e.to_string())?;
    Ok(node)
}

fn format_refusal(err: &GraphAncestryRefusal) -> String {
    err.to_string()
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args[0] == "org-impact" {
        return org_impact::run(&args[1..]);
    }
    if args[0] == "view" {
        return views::run(&args[1..]);
    }
    if args[0] != "ancestry" {
        return Err(format!(
            "unknown graph subcommand `{}`; expected `ancestry`, `org-impact`, or `view`\n{USAGE}",
            args[0]
        ));
    }
    let rest = &args[1..];
    if rest.is_empty() || rest == ["--help"] || rest == ["-h"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    match rest[0].as_str() {
        "build" => run_build(&rest[1..]),
        "status" => run_status(&rest[1..]),
        "check-ancestor" => run_check_ancestor(&rest[1..]),
        "merge-base" => run_merge_base(&rest[1..]),
        "verify" => run_verify(&rest[1..]),
        other => Err(format!(
            "unknown graph ancestry subcommand `{other}`\n{USAGE}"
        )),
    }
}

fn parse_format(value: &str) -> Result<GitHashAlgorithm, String> {
    match value {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        _ => Err("object format must be sha1 or sha256".into()),
    }
}

fn run_build(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut source_git_dir: Option<PathBuf> = None;
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--object-format" => {
                let value = args.get(idx).ok_or("missing value for --object-format")?;
                idx += 1;
                set_once(&mut format, parse_format(value)?, flag)?;
            }
            "--source-git-dir" => {
                let value = args.get(idx).ok_or("missing value for --source-git-dir")?;
                idx += 1;
                set_once(&mut source_git_dir, PathBuf::from(value), flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    if !trusted {
        return Err("missing required --trusted-local".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result =
        node.runtime()
            .block_on(node.build_graph_ancestry_index_with_graft_check_in(
                &request,
                source_git_dir.as_deref(),
            ))
            .map_err(|e| format_refusal(&e));
    let shutdown_res = node.shutdown().map_err(|e| e.to_string());
    let report = result?;
    shutdown_res?;

    let head = head_token(report.authority_head);
    writeln!(
        std::io::stdout().lock(),
        "{{\"type\":\"graph_ancestry_build\",\"schema_version\":1,\"view_id\":{},\"authority_head\":{},\"selected_closure_root\":{},\"object_format\":{},\"ref_count\":{},\"commit_count\":{},\"edge_count\":{},\"max_generation\":{},\"index_bytes\":{},\"index_sha256\":{},\"index_path\":{},\"elapsed_us\":{}}}",
        quote(&report.view_id),
        quote(&head),
        quote(&report.selected_closure_root.to_string()),
        quote(report.object_format.as_str()),
        report.ref_count,
        report.commit_count,
        report.edge_count,
        report.max_generation,
        report.index_bytes,
        quote(&report.index_sha256),
        quote(&report.index_path.display().to_string()),
        report.elapsed_us,
    )
    .map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_status(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--object-format" => {
                let value = args.get(idx).ok_or("missing value for --object-format")?;
                idx += 1;
                set_once(&mut format, parse_format(value)?, flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    if !trusted {
        return Err("missing required --trusted-local".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node
        .runtime()
        .block_on(node.graph_ancestry_status_in(&request))
        .map_err(|e| format_refusal(&e));
    let shutdown_res = node.shutdown().map_err(|e| e.to_string());
    let report = result?;
    shutdown_res?;

    let head = head_token(report.authority_head);
    let sha_json = report
        .index_sha256
        .as_deref()
        .map_or_else(|| "null".to_owned(), quote);
    let reason_json = report
        .invalid_reason
        .as_deref()
        .map_or_else(|| "null".to_owned(), quote);
    writeln!(
        std::io::stdout().lock(),
        "{{\"type\":\"graph_ancestry_status\",\"schema_version\":1,\"view_id\":{},\"authority_head\":{},\"selected_closure_root\":{},\"object_format\":{},\"index_present\":{},\"index_valid\":{},\"stale\":{},\"index_path\":{},\"commit_count\":{},\"edge_count\":{},\"max_generation\":{},\"index_bytes\":{},\"index_sha256\":{},\"invalid_reason\":{},\"persistent_loads\":{},\"persistent_index_hits\":{},\"canonical_walk_fallbacks\":{},\"disagreement_count\":{}}}",
        quote(&report.view_id),
        quote(&head),
        quote(&report.selected_closure_root.to_string()),
        quote(report.object_format.as_str()),
        report.index_present,
        report.index_valid,
        report.stale,
        quote(&report.index_path.display().to_string()),
        report.commit_count,
        report.edge_count,
        report.max_generation,
        report.index_bytes,
        sha_json,
        reason_json,
        report.persistent_loads,
        report.persistent_index_hits,
        report.canonical_walk_fallbacks,
        report.disagreement_count,
    )
    .map_err(|e| e.to_string())?;
    Ok(0)
}

fn run_check_ancestor(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut ancestor_hex: Option<String> = None;
    let mut tip_hex: Option<String> = None;
    let mut verify_oracle = false;
    let mut skip_index = false;
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--verify-oracle" => verify_oracle = true,
            "--skip-index" => skip_index = true,
            "--object-format" => {
                let value = args.get(idx).ok_or("missing value for --object-format")?;
                idx += 1;
                set_once(&mut format, parse_format(value)?, flag)?;
            }
            "--ancestor" => {
                let value = args.get(idx).ok_or("missing value for --ancestor")?;
                idx += 1;
                set_once(&mut ancestor_hex, value.clone(), flag)?;
            }
            "--tip" => {
                let value = args.get(idx).ok_or("missing value for --tip")?;
                idx += 1;
                set_once(&mut tip_hex, value.clone(), flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    if !trusted {
        return Err("missing required --trusted-local".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let ancestor = GitOid::from_hex(
        format,
        ancestor_hex
            .as_deref()
            .ok_or("missing required --ancestor")?,
    )
    .map_err(|e| e.to_string())?;
    let tip = GitOid::from_hex(format, tip_hex.as_deref().ok_or("missing required --tip")?)
        .map_err(|e| e.to_string())?;

    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node
        .runtime()
        .block_on(node.check_is_ancestor_in(
            &request,
            ancestor,
            tip,
            GraphAncestryQueryOptions {
                skip_index,
                verify_oracle,
                planted_index_disagreement: false,
            },
        ))
        .map_err(|e| format_refusal(&e));
    let shutdown_res = node.shutdown().map_err(|e| e.to_string());
    let report = result?;
    shutdown_res?;

    let head = head_token(report.authority_head);
    writeln!(
        std::io::stdout().lock(),
        "{{\"type\":\"graph_ancestry_check_ancestor\",\"schema_version\":1,\"authority_head\":{},\"ancestor\":{},\"tip\":{},\"is_ancestor\":{},\"path_used\":{},\"oracle_verified\":{},\"disagreement_detected\":{},\"visited_commits\":{},\"examined_edges\":{},\"elapsed_us\":{}}}",
        quote(&head),
        quote(&report.ancestor.to_string()),
        quote(&report.tip.to_string()),
        report.is_ancestor,
        quote(report.path_used.as_str()),
        report.oracle_verified,
        report.disagreement_detected,
        report.visited_commits,
        report.examined_edges,
        report.elapsed_us,
    )
    .map_err(|e| e.to_string())?;
    Ok(if report.disagreement_detected { 3 } else { 0 })
}

fn run_merge_base(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut left_hex: Option<String> = None;
    let mut right_hex: Option<String> = None;
    let mut verify_oracle = false;
    let mut skip_index = false;
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--verify-oracle" => verify_oracle = true,
            "--skip-index" => skip_index = true,
            "--object-format" => {
                let value = args.get(idx).ok_or("missing value for --object-format")?;
                idx += 1;
                set_once(&mut format, parse_format(value)?, flag)?;
            }
            "--left" => {
                let value = args.get(idx).ok_or("missing value for --left")?;
                idx += 1;
                set_once(&mut left_hex, value.clone(), flag)?;
            }
            "--right" => {
                let value = args.get(idx).ok_or("missing value for --right")?;
                idx += 1;
                set_once(&mut right_hex, value.clone(), flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    if !trusted {
        return Err("missing required --trusted-local".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let left = GitOid::from_hex(
        format,
        left_hex.as_deref().ok_or("missing required --left")?,
    )
    .map_err(|e| e.to_string())?;
    let right = GitOid::from_hex(
        format,
        right_hex.as_deref().ok_or("missing required --right")?,
    )
    .map_err(|e| e.to_string())?;

    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node
        .runtime()
        .block_on(node.compute_merge_bases_in(
            &request,
            left,
            right,
            GraphAncestryQueryOptions {
                skip_index,
                verify_oracle,
                planted_index_disagreement: false,
            },
        ))
        .map_err(|e| format_refusal(&e));
    let shutdown_res = node.shutdown().map_err(|e| e.to_string());
    let report = result?;
    shutdown_res?;

    let head = head_token(report.authority_head);
    let bases_json: Vec<String> = report
        .bases
        .iter()
        .map(|oid| quote(&oid.to_string()))
        .collect();
    writeln!(
        std::io::stdout().lock(),
        "{{\"type\":\"graph_ancestry_merge_base\",\"schema_version\":1,\"authority_head\":{},\"left\":{},\"right\":{},\"bases\":[{}],\"path_used\":{},\"oracle_verified\":{},\"disagreement_detected\":{},\"visited_commits\":{},\"examined_edges\":{},\"elapsed_us\":{}}}",
        quote(&head),
        quote(&report.left.to_string()),
        quote(&report.right.to_string()),
        bases_json.join(","),
        quote(report.path_used.as_str()),
        report.oracle_verified,
        report.disagreement_detected,
        report.visited_commits,
        report.examined_edges,
        report.elapsed_us,
    )
    .map_err(|e| e.to_string())?;
    Ok(if report.disagreement_detected { 3 } else { 0 })
}

fn run_verify(args: &[String]) -> Result<u8, String> {
    if args == ["--help"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.into());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| e.to_string())?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|e| e.to_string())?;
    let mut format = None;
    let mut trusted = false;
    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".into());
                }
                trusted = true;
            }
            "--object-format" => {
                let value = args.get(idx).ok_or("missing value for --object-format")?;
                idx += 1;
                set_once(&mut format, parse_format(value)?, flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }
    if !trusted {
        return Err("missing required --trusted-local".into());
    }
    let format = format.unwrap_or(GitHashAlgorithm::Sha1);
    let node = open_service_node(storage, tenant, repository, format)?;
    let request = fgit_cli::command_request_context(&node);
    let result = node
        .runtime()
        .block_on(node.verify_graph_ancestry_index_in(&request))
        .map_err(|e| format_refusal(&e));
    let shutdown_res = node.shutdown().map_err(|e| e.to_string());
    let report = result?;
    shutdown_res?;

    let head = head_token(report.authority_head);
    writeln!(
        std::io::stdout().lock(),
        "{{\"type\":\"graph_ancestry_verify\",\"schema_version\":1,\"authority_head\":{},\"selected_closure_root\":{},\"index_valid\":{},\"commit_count\":{},\"edge_count\":{},\"max_generation\":{},\"pairs_checked\":{},\"disagreements\":{},\"index_sha256\":{},\"elapsed_us\":{}}}",
        quote(&head),
        quote(&report.selected_closure_root.to_string()),
        report.index_valid,
        report.commit_count,
        report.edge_count,
        report.max_generation,
        report.pairs_checked,
        report.disagreements,
        quote(&report.index_sha256),
        report.elapsed_us,
    )
    .map_err(|e| e.to_string())?;
    Ok(if report.index_valid && report.disagreements == 0 {
        0
    } else {
        3
    })
}
