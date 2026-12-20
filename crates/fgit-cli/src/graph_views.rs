//! Operator CLI for typed, position-bound graph intelligence views
//! (`GRAPH-002..009`) (`fg graph view`).
//!
//! Every view runs over `OneNode::read_graph_view_in`, enforcing pre-disclosure
//! canonical repository authorization, hidden-ref filtering, bounded vertex/edge
//! budgets, immutable `RepositoryAuthorityHead` pinning, and cryptographic
//! `fgit-graph` decision witnesses with zero floats.

use std::io::Write;
use std::path::PathBuf;

use fgit_node::graph_views::{
    DEFAULT_GRAPH_VIEW_MAX_EDGES, DEFAULT_GRAPH_VIEW_MAX_NODES, GraphLimits, GraphViewKind,
    GraphViewRefusal, GraphViewRequest, HARD_GRAPH_VIEW_MAX_EDGES, HARD_GRAPH_VIEW_MAX_NODES,
    JoinBudgets, JoinEngineMode, parse_graph_head_id,
};
use fgit_node::policy_bridge::CertifiedRewriteMode;
use fgit_node::{IdentityAuthorityConfig, NodeConfig, OneNode};
use fgit_types::{
    GitHashAlgorithm, HeadGeneration, PrincipalId, RepositoryAuthorityHeadId, RepositoryId,
    TenantId,
};

use crate::publication_support::set_once;

const USAGE: &str = "usage:
  fg graph view <storage-root> <tenant-id> <repository-id> --trusted-local
      --view <graph-002|graph-003|graph-004|graph-005|graph-006|graph-007|graph-008|graph-009>
      [--principal <32hex>]
      [--expected-head <head-id|alg:2:<64hex>|<64hex>>]
      [--changed-path <relative-path>]...
      [--agent-task-dir <dir>]... [--agent-journal-dir <dir>]...
      [--join-engine leapfrog|pairwise_reference] [--join-witnesses]
      [--max-join-seeks <n>] [--max-join-tuples <n>]
      [--certified-rewrites on|off]
      [--max-nodes <1..4096>] [--max-edges <1..65536>]
      [--object-format sha1|sha256]
      [--identity-storage-root <dir> --identity-tenant <32hex> --identity-repository <32hex>
          [--identity-object-format sha1|sha256]]

Reads one registered typed graph intelligence view pinned to the current
authenticated RepositoryAuthorityHead and emits canonical JSON with fgit-graph
decision witnesses (zero floats; authority_grant_forbidden=true).
Join options apply only to graph-007. Limits can only narrow the default
budget shared by coordination cycles and triangles.
Exit 0: ok; 3: stale head or refused; 2: error or usage.";

#[derive(Debug)]
struct ParsedArgs {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    view: GraphViewKind,
    principal: Option<PrincipalId>,
    expected_head: Option<RepositoryAuthorityHeadId>,
    changed_paths: Vec<String>,
    agent_task_dirs: Vec<PathBuf>,
    agent_journal_dirs: Vec<PathBuf>,
    join_engine: JoinEngineMode,
    join_budgets: JoinBudgets,
    join_witnesses: bool,
    certified_rewrites: CertifiedRewriteMode,
    limits: GraphLimits,
    identity: Option<IdentityAuthorityConfig>,
}

fn parse_format(value: &str) -> Result<GitHashAlgorithm, String> {
    match value {
        "sha1" => Ok(GitHashAlgorithm::Sha1),
        "sha256" => Ok(GitHashAlgorithm::Sha256),
        _ => Err("object format must be sha1 or sha256".to_owned()),
    }
}

fn parse_expected_head(raw: &str) -> Result<RepositoryAuthorityHeadId, String> {
    parse_graph_head_id(raw).map_err(|msg| format!("invalid --expected-head: {msg}"))
}

fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    if args.len() < 4 || args[0].is_empty() {
        return Err(USAGE.to_owned());
    }
    let storage = PathBuf::from(&args[0]);
    let tenant = TenantId::from_hex(&args[1]).map_err(|e| format!("invalid tenant id: {e}"))?;
    let repository =
        RepositoryId::from_hex(&args[2]).map_err(|e| format!("invalid repository id: {e}"))?;

    let mut trusted = false;
    let mut view: Option<GraphViewKind> = None;
    let mut format: Option<GitHashAlgorithm> = None;
    let mut principal: Option<PrincipalId> = None;
    let mut expected_head: Option<RepositoryAuthorityHeadId> = None;
    let mut changed_paths: Vec<String> = Vec::new();
    let mut agent_task_dirs: Vec<PathBuf> = Vec::new();
    let mut agent_journal_dirs: Vec<PathBuf> = Vec::new();
    let mut joins = super::JoinOptions::default();
    let mut certified_rewrites: Option<CertifiedRewriteMode> = None;
    let mut max_nodes: Option<u32> = None;
    let mut max_edges: Option<u32> = None;
    let mut id_root: Option<PathBuf> = None;
    let mut id_tenant: Option<TenantId> = None;
    let mut id_repo: Option<RepositoryId> = None;
    let mut id_format: Option<GitHashAlgorithm> = None;

    let mut idx = 3;
    while idx < args.len() {
        let flag = args[idx].as_str();
        idx += 1;
        if joins.parse_option(flag, args, &mut idx)? {
            continue;
        }
        match flag {
            "--trusted-local" => {
                if trusted {
                    return Err("duplicate --trusted-local".to_owned());
                }
                trusted = true;
            }
            "--view" => {
                let value = args.get(idx).ok_or("missing value for --view")?;
                idx += 1;
                let parsed = GraphViewKind::parse(value).ok_or_else(|| {
                    format!("unknown graph view `{value}`; expected graph-002..graph-009")
                })?;
                set_once(&mut view, parsed, flag)?;
            }
            "--object-format" => {
                let value = args.get(idx).ok_or("missing value for --object-format")?;
                idx += 1;
                set_once(&mut format, parse_format(value)?, flag)?;
            }
            "--principal" => {
                let value = args.get(idx).ok_or("missing value for --principal")?;
                idx += 1;
                let parsed = PrincipalId::from_hex(value)
                    .map_err(|e| format!("invalid --principal: {e}"))?;
                set_once(&mut principal, parsed, flag)?;
            }
            "--expected-head" => {
                let value = args.get(idx).ok_or("missing value for --expected-head")?;
                idx += 1;
                set_once(&mut expected_head, parse_expected_head(value)?, flag)?;
            }
            "--changed-path" => {
                let value = args.get(idx).ok_or("missing value for --changed-path")?;
                idx += 1;
                if value.is_empty() || changed_paths.len() >= 32 {
                    return Err("invalid or excessive --changed-path values (1..=32)".to_owned());
                }
                changed_paths.push(value.clone());
            }
            "--agent-task-dir" => {
                let value = args.get(idx).ok_or("missing value for --agent-task-dir")?;
                idx += 1;
                if value.is_empty() || agent_task_dirs.len() >= 64 {
                    return Err("invalid or excessive --agent-task-dir values (1..=64)".to_owned());
                }
                agent_task_dirs.push(PathBuf::from(value));
            }
            "--agent-journal-dir" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --agent-journal-dir")?;
                idx += 1;
                if value.is_empty() || agent_journal_dirs.len() >= 64 {
                    return Err(
                        "invalid or excessive --agent-journal-dir values (1..=64)".to_owned()
                    );
                }
                agent_journal_dirs.push(PathBuf::from(value));
            }
            "--certified-rewrites" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --certified-rewrites")?;
                idx += 1;
                let parsed = CertifiedRewriteMode::parse(value).ok_or_else(|| {
                    format!("invalid --certified-rewrites `{value}`; expected on or off")
                })?;
                set_once(&mut certified_rewrites, parsed, flag)?;
            }
            "--max-nodes" => {
                let value = args.get(idx).ok_or("missing value for --max-nodes")?;
                idx += 1;
                let parsed: u32 = value
                    .parse()
                    .map_err(|_| "invalid integer for --max-nodes".to_owned())?;
                if parsed == 0 || parsed > HARD_GRAPH_VIEW_MAX_NODES {
                    return Err(format!(
                        "--max-nodes must be within 1..={HARD_GRAPH_VIEW_MAX_NODES}"
                    ));
                }
                set_once(&mut max_nodes, parsed, flag)?;
            }
            "--max-edges" => {
                let value = args.get(idx).ok_or("missing value for --max-edges")?;
                idx += 1;
                let parsed: u32 = value
                    .parse()
                    .map_err(|_| "invalid integer for --max-edges".to_owned())?;
                if parsed == 0 || parsed > HARD_GRAPH_VIEW_MAX_EDGES {
                    return Err(format!(
                        "--max-edges must be within 1..={HARD_GRAPH_VIEW_MAX_EDGES}"
                    ));
                }
                set_once(&mut max_edges, parsed, flag)?;
            }
            "--identity-storage-root" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --identity-storage-root")?;
                idx += 1;
                set_once(&mut id_root, PathBuf::from(value), flag)?;
            }
            "--identity-tenant" => {
                let value = args.get(idx).ok_or("missing value for --identity-tenant")?;
                idx += 1;
                let parsed = TenantId::from_hex(value)
                    .map_err(|e| format!("invalid --identity-tenant: {e}"))?;
                set_once(&mut id_tenant, parsed, flag)?;
            }
            "--identity-repository" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --identity-repository")?;
                idx += 1;
                let parsed = RepositoryId::from_hex(value)
                    .map_err(|e| format!("invalid --identity-repository: {e}"))?;
                set_once(&mut id_repo, parsed, flag)?;
            }
            "--identity-object-format" => {
                let value = args
                    .get(idx)
                    .ok_or("missing value for --identity-object-format")?;
                idx += 1;
                set_once(&mut id_format, parse_format(value)?, flag)?;
            }
            other => return Err(format!("unknown option {other}\n{USAGE}")),
        }
    }

    if !trusted {
        return Err("missing required --trusted-local".to_owned());
    }
    let view = view.ok_or("missing required --view")?;
    if joins.specified() && view != GraphViewKind::AgentCoordination {
        return Err("join options require --view graph-007".to_owned());
    }
    let identity = match (id_root, id_tenant, id_repo) {
        (Some(root), Some(t), Some(r)) => Some(IdentityAuthorityConfig::new(
            root,
            t,
            r,
            id_format.unwrap_or(GitHashAlgorithm::Sha1),
        )),
        (None, None, None) => {
            if id_format.is_some() {
                return Err(
                    "--identity-object-format requires --identity-storage-root, --identity-tenant, and --identity-repository"
                        .to_owned(),
                );
            }
            None
        }
        _ => {
            return Err(
                "identity authority requires all three of --identity-storage-root, --identity-tenant, and --identity-repository"
                    .to_owned(),
            );
        }
    };

    Ok(ParsedArgs {
        storage,
        tenant,
        repository,
        format: format.unwrap_or(GitHashAlgorithm::Sha1),
        view,
        principal,
        expected_head,
        changed_paths,
        agent_task_dirs,
        agent_journal_dirs,
        join_engine: joins.engine.unwrap_or_default(),
        join_budgets: joins.budgets(),
        join_witnesses: joins.witnesses,
        certified_rewrites: certified_rewrites.unwrap_or(CertifiedRewriteMode::Enabled),
        limits: GraphLimits {
            nodes: max_nodes.unwrap_or(DEFAULT_GRAPH_VIEW_MAX_NODES),
            edges: max_edges.unwrap_or(DEFAULT_GRAPH_VIEW_MAX_EDGES),
        },
        identity,
    })
}

pub fn run(args: &[String]) -> Result<u8, String> {
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        writeln!(std::io::stdout().lock(), "{USAGE}").map_err(|e| e.to_string())?;
        return Ok(0);
    }
    let parsed = parse_args(args)?;
    let mut config = NodeConfig::new(parsed.storage, parsed.tenant, parsed.repository)
        .with_object_format(parsed.format);
    if let Some(id_cfg) = parsed.identity {
        config = config.with_identity_authority(id_cfg);
    }
    let mut node = OneNode::open_existing(config).map_err(|e| e.to_string())?;
    let generation = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .map_err(|e| e.to_string())?
        .receipt()
        .generation();
    node.bring_into_service(generation.max(HeadGeneration::FIRST))
        .map_err(|e| e.to_string())?;

    let mut query = GraphViewRequest::new(parsed.view, parsed.principal)
        .with_limits(parsed.limits)
        .with_changed_paths(parsed.changed_paths)
        .with_agent_task_dirs(parsed.agent_task_dirs)
        .with_agent_journal_dirs(parsed.agent_journal_dirs)
        .with_join_engine(parsed.join_engine)
        .with_join_budgets(parsed.join_budgets)
        .with_certified_rewrites(parsed.certified_rewrites);
    if let Some(expected) = parsed.expected_head {
        query = query.with_expected_head(expected);
    }
    let request = fgit_cli::command_request_context(&node);
    let outcome = node
        .runtime()
        .block_on(node.read_graph_view_in(&request, &query));
    let shutdown = node.shutdown().map_err(|e| e.to_string());

    match outcome {
        Ok(report) => {
            shutdown?;
            let json = if parsed.join_witnesses {
                report.to_json_with_join_witnesses()
            } else {
                report.to_json()
            };
            writeln!(std::io::stdout().lock(), "{json}").map_err(|e| e.to_string())?;
            Ok(0)
        }
        Err(refusal) => {
            shutdown?;
            let code = match refusal {
                GraphViewRefusal::Unauthorized
                | GraphViewRefusal::StaleAuthorityHead { .. }
                | GraphViewRefusal::ResourceLimit { .. } => 3,
                _ => 2,
            };
            writeln!(
                std::io::stderr().lock(),
                "fg graph view refused ({}): {refusal}",
                refusal.cause()
            )
            .map_err(|e| e.to_string())?;
            Ok(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn graph_join_limits_only_narrow_coordination_queries() {
        let parse = |view: &str, flags: &[&str]| {
            let mut args = vec_args(&[
                "/nonexistent",
                "11111111111111111111111111111111",
                "22222222222222222222222222222222",
                "--trusted-local",
                "--view",
                view,
            ]);
            args.extend(vec_args(flags));
            parse_args(&args)
        };
        let defaults = JoinBudgets::default();
        let seeks = defaults.max_seeks.to_string();
        let tuples = defaults.max_output_tuples.to_string();
        for flags in [
            &[][..],
            &["--max-join-seeks", &seeks, "--max-join-tuples", &tuples][..],
        ] {
            assert_eq!(parse("graph-007", flags).unwrap().join_budgets, defaults);
        }
        let narrow = parse(
            "agent-coordination",
            &[
                "--max-join-tuples",
                "1",
                "--join-engine",
                "pairwise_reference",
                "--max-join-seeks",
                "2",
            ],
        )
        .unwrap();
        assert_eq!(narrow.join_engine, JoinEngineMode::PairwiseReference);
        assert!(!narrow.join_witnesses);
        let details = parse("graph-007", &["--join-witnesses", "--max-join-tuples", "5"]).unwrap();
        assert!(details.join_witnesses);
        assert_eq!(details.join_budgets.max_output_tuples, 5);
        assert!(parse("graph-007", &["--join-witnesses", "--join-witnesses"]).is_err());
        assert!(parse("graph-004", &["--join-witnesses"]).is_err());
        assert_eq!(
            narrow.join_budgets,
            JoinBudgets {
                max_seeks: 2,
                max_output_tuples: 1,
                ..defaults
            }
        );
        for (flag, over) in [
            ("--max-join-seeks", (defaults.max_seeks + 1).to_string()),
            (
                "--max-join-tuples",
                (defaults.max_output_tuples + 1).to_string(),
            ),
        ] {
            for value in ["0", "-1", "1.5", "18446744073709551616", &over] {
                assert!(
                    parse("graph-007", &[flag, value])
                        .unwrap_err()
                        .contains(flag)
                );
            }
            assert!(parse("graph-007", &[flag]).is_err());
            assert!(parse("graph-007", &[flag, "1", flag, "1"]).is_err());
            assert!(
                parse("graph-004", &[flag, "1"])
                    .unwrap_err()
                    .contains("graph-007")
            );
        }
    }

    #[test]
    fn parses_valid_graph_view_args_and_refuses_out_of_range_limits() {
        let tenant = "11111111111111111111111111111111";
        let repo = "22222222222222222222222222222222";
        let principal = "33333333333333333333333333333333";
        let ok = parse_args(&vec_args(&[
            "/tmp/repo",
            tenant,
            repo,
            "--trusted-local",
            "--view",
            "graph-004",
            "--principal",
            principal,
            "--changed-path",
            "crates/fgit-graph/src/lib.rs",
            "--max-nodes",
            "256",
            "--max-edges",
            "1024",
            "--object-format",
            "sha256",
        ]))
        .expect("valid graph view arguments must parse");
        assert_eq!(ok.view, GraphViewKind::SymbolImpact);
        assert_eq!(ok.changed_paths, vec!["crates/fgit-graph/src/lib.rs"]);
        assert_eq!(ok.format, GitHashAlgorithm::Sha256);
        assert_eq!(ok.limits.nodes, 256);
        assert_eq!(ok.limits.edges, 1024);
        assert_eq!(
            ok.principal,
            Some(PrincipalId::from_hex(principal).unwrap())
        );

        // Refusal twins: unknown view, missing --trusted-local, and out-of-range limits.
        assert!(
            parse_args(&vec_args(&[
                "/tmp/repo",
                tenant,
                repo,
                "--trusted-local",
                "--view",
                "graph-999",
            ]))
            .is_err()
        );
        assert!(
            parse_args(&vec_args(&[
                "/tmp/repo",
                tenant,
                repo,
                "--view",
                "graph-002",
            ]))
            .is_err()
        );
        assert!(
            parse_args(&vec_args(&[
                "/tmp/repo",
                tenant,
                repo,
                "--trusted-local",
                "--view",
                "graph-002",
                "--max-nodes",
                "99999",
            ]))
            .is_err()
        );
    }
}
