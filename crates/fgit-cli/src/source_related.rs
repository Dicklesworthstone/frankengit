//! Bounded first-parent co-change recommendations over one authorized source.
//! Recommendations explain observed history; they never grant authority.
use super::publication_support::quote;
use super::source_history::{head_token, hex, parse_head, size, unhex};
use fgit_forge::history::related::{PROFILE, RelatedOptions, RelatedReport};
use fgit_node::source_retrieval::context::refinement::{
    DEFAULT_REFINE_BUDGET_MS, LiveRefinementOptions, MAX_CELF_TOKEN_BUDGET, MAX_REFINE_BUDGET_MS,
    RefineMode, RelatedLiveRefinement, render_related_refinement_json,
};
use fgit_node::{NodeConfig, OneNode};
use fgit_types::{
    GitHashAlgorithm, GitOid, RefName, RepositoryAuthorityHeadId, RepositoryId, TenantId,
};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;

const USAGE: &str = "\
usage: fg related <storage-root> <tenant-id> <repository-id> --trusted-local
  (--ref <reference> | --ref-hex <hex>)
  (--path <raw-path> | --path-hex <hex>)... [--max-commits <1..100>]
  [--limit <1..32>] [--head <snapshot-token>] [--object-format sha1|sha256]
  [--refine-mode hybrid|lexical-only] [--refine-budget-ms <0..60000>]
  [--celf-token-budget <1..1048576>]

Find current source files changed together with up to 16 exact seed paths in a
bounded first-parent history window (default 64 commits and 10 results).
Results are ordered by shared commit count, then raw path bytes. Native commit
witnesses explain every score. Raw paths use lossless hex in the response.
The report names its source head, ref tip, work counters and whether the walk
reached the root. Result truncation is reported separately from older history.
This is advisory co-change evidence, not semantic similarity, rename inference,
access authority, reviewer approval or a whole-DAG claim. Missing/deleted seeds
can match historical changes; a directory seed does not match its descendants.
--expected-head is accepted as an alias for --head. Unavailable source objects,
invalid input, exhausted resource bounds and cancellation refuse.
Exit 0: completed requested window; exit 2: no successful result.";
const MAX_JSON: usize = 2 * 1024 * 1024;

#[derive(Debug)]
struct Options {
    storage: PathBuf,
    tenant: TenantId,
    repository: RepositoryId,
    format: GitHashAlgorithm,
    reference: RefName,
    head: Option<RepositoryAuthorityHeadId>,
    query: RelatedOptions,
    refinement: Option<LiveRefinementOptions>,
}

pub fn run(args: &[String]) -> Result<(), String> {
    if args == ["--help"] {
        return emit(&mut std::io::stdout().lock(), USAGE);
    }
    let options = parse(args)?;
    let mut node = OneNode::open_existing(
        NodeConfig::new(options.storage.clone(), options.tenant, options.repository)
            .with_object_format(options.format),
    )
    .map_err(|error| error.to_string())?;
    let operation = (|| {
        node.bring_into_service_at_current_head()
            .map(|_| ())
            .map_err(|error| error.to_string())?;
        let request = fgit_cli::command_request_context(&node);
        let (head, report) = node
            .runtime()
            .block_on(node.read_related_source_in(
                &request,
                &options.reference,
                &Default::default(),
                options.head,
                &options.query,
            ))
            .map_err(|error| error.to_string())?;
        let live_refinement = match options.refinement {
            Some(ref_opts) => Some(
                node.refine_related_report_local_in(head, &report, ref_opts, &mut |_| {
                    !request.is_live()
                })
                .map_err(|error| error.to_string())?,
            ),
            None => None,
        };
        Ok((head, report, live_refinement))
    })();
    let cleanup = node.shutdown().err().map(|error| error.to_string());
    let (head, report, live_refinement) = match (operation, cleanup) {
        (Ok(answer), None) => answer,
        (Err(error), None) => return Err(error),
        (Ok(_), Some(error)) => return Err(format!("related node shutdown failed: {error}")),
        (Err(error), Some(cleanup)) => {
            return Err(format!("{error}; node shutdown also failed: {cleanup}"));
        }
    };
    emit(
        &mut std::io::stdout().lock(),
        &render_with_refinement(&options, head, &report, live_refinement.as_ref())?,
    )
}

fn parse(args: &[String]) -> Result<Options, String> {
    if args.len() < 3 {
        return Err(USAGE.into());
    }
    if args.len() > 80
        || args.iter().any(|value| value.len() > 8192)
        || args.iter().map(String::len).sum::<usize>() > 128 * 1024
    {
        return Err("related arguments exceed the bounded profile".into());
    }
    if args[0].is_empty() || args[0].len() > 4096 {
        return Err("invalid storage path".into());
    }
    let tenant = TenantId::from_hex(&args[1]).map_err(|_| "invalid tenant ID")?;
    let repository = RepositoryId::from_hex(&args[2]).map_err(|_| "invalid repository ID")?;
    let mut flags = BTreeMap::new();
    let mut seed_paths = Vec::new();
    let mut at = 3;
    while at < args.len() {
        let flag = args[at].as_str();
        at += 1;
        if !matches!(
            flag,
            "--trusted-local"
                | "--ref"
                | "--ref-hex"
                | "--path"
                | "--path-hex"
                | "--max-commits"
                | "--limit"
                | "--head"
                | "--expected-head"
                | "--object-format"
                | "--refine-mode"
                | "--refine-budget-ms"
                | "--celf-token-budget"
        ) {
            return Err(format!("unknown related option {flag:?}"));
        }
        let value = if flag == "--trusted-local" {
            ""
        } else {
            let value = args
                .get(at)
                .ok_or_else(|| format!("missing value for {flag}"))?;
            at += 1;
            value.as_str()
        };
        if matches!(flag, "--path" | "--path-hex") {
            seed_paths.push(if flag == "--path" {
                value.as_bytes().to_vec()
            } else {
                unhex(value, 4096)?
            });
        } else if flags.insert(flag, value).is_some() {
            return Err(format!("duplicate {flag}"));
        }
    }
    if !flags.contains_key("--trusted-local") {
        return Err("--trusted-local is required for local/ref-authorized history".into());
    }
    let reference = match (flags.get("--ref"), flags.get("--ref-hex")) {
        (Some(value), None) => value.as_bytes().to_vec(),
        (None, Some(value)) => unhex(value, 4096)?,
        _ => return Err("supply exactly one of --ref or --ref-hex".into()),
    };
    let reference = RefName::try_new(&reference).map_err(|_| "invalid reference bytes")?;
    if !reference.as_bytes().starts_with(b"refs/") {
        return Err("related source requires a refs/ reference".into());
    }
    let format = match flags.get("--object-format").copied().unwrap_or("sha1") {
        "sha1" => GitHashAlgorithm::Sha1,
        "sha256" => GitHashAlgorithm::Sha256,
        _ => return Err("object format must be sha1 or sha256".into()),
    };
    let head = match (flags.get("--head"), flags.get("--expected-head")) {
        (Some(_), Some(_)) => return Err("duplicate authority head selector".into()),
        (Some(value), None) | (None, Some(value)) => Some(parse_head(value)?),
        (None, None) => None,
    };
    let defaults = RelatedOptions::default();
    let query = RelatedOptions {
        seed_paths,
        max_commits: flags
            .get("--max-commits")
            .map_or(Ok(defaults.max_commits), |value| size(value))?,
        max_results: flags
            .get("--limit")
            .map_or(Ok(defaults.max_results), |value| size(value))?,
        limits: defaults.limits,
    };
    query.validate().map_err(|error| error.to_string())?;
    let refinement = if flags.contains_key("--refine-mode")
        || flags.contains_key("--refine-budget-ms")
        || flags.contains_key("--celf-token-budget")
    {
        let mode = match flags.get("--refine-mode").copied() {
            None => RefineMode::Hybrid,
            Some(raw) => RefineMode::parse(raw)
                .ok_or_else(|| "refine mode must be hybrid or lexical-only".to_owned())?,
        };
        let refine_budget_ms = match flags.get("--refine-budget-ms").copied() {
            None => DEFAULT_REFINE_BUDGET_MS,
            Some(raw) => raw
                .parse::<u64>()
                .ok()
                .filter(|&v| v <= MAX_REFINE_BUDGET_MS)
                .ok_or_else(|| {
                    format!("refine budget must be an integer in 0..={MAX_REFINE_BUDGET_MS}")
                })?,
        };
        let celf_token_budget = match flags.get("--celf-token-budget").copied() {
            None => None,
            Some(raw) => Some(
                raw.parse::<u64>()
                    .ok()
                    .filter(|&v| (1..=MAX_CELF_TOKEN_BUDGET).contains(&v))
                    .ok_or_else(|| {
                        format!(
                            "celf token budget must be an integer in 1..={MAX_CELF_TOKEN_BUDGET}"
                        )
                    })?,
            ),
        };
        Some(LiveRefinementOptions {
            mode,
            refine_budget_ms,
            celf_token_budget,
            ..LiveRefinementOptions::default()
        })
    } else {
        None
    };
    Ok(Options {
        storage: args[0].clone().into(),
        tenant,
        repository,
        format,
        reference,
        head,
        query,
        refinement,
    })
}

#[cfg(test)]
fn render(
    options: &Options,
    head: RepositoryAuthorityHeadId,
    report: &RelatedReport,
) -> Result<String, String> {
    render_with_refinement(options, head, report, None)
}

fn render_with_refinement(
    options: &Options,
    head: RepositoryAuthorityHeadId,
    report: &RelatedReport,
    live_refinement: Option<&RelatedLiveRefinement>,
) -> Result<String, String> {
    validate_report(options, head, report)?;
    let seeds = report
        .seed_paths
        .iter()
        .map(|path| quote(&hex(path)))
        .collect::<Vec<_>>()
        .join(",");
    let files = report.files.iter().map(|file| {
        let witnesses = file.witness_commits.iter().map(|id| quote(&id.to_string())).collect::<Vec<_>>().join(",");
        format!("{{\"path_hex\":{},\"blob\":{},\"mode\":{},\"shared_commits\":{},\"witness_commits\":[{witnesses}]}}",
            quote(&hex(&file.path)), quote(&file.blob.to_string()), quote(&format!("{:o}", file.mode)), file.shared_commits)
    }).collect::<Vec<_>>().join(",");
    let refinement_suffix = match live_refinement {
        Some(refinement) => format!(
            ",\"semantic_refinement\":{},\"refinement\":{}",
            refinement.semantic_refinement,
            render_related_refinement_json(refinement)
        ),
        None => String::new(),
    };
    let output = format!(
        concat!(
            "{{\"type\":\"source_related\",\"schema_version\":1,\"profile\":{},",
            "\"advisory\":true,\"read_only\":true,\"node_closed\":true,\"complete\":true,",
            "\"tenant_id\":{},\"repository_id\":{},\"object_format\":{},\"reference_hex\":{},",
            "\"snapshot_token\":{},\"source_head\":{},\"source_commit\":{},\"source_tree\":{},",
            "\"order\":\"shared-commits-descending-raw-path-ascending\",\"seed_paths_hex\":[{}],",
            "\"max_commits\":{},\"limit\":{},\"history_complete\":{},\"analyzed_commits\":{},",
            "\"visited_commits\":{},\"visited_trees\":{},\"visited_tree_entries\":{},",
            "\"work_units\":{},\"total_related_files\":{},\"results_truncated\":{},\"files\":[{}]{}}}"
        ),
        quote(PROFILE),
        quote(&options.tenant.to_string()),
        quote(&options.repository.to_string()),
        quote(options.format.as_str()),
        quote(&hex(options.reference.as_bytes())),
        quote(&head_token(head)),
        quote(&head.to_string()),
        quote(&report.tip.to_string()),
        quote(&report.tree.to_string()),
        seeds,
        options.query.max_commits,
        options.query.max_results,
        report.history_complete,
        report.analyzed_commits,
        report.visited_commits,
        report.visited_trees,
        report.visited_tree_entries,
        report.work_units,
        report.total_related_files,
        report.files.len() < report.total_related_files,
        files,
        refinement_suffix
    );
    if output.len() > MAX_JSON {
        return Err("related output exceeds the response byte limit".into());
    }
    Ok(output)
}

fn validate_report(
    options: &Options,
    head: RepositoryAuthorityHeadId,
    report: &RelatedReport,
) -> Result<(), String> {
    let valid_id = |id: GitOid| !id.is_zero() && id.algorithm() == options.format;
    let seeds: BTreeSet<_> = options.query.seed_paths.iter().cloned().collect();
    if options.head.is_some_and(|pin| pin != head)
        || !valid_id(report.tip)
        || !valid_id(report.tree)
        || report.seed_paths != seeds.into_iter().collect::<Vec<_>>()
        || report.files.len() != report.total_related_files.min(options.query.max_results)
        || report.analyzed_commits == 0
        || report.analyzed_commits > options.query.max_commits
        || report.visited_commits != report.analyzed_commits + usize::from(!report.history_complete)
        || (!report.history_complete && report.analyzed_commits != options.query.max_commits)
        || report.visited_commits > options.query.limits.max_commits
        || report.visited_tree_entries > options.query.limits.max_tree_entries
        || report.work_units == 0
        || report.work_units > options.query.limits.max_diff_work
        || report.files.windows(2).any(|rows| {
            rows[0].shared_commits < rows[1].shared_commits
                || (rows[0].shared_commits == rows[1].shared_commits
                    && rows[0].path >= rows[1].path)
        })
    {
        return Err("related source binding or accounting mismatch".into());
    }
    let mut paths = BTreeSet::new();
    for file in &report.files {
        let witnesses: BTreeSet<_> = file.witness_commits.iter().copied().collect();
        if !paths.insert(file.path.clone())
            || report.seed_paths.binary_search(&file.path).is_ok()
            || !valid_id(file.blob)
            || !matches!(file.mode, 0o100644 | 0o100755)
            || file.shared_commits == 0
            || file.shared_commits > report.analyzed_commits
            || file.shared_commits != file.witness_commits.len()
            || witnesses.len() != file.witness_commits.len()
            || file.witness_commits.iter().any(|id| !valid_id(*id))
        {
            return Err("invalid related file or native witness".into());
        }
        RelatedOptions {
            seed_paths: vec![file.path.clone()],
            ..options.query.clone()
        }
        .validate()
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

fn emit(output: &mut impl Write, text: &str) -> Result<(), String> {
    writeln!(output, "{text}")
        .and_then(|()| output.flush())
        .map_err(|error| format!("related output incomplete: {error}"))
}

#[cfg(test)]
mod tests;
