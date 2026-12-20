//! Advisory first-parent co-change evidence behind the existing history grant.
//! Current-source/path-scoped credentials cannot widen into historical reads.
use super::{
    NodeTools, Object, RepositoryAuthorityHeadId, Tool, ToolError, Value, head, hex, json, object,
    require_fields, string, text, unhex,
};
#[cfg(test)]
use super::{head_token, parse_head};
use fgit_forge::history::HistoryError;
use fgit_forge::history::related::{PROFILE, RelatedOptions, RelatedReport};
use fgit_node::source_retrieval::context::refinement::{
    DEFAULT_REFINE_BUDGET_MS, LiveRefinementOptions, MAX_CELF_TOKEN_BUDGET, MAX_REFINE_BUDGET_MS,
    RefineMode, render_related_refinement_json,
};
use fgit_types::{GitHashAlgorithm, GitOid, RefName};
use std::collections::BTreeSet;

pub(super) const NAME: &str = "frankengit_source_related";
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Recommend current regular source files observed changing with exact seed paths in a bounded first-parent history window. Explain scores with native commit witnesses, raw-path tie breaks and work counters. Advisory co-change, not semantic similarity, rename inference or authorization. Requires source-history access; current-source/path-scoped grants do not suffice.",
        schema: input_schema(),
    }
}

struct Query {
    reference: RefName,
    expected_head: Option<RepositoryAuthorityHeadId>,
    expected_commit: Option<GitOid>,
    options: RelatedOptions,
    refinement: Option<LiveRefinementOptions>,
}

fn bound(args: &Object, name: &str, default: usize, maximum: usize) -> Result<usize, ToolError> {
    let value = args
        .get(name)
        .map(|value| {
            value
                .unsigned()
                .ok_or(ToolError::invalid("invalid_related_limit"))
        })
        .transpose()?
        .unwrap_or(default as u64);
    let value = usize::try_from(value).map_err(|_| ToolError::invalid("invalid_related_limit"))?;
    if value == 0 || value > maximum {
        return Err(ToolError::invalid("invalid_related_limit"));
    }
    Ok(value)
}

fn parse(args: &Object, format: GitHashAlgorithm) -> Result<Query, ToolError> {
    require_fields(
        args,
        &[
            "reference",
            "reference_hex",
            "paths_hex",
            "expected_head",
            "expected_commit",
            "max_commits",
            "limit",
            "refine_mode",
            "refine_budget_ms",
            "celf_token_budget",
        ],
    )?;
    let reference = match (string(args, "reference")?, string(args, "reference_hex")?) {
        (Some(value), None) if value.len() <= 4096 => value.as_bytes().to_vec(),
        (None, Some(value)) => unhex(value, 4096)?,
        _ => return Err(ToolError::invalid("exactly_one_reference_required")),
    };
    if !reference.starts_with(b"refs/") {
        return Err(ToolError::invalid("invalid_reference"));
    }
    let reference =
        RefName::try_new(&reference).map_err(|_| ToolError::invalid("invalid_reference"))?;
    let Some(Value::Array(paths)) = args.get("paths_hex") else {
        return Err(ToolError::invalid("related_paths_required"));
    };
    if paths.is_empty() || paths.len() > 16 {
        return Err(ToolError::invalid("invalid_related_paths"));
    }
    let seed_paths = paths
        .iter()
        .map(|value| {
            unhex(
                value
                    .text()
                    .ok_or(ToolError::invalid("invalid_related_paths"))?,
                4096,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let defaults = RelatedOptions::default();
    let options = RelatedOptions {
        seed_paths,
        max_commits: bound(args, "max_commits", defaults.max_commits, 100)?,
        max_results: bound(args, "limit", defaults.max_results, 32)?,
        limits: defaults.limits,
    };
    options
        .validate()
        .map_err(|_| ToolError::invalid("invalid_related_options"))?;
    let expected_head = head(args, 0)?;
    let expected_commit = string(args, "expected_commit")?
        .map(|value| {
            if value.len() != format.digest_len() * 2 {
                return Err(ToolError::invalid("invalid_commit_pin"));
            }
            unhex(value, format.digest_len())?;
            let id = GitOid::from_hex(format, value)
                .map_err(|_| ToolError::invalid("invalid_commit_pin"))?;
            if id.is_zero() {
                return Err(ToolError::invalid("invalid_commit_pin"));
            }
            Ok(id)
        })
        .transpose()?;
    let refinement = if args.contains_key("refine_mode")
        || args.contains_key("refine_budget_ms")
        || args.contains_key("celf_token_budget")
    {
        let mode = match string(args, "refine_mode")? {
            None => RefineMode::Hybrid,
            Some(raw) => RefineMode::parse(raw).ok_or(ToolError::invalid("invalid_refine_mode"))?,
        };
        let refine_budget_ms = match args.get("refine_budget_ms") {
            None => DEFAULT_REFINE_BUDGET_MS,
            Some(val) => val
                .unsigned()
                .filter(|&v| v <= MAX_REFINE_BUDGET_MS)
                .ok_or(ToolError::invalid("invalid_refine_budget_ms"))?,
        };
        let celf_token_budget = match args.get("celf_token_budget") {
            None => None,
            Some(val) => Some(
                val.unsigned()
                    .filter(|&v| (1..=MAX_CELF_TOKEN_BUDGET).contains(&v))
                    .ok_or(ToolError::invalid("invalid_celf_token_budget"))?,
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
    Ok(Query {
        reference,
        expected_head,
        expected_commit,
        options,
        refinement,
    })
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.source() {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let query = parse(args, backend.options.format)?;
    let request = backend.command_context();
    let (head, report) = backend
        .node
        .runtime()
        .block_on(backend.node.read_related_source_in(
            &request,
            &query.reference,
            &Default::default(),
            query.expected_head,
            &query.options,
        ))
        .map_err(|error| {
            if error.is_snapshot_moved() {
                ToolError::failed("snapshot_moved")
            } else if error.is_unavailable() {
                ToolError::failed("reference_unavailable")
            } else {
                match error.history_error() {
                    Some(HistoryError::InvalidOptions) => {
                        ToolError::invalid("invalid_related_options")
                    }
                    Some(HistoryError::Budget(_)) => ToolError::failed("resource_limit"),
                    Some(HistoryError::Source(
                        fgit_forge::preparation::MergeSourceError::Cancelled,
                    )) => ToolError::failed("read_cancelled"),
                    _ => ToolError::failed("related_read_failed"),
                }
            }
        })?;
    let mut result = backend.header(head);
    result.extend(output(backend.options.format, &query, head, &report)?);
    if let Some(ref_opts) = query.refinement {
        let live_ref = backend
            .node
            .refine_related_report_local_in(head, &report, ref_opts, &mut |_| !request.is_live())
            .map_err(|_| ToolError::failed("related_refinement_failed"))?;
        let rendered = render_related_refinement_json(&live_ref);
        let ref_val = json::parse_with(
            rendered.as_bytes(),
            json::Limits {
                input: MAX_RESPONSE_BYTES,
                depth: 16,
                nodes: 1 << 16,
                items: 8_192,
                string: 65_536,
            },
        )
        .map_err(|_| ToolError::failed("invalid_related_report"))?;
        result.insert(
            "semantic_refinement".into(),
            Value::Bool(live_ref.semantic_refinement),
        );
        result.insert("refinement".into(), ref_val);
    }
    let result = Value::Object(result);
    result
        .encode(MAX_RESPONSE_BYTES)
        .map_err(|_| ToolError::failed("related_response_limit"))?;
    Ok(result)
}

fn output(
    format: GitHashAlgorithm,
    query: &Query,
    head: RepositoryAuthorityHeadId,
    report: &RelatedReport,
) -> Result<Object, ToolError> {
    if query.expected_head.is_some_and(|pin| pin != head) {
        return Err(ToolError::failed("snapshot_moved"));
    }
    if query.expected_commit.is_some_and(|pin| pin != report.tip) {
        return Err(ToolError::failed("source_commit_moved"));
    }
    let invalid = || ToolError::failed("invalid_related_report");
    let valid_id = |id: GitOid| !id.is_zero() && id.algorithm() == format;
    let seeds: BTreeSet<_> = query.options.seed_paths.iter().cloned().collect();
    if !valid_id(report.tip)
        || !valid_id(report.tree)
        || report.seed_paths != seeds.into_iter().collect::<Vec<_>>()
        || report.files.len() != report.total_related_files.min(query.options.max_results)
        || report.analyzed_commits == 0
        || report.analyzed_commits > query.options.max_commits
        || report.visited_commits != report.analyzed_commits + usize::from(!report.history_complete)
        || (!report.history_complete && report.analyzed_commits != query.options.max_commits)
        || report.visited_commits > query.options.limits.max_commits
        || report.visited_tree_entries > query.options.limits.max_tree_entries
        || report.work_units == 0
        || report.work_units > query.options.limits.max_diff_work
        || report.files.windows(2).any(|rows| {
            rows[0].shared_commits < rows[1].shared_commits
                || (rows[0].shared_commits == rows[1].shared_commits
                    && rows[0].path >= rows[1].path)
        })
    {
        return Err(invalid());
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
            return Err(invalid());
        }
        RelatedOptions {
            seed_paths: vec![file.path.clone()],
            ..query.options.clone()
        }
        .validate()
        .map_err(|_| invalid())?;
    }
    let files = report
        .files
        .iter()
        .map(|file| {
            object([
                ("path_hex", text(hex(&file.path))),
                ("blob", text(file.blob.to_string())),
                ("mode", text(format!("{:o}", file.mode))),
                ("shared_commits", text(file.shared_commits.to_string())),
                (
                    "witness_commits",
                    Value::Array(
                        file.witness_commits
                            .iter()
                            .map(|id| text(id.to_string()))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();
    let Value::Object(fields) = object([
        ("type", text("source_related")),
        ("profile", text(PROFILE)),
        ("advisory", Value::Bool(true)),
        ("complete", Value::Bool(true)),
        ("reference_hex", text(hex(query.reference.as_bytes()))),
        ("source_commit", text(report.tip.to_string())),
        ("source_tree", text(report.tree.to_string())),
        (
            "seed_paths_hex",
            Value::Array(
                report
                    .seed_paths
                    .iter()
                    .map(|path| text(hex(path)))
                    .collect(),
            ),
        ),
        (
            "order",
            text("shared-commits-descending-raw-path-ascending"),
        ),
        ("max_commits", text(query.options.max_commits.to_string())),
        ("limit", text(query.options.max_results.to_string())),
        (
            "analyzed_commits",
            text(report.analyzed_commits.to_string()),
        ),
        ("visited_commits", text(report.visited_commits.to_string())),
        ("visited_trees", text(report.visited_trees.to_string())),
        (
            "visited_tree_entries",
            text(report.visited_tree_entries.to_string()),
        ),
        ("work_units", text(report.work_units.to_string())),
        ("history_complete", Value::Bool(report.history_complete)),
        (
            "total_related_files",
            text(report.total_related_files.to_string()),
        ),
        (
            "results_truncated",
            Value::Bool(report.files.len() < report.total_related_files),
        ),
        ("files", Value::Array(files)),
    ]) else {
        unreachable!()
    };
    Ok(fields)
}

fn input_schema() -> Value {
    let bytes = object([
        ("type", text("string")),
        ("pattern", text("^(?:[0-9a-f]{2})+$")),
        ("maxLength", json::number(8192)),
    ]);
    object([
        ("type", text("object")),
        (
            "properties",
            object([
                (
                    "reference",
                    object([
                        ("type", text("string")),
                        ("maxLength", json::number(4096)),
                        ("pattern", text("^refs/")),
                    ]),
                ),
                ("reference_hex", bytes.clone()),
                (
                    "paths_hex",
                    object([
                        ("type", text("array")),
                        ("minItems", json::number(1)),
                        ("maxItems", json::number(16)),
                        ("items", bytes),
                    ]),
                ),
                (
                    "expected_head",
                    object([("type", text("string")), ("maxLength", json::number(140))]),
                ),
                (
                    "expected_commit",
                    object([
                        ("type", text("string")),
                        ("pattern", text("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")),
                    ]),
                ),
                ("max_commits", integer_schema(64, 100)),
                ("limit", integer_schema(10, 32)),
                (
                    "refine_mode",
                    object([
                        ("type", text("string")),
                        (
                            "enum",
                            Value::Array(vec![text("hybrid"), text("lexical-only")]),
                        ),
                    ]),
                ),
                (
                    "refine_budget_ms",
                    object([
                        ("type", text("integer")),
                        ("minimum", json::number(0)),
                        ("maximum", json::number(MAX_REFINE_BUDGET_MS)),
                    ]),
                ),
                (
                    "celf_token_budget",
                    object([
                        ("type", text("integer")),
                        ("minimum", json::number(1)),
                        ("maximum", json::number(MAX_CELF_TOKEN_BUDGET)),
                    ]),
                ),
            ]),
        ),
        ("required", Value::Array(vec![text("paths_hex")])),
        ("additionalProperties", Value::Bool(false)),
        (
            "oneOf",
            Value::Array(vec![
                object([("required", Value::Array(vec![text("reference")]))]),
                object([("required", Value::Array(vec![text("reference_hex")]))]),
            ]),
        ),
    ])
}
fn integer_schema(default: u64, maximum: u64) -> Value {
    object([
        ("type", text("integer")),
        ("minimum", json::number(1)),
        ("maximum", json::number(maximum)),
        ("default", json::number(default)),
    ])
}

#[cfg(test)]
mod tests;
