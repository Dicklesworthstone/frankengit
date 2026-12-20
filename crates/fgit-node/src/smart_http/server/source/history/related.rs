//! Exact cochange witnesses under the source-history read grant.

use super::super::retrieval::parse_live_refinement_fields;
use super::{
    ApiError, BTreeMap, BTreeSet, GitDaemonSessionDeadline, GitDaemonSessionWorkScaling,
    GitHashAlgorithm, LoopbackReceiveSession, MAX_REPLY_BYTES, OneNode, Output, RefVisibility,
    Reply, RepositoryAuthorityHeadId, Selection, Status, checkpoint, drive_request_while, failure,
    identity, number, parse_form, path_hex, quote, selection, valid_oid,
};
use crate::source_retrieval::context::refinement::{
    LiveRefinementOptions, RelatedLiveRefinement, render_related_refinement_json,
};
use fgit_forge::history::related::{MAX_SEEDS, PROFILE, RelatedOptions, RelatedReport};

#[derive(Debug)]
struct RelatedCommand {
    selection: Selection,
    options: RelatedOptions,
    refinement: Option<LiveRefinementOptions>,
}

impl RelatedCommand {
    fn parse(bytes: &[u8], format: GitHashAlgorithm) -> Result<Self, ApiError> {
        let mut fields = BTreeMap::new();
        let mut paths = Vec::new();
        for (name, value) in parse_form(bytes, 32)? {
            if name == "path_hex" {
                if paths.len() == MAX_SEEDS {
                    return Err(ApiError::bad("invalid_related_paths"));
                }
                paths.push(path_hex(&value)?);
                continue;
            }
            if !matches!(
                name.as_str(),
                "ref"
                    | "ref_hex"
                    | "object_format"
                    | "expected_head"
                    | "expected_commit"
                    | "max_commits"
                    | "limit"
                    | "max_tree_entries"
                    | "max_cached_bytes"
                    | "max_work_units"
                    | "max_metadata_bytes"
                    | "refine_mode"
                    | "refine_budget_ms"
                    | "celf_token_budget"
            ) {
                return Err(ApiError::bad("unknown_or_inapplicable_field"));
            }
            if fields.insert(name, value).is_some() {
                return Err(ApiError::bad("duplicate_field"));
            }
        }
        let selection = selection(&mut fields, format)?;
        let defaults = RelatedOptions::default();
        let mut limits = defaults.limits;
        limits.max_tree_entries = number(&mut fields, "max_tree_entries", limits.max_tree_entries)?;
        limits.max_cached_bytes = number(&mut fields, "max_cached_bytes", limits.max_cached_bytes)?;
        limits.max_diff_work = number(&mut fields, "max_work_units", limits.max_diff_work)?;
        limits.max_metadata_bytes =
            number(&mut fields, "max_metadata_bytes", limits.max_metadata_bytes)?;
        let options = RelatedOptions {
            seed_paths: paths,
            max_commits: number(&mut fields, "max_commits", defaults.max_commits)?,
            max_results: number(&mut fields, "limit", defaults.max_results)?,
            limits,
        };
        options
            .validate()
            .map_err(|_| ApiError::bad("invalid_related_options"))?;
        let refinement = parse_live_refinement_fields(&mut fields)?;
        Ok(Self {
            selection,
            options,
            refinement,
        })
    }
}

pub(super) fn execute(
    node: &OneNode,
    session: &LoopbackReceiveSession,
    bytes: &[u8],
    maximum_response: u64,
) -> Result<Reply, ApiError> {
    let command = RelatedCommand::parse(bytes, node.object_format)?;
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = node.authenticated_session_request_context(&deadline, session);
    let mut live = || !deadline.expired() && context.is_live();
    let (head, report) = drive_request_while(
        node,
        &context,
        node.read_related_source_in(
            &context,
            &command.selection.reference,
            &RefVisibility::new(),
            command.selection.expected_head,
            &command.options,
        ),
        &mut live,
    )
    .map_err(|error| {
        failure(
            error.is_snapshot_moved(),
            error.is_unavailable(),
            error.is_unpinned_continuation(),
            error.history_error(),
        )
    })?;
    let live_refinement = match command.refinement {
        Some(ref_opts) => Some(
            node.refine_related_report_local_in(head, &report, ref_opts, &mut |_| !live())
                .map_err(|_| ApiError::unavailable())?,
        ),
        None => None,
    };
    let maximum = usize::try_from(maximum_response)
        .unwrap_or(usize::MAX)
        .min(MAX_REPLY_BYTES);
    Ok(Reply {
        status: Status::Success,
        body: render_with_refinement(
            node,
            &command,
            head,
            &report,
            live_refinement.as_ref(),
            maximum,
            &mut live,
        )?,
        terminal: None,
    })
}

fn validate_report(
    report: &RelatedReport,
    options: &RelatedOptions,
    format: GitHashAlgorithm,
    live: &mut impl FnMut() -> bool,
) -> Result<(), ApiError> {
    options.validate().map_err(|_| ApiError::unavailable())?;
    let mut seeds = options.seed_paths.clone();
    seeds.sort();
    seeds.dedup();
    if !valid_oid(format, report.tip)
        || !valid_oid(format, report.tree)
        || report.seed_paths != seeds
        || report.analyzed_commits == 0
        || report.analyzed_commits > options.max_commits
        || report.analyzed_commits > options.limits.max_comparisons
        || report.visited_commits != report.analyzed_commits + usize::from(!report.history_complete)
        || (!report.history_complete && report.analyzed_commits != options.max_commits)
        || report.visited_commits > options.limits.max_commits
        || report.visited_tree_entries > options.limits.max_tree_entries
        || report.work_units == 0
        || report.work_units > options.limits.max_diff_work
        || report.files.len() != report.total_related_files.min(options.max_results)
        || report.total_related_files > report.work_units
    {
        return Err(ApiError::unavailable());
    }
    let mut paths = BTreeSet::new();
    for row in &report.files {
        checkpoint(live)?;
        if !valid_oid(format, row.blob)
            || !matches!(row.mode, 0o100644 | 0o100755)
            || row.path.is_empty()
            || row.path.len() > 4096
            || row.path.contains(&0)
            || row.path.split(|b| *b == b'/').count() > 64
            || row
                .path
                .split(|b| *b == b'/')
                .any(|part| part.is_empty() || matches!(part, b"." | b".."))
            || seeds.binary_search(&row.path).is_ok()
            || !paths.insert(&row.path)
            || row.shared_commits == 0
            || row.shared_commits > report.analyzed_commits
            || row.shared_commits != row.witness_commits.len()
        {
            return Err(ApiError::unavailable());
        }
        let mut witnesses = BTreeSet::new();
        for id in &row.witness_commits {
            checkpoint(live)?;
            if !valid_oid(format, *id) || !witnesses.insert(id) {
                return Err(ApiError::unavailable());
            }
        }
    }
    if report.files.windows(2).any(|pair| {
        pair[0].shared_commits < pair[1].shared_commits
            || (pair[0].shared_commits == pair[1].shared_commits && pair[0].path >= pair[1].path)
    }) {
        return Err(ApiError::unavailable());
    }
    Ok(())
}

#[cfg(test)]
fn render(
    node: &OneNode,
    command: &RelatedCommand,
    head: RepositoryAuthorityHeadId,
    report: &RelatedReport,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    render_with_refinement(node, command, head, report, None, maximum, live)
}

fn render_with_refinement(
    node: &OneNode,
    command: &RelatedCommand,
    head: RepositoryAuthorityHeadId,
    report: &RelatedReport,
    live_refinement: Option<&RelatedLiveRefinement>,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    validate_report(report, &command.options, node.object_format, live)?;
    let mut out = Output::new(maximum);
    identity(
        &mut out,
        node,
        &command.selection,
        head,
        report.tip,
        "source_related",
        live,
    )?;
    out.append(&format!(
        concat!(
            ",\"profile\":{},\"advisory\":true,\"order\":\"shared-commits-descending-raw-path-ascending\",",
            "\"source_tree\":{},\"max_commits\":{},\"limit\":{},\"analyzed_commits\":{},",
            "\"visited_commits\":{},\"visited_trees\":{},\"visited_tree_entries\":{},",
            "\"work_units\":{},\"history_complete\":{},\"total_related_files\":{},",
            "\"results_truncated\":{},\"seed_paths_hex\":["
        ),
        quote(PROFILE),
        quote(&report.tree.to_string()),
        command.options.max_commits,
        command.options.max_results,
        report.analyzed_commits,
        report.visited_commits,
        report.visited_trees,
        report.visited_tree_entries,
        report.work_units,
        report.history_complete,
        report.total_related_files,
        report.files.len() < report.total_related_files
    ))?;
    for (index, path) in report.seed_paths.iter().enumerate() {
        if index != 0 {
            out.append(",")?;
        }
        out.hex(path, live)?;
    }
    out.append("],\"files\":[")?;
    for (index, row) in report.files.iter().enumerate() {
        checkpoint(live)?;
        if index != 0 {
            out.append(",")?;
        }
        out.append("{\"path_hex\":")?;
        out.hex(&row.path, live)?;
        out.append(&format!(
            ",\"blob\":{},\"mode\":{},\"shared_commits\":{},\"witness_commits\":[",
            quote(&row.blob.to_string()),
            quote(&format!("{:06o}", row.mode)),
            row.shared_commits
        ))?;
        for (index, id) in row.witness_commits.iter().enumerate() {
            checkpoint(live)?;
            if index != 0 {
                out.append(",")?;
            }
            out.append(&quote(&id.to_string()))?;
        }
        out.append("]}")?;
    }
    out.append("]")?;
    if let Some(refinement) = live_refinement {
        out.append(&format!(
            ",\"semantic_refinement\":{},\"refinement\":",
            refinement.semantic_refinement
        ))?;
        out.append(&render_related_refinement_json(refinement))?;
    }
    out.append("}")?;
    out.finish(live)
}

#[cfg(test)]
mod tests;
