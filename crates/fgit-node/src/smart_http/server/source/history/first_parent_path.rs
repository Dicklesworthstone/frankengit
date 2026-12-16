//! Exact-path first-parent pages over the existing authenticated log route.

use super::{
    ApiError, BTreeMap, Command, FirstParentPathOptions, GitHashAlgorithm, HistoryLimits,
    LogOptions, OneNode, Output, RepositoryAuthorityHeadId, Selection, check_selection, checkpoint,
    commit, identity, number, path_hex, quote,
};
use fgit_forge::history::first_parent::path::{FirstParentPathCursor, FirstParentPathPage};

pub(super) fn parse(
    fields: &mut BTreeMap<String, String>,
    selection: &Selection,
    format: GitHashAlgorithm,
) -> Result<Option<FirstParentPathOptions>, ApiError> {
    if !fields.contains_key("first_parent") || !fields.contains_key("path_hex") {
        return Ok(None);
    }
    if fields.remove("first_parent").as_deref() != Some("true")
        || ["after", "message_contains", "message_contains_hex"]
            .iter()
            .any(|name| fields.contains_key(*name))
    {
        return Err(ApiError::bad("invalid_first_parent_path_profile"));
    }
    let path = path_hex(
        &fields
            .remove("path_hex")
            .ok_or_else(|| ApiError::bad("invalid_history_path"))?,
    )?;
    let cursor = fields
        .remove("cursor")
        .map(|value| {
            FirstParentPathCursor::decode(&value)
                .map_err(|_| ApiError::bad("invalid_first_parent_path_cursor"))
        })
        .transpose()?;
    if cursor.as_ref().is_some_and(|cursor| {
        cursor.path != path
            || cursor.reference != selection.reference
            || cursor.tip.algorithm() != format
            || selection
                .expected_head
                .is_some_and(|head| head != cursor.source_head)
            || selection
                .expected_commit
                .is_some_and(|tip| tip != cursor.tip)
    }) {
        return Err(ApiError::bad("first_parent_cursor_selection_mismatch"));
    }
    let mut limits = HistoryLimits::default();
    limits.max_commits = number(fields, "max_commits", limits.max_commits)?;
    limits.max_edges = number(fields, "max_edges", limits.max_edges)?;
    limits.max_metadata_bytes = number(fields, "max_metadata_bytes", limits.max_metadata_bytes)?;
    limits.max_tree_entries = number(fields, "max_tree_entries", limits.max_tree_entries)?;
    limits.max_cached_bytes = number(fields, "max_cached_bytes", limits.max_cached_bytes)?;
    let options = FirstParentPathOptions {
        path,
        cursor,
        limit: number(fields, "limit", LogOptions::default().limit)?,
        limits,
    };
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_history_limits"))?;
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    Ok(Some(options))
}

fn validate_page(
    selection: &Selection,
    options: &FirstParentPathOptions,
    head: RepositoryAuthorityHeadId,
    page: &FirstParentPathPage,
    format: GitHashAlgorithm,
) -> Result<(), ApiError> {
    check_selection(selection, head, page.tip, format)?;
    page.validate(options)
        .map_err(|_| ApiError::unavailable())?;
    if options
        .cursor
        .as_ref()
        .is_some_and(|cursor| cursor.reference != selection.reference || cursor.source_head != head)
    {
        return Err(ApiError::unavailable());
    }
    Ok(())
}

pub(super) fn render(
    node: &OneNode,
    command: &Command,
    head: RepositoryAuthorityHeadId,
    page: &FirstParentPathPage,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    let options = command
        .first_parent_path
        .as_ref()
        .ok_or_else(ApiError::unavailable)?;
    validate_page(&command.selection, options, head, page, node.object_format)?;
    let mut out = Output::new(maximum);
    identity(
        &mut out,
        node,
        &command.selection,
        head,
        page.tip,
        "source_first_parent_path_log",
        live,
    )?;
    out.append(",\"path_hex\":")?;
    out.hex(&page.path, live)?;
    let cursor = page
        .continuation(head, &command.selection.reference)
        .map_or_else(|| "null".to_owned(), |cursor| quote(&cursor.encode()));
    out.append(&format!(
        concat!(
            ",\"profile\":\"first-parent-path-prefix-v1\",\"ordering\":\"stored-first-parent-v1\",",
            "\"path_selection\":\"changed-against-first-parent-v1\",",
            "\"history_simplified\":false,\"renames_followed\":false,",
            "\"page_complete\":true,\"after\":{},\"limit\":{},\"root_reached\":{},",
            "\"scanned_commits\":{},\"visited_commits\":{},\"visited_parent_edges\":{},",
            "\"metadata_bytes\":{},\"tree_entries\":{},\"cached_bytes\":{},",
            "\"next_cursor\":{},\"commits\":["
        ),
        page.after,
        options.limit,
        page.root_reached,
        page.scanned_commits,
        page.visited_commits,
        page.visited_parent_edges,
        page.metadata_bytes,
        page.tree_entries,
        page.cached_bytes,
        cursor,
    ))?;
    for (index, row) in page.commits.iter().enumerate() {
        if index != 0 {
            out.append(",")?;
        }
        commit(&mut out, row, node.object_format, live)?;
    }
    out.append("]}")?;
    out.finish(live)
}

#[cfg(test)]
mod tests;
