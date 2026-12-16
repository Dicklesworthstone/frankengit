//! Literal message search over bounded pages of an authenticated first-parent chain.

use super::{
    ApiError, BTreeMap, FirstParentMessageOptions, GitHashAlgorithm, LogOptions, OneNode, Output,
    RepositoryAuthorityHeadId, Selection, check_selection, checkpoint, commit, first_parent,
    identity, number, quote, take_message,
};
use fgit_forge::history::first_parent::message::{
    DEFAULT_MESSAGE_SCAN_LIMIT, FirstParentMessageCursor, FirstParentMessagePage,
};

pub(super) fn parse(
    fields: &mut BTreeMap<String, String>,
    selection: &Selection,
    format: GitHashAlgorithm,
) -> Result<Option<FirstParentMessageOptions>, ApiError> {
    if !fields.contains_key("first_parent")
        || !(fields.contains_key("message_contains") || fields.contains_key("message_contains_hex"))
    {
        return Ok(None);
    }
    if fields.remove("first_parent").as_deref() != Some("true") {
        return Err(ApiError::bad("invalid_first_parent_profile"));
    }
    let message_contains =
        take_message(fields)?.ok_or_else(|| ApiError::bad("invalid_message_contains"))?;
    let cursor = fields
        .remove("cursor")
        .map(|value| {
            FirstParentMessageCursor::decode(&value)
                .map_err(|_| ApiError::bad("invalid_first_parent_message_cursor"))
        })
        .transpose()?;
    if let Some(cursor) = &cursor {
        first_parent::check_cursor_selection(&cursor.position, selection, format)?;
    }
    let options = FirstParentMessageOptions {
        message_contains,
        cursor,
        limit: number(fields, "limit", LogOptions::default().limit)?,
        scan_limit: number(fields, "scan_limit", DEFAULT_MESSAGE_SCAN_LIMIT)?,
        limits: first_parent::commit_limits(fields)?,
    };
    if !fields.is_empty() {
        return Err(ApiError::bad("unknown_or_inapplicable_field"));
    }
    options
        .validate()
        .map_err(|_| ApiError::bad("invalid_first_parent_message_query"))?;
    Ok(Some(options))
}

pub(super) fn render(
    node: &OneNode,
    selection: &Selection,
    options: &FirstParentMessageOptions,
    head: RepositoryAuthorityHeadId,
    page: &FirstParentMessagePage,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    checkpoint(live)?;
    check_selection(selection, head, page.tip, node.object_format)?;
    page.validate(options)
        .map_err(|_| ApiError::unavailable())?;
    if options.cursor.as_ref().is_some_and(|cursor| {
        cursor.position.reference != selection.reference || cursor.position.source_head != head
    }) {
        return Err(ApiError::unavailable());
    }
    let mut out = Output::new(maximum);
    identity(
        &mut out,
        node,
        selection,
        head,
        page.tip,
        "source_first_parent_message_log",
        live,
    )?;
    out.append(",\"message_contains_hex\":")?;
    out.hex(&options.message_contains, live)?;
    let cursor = page
        .continuation(head, &selection.reference)
        .map_or_else(|| "null".to_owned(), |cursor| quote(&cursor.encode()));
    out.append(&format!(
        concat!(
            ",\"profile\":\"first-parent-message-prefix-v1\",\"scope\":\"first_parent_matching_message\",",
            "\"ordering\":\"stored-first-parent-v1\",\"message_selection\":\"byte-exact-contains-v1\",",
            "\"page_complete\":true,\"after\":{},\"limit\":{},\"scan_limit\":{},\"root_reached\":{},",
            "\"stop_reason\":{},\"scanned_commits\":{},\"visited_commits\":{},\"visited_parent_edges\":{},",
            "\"metadata_bytes\":{},\"next_cursor\":{},\"commits\":["
        ),
        page.after, options.limit, options.scan_limit, page.root_reached, quote(page.stop_reason(options)),
        page.visited_commits - page.after, page.visited_commits, page.visited_parent_edges,
        page.metadata_bytes, cursor,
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
