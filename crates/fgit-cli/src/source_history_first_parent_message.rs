//! CLI selection and reporting for recent byte-exact message matches.
use super::{
    BTreeMap, FirstParentMessageOptions, FirstParentMessagePage, GitHashAlgorithm, HistoryLimits,
    Options, Query, RefName, RepositoryAuthorityHeadId, append, header, hex, quote, records, size,
};
use fgit_forge::history::first_parent::message::{
    DEFAULT_MESSAGE_SCAN_LIMIT, FirstParentMessageCursor,
};

pub(super) fn parse(
    flags: &BTreeMap<&str, &str>,
    reference: &RefName,
    format: GitHashAlgorithm,
    head: Option<RepositoryAuthorityHeadId>,
    limits: HistoryLimits,
    limit: usize,
    message_contains: Vec<u8>,
) -> Result<Query, String> {
    if flags.contains_key("--after") {
        return Err("first-parent message search uses --cursor for continuation".into());
    }
    let cursor = flags
        .get("--cursor")
        .map(|value| FirstParentMessageCursor::decode(value))
        .transpose()
        .map_err(|err| err.to_string())?;
    if let Some(cursor) = &cursor
        && (cursor.position.reference != *reference
            || cursor.position.tip.algorithm() != format
            || head.is_some_and(|head| head != cursor.position.source_head))
    {
        return Err("first-parent message cursor source mismatch".into());
    }
    let scan_limit = flags
        .get("--scan-limit")
        .map_or(Ok(DEFAULT_MESSAGE_SCAN_LIMIT), |value| size(value))?;
    let query = FirstParentMessageOptions {
        message_contains,
        cursor,
        limits,
        limit,
        scan_limit,
    };
    query.validate().map_err(|err| err.to_string())?;
    Ok(Query::FirstParentMessage(query))
}

pub(super) fn render(
    options: &Options,
    head: RepositoryAuthorityHeadId,
    page: &FirstParentMessagePage,
) -> Result<String, String> {
    let Query::FirstParentMessage(query) = &options.query else {
        return Err("first-parent message operation mismatch".into());
    };
    page.validate(query).map_err(|err| err.to_string())?;
    if query.cursor.as_ref().is_some_and(|cursor| {
        cursor.position.source_head != head || cursor.position.reference != options.reference
    }) {
        return Err("first-parent message source binding mismatch".into());
    }
    let cursor = page
        .continuation(head, &options.reference)
        .map_or_else(|| "null".to_owned(), |cursor| quote(&cursor.encode()));
    let mut out = format!(
        concat!(
            "{{\"type\":\"commit_history\",\"profile\":\"first-parent-message-prefix-v1\",",
            "\"scope\":\"first_parent_matching_message\",{},\"message_selection\":\"byte-exact-contains-v1\",",
            "\"message_contains_hex\":{},\"after\":{},\"limit\":{},\"root_reached\":{},",
            "\"scan_limit\":{},\"stop_reason\":{},\"scanned_commits\":{},\"visited_commits\":{},\"visited_parent_edges\":{},",
            "\"metadata_bytes\":{},\"next_cursor\":{},\"commits\":"
        ),
        header(options, head, page.tip)?,
        quote(&hex(&query.message_contains)),
        page.after,
        query.limit,
        page.root_reached,
        query.scan_limit,
        quote(page.stop_reason(query)),
        page.visited_commits - page.after,
        page.visited_commits,
        page.visited_parent_edges,
        page.metadata_bytes,
        cursor,
    );
    append(&mut out, &records(options, &page.commits)?)?;
    out.push('}');
    Ok(out)
}
