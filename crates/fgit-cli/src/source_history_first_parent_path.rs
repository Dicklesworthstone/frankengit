//! CLI selection and reporting for bounded first-parent file/directory history.
use super::{
    BTreeMap, FirstParentPathOptions, FirstParentPathPage, GitHashAlgorithm, HistoryLimits,
    Options, Query, RefName, RepositoryAuthorityHeadId, append, header, hex, quote, records, unhex,
};
#[cfg(test)]
use super::{GitOid, HistoryCommit, head_token, parse_head};
use fgit_forge::history::first_parent::path::FirstParentPathCursor;

pub(super) fn parse(
    flags: &BTreeMap<&str, &str>,
    reference: &RefName,
    format: GitHashAlgorithm,
    head: Option<RepositoryAuthorityHeadId>,
    limits: HistoryLimits,
    limit: usize,
) -> Result<Query, String> {
    if flags.contains_key("--after") {
        return Err("--first-parent cannot combine with --after; retain its cursor".into());
    }
    let path = match (flags.get("--path"), flags.get("--path-hex")) {
        (Some(path), None) => path.as_bytes().to_vec(),
        (None, Some(path)) => unhex(path, 4096)?,
        _ => return Err("supply exactly one of --path or --path-hex".into()),
    };
    let cursor = flags
        .get("--cursor")
        .map(|value| {
            FirstParentPathCursor::decode(value)
                .map_err(|_| "invalid or noncanonical first-parent path cursor".to_owned())
        })
        .transpose()?;
    if let Some(cursor) = &cursor {
        if cursor.reference != *reference || cursor.tip.algorithm() != format || cursor.path != path
        {
            return Err(
                "first-parent path cursor reference, path or object format mismatch".into(),
            );
        }
        if head.is_some_and(|head| head != cursor.source_head) {
            return Err("first-parent path cursor authority head mismatch".into());
        }
    }
    let options = FirstParentPathOptions {
        path,
        cursor,
        limit,
        limits,
    };
    options.validate().map_err(|error| error.to_string())?;
    Ok(Query::FirstParentPath(options))
}

pub(super) fn render(
    options: &Options,
    head: RepositoryAuthorityHeadId,
    page: &FirstParentPathPage,
) -> Result<String, String> {
    let Query::FirstParentPath(query) = &options.query else {
        return Err("first-parent path history operation mismatch".into());
    };
    page.validate(query).map_err(|error| error.to_string())?;
    if query.cursor.as_ref().is_some_and(|cursor| {
        cursor.source_head != head
            || cursor.reference != options.reference
            || cursor.tip != page.tip
    }) {
        return Err("first-parent path history source binding mismatch".into());
    }
    let header = header(options, head, page.tip)?;
    let entries = records(options, &page.commits)?;
    let cursor = page
        .continuation(head, &options.reference)
        .map_or_else(|| "null".to_owned(), |cursor| quote(&cursor.encode()));
    let mut out = format!(
        concat!(
            "{{\"type\":\"commit_history\",\"profile\":\"first-parent-path-prefix-v1\",",
            "\"scope\":\"first_parent_path_changes\",\"order\":\"first-parent-stored-order\",",
            "\"path_selection\":\"changed-against-first-parent-v1\",\"path_hex\":{},",
            "\"history_simplified\":false,\"renames_followed\":false,{header},",
            "\"after\":{},\"limit\":{},\"root_reached\":{},\"scanned_commits\":{},",
            "\"visited_commits\":{},\"visited_parent_edges\":{},\"metadata_bytes\":{},",
            "\"tree_entries\":{},\"cached_bytes\":{},\"next_cursor\":{cursor},\"commits\":"
        ),
        quote(&hex(&page.path)),
        page.after,
        query.limit,
        page.root_reached,
        page.scanned_commits,
        page.visited_commits,
        page.visited_parent_edges,
        page.metadata_bytes,
        page.tree_entries,
        page.cached_bytes,
        header = header,
        cursor = cursor,
    );
    append(&mut out, &entries)?;
    out.push('}');
    Ok(out)
}

#[cfg(test)]
#[path = "source_history_first_parent_path_tests.rs"]
mod tests;
