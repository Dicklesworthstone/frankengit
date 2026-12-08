//! Read-only native commit-DAG pages and exact line ancestry. Native author
//! and signature fields remain untrusted metadata, never authenticated identity.
#[cfg(test)]
mod first_parent_path_tests;
#[cfg(test)]
mod first_parent_tests;
#[cfg(test)]
mod message_tests;
mod output;
#[cfg(test)]
mod tests;

use super::*;
use fgit_forge::history::first_parent::path::{
    FirstParentPathCursor, FirstParentPathOptions, MAX_FIRST_PARENT_PATH_CURSOR_BYTES,
};
use fgit_forge::history::first_parent::{FirstParentCursor, FirstParentOptions};
use fgit_forge::history::message::{MAX_MESSAGE_CONTAINS_BYTES, MessageLogOptions};
use fgit_forge::history::path::PathLogOptions;
use fgit_forge::history::{BlameOptions, HistoryError, HistoryLimits, LogOptions};
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

pub(super) const LOG: &str = "frankengit_source_log";
pub(super) const BLAME: &str = "frankengit_source_blame";
const MAX_LOG_PAGE: usize = 20;
const MAX_BLAME_LINES: usize = 200;
const MAX_CONTENT_BYTES: usize = 64 * 1024;
const MAX_METADATA_BYTES: usize = 128 * 1024;
const MAX_RESULT_BYTES: usize = 2 * 1024 * 1024;

pub(super) fn tools() -> Vec<Tool> {
    vec![
        Tool {
            name: LOG,
            description: "Page a visible ref's complete bounded DAG, exact path_hex changes, literal message_contains/message_contains_hex matches, or explicit first_parent:true recent history. First-parent with path_hex reads bounded file/directory changes against the first parent; its distinct cursor binds the exact path and counts chain positions, including nonmatches. Visited work includes skipped prefix and comparison lookahead; exhaustion refuses. Message search is case-sensitive bytes in commit messages only, filtered before pagination, with every examined body charged to the 128 KiB metadata budget; it cannot combine with path or first-parent. First-parent uses its cursor; other nonzero offsets require expected_head. Exact commit bytes and parent order; author headers are not authentication.",
            schema: input_schema(false),
        },
        Tool {
            name: BLAME,
            description: "Read a bounded line range with exact same-path ancestry across all merge parents. Demand-driven traversal follows only the selected lines and reports visited commits explicitly. Byte-exact content and native origin IDs; no rename/whitespace guesses or human-authorship claims. Continuation requires the same snapshot.",
            schema: input_schema(true),
        },
    ]
}
struct Query {
    reference: RefName,
    expected_head: Option<RepositoryAuthorityHeadId>,
    expected_commit: Option<GitOid>,
    limits: HistoryLimits,
    after: usize,
    limit: usize,
    /// Blame's file; its presence selects blame.
    path: Option<Vec<u8>>,
    /// Log's optional exact-path filter.
    log_path: Option<Vec<u8>>,
    /// Log's optional byte-exact message predicate, applied before pagination.
    message: Option<Vec<u8>>,
    /// Explicit recent-history profile; its cursor owns the continuation pin.
    first_parent: Option<FirstParentOptions>,
    /// Exact path on the bounded first-parent prefix, with a path-bound cursor.
    first_parent_path: Option<FirstParentPathOptions>,
}
fn bound(args: &Object, field: &str, default: usize, max: usize) -> Result<usize, ToolError> {
    let value = args
        .get(field)
        .map(|value| {
            value
                .unsigned()
                .ok_or(ToolError::invalid("invalid_history_limit"))
        })
        .transpose()?
        .unwrap_or(default as u64);
    let value = usize::try_from(value).map_err(|_| ToolError::invalid("invalid_history_limit"))?;
    if value == 0 || value > max {
        return Err(ToolError::invalid("invalid_history_limit"));
    }
    Ok(value)
}
fn parse(args: &Object, blame: bool, format: GitHashAlgorithm) -> Result<Query, ToolError> {
    require_fields(
        args,
        if blame {
            &[
                "reference",
                "reference_hex",
                "path_hex",
                "first_line",
                "limit",
                "expected_head",
                "expected_commit",
                "max_commits",
                "max_blob_bytes",
                "max_diff_work",
            ]
        } else {
            &[
                "reference",
                "reference_hex",
                "after",
                "limit",
                "expected_head",
                "expected_commit",
                "max_commits",
                "path_hex",
                "first_parent",
                "cursor",
                "message_contains",
                "message_contains_hex",
            ]
        },
    )?;
    let first_parent = match args.get("first_parent") {
        None => false,
        Some(Value::Bool(true)) => true,
        _ => return Err(ToolError::invalid("invalid_first_parent")),
    };
    if first_parent
        && ["after", "message_contains", "message_contains_hex"]
            .iter()
            .any(|name| args.contains_key(*name))
    {
        return Err(ToolError::invalid("conflicting_history_modes"));
    }
    if !first_parent && args.contains_key("cursor") {
        return Err(ToolError::invalid("cursor_requires_first_parent"));
    }
    let message = match (
        string(args, "message_contains")?,
        string(args, "message_contains_hex")?,
    ) {
        (None, None) => None,
        (Some(value), None) if !value.is_empty() && value.len() <= MAX_MESSAGE_CONTAINS_BYTES => {
            Some(value.as_bytes().to_vec())
        }
        (Some(_), None) => return Err(ToolError::invalid("invalid_message_contains")),
        (None, Some(value)) => Some(unhex(value, MAX_MESSAGE_CONTAINS_BYTES)?),
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid("duplicate_message_contains_encoding"));
        }
    };
    if message.is_some() && args.contains_key("path_hex") {
        return Err(ToolError::invalid("conflicting_history_modes"));
    }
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
    let after = decimal(args, if blame { "first_line" } else { "after" }, 0)?;
    let expected_head = head(args, after)?;
    let mut after =
        usize::try_from(after).map_err(|_| ToolError::invalid("invalid_history_offset"))?;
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
    let mut limits = HistoryLimits {
        max_metadata_bytes: MAX_METADATA_BYTES,
        ..HistoryLimits::default()
    };
    limits.max_commits = bound(args, "max_commits", limits.max_commits, limits.max_commits)?;
    let (path, limit) = if blame {
        limits.max_blob_bytes = bound(
            args,
            "max_blob_bytes",
            limits.max_blob_bytes,
            limits.max_blob_bytes,
        )?;
        limits.max_diff_work = bound(
            args,
            "max_diff_work",
            limits.max_diff_work,
            limits.max_diff_work,
        )?;
        let path = unhex(
            string(args, "path_hex")?.ok_or(ToolError::invalid("path_required"))?,
            4096,
        )?;
        // Validate the starting position and path without assuming file length.
        BlameOptions {
            path: path.clone(),
            first_line: after,
            end_line: Some(after),
            limits,
        }
        .validate()
        .map_err(|_| ToolError::invalid("invalid_blame_options"))?;
        (Some(path), bound(args, "limit", 100, MAX_BLAME_LINES)?)
    } else {
        let limit = bound(args, "limit", 5, MAX_LOG_PAGE)?;
        let log = LogOptions {
            after,
            limit,
            limits,
        };
        log.validate()
            .map_err(|_| ToolError::invalid("invalid_log_options"))?;
        if let Some(message_contains) = &message {
            MessageLogOptions {
                message_contains: message_contains.clone(),
                log,
            }
            .validate()
            .map_err(|_| ToolError::invalid("invalid_message_contains"))?;
        }
        if let Some(value) = string(args, "path_hex")? {
            PathLogOptions {
                path: unhex(value, 4096)?,
                log,
            }
            .validate()
            .map_err(|_| ToolError::invalid("invalid_history_path"))?;
        }
        (None, limit)
    };
    let mut log_path = if blame {
        None
    } else {
        string(args, "path_hex")?
            .map(|value| unhex(value, 4096))
            .transpose()?
    };
    limits
        .validate()
        .map_err(|_| ToolError::invalid("invalid_history_limits"))?;
    let mut first_parent_path = None;
    let first_parent = if first_parent && log_path.is_some() {
        let path = log_path
            .take()
            .ok_or(ToolError::invalid("invalid_history_path"))?;
        let cursor = string(args, "cursor")?
            .map(|value| {
                FirstParentPathCursor::decode(value)
                    .map_err(|_| ToolError::invalid("invalid_first_parent_path_cursor"))
            })
            .transpose()?;
        if let Some(cursor) = &cursor {
            if cursor.reference != reference
                || cursor.tip.algorithm() != format
                || cursor.path != path
            {
                return Err(ToolError::invalid("invalid_first_parent_path_cursor"));
            }
            if expected_head.is_some_and(|head| head != cursor.source_head) {
                return Err(ToolError::invalid("cursor_head_mismatch"));
            }
            if expected_commit.is_some_and(|commit| commit != cursor.tip) {
                return Err(ToolError::invalid("cursor_commit_mismatch"));
            }
        }
        let options = FirstParentPathOptions {
            path,
            cursor,
            limit,
            limits,
        };
        options
            .validate()
            .map_err(|_| ToolError::invalid("invalid_history_options"))?;
        after = options.log_options().after;
        first_parent_path = Some(options);
        None
    } else if first_parent {
        let cursor = string(args, "cursor")?
            .map(|value| {
                FirstParentCursor::decode(value)
                    .map_err(|_| ToolError::invalid("invalid_first_parent_cursor"))
            })
            .transpose()?;
        if let Some(cursor) = &cursor {
            if cursor.reference != reference || cursor.tip.algorithm() != format {
                return Err(ToolError::invalid("invalid_first_parent_cursor"));
            }
            if expected_head.is_some_and(|head| head != cursor.source_head) {
                return Err(ToolError::invalid("cursor_head_mismatch"));
            }
            if expected_commit.is_some_and(|commit| commit != cursor.tip) {
                return Err(ToolError::invalid("cursor_commit_mismatch"));
            }
        }
        let options = FirstParentOptions {
            cursor,
            limit,
            limits,
        };
        options
            .validate()
            .map_err(|_| ToolError::invalid("invalid_history_options"))?;
        after = options.log_options().after;
        Some(options)
    } else {
        None
    };
    Ok(Query {
        reference,
        expected_head,
        expected_commit,
        limits,
        after,
        limit,
        path,
        log_path,
        message,
        first_parent,
        first_parent_path,
    })
}

pub(super) fn call(backend: &NodeTools, name: &str, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.source || !matches!(name, LOG | BLAME) {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let query = parse(args, name == BLAME, backend.options.format)?;
    let request = backend.command_context();
    let (head, fields) = if let Some(path) = &query.path {
        // An empty native range obtains the exact total without disclosing an
        // unbounded file or assuming that `first + limit` exists. The actual
        // page reuses its authenticated head; an intervening write fails closed.
        let discovery = BlameOptions {
            path: path.clone(),
            first_line: 0,
            end_line: Some(0),
            limits: query.limits,
        };
        let (head, size) = backend
            .node
            .runtime()
            .block_on(backend.node.blame_source_in(
                &request,
                &query.reference,
                &Default::default(),
                query.expected_head,
                &discovery,
            ))
            .map_err(|error| {
                if error.is_snapshot_moved() {
                    ToolError::failed("snapshot_moved")
                } else if error.is_unavailable() {
                    ToolError::failed("reference_unavailable")
                } else {
                    failure(error.history_error())
                }
            })?;
        check_pin(&query, backend.options.format, head, size.tip)?;
        if size.path != *path
            || size.first_line != 0
            || size.end_line != 0
            || !size.lines.is_empty()
            || !size.content.is_empty()
            || !size.origins.is_empty()
            || size.total_lines > query.limits.max_lines
        {
            return Err(ToolError::failed("invalid_blame_report"));
        }
        if query.after > size.total_lines {
            return Err(ToolError::invalid("line_range_outside_file"));
        }
        let end = query
            .after
            .checked_add(query.limit)
            .ok_or(ToolError::invalid("invalid_history_offset"))?
            .min(size.total_lines);
        let options = BlameOptions {
            path: path.clone(),
            first_line: query.after,
            end_line: Some(end),
            limits: query.limits,
        };
        let (actual_head, report) = backend
            .node
            .runtime()
            .block_on(backend.node.blame_source_in(
                &request,
                &query.reference,
                &Default::default(),
                Some(head),
                &options,
            ))
            .map_err(|error| {
                if error.is_snapshot_moved() {
                    ToolError::failed("snapshot_moved")
                } else if error.is_unavailable() {
                    ToolError::failed("reference_unavailable")
                } else {
                    failure(error.history_error())
                }
            })?;
        if actual_head != head
            || report.tip != size.tip
            || report.blob != size.blob
            || report.tree != size.tree
            || report.total_lines != size.total_lines
        {
            return Err(ToolError::failed("invalid_blame_report"));
        }
        (
            actual_head,
            output::blame(backend.options.format, &query, &report)?,
        )
    } else if let Some(options) = &query.first_parent_path {
        let (head, report) = backend
            .node
            .runtime()
            .block_on(backend.node.read_first_parent_path_history_in(
                &request,
                &query.reference,
                &Default::default(),
                query.expected_head,
                options,
            ))
            .map_err(|error| {
                if error.is_snapshot_moved() {
                    ToolError::failed("snapshot_moved")
                } else if error.is_unavailable() {
                    ToolError::failed("reference_unavailable")
                } else {
                    failure(error.history_error())
                }
            })?;
        (
            head,
            output::first_parent_path(backend.options.format, &query, head, &report)?,
        )
    } else if let Some(options) = &query.first_parent {
        let (head, report) = backend
            .node
            .runtime()
            .block_on(backend.node.read_first_parent_history_in(
                &request,
                &query.reference,
                &Default::default(),
                query.expected_head,
                options,
            ))
            .map_err(|error| {
                if error.is_snapshot_moved() {
                    ToolError::failed("snapshot_moved")
                } else if error.is_unavailable() {
                    ToolError::failed("reference_unavailable")
                } else {
                    failure(error.history_error())
                }
            })?;
        check_pin(&query, backend.options.format, head, report.tip)?;
        (
            head,
            output::first_parent(backend.options.format, &query, head, &report)?,
        )
    } else {
        let options = LogOptions {
            after: query.after,
            limit: query.limit,
            limits: query.limits,
        };
        let (head, report) = backend
            .node
            .runtime()
            .block_on(async {
                match (&query.log_path, &query.message) {
                    (Some(path), _) => {
                        backend
                            .node
                            .read_path_history_in(
                                &request,
                                &query.reference,
                                &Default::default(),
                                query.expected_head,
                                &PathLogOptions {
                                    path: path.clone(),
                                    log: options,
                                },
                            )
                            .await
                    }
                    (None, Some(message_contains)) => {
                        backend
                            .node
                            .read_message_history_in(
                                &request,
                                &query.reference,
                                &Default::default(),
                                query.expected_head,
                                &MessageLogOptions {
                                    message_contains: message_contains.clone(),
                                    log: options,
                                },
                            )
                            .await
                    }
                    (None, None) => {
                        backend
                            .node
                            .read_commit_history_in(
                                &request,
                                &query.reference,
                                &Default::default(),
                                query.expected_head,
                                options,
                            )
                            .await
                    }
                }
            })
            .map_err(|error| {
                if error.is_snapshot_moved() {
                    ToolError::failed("snapshot_moved")
                } else if error.is_unavailable() {
                    ToolError::failed("reference_unavailable")
                } else {
                    failure(error.history_error())
                }
            })?;
        check_pin(&query, backend.options.format, head, report.tip)?;
        (head, output::log(backend.options.format, &query, &report)?)
    };
    let mut result = backend.header(head);
    result.extend(fields);
    let result = Value::Object(result);
    result
        .encode(MAX_RESULT_BYTES)
        .map_err(|_| ToolError::failed("history_response_limit"))?;
    Ok(result)
}
fn check_pin(
    query: &Query,
    format: GitHashAlgorithm,
    head: RepositoryAuthorityHeadId,
    tip: GitOid,
) -> Result<(), ToolError> {
    if query.expected_head.is_some_and(|pin| pin != head) {
        return Err(ToolError::failed("snapshot_moved"));
    }
    if tip.is_zero() || tip.algorithm() != format {
        return Err(ToolError::failed("invalid_history_report"));
    }
    if query.expected_commit.is_some_and(|pin| pin != tip) {
        return Err(ToolError::failed("source_commit_moved"));
    }
    Ok(())
}
const fn failure(error: Option<&HistoryError>) -> ToolError {
    match error {
        Some(HistoryError::InvalidOptions) => ToolError::invalid("invalid_history_options"),
        Some(HistoryError::LineRange) => ToolError::invalid("range_outside_history"),
        Some(HistoryError::BinaryContent) => ToolError::failed("binary_blame_unsupported"),
        Some(HistoryError::PathUnavailable) => ToolError::failed("path_unavailable"),
        Some(HistoryError::Budget(_)) => ToolError::failed("resource_limit"),
        Some(HistoryError::Source(fgit_forge::preparation::MergeSourceError::Cancelled)) => {
            ToolError::failed("read_cancelled")
        }
        _ => ToolError::failed("history_read_failed"),
    }
}
fn input_schema(blame: bool) -> Value {
    let mut properties = Object::new();
    properties.insert(
        "reference".into(),
        object([
            ("type", text("string")),
            ("maxLength", json::number(4096)),
            ("pattern", text("^refs/")),
        ]),
    );
    let bytes = object([
        ("type", text("string")),
        ("pattern", text("^(?:[0-9a-f]{2})+$")),
        ("maxLength", json::number(8192)),
    ]);
    properties.insert("reference_hex".into(), bytes.clone());
    properties.insert(
        "expected_head".into(),
        object([("type", text("string")), ("maxLength", json::number(140))]),
    );
    properties.insert(
        "expected_commit".into(),
        object([
            ("type", text("string")),
            ("pattern", text("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")),
        ]),
    );
    properties.insert(
        if blame { "first_line" } else { "after" }.into(),
        decimal_schema(),
    );
    properties.insert(
        "limit".into(),
        integer_schema(if blame { 100 } else { 5 }, if blame { 200 } else { 20 }),
    );
    properties.insert("max_commits".into(), integer_schema(4096, 4096));
    properties.insert("path_hex".into(), bytes.clone());
    if blame {
        properties.insert(
            "max_blob_bytes".into(),
            integer_schema(1_048_576, 1_048_576),
        );
        properties.insert("max_diff_work".into(), integer_schema(1_000_000, 1_000_000));
    } else {
        properties.insert("message_contains".into(), object([
            ("type", text("string")),
            ("minLength", json::number(1)),
            ("maxLength", json::number(MAX_MESSAGE_CONTAINS_BYTES as u64)),
            ("description", text("Literal case-sensitive UTF-8 message bytes, not regex; 1..4096 bytes. Mutually exclusive with message_contains_hex, path_hex, first_parent and cursor.")),
        ]));
        properties.insert("message_contains_hex".into(), bytes);
        properties.insert(
            "first_parent".into(),
            object([
                ("type", text("boolean")),
                ("const", Value::Bool(true)),
                ("description", text("Read only the bounded first-parent prefix. With path_hex, compare the exact file/directory entry against the first parent and retain its distinct path-bound cursor; offsets count evaluated chain positions.")),
            ]),
        );
        properties.insert(
            "cursor".into(),
            object([
                ("type", text("string")),
                ("maxLength", json::number(MAX_FIRST_PARENT_PATH_CURSOR_BYTES as u64)),
                ("pattern", text("^(?:fgfp1|fgfpp1)/")),
                ("description", text("Original first-parent continuation. fgfpp1 requires the identical path_hex; fgfp1 is accepted only without a path. Every call revalidates the pinned visible tip and skipped prefix.")),
            ]),
        );
    }
    object([
        ("type", text("object")),
        ("properties", Value::Object(properties)),
        (
            "required",
            Value::Array(if blame {
                vec![text("path_hex")]
            } else {
                Vec::new()
            }),
        ),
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
