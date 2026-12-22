//! Trusted-local safety history over canonical native decisions.
//! Deleted and unreachable tips are outside existing sponsored source scopes.

use super::*;
use fgit_node::ref_history::{
    MAX_HISTORY_DECISIONS, MAX_HISTORY_EDGES, MAX_PAGE_ENTRIES, MAX_REF_STATE_BYTES,
    RefHistoryLimits, RefHistoryPage, RefHistoryQuery, RefHistoryRefusal,
};
use fgit_types::{DecisionSequence, GitHashAlgorithm, MAX_REF_NAME_LEN, RefName};
use fgit_wire::visibility::RefVisibility;

pub(super) const NAME: &str = "frankengit_source_ref_history";
const MAX_RESULT_BYTES: usize = 128 * 1024;

#[derive(Debug)]
struct Query {
    reference: RefName,
    native: RefHistoryQuery,
}

pub(super) fn tool() -> Tool {
    let string_schema = |maximum| {
        object([
            ("type", text("string")),
            ("maxLength", json::number(maximum)),
        ])
    };
    let bounded_schema = |maximum| {
        object([
            ("type", text("integer")),
            ("minimum", json::number(1)),
            ("maximum", json::number(maximum)),
        ])
    };
    Tool {
        name: NAME,
        description: "Read canonical creation, movement and deletion of one exact direct ref, including deleted and no-longer-reachable tips. Trusted-local source access only; sponsored credentials cannot call or discover this tool. Current hidden-ref policy conceals history. Continue with next_before_decision and the original snapshot_token; authority movement refuses. This read neither retains objects nor authorizes their disclosure or branch restoration.",
        schema: object([
            ("type", text("object")),
            (
                "properties",
                object([
                    ("reference", string_schema(MAX_REF_NAME_LEN as u64)),
                    ("ref_hex", string_schema((MAX_REF_NAME_LEN * 2) as u64)),
                    (
                        "object_format",
                        object([
                            ("type", text("string")),
                            ("enum", Value::Array(vec![text("sha1"), text("sha256")])),
                        ]),
                    ),
                    ("limit", bounded_schema(u64::from(MAX_PAGE_ENTRIES))),
                    (
                        "before_decision",
                        object([
                            ("type", text("string")),
                            ("maxLength", json::number(20)),
                            ("pattern", text("^[1-9][0-9]{0,19}$")),
                        ]),
                    ),
                    ("expected_head", string_schema(140)),
                    (
                        "max_history_edges",
                        bounded_schema(MAX_HISTORY_EDGES as u64),
                    ),
                    (
                        "max_decisions",
                        bounded_schema(MAX_HISTORY_DECISIONS as u64),
                    ),
                    (
                        "max_ref_state_bytes",
                        bounded_schema(MAX_REF_STATE_BYTES as u64),
                    ),
                ]),
            ),
            (
                "oneOf",
                Value::Array(vec![
                    object([("required", Value::Array(vec![text("reference")]))]),
                    object([("required", Value::Array(vec![text("ref_hex")]))]),
                ]),
            ),
            ("additionalProperties", Value::Bool(false)),
        ]),
    }
}

fn bounded(args: &Object, name: &str, default: u64, maximum: u64) -> Result<u64, ToolError> {
    let value = args
        .get(name)
        .map(|value| {
            value
                .unsigned()
                .ok_or(ToolError::invalid("invalid_ref_history_limit"))
        })
        .transpose()?
        .unwrap_or(default);
    if value == 0 || value > maximum {
        return Err(ToolError::invalid("invalid_ref_history_limit"));
    }
    Ok(value)
}

fn parse(args: &Object, format: GitHashAlgorithm) -> Result<Query, ToolError> {
    require_fields(
        args,
        &[
            "reference",
            "ref_hex",
            "object_format",
            "limit",
            "before_decision",
            "expected_head",
            "max_history_edges",
            "max_decisions",
            "max_ref_state_bytes",
        ],
    )?;
    let bytes = match (string(args, "reference")?, string(args, "ref_hex")?) {
        (Some(value), None) if value.len() <= MAX_REF_NAME_LEN => value.as_bytes().to_vec(),
        (None, Some(value)) => unhex(value, MAX_REF_NAME_LEN)?,
        _ => return Err(ToolError::invalid("exactly_one_ref_encoding_required")),
    };
    if !bytes.starts_with(b"refs/") {
        return Err(ToolError::invalid("full_reference_required"));
    }
    let reference =
        RefName::try_new(&bytes).map_err(|_| ToolError::invalid("invalid_reference"))?;
    if string(args, "object_format")?.is_some_and(|value| value != format.as_str()) {
        return Err(ToolError::invalid("object_format_mismatch"));
    }
    let before = string(args, "before_decision")?
        .map(|value| {
            let value = json::decimal(value)
                .map_err(|_| ToolError::invalid("invalid_ref_history_cursor"))?;
            DecisionSequence::try_new(value)
                .map_err(|_| ToolError::invalid("invalid_ref_history_cursor"))
        })
        .transpose()?;
    let expected_head = head(args, before.map_or(0, |value| value.get()))?;
    let native = RefHistoryQuery {
        limit: bounded(args, "limit", 50, u64::from(MAX_PAGE_ENTRIES))? as u16,
        before_decision: before,
        expected_head,
        limits: RefHistoryLimits {
            history_edges: bounded(
                args,
                "max_history_edges",
                MAX_HISTORY_EDGES as u64,
                MAX_HISTORY_EDGES as u64,
            )? as usize,
            decisions: bounded(
                args,
                "max_decisions",
                MAX_HISTORY_DECISIONS as u64,
                MAX_HISTORY_DECISIONS as u64,
            )? as usize,
            ref_state_bytes: bounded(
                args,
                "max_ref_state_bytes",
                MAX_REF_STATE_BYTES as u64,
                MAX_REF_STATE_BYTES as u64,
            )? as usize,
        },
    };
    Ok(Query { reference, native })
}

pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    if !backend.options.reads.source()
        || backend.options.agent_token_file.is_some()
        || backend.agent.is_some()
    {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let query = parse(args, backend.options.format)?;
    let request = backend.command_context();
    if !request.is_live() {
        return Err(ToolError::failed("ref_history_cancelled"));
    }
    let page = backend
        .node
        .runtime()
        .block_on(backend.node.ref_history_in(
            &request,
            &RefVisibility::new(),
            &query.reference,
            query.native,
        ))
        .map_err(read_error)?;
    let result = render(backend, &query, &page, &|| request.is_live())?;
    result
        .encode(MAX_RESULT_BYTES)
        .map_err(|_| ToolError::failed("ref_history_result_limit"))?;
    if !request.is_live() {
        return Err(ToolError::failed("ref_history_cancelled"));
    }
    Ok(result)
}

fn render(
    backend: &NodeTools,
    query: &Query,
    page: &RefHistoryPage,
    live: &dyn Fn() -> bool,
) -> Result<Value, ToolError> {
    if !live() {
        return Err(ToolError::failed("ref_history_cancelled"));
    }
    if page.repository_id != backend.options.repository
        || page.repository_incarnation_id != backend.node.repository_incarnation_id()
        || page.object_format != backend.options.format
        || page.reference != query.reference
        || query
            .native
            .expected_head
            .is_some_and(|head| head != page.source_head)
        || page.entries.len() > usize::from(query.native.limit)
        || page
            .entries
            .windows(2)
            .any(|rows| rows[0].decision_sequence <= rows[1].decision_sequence)
        || page.entries.iter().any(|entry| {
            query
                .native
                .before_decision
                .is_some_and(|before| entry.decision_sequence >= before)
                || entry.old == entry.new
                || [entry.old, entry.new]
                    .into_iter()
                    .flatten()
                    .any(|oid| oid.is_zero() || oid.algorithm() != page.object_format)
        })
        || page.history_complete != page.next_before_decision.is_none()
        || page.next_before_decision.is_some_and(|next| {
            page.entries.len() != usize::from(query.native.limit)
                || page.entries.last().map(|entry| entry.decision_sequence) != Some(next)
        })
    {
        return Err(ToolError::failed("invalid_ref_history_page"));
    }
    let mut entries = Vec::with_capacity(page.entries.len());
    for entry in &page.entries {
        if !live() {
            return Err(ToolError::failed("ref_history_cancelled"));
        }
        entries.push(object([
            (
                "decision_sequence",
                text(entry.decision_sequence.get().to_string()),
            ),
            (
                "repository_sequence",
                text(entry.repository_sequence.get().to_string()),
            ),
            (
                "repository_commit_id",
                text(entry.repository_commit_id.to_string()),
            ),
            ("tx_id", text(entry.tx_id.to_string())),
            (
                "old",
                entry.old.map_or(Value::Null, |oid| text(oid.to_string())),
            ),
            (
                "new",
                entry.new.map_or(Value::Null, |oid| text(oid.to_string())),
            ),
        ]));
    }
    let mut result = backend.header(page.source_head);
    result.extend([
        ("type".into(), text("reference_history_page")),
        ("schema_version".into(), json::number(1)),
        ("source_head".into(), text(page.source_head.to_string())),
        (
            "source_generation".into(),
            text(page.source_generation.get().to_string()),
        ),
        ("reference_hex".into(), text(hex(page.reference.as_bytes()))),
        ("entries".into(), Value::Array(entries)),
        (
            "next_before_decision".into(),
            page.next_before_decision
                .map_or(Value::Null, |value| text(value.get().to_string())),
        ),
        (
            "history_complete".into(),
            Value::Bool(page.history_complete),
        ),
    ]);
    if !live() {
        return Err(ToolError::failed("ref_history_cancelled"));
    }
    Ok(Value::Object(result))
}

fn read_error(error: RefHistoryRefusal) -> ToolError {
    match error {
        RefHistoryRefusal::InvalidQuery(_) => ToolError::invalid("invalid_ref_history_query"),
        RefHistoryRefusal::BoundExceeded(_) => ToolError::failed("ref_history_limit_exceeded"),
        RefHistoryRefusal::Cancelled => ToolError::failed("ref_history_cancelled"),
        RefHistoryRefusal::SnapshotChanged => ToolError::failed("source_snapshot_moved"),
        _ => ToolError::failed("ref_history_unavailable"),
    }
}

#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod tests;
