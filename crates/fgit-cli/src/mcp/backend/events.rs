//! Canonical collaboration event retrieval through independent launch-time read
//! grants. The node owns filtering, source selection and cursor advancement.
#[cfg(test)]
use super::{NodeConfig, Options, ReadTools, hex};
use super::{
    NodeTools, Object, OneNode, RepositoryAuthorityHeadId, Tool, ToolError, Value, json, object,
    parse_head, require_fields, string, text,
};
use fgit_node::{ForgeEventDisclosureProfile, ForgeEventReadGrants};

pub(super) const NAME: &str = "frankengit_events";

pub(super) fn tool() -> Tool {
    Tool {
        name: NAME,
        description: "Read canonical events under independent read grants. The default issues-pulls-v1 profile preserves issue/PR lifecycle and merge events. Opt into collaboration-v2 for milestones under issues, PR conversations and review votes under pulls, and discussions under discussions. Cursor-paged and read-only. limit bounds scanned events, so an empty page may have next_after. Save resume_after with the repository, profile and grants for polling. Optional wait_ms waits at the current tail for up to 30000 ms within the original request deadline; any scanned cursor progress, including hidden events, returns immediately. MCP calls remain serial during the wait. Optional expected_head refuses snapshot movement on every reread. Cursors reveal repository activity and position gaps; no ungranted event payload is disclosed. No webhook acknowledgement or event append.",
        schema: object([
            ("type", text("object")),
            (
                "properties",
                object([
                    (
                        "profile",
                        object([
                            ("type", text("string")),
                            (
                                "enum",
                                Value::Array(vec![
                                    text("issues-pulls-v1"),
                                    text("collaboration-v2"),
                                ]),
                            ),
                            ("default", text("issues-pulls-v1")),
                            (
                                "description",
                                text(
                                    "Select event families; this never widens the process's read grants.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "after",
                        object([
                            ("type", text("string")),
                            ("maxLength", json::number(31)),
                            ("default", text("0")),
                            (
                                "pattern",
                                text("^(?:0|[1-9][0-9]{0,19}:(?:0|[1-9][0-9]{0,9}))$"),
                            ),
                            (
                                "description",
                                text(
                                    "Exact repository-sequence:event-index, or 0. Save the cursor with this repository incarnation and grant profile.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "limit",
                        object([
                            ("type", text("integer")),
                            ("minimum", json::number(1)),
                            ("maximum", json::number(100)),
                            ("default", json::number(20)),
                        ]),
                    ),
                    (
                        "wait_ms",
                        object([
                            ("type", text("integer")),
                            ("minimum", json::number(0)),
                            (
                                "maximum",
                                json::number(u64::from(OneNode::MAX_FORGE_EVENT_WAIT_MS)),
                            ),
                            ("default", json::number(0)),
                            (
                                "description",
                                text(
                                    "Wait at the current tail within the original request deadline. Cursor progress returns immediately, even when all scanned events are hidden. A supplied expected_head is enforced on every reread.",
                                ),
                            ),
                        ]),
                    ),
                    (
                        "expected_head",
                        object([
                            ("type", text("string")),
                            ("maxLength", json::number(140)),
                            (
                                "description",
                                text(
                                    "Optional exact snapshot_token. Omit to resume the append-stable cursor at the current head.",
                                ),
                            ),
                        ]),
                    ),
                ]),
            ),
            ("additionalProperties", Value::Bool(false)),
        ]),
    }
}
struct Query {
    after: Option<(u64, u32)>,
    limit: u16,
    wait_ms: u32,
    expected_head: Option<RepositoryAuthorityHeadId>,
    disclosure_profile: ForgeEventDisclosureProfile,
}
fn parse(args: &Object) -> Result<Query, ToolError> {
    require_fields(
        args,
        &["after", "limit", "wait_ms", "expected_head", "profile"],
    )?;
    let disclosure_profile = match string(args, "profile")? {
        None | Some("issues-pulls-v1") => ForgeEventDisclosureProfile::IssuesPullsV1,
        Some("collaboration-v2") => ForgeEventDisclosureProfile::CollaborationV2,
        Some(_) => return Err(ToolError::invalid("invalid_event_profile")),
    };
    let after = OneNode::parse_forge_event_feed_cursor(string(args, "after")?.unwrap_or("0"))
        .map_err(|_| ToolError::invalid("invalid_event_cursor"))?;
    let limit = args
        .get("limit")
        .map(|v| {
            v.unsigned()
                .ok_or(ToolError::invalid("invalid_event_limit"))
        })
        .transpose()?
        .unwrap_or(20);
    if !(1..=100).contains(&limit) {
        return Err(ToolError::invalid("invalid_event_limit"));
    }
    let wait_ms = args
        .get("wait_ms")
        .map(|value| {
            value
                .unsigned()
                .ok_or(ToolError::invalid("invalid_event_wait"))
        })
        .transpose()?
        .unwrap_or(0);
    if wait_ms > u64::from(OneNode::MAX_FORGE_EVENT_WAIT_MS) {
        return Err(ToolError::invalid("invalid_event_wait"));
    }
    let expected_head = string(args, "expected_head")?.map(parse_head).transpose()?;
    Ok(Query {
        after,
        limit: limit as u16,
        wait_ms: wait_ms as u32,
        expected_head,
        disclosure_profile,
    })
}
fn cursor(cursor: Option<(u64, u32)>) -> Value {
    cursor.map_or(Value::Null, |(sequence, index)| {
        text(format!("{sequence}:{index}"))
    })
}
pub(super) fn call(backend: &NodeTools, args: &Object) -> Result<Value, ToolError> {
    // Direct handler calls have the same guard as registry/dispatch, before
    // parsing or authority I/O. Write or source grants cannot disclose events.
    if !backend.options.reads.issues()
        && !backend.options.reads.pulls()
        && !backend.options.reads.discussions()
    {
        return Err(ToolError::invalid("tool_not_granted"));
    }
    let query = parse(args)?;
    let request = fgit_cli::command_request_context(&backend.node);
    let page = backend
        .node
        .runtime()
        .block_on(
            backend.node.read_profiled_forge_events_wait_in(
                &request,
                query.after,
                query.limit,
                query.expected_head,
                query.disclosure_profile,
                // MCP review reads already share the trusted-local pulls grant.
                ForgeEventReadGrants::NONE
                    .with_issues(backend.options.reads.issues())
                    .with_pulls(backend.options.reads.pulls())
                    .with_discussions(backend.options.reads.discussions())
                    .with_reviews(backend.options.reads.pulls()),
                query.wait_ms,
            ),
        )
        .map_err(|error| match error.public_code() {
            "invalid_event_limit"
            | "invalid_event_cursor"
            | "invalid_event_wait"
            | "events_not_granted" => ToolError::invalid(error.public_code()),
            _ => ToolError::failed(error.public_code()),
        })?;
    let mut result = backend.header(page.source_head());
    result.extend([
        ("type".into(), text("forge_event_page")),
        ("schema_version".into(), json::number(1)),
        ("source_head".into(), text(page.source_head().to_string())),
        (
            "disclosure_profile".into(),
            text(page.disclosure_profile().as_str()),
        ),
        ("issues_read".into(), Value::Bool(page.issues_read())),
        ("pulls_read".into(), Value::Bool(page.pulls_read())),
        ("omits_other_event_families".into(), Value::Bool(true)),
        (
            "cursor_discloses_repository_activity".into(),
            Value::Bool(true),
        ),
        (
            "events".into(),
            Value::Array(
                page.events()
                    .iter()
                    .map(|event| {
                        object([
                            ("cursor", cursor(Some(event.cursor()))),
                            ("repository_sequence", text(event.cursor().0.to_string())),
                            ("event_index", text(event.cursor().1.to_string())),
                            ("tx_id", text(event.tx_id().to_string())),
                            ("policy_epoch", text(event.policy_epoch().get().to_string())),
                            ("aggregate", text(event.aggregate().to_string())),
                            ("aggregate_version", text(event.version().get().to_string())),
                            ("kind", json::number(u64::from(event.kind()))),
                            ("event_frame_hex", text(event.frame_hex())),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("next_after".into(), cursor(page.next_after())),
        ("resume_after".into(), cursor(page.resume_after())),
        ("has_more".into(), Value::Bool(page.next_after().is_some())),
        ("complete".into(), Value::Bool(page.next_after().is_none())),
    ]);
    if page.disclosure_profile() == ForgeEventDisclosureProfile::CollaborationV2 {
        result.extend([
            (
                "discussions_read".into(),
                Value::Bool(page.discussions_read()),
            ),
            ("reviews_read".into(), Value::Bool(page.reviews_read())),
        ]);
    }
    let result = Value::Object(result);
    result
        .encode(super::super::protocol::MAX_TOOL_RESULT)
        .map_err(|_| ToolError::failed("event_response_limit"))?;
    Ok(result)
}

#[cfg(test)]
mod tests;
