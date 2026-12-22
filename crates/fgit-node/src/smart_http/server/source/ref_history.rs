//! Bounded canonical safety history, including deleted direct references.
//! Ordinary repository Read is required by the outer router. Narrow current
//! source and ancestor-history grants do not authorize this older disclosure.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

use crate::ref_history::{
    MAX_HISTORY_DECISIONS, MAX_HISTORY_EDGES, MAX_PAGE_ENTRIES, MAX_REF_STATE_BYTES,
    RefHistoryLimits, RefHistoryPage, RefHistoryQuery, RefHistoryRefusal,
};
use fgit_types::{DecisionSequence, GitHashAlgorithm, RefName};
use fgit_wire::smart_http::{BodyFraming, HttpLimits, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::issues::{
    MAX_FORM_BYTES, append_json, parse_decimal, parse_form, parse_snapshot, quote,
};
use super::{
    ApiError, GitDaemonSessionDeadline, JsonReply, LoopbackReceiveSession, OneNode, Status,
    drive_request_while, read_form,
};

const MAX_REPLY_BYTES: usize = 128 * 1024;

#[derive(Debug)]
pub(super) struct Request<'a> {
    pub(super) repository_route: &'a str,
}

impl<'a> Request<'a> {
    pub(super) fn parse(head: &Envelope<'a>) -> Result<Option<Self>, ApiError> {
        let (path, query) = head
            .target
            .split_once('?')
            .map_or((head.target, None), |(path, query)| (path, Some(query)));
        let Some((repository_route, action)) = path.split_once("/api/v1/source/") else {
            return Ok(None);
        };
        if action != "ref-history" {
            return Ok(None);
        }
        if repository_route.len() < 2
            || !repository_route.starts_with('/')
            || repository_route[1..].split('/').any(|part| {
                part.is_empty()
                    || matches!(part, "." | "..")
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
            })
        {
            return Err(ApiError::not_found());
        }
        if head.method != "POST" {
            return Err(ApiError::method());
        }
        if query.is_some() || head.body == BodyFraming::Empty || head.git_protocol.is_some() {
            return Err(ApiError::bad("invalid_ref_history_envelope"));
        }
        if !head.content_type.is_some_and(|media| {
            media.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                || media.eq_ignore_ascii_case("application/x-www-form-urlencoded; charset=utf-8")
        }) {
            return Err(ApiError::media());
        }
        if matches!(head.body, BodyFraming::ContentLength(n) if n > MAX_FORM_BYTES as u64) {
            return Err(ApiError::too_large());
        }
        Ok(Some(Self { repository_route }))
    }

    fn command(&self, bytes: &[u8], format: GitHashAlgorithm) -> Result<Command, ApiError> {
        let mut fields = BTreeMap::new();
        for (name, value) in parse_form(bytes, 10)? {
            if !matches!(
                name.as_str(),
                "ref"
                    | "ref_hex"
                    | "object_format"
                    | "limit"
                    | "before_decision"
                    | "expected_head"
                    | "max_history_edges"
                    | "max_decisions"
                    | "max_ref_state_bytes"
            ) || fields.insert(name, value).is_some()
            {
                return Err(ApiError::bad("unknown_or_duplicate_ref_history_field"));
            }
        }
        if fields
            .remove("object_format")
            .is_some_and(|value| value != format.as_str())
        {
            return Err(ApiError::bad("object_format_mismatch"));
        }
        let reference = super::super::ref_field::reference(&mut fields, "ref", "ref_hex")?;
        if !reference.as_bytes().starts_with(b"refs/") {
            return Err(ApiError::bad("full_reference_required"));
        }
        let expected_head = fields
            .remove("expected_head")
            .map(|value| parse_snapshot(&value))
            .transpose()?;
        let before_decision = fields
            .remove("before_decision")
            .map(|value| {
                DecisionSequence::try_new(parse_decimal(&value)?)
                    .map_err(|_| ApiError::bad("invalid_ref_history_cursor"))
            })
            .transpose()?;
        if before_decision.is_some() && expected_head.is_none() {
            return Err(ApiError::bad("snapshot_required"));
        }
        let bounded = |fields: &mut BTreeMap<String, String>, name, default, maximum| {
            let value = fields
                .remove(name)
                .map(|value| parse_decimal(&value))
                .transpose()?
                .unwrap_or(default);
            if value == 0 || value > maximum {
                return Err(ApiError::bad("invalid_ref_history_limit"));
            }
            Ok(value)
        };
        let query = RefHistoryQuery {
            limit: bounded(&mut fields, "limit", 50, u64::from(MAX_PAGE_ENTRIES))? as u16,
            before_decision,
            expected_head,
            limits: RefHistoryLimits {
                history_edges: bounded(
                    &mut fields,
                    "max_history_edges",
                    MAX_HISTORY_EDGES as u64,
                    MAX_HISTORY_EDGES as u64,
                )? as usize,
                decisions: bounded(
                    &mut fields,
                    "max_decisions",
                    MAX_HISTORY_DECISIONS as u64,
                    MAX_HISTORY_DECISIONS as u64,
                )? as usize,
                ref_state_bytes: bounded(
                    &mut fields,
                    "max_ref_state_bytes",
                    MAX_REF_STATE_BYTES as u64,
                    MAX_REF_STATE_BYTES as u64,
                )? as usize,
            },
        };
        Ok(Command { reference, query })
    }
}

struct Command {
    reference: RefName,
    query: RefHistoryQuery,
}

pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    framing: BodyFraming,
    reader: &mut impl Read,
    http: HttpLimits,
    maximum_response: u64,
    deadline: &GitDaemonSessionDeadline,
) -> Result<JsonReply, ApiError> {
    let authenticated = session
        .authenticated_session()
        .ok_or_else(|| ApiError::new(Status::Unauthorized, "unauthorized"))?;
    if authenticated.authentication().agent_provenance().is_some() {
        return Err(ApiError::new(Status::Forbidden, "forbidden"));
    }
    let command = request.command(&read_form(reader, framing, http)?, node.object_format)?;
    // Keep the original connection deadline through reconstruction and encoding.
    // Reading the form does not mint a new authority-work lifetime.
    let context =
        node.session_request_context_with_timeout(deadline.remaining().unwrap_or(Duration::ZERO));
    let mut live = || !deadline.expired() && context.is_live();
    if !live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let page = drive_request_while(
        node,
        &context,
        node.ref_history_in(
            &context,
            &RefVisibility::new(),
            &command.reference,
            command.query,
        ),
        &mut live,
    )
    .map_err(read_error)?;
    let maximum = usize::try_from(maximum_response)
        .unwrap_or(usize::MAX)
        .min(MAX_REPLY_BYTES);
    let body = render(node, &command, &page, maximum, &mut live)?;
    Ok(JsonReply {
        status: Status::Success,
        body,
        terminal: None,
    })
}

fn read_error(error: RefHistoryRefusal) -> ApiError {
    match error {
        RefHistoryRefusal::InvalidQuery(_) => ApiError::bad("invalid_ref_history_query"),
        RefHistoryRefusal::BoundExceeded(_) => {
            ApiError::new(Status::TooLarge, "ref_history_limit_exceeded")
        }
        RefHistoryRefusal::Cancelled => ApiError::from_status(Status::Timeout, false),
        RefHistoryRefusal::SnapshotChanged => {
            ApiError::new(Status::Conflict, "source_snapshot_moved")
        }
        _ => ApiError::new(Status::Unavailable, "ref_history_unavailable"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn render(
    node: &OneNode,
    command: &Command,
    page: &RefHistoryPage,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, ApiError> {
    if !live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    if page.repository_id != node.repository_id()
        || page.repository_incarnation_id != node.repository_incarnation_id()
        || page.object_format != node.object_format()
        || page.reference != command.reference
        || command
            .query
            .expected_head
            .is_some_and(|head| head != page.source_head)
        || page.entries.len() > usize::from(command.query.limit)
        || page
            .entries
            .windows(2)
            .any(|rows| rows[0].decision_sequence <= rows[1].decision_sequence)
        || page.entries.iter().any(|entry| {
            command
                .query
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
            page.entries.len() != usize::from(command.query.limit)
                || page.entries.last().map(|entry| entry.decision_sequence) != Some(next)
        })
    {
        return Err(ApiError::new(
            Status::Unavailable,
            "ref_history_unavailable",
        ));
    }
    let id = page.source_head.as_internal_object_id();
    let token = format!(
        "alg:{}:{}",
        id.algorithm().code_point(),
        hex(id.digest().as_bytes())
    );
    let mut body = String::new();
    append_json(
        &mut body,
        &format!(
            concat!(
                "{{\"type\":\"reference_history_page\",\"schema_version\":1,",
                "\"tenant_id\":{},\"repository_id\":{},\"repository_incarnation\":{},",
                "\"object_format\":{},\"source_head\":{},\"snapshot_token\":{},",
                "\"source_generation\":{},\"reference_hex\":{},\"read_only\":true,\"entries\":["
            ),
            quote(&node.tenant_id().to_string()),
            quote(&page.repository_id.to_string()),
            quote(&page.repository_incarnation_id.to_string()),
            quote(page.object_format.as_str()),
            quote(&page.source_head.to_string()),
            quote(&token),
            quote(&page.source_generation.get().to_string()),
            quote(&hex(page.reference.as_bytes())),
        ),
        maximum,
    )?;
    for (index, entry) in page.entries.iter().enumerate() {
        if !live() {
            return Err(ApiError::from_status(Status::Timeout, false));
        }
        append_json(
            &mut body,
            &format!(
                concat!(
                    "{}{{\"decision_sequence\":{},\"repository_sequence\":{},",
                    "\"repository_commit_id\":{},\"tx_id\":{},\"old\":{},\"new\":{}}}"
                ),
                if index == 0 { "" } else { "," },
                quote(&entry.decision_sequence.get().to_string()),
                quote(&entry.repository_sequence.get().to_string()),
                quote(&entry.repository_commit_id.to_string()),
                quote(&entry.tx_id.to_string()),
                entry
                    .old
                    .map_or_else(|| "null".into(), |oid| quote(&oid.to_string())),
                entry
                    .new
                    .map_or_else(|| "null".into(), |oid| quote(&oid.to_string())),
            ),
            maximum,
        )?;
    }
    append_json(
        &mut body,
        &format!(
            "],\"next_before_decision\":{},\"history_complete\":{}}}",
            page.next_before_decision
                .map_or_else(|| "null".into(), |value| quote(&value.get().to_string())),
            page.history_complete,
        ),
        maximum,
    )?;
    if !live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    Ok(body)
}

#[cfg(test)]
mod tests;
