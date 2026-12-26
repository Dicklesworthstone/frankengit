//! Binary blob proofs under the independently authenticated proof-read gate.
//! The required head is a comparison, never a server-issued client trust pin.

use std::collections::BTreeMap;
use std::io::{self, Write};

use fgit_types::{RefName, RepositoryAuthorityHeadId};
use fgit_verified_read::blob::{MAX_VERIFIED_BLOB_FRAME_BYTES, encode_verified_blob_envelope};
use fgit_wire::smart_http::{BodyFraming, HttpVersion, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::issues::{ApiError, Reply as JsonReply, parse_form, parse_snapshot};
use super::{
    GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, LoopbackReceiveSession, OneNode, Status,
    drive_request_while,
};
use crate::{VerifiedBlobReadRefusal, VerifiedHeadChainRefusal};

const MEDIA_TYPE: &str = "application/vnd.frankengit.verified-blob";

#[derive(Debug)]
pub(super) struct Request<'a> {
    pub(super) repository_route: &'a str,
    query: &'a str,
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
        if action != "verified-blob" {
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
        if head.method != "GET" {
            return Err(ApiError::method());
        }
        if !matches!(
            head.body,
            BodyFraming::Empty | BodyFraming::ContentLength(0)
        ) || head.content_type.is_some()
            || head.git_protocol.is_some()
        {
            return Err(ApiError::bad("invalid_verified_blob_envelope"));
        }
        let query = query
            .filter(|query| !query.is_empty() && query.len() <= 12 * 1024)
            .ok_or_else(|| ApiError::bad("verified_blob_selection_required"))?;
        Ok(Some(Self {
            repository_route,
            query,
        }))
    }

    fn selection(&self) -> Result<Selection, ApiError> {
        let mut fields = BTreeMap::new();
        for (name, value) in parse_form(self.query.as_bytes(), 8)? {
            if !matches!(name.as_str(), "ref_hex" | "path_hex" | "expected_head")
                || fields.insert(name, value).is_some()
            {
                return Err(ApiError::bad("unknown_or_duplicate_verified_blob_field"));
            }
        }
        let mut take = |name| {
            fields
                .remove(name)
                .ok_or_else(|| ApiError::bad("verified_blob_selection_required"))
        };
        let reference = RefName::try_new(&unhex(&take("ref_hex")?, 1024)?)
            .map_err(|_| ApiError::bad("invalid_ref"))?;
        let path = unhex(&take("path_hex")?, 4096)?;
        if path.split(|byte| *byte == b'/').any(|part| {
            part.is_empty()
                || part.len() > 255
                || part == b"."
                || part == b".."
                || part.contains(&0)
        }) || path.split(|byte| *byte == b'/').count() > 64
        {
            return Err(ApiError::bad("invalid_verified_blob_path"));
        }
        let expected_head = parse_snapshot(&take("expected_head")?)?;
        Ok(Selection {
            reference,
            path,
            expected_head,
        })
    }
}

struct Selection {
    reference: RefName,
    path: Vec<u8>,
    expected_head: RepositoryAuthorityHeadId,
}

fn unhex(text: &str, maximum: usize) -> Result<Vec<u8>, ApiError> {
    if text.is_empty()
        || !text.len().is_multiple_of(2)
        || text.len() > maximum * 2
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ApiError::bad("invalid_hex_bytes"));
    }
    let digit = |byte| {
        if byte <= b'9' {
            byte - b'0'
        } else {
            byte - b'a' + 10
        }
    };
    Ok(text
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect())
}

pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    agent_request: Option<&crate::agent_credentials::AgentRequest>,
    maximum_response: u64,
) -> Result<Reply, ApiError> {
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    // A session's public provenance alone cannot stand in for the exact active
    // proof operation. Check it before interpreting selectors or reading source.
    let context = request_context(node, session, agent_request, &deadline)?;
    let selected = request.selection()?;
    let envelope = drive_request_while(
        node,
        &context,
        node.verified_blob_in(
            &context,
            &RefVisibility::new(),
            &selected.reference,
            &selected.path,
            selected.expected_head,
        ),
        &mut || !deadline.expired() && context.is_live(),
    )
    .map_err(read_error)?;
    if deadline.expired() || !context.is_live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let body = encode_verified_blob_envelope(&envelope).map_err(|_| ApiError::unavailable())?;
    if body.len() > MAX_VERIFIED_BLOB_FRAME_BYTES || body.len() as u64 > maximum_response {
        return Err(ApiError::too_large());
    }
    if deadline.expired() || !context.is_live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    if let Some(request) = agent_request {
        request.check(0, body.len() as u64).map_err(request_error)?;
    }
    Ok(Reply { body })
}

fn request_context(
    node: &OneNode,
    session: &LoopbackReceiveSession,
    agent_request: Option<&crate::agent_credentials::AgentRequest>,
    deadline: &GitDaemonSessionDeadline,
) -> Result<crate::NodeRequestContext, ApiError> {
    let authenticated = session
        .authenticated_session()
        .ok_or_else(|| ApiError::new(Status::Unauthorized, "unauthorized"))?;
    match authenticated.authentication() {
        fgit_admission::evidence::AdmissionAuthentication::AgentCredential(authentication) => {
            let request = agent_request
                .filter(|request| request.authentication == authentication)
                .ok_or_else(|| ApiError::new(Status::Forbidden, "forbidden"))?;
            request
                .check_operation(node, fgit_identity::agent::SOURCE_VERIFIED_READ)
                .map_err(request_error)?;
            Ok(request.context(node))
        }
        _ if agent_request.is_some() => Err(ApiError::new(Status::Forbidden, "forbidden")),
        _ => Ok(node.authenticated_session_request_context(deadline, session)),
    }
}

fn request_error(error: crate::NodeReceiveTransportRefusal) -> ApiError {
    if let crate::NodeReceiveTransportRefusal::Admission(error) = error
        && let fgit_admission::AdmissionError::AsyncProjectionUnavailable(code) = *error
    {
        return match code {
            fgit_types::RefusalCode::CapabilityExpired => {
                ApiError::from_status(Status::Timeout, false)
            }
            fgit_types::RefusalCode::ResourceBudgetExceeded => ApiError::too_large(),
            _ => ApiError::new(Status::Forbidden, "forbidden"),
        };
    }
    ApiError::new(Status::Forbidden, "forbidden")
}

fn read_error(error: VerifiedBlobReadRefusal) -> ApiError {
    match error {
        VerifiedBlobReadRefusal::InvalidRequest(_) => ApiError::bad("invalid_verified_blob_query"),
        VerifiedBlobReadRefusal::Cancelled => ApiError::from_status(Status::Timeout, false),
        VerifiedBlobReadRefusal::RefUnavailable | VerifiedBlobReadRefusal::PathUnavailable => {
            ApiError::not_found()
        }
        VerifiedBlobReadRefusal::SnapshotMoved => ApiError::snapshot_moved(),
        VerifiedBlobReadRefusal::UnknownHead => {
            ApiError::new(Status::Conflict, "unknown_trusted_head")
        }
        VerifiedBlobReadRefusal::UnsupportedLayout => {
            ApiError::new(Status::Conflict, "verified_blob_layout_unavailable")
        }
        _ => ApiError::unavailable(),
    }
}

/// Bounded read-only authority head-chain request (`GET /api/v1/source/head-chain`).
#[derive(Debug)]
pub(super) struct HeadChainRequest<'a> {
    pub(super) repository_route: &'a str,
    query: &'a str,
}

impl<'a> HeadChainRequest<'a> {
    pub(super) fn parse(head: &Envelope<'a>) -> Result<Option<Self>, ApiError> {
        let (path, query) = head
            .target
            .split_once('?')
            .map_or((head.target, None), |(path, query)| (path, Some(query)));
        let Some((repository_route, action)) = path.split_once("/api/v1/source/") else {
            return Ok(None);
        };
        if action != "head-chain" {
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
        if head.method != "GET" {
            return Err(ApiError::method());
        }
        if !matches!(
            head.body,
            BodyFraming::Empty | BodyFraming::ContentLength(0)
        ) || head.content_type.is_some()
            || head.git_protocol.is_some()
        {
            return Err(ApiError::bad("invalid_head_chain_envelope"));
        }
        let query = query
            .filter(|query| !query.is_empty() && query.len() <= 4096)
            .ok_or_else(|| ApiError::bad("head_chain_selection_required"))?;
        Ok(Some(Self {
            repository_route,
            query,
        }))
    }

    fn selection(
        &self,
    ) -> Result<(RepositoryAuthorityHeadId, RepositoryAuthorityHeadId), ApiError> {
        let mut fields = BTreeMap::new();
        for (name, value) in parse_form(self.query.as_bytes(), 4)? {
            if !matches!(name.as_str(), "from_head" | "to_head")
                || fields.insert(name, value).is_some()
            {
                return Err(ApiError::bad("unknown_or_duplicate_head_chain_field"));
            }
        }
        let from_head = parse_snapshot(
            &fields
                .remove("from_head")
                .ok_or_else(|| ApiError::bad("head_chain_selection_required"))?,
        )?;
        let to_head = parse_snapshot(
            &fields
                .remove("to_head")
                .ok_or_else(|| ApiError::bad("head_chain_selection_required"))?,
        )?;
        Ok((from_head, to_head))
    }
}

pub(super) fn execute_head_chain(
    node: &OneNode,
    request: &HeadChainRequest<'_>,
    session: &LoopbackReceiveSession,
    agent_request: Option<&crate::agent_credentials::AgentRequest>,
    maximum_response: u64,
) -> Result<JsonReply, ApiError> {
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = request_context(node, session, agent_request, &deadline)?;
    let (from_head, to_head) = request.selection()?;
    let chunk = drive_request_while(
        node,
        &context,
        node.verified_head_chain_chunk_in(&context, from_head, to_head),
        &mut || !deadline.expired() && context.is_live(),
    )
    .map_err(head_chain_error)?;
    if deadline.expired() || !context.is_live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let mut body = format!(
        "{{\"type\":\"authority_head_chain\",\"schema_version\":1,\"complete\":{},\"bodies_hex\":[",
        chunk.complete
    );
    for (idx, raw) in chunk.bodies.iter().enumerate() {
        if idx > 0 {
            body.push(',');
        }
        body.push('"');
        for byte in raw {
            use std::fmt::Write as _;
            let _ = write!(body, "{byte:02x}");
        }
        body.push('"');
    }
    body.push_str("]}\n");
    if body.len() as u64 > maximum_response {
        return Err(ApiError::too_large());
    }
    if let Some(request) = agent_request {
        request.check(0, body.len() as u64).map_err(request_error)?;
    }
    Ok(JsonReply {
        status: Status::Success,
        body,
        terminal: None,
    })
}

fn head_chain_error(error: VerifiedHeadChainRefusal) -> ApiError {
    match error {
        VerifiedHeadChainRefusal::InvalidRequest => ApiError::bad("invalid_head_chain_query"),
        VerifiedHeadChainRefusal::Cancelled => ApiError::from_status(Status::Timeout, false),
        VerifiedHeadChainRefusal::UnknownHead => {
            ApiError::new(Status::Conflict, "unknown_trusted_head")
        }
        VerifiedHeadChainRefusal::NotDescendant => {
            ApiError::new(Status::Conflict, "head_chain_forked")
        }
        VerifiedHeadChainRefusal::ChainUnavailable => {
            ApiError::new(Status::Conflict, "head_chain_unavailable")
        }
        VerifiedHeadChainRefusal::State(_) => ApiError::unavailable(),
    }
}

/// Proof and native bytes are complete before any successful header is sent.
pub(super) struct Reply {
    body: Vec<u8>,
}
impl Reply {
    pub(super) fn send(&self, writer: &mut impl Write, version: HttpVersion) -> io::Result<()> {
        let version = match version {
            HttpVersion::Http10 => "HTTP/1.0",
            HttpVersion::Http11 => "HTTP/1.1",
        };
        write!(
            writer,
            "{version} 200 OK\r\nContent-Type: {MEDIA_TYPE}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nVary: Authorization\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
            self.body.len()
        )?;
        for chunk in self.body.chunks(64 * 1024) {
            writer.write_all(chunk)?;
        }
        writer.flush()
    }
}

#[cfg(test)]
mod tests;
