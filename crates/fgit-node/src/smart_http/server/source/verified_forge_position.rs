//! Canonical forge-position membership and ordered-absence proofs under the
//! explicit repository proof-read gate.
//! The required head is a comparison, never a server-issued client trust pin.

use std::collections::BTreeMap;
use std::io::{self, Write};

use fgit_types::{AsciiSlug, RepositoryAuthorityHeadId};
use fgit_verified_read::{
    encode_verified_read_envelope_v2, forge_position::MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES,
};
use fgit_wire::smart_http::{BodyFraming, HttpVersion, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::issues::{ApiError, parse_form, parse_snapshot};
use super::{
    GitDaemonSessionDeadline, LoopbackReceiveSession, OneNode, Status, drive_request_while,
};
use crate::VerifiedForgePositionReadRefusal;

const MEDIA_TYPE: &str = "application/vnd.frankengit.verified-read-v2";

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
        if action != "verified-forge-position" {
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
            return Err(ApiError::bad("invalid_verified_forge_position_envelope"));
        }
        let query = query
            .filter(|query| !query.is_empty() && query.len() <= 4096)
            .ok_or_else(|| ApiError::bad("verified_forge_position_selection_required"))?;
        Ok(Some(Self {
            repository_route,
            query,
        }))
    }

    fn selection(&self) -> Result<Selection, ApiError> {
        let mut fields = BTreeMap::new();
        for (name, value) in parse_form(self.query.as_bytes(), 8)? {
            if !matches!(name.as_str(), "stream_hex" | "expected_head")
                || fields.insert(name, value).is_some()
            {
                return Err(ApiError::bad(
                    "unknown_or_duplicate_verified_forge_position_field",
                ));
            }
        }
        let mut take = |name| {
            fields
                .remove(name)
                .ok_or_else(|| ApiError::bad("verified_forge_position_selection_required"))
        };
        let raw = unhex(&take("stream_hex")?, AsciiSlug::MAX_LEN)?;
        let stream = AsciiSlug::try_new("forge_stream", &raw)
            .map_err(|_| ApiError::bad("invalid_stream"))?;
        let expected_head = parse_snapshot(&take("expected_head")?)?;
        Ok(Selection {
            stream,
            expected_head,
        })
    }
}

struct Selection {
    stream: AsciiSlug,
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
    deadline: &GitDaemonSessionDeadline,
) -> Result<Reply, ApiError> {
    let context = request_context(node, session, agent_request, deadline)?;
    let selected = request.selection()?;
    let envelope = drive_request_while(
        node,
        &context,
        node.verified_forge_position_in(
            &context,
            &RefVisibility::new(),
            selected.stream,
            selected.expected_head,
        ),
        &mut || !deadline.expired() && context.is_live(),
    )
    .map_err(read_error)?;
    if deadline.expired() || !context.is_live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let body = encode_verified_read_envelope_v2(&envelope).map_err(|_| ApiError::unavailable())?;
    if body.len() > MAX_VERIFIED_FORGE_POSITION_FRAME_BYTES || body.len() as u64 > maximum_response
    {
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
        _ => Ok(super::archive_request_context(node, deadline, session)),
    }
}

fn request_error(error: crate::NodeReceiveTransportRefusal) -> ApiError {
    if let crate::NodeReceiveTransportRefusal::Admission(error) = error {
        if let fgit_admission::AdmissionError::AsyncProjectionUnavailable(code) = *error {
            return match code {
                fgit_types::RefusalCode::CapabilityExpired => {
                    ApiError::from_status(Status::Timeout, false)
                }
                fgit_types::RefusalCode::ResourceBudgetExceeded => ApiError::too_large(),
                _ => ApiError::new(Status::Forbidden, "forbidden"),
            };
        }
    }
    ApiError::new(Status::Forbidden, "forbidden")
}

fn read_error(error: VerifiedForgePositionReadRefusal) -> ApiError {
    match error {
        VerifiedForgePositionReadRefusal::InvalidStream => {
            ApiError::bad("invalid_verified_forge_position_query")
        }
        VerifiedForgePositionReadRefusal::Cancelled => {
            ApiError::from_status(Status::Timeout, false)
        }
        VerifiedForgePositionReadRefusal::BoundExceeded(_) => ApiError::too_large(),
        VerifiedForgePositionReadRefusal::ForgePositionUnavailable => ApiError::not_found(),
        VerifiedForgePositionReadRefusal::SnapshotMoved => ApiError::snapshot_moved(),
        VerifiedForgePositionReadRefusal::UnsupportedLayout => ApiError::new(
            Status::Conflict,
            "verified_forge_position_layout_unavailable",
        ),
        _ => ApiError::unavailable(),
    }
}

/// The complete proof and output bounds are checked before a success header.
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
