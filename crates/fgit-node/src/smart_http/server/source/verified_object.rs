//! Cumulative object-membership proofs under the explicit repository proof-read gate.
//! The required head is a comparison, never a server-issued client trust pin.

use std::collections::BTreeMap;
use std::io::{self, Write};

use fgit_types::{GitHashAlgorithm, GitOid, RepositoryAuthorityHeadId};
use fgit_verified_read::{
    encode_verified_read_envelope_v2, object::MAX_VERIFIED_OBJECT_FRAME_BYTES,
};
use fgit_wire::smart_http::{BodyFraming, HttpVersion, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::issues::{ApiError, parse_form, parse_snapshot};
use super::{
    GitDaemonSessionDeadline, LoopbackReceiveSession, OneNode, Status, drive_request_while,
};
use crate::VerifiedObjectReadRefusal;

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
        if action != "verified-object" {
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
            return Err(ApiError::bad("invalid_verified_object_envelope"));
        }
        let query = query
            .filter(|query| !query.is_empty() && query.len() <= 4096)
            .ok_or_else(|| ApiError::bad("verified_object_selection_required"))?;
        Ok(Some(Self {
            repository_route,
            query,
        }))
    }

    fn selection(&self) -> Result<Selection, ApiError> {
        let mut fields = BTreeMap::new();
        for (name, value) in parse_form(self.query.as_bytes(), 3)? {
            if !matches!(
                name.as_str(),
                "object_format" | "object_id" | "expected_head"
            ) || fields.insert(name, value).is_some()
            {
                return Err(ApiError::bad("unknown_or_duplicate_verified_object_field"));
            }
        }
        let mut take = |name| {
            fields
                .remove(name)
                .ok_or_else(|| ApiError::bad("verified_object_selection_required"))
        };
        let format = match take("object_format")?.as_str() {
            "sha1" => GitHashAlgorithm::Sha1,
            "sha256" => GitHashAlgorithm::Sha256,
            _ => return Err(ApiError::bad("invalid_object_format")),
        };
        let text = take("object_id")?;
        if !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ApiError::bad("invalid_object_id"));
        }
        let oid =
            GitOid::from_hex(format, &text).map_err(|_| ApiError::bad("invalid_object_id"))?;
        let expected_head = parse_snapshot(&take("expected_head")?)?;
        Ok(Selection { oid, expected_head })
    }
}

struct Selection {
    oid: GitOid,
    expected_head: RepositoryAuthorityHeadId,
}

pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    agent_request: Option<&crate::agent_credentials::AgentRequest>,
    maximum_response: u64,
    deadline: &GitDaemonSessionDeadline,
) -> Result<Reply, ApiError> {
    // A session's public provenance alone cannot stand in for the exact active
    // proof operation. Check it before interpreting selectors or reading source.
    // Reuse the original connection allowance; proof work does not start a
    // new lifetime after request intake or authentication.
    let context = request_context(node, session, agent_request, deadline)?;
    let selected = request.selection()?;
    let envelope = drive_request_while(
        node,
        &context,
        node.verified_object_in(
            &context,
            &RefVisibility::new(),
            &selected.oid,
            selected.expected_head,
        ),
        &mut || !deadline.expired() && context.is_live(),
    )
    .map_err(read_error)?;
    if deadline.expired() || !context.is_live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let body = encode_verified_read_envelope_v2(&envelope).map_err(|_| ApiError::unavailable())?;
    if body.len() > MAX_VERIFIED_OBJECT_FRAME_BYTES || body.len() as u64 > maximum_response {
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

fn read_error(error: VerifiedObjectReadRefusal) -> ApiError {
    match error {
        VerifiedObjectReadRefusal::InvalidObject => ApiError::bad("invalid_verified_object_query"),
        VerifiedObjectReadRefusal::Cancelled => ApiError::from_status(Status::Timeout, false),
        VerifiedObjectReadRefusal::BoundExceeded(_) => ApiError::too_large(),
        VerifiedObjectReadRefusal::ObjectUnavailable => ApiError::not_found(),
        VerifiedObjectReadRefusal::SnapshotMoved => ApiError::snapshot_moved(),
        VerifiedObjectReadRefusal::UnsupportedLayout => {
            ApiError::new(Status::Conflict, "verified_object_layout_unavailable")
        }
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
