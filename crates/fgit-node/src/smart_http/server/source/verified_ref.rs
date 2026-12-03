//! Standalone canonical ref proofs under the independently authenticated proof-read gate.
//! The required head is a comparison, never a server-issued client trust pin.

use std::collections::BTreeMap;
use std::io::{self, Write};

use fgit_types::{RefName, RepositoryAuthorityHeadId};
use fgit_verified_read::encode_verified_read_envelope;
use fgit_wire::smart_http::{BodyFraming, HttpVersion, head::Envelope};
use fgit_wire::visibility::RefVisibility;

use super::super::issues::{ApiError, parse_form, parse_snapshot};
use super::{
    GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, LoopbackReceiveSession, OneNode, Status,
    drive_request_while,
};
use crate::VerifiedRefReadRefusal;

const MEDIA_TYPE: &str = "application/vnd.frankengit.verified-read";
const MAX_PROOF_BYTES: usize = 256 * 1024;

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
        if action != "verified-ref" {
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
            return Err(ApiError::bad("invalid_verified_ref_envelope"));
        }
        let query = query
            .filter(|query| !query.is_empty() && query.len() <= 4096)
            .ok_or_else(|| ApiError::bad("verified_ref_selection_required"))?;
        Ok(Some(Self {
            repository_route,
            query,
        }))
    }

    fn selection(&self) -> Result<Selection, ApiError> {
        let mut fields = BTreeMap::new();
        for (name, value) in parse_form(self.query.as_bytes(), 8)? {
            if !matches!(name.as_str(), "ref_hex" | "expected_head")
                || fields.insert(name, value).is_some()
            {
                return Err(ApiError::bad("unknown_or_duplicate_verified_ref_field"));
            }
        }
        let mut take = |name| {
            fields
                .remove(name)
                .ok_or_else(|| ApiError::bad("verified_ref_selection_required"))
        };
        let raw = unhex(&take("ref_hex")?, 1024)?;
        if !raw.starts_with(b"refs/") {
            return Err(ApiError::bad("invalid_ref"));
        }
        let reference = RefName::try_new(&raw).map_err(|_| ApiError::bad("invalid_ref"))?;
        let expected_head = parse_snapshot(&take("expected_head")?)?;
        Ok(Selection {
            reference,
            expected_head,
        })
    }
}

struct Selection {
    reference: RefName,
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
        node.verified_ref_in(
            &context,
            &RefVisibility::new(),
            &selected.reference,
            selected.expected_head,
        ),
        &mut || !deadline.expired() && context.is_live(),
    )
    .map_err(read_error)?;
    if deadline.expired() || !context.is_live() {
        return Err(ApiError::from_status(Status::Timeout, false));
    }
    let body = encode_verified_read_envelope(&envelope).map_err(|_| ApiError::unavailable())?;
    if body.len() > MAX_PROOF_BYTES || body.len() as u64 > maximum_response {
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

fn read_error(error: VerifiedRefReadRefusal) -> ApiError {
    match error {
        VerifiedRefReadRefusal::InvalidReference => ApiError::bad("invalid_verified_ref_query"),
        VerifiedRefReadRefusal::Cancelled => ApiError::from_status(Status::Timeout, false),
        VerifiedRefReadRefusal::RefUnavailable => ApiError::not_found(),
        VerifiedRefReadRefusal::SnapshotMoved => ApiError::snapshot_moved(),
        VerifiedRefReadRefusal::UnsupportedLayout => {
            ApiError::new(Status::Conflict, "verified_ref_layout_unavailable")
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
