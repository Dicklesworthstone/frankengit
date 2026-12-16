//! Authenticated, cursor-paged canonical metadata reads. The shared node reader
//! owns event selection, same-basis hidden-ref filtering and cursor advancement.

use std::collections::BTreeMap;
use std::io::{self, Write};

use fgit_types::{PrincipalId, RepositoryAuthorityHeadId};
use fgit_wire::smart_http::{BodyFraming, HttpVersion, head::Envelope};

use super::super::drive_request_while;
use super::issues::{self, ApiError};
use super::{Profile, Status};
use crate::{
    ForgeEventDisclosureProfile, ForgeEventReadGrants, GitDaemonSessionDeadline,
    GitDaemonSessionWorkScaling, OneNode,
};

const ROUTE: &str = "/api/v1/events";
const MAX_QUERY_BYTES: usize = 2048;

pub(super) fn is_route(target: &str) -> bool {
    target
        .split('?')
        .next()
        .is_some_and(|path| path.contains(ROUTE))
}

#[derive(Debug)]
struct Request<'a> {
    repository_route: &'a str,
    after: Option<(u64, u32)>,
    limit: u16,
    wait_ms: u32,
    expected_head: Option<RepositoryAuthorityHeadId>,
    disclosure_profile: ForgeEventDisclosureProfile,
}
impl<'a> Request<'a> {
    fn parse(envelope: &Envelope<'a>) -> Result<Self, ApiError> {
        let (path, query) = envelope
            .target
            .split_once('?')
            .unwrap_or((envelope.target, ""));
        let repository_route = path.strip_suffix(ROUTE).ok_or_else(ApiError::not_found)?;
        if repository_route.is_empty() || query.len() > MAX_QUERY_BYTES {
            return Err(ApiError::bad("invalid_event_request"));
        }
        if envelope.method != "GET" {
            return Err(ApiError::method());
        }
        if !matches!(
            envelope.body,
            BodyFraming::Empty | BodyFraming::ContentLength(0)
        ) || envelope.expect_continue
        {
            return Err(ApiError::bad("body_not_allowed"));
        }
        if envelope.git_protocol.is_some() {
            return Err(ApiError::bad("git_protocol_not_applicable"));
        }
        let mut fields = BTreeMap::new();
        if !query.is_empty() {
            for (name, value) in issues::parse_form(query.as_bytes(), 5)? {
                if !matches!(
                    name.as_str(),
                    "after" | "limit" | "expected_head" | "profile" | "wait_ms"
                ) || fields.insert(name, value).is_some()
                {
                    return Err(ApiError::bad("invalid_event_query"));
                }
            }
        }
        let after =
            OneNode::parse_forge_event_feed_cursor(fields.get("after").map_or("0", String::as_str))
                .map_err(|_| ApiError::bad("invalid_event_cursor"))?;
        let limit = fields
            .get("limit")
            .map(|value| issues::parse_decimal(value))
            .transpose()?
            .unwrap_or(20);
        if !(1..=100).contains(&limit) {
            return Err(ApiError::bad("invalid_event_limit"));
        }
        let wait_ms = fields
            .get("wait_ms")
            .map(|value| {
                issues::parse_decimal(value).map_err(|_| ApiError::bad("invalid_event_wait"))
            })
            .transpose()?
            .unwrap_or(0);
        if wait_ms > u64::from(OneNode::MAX_FORGE_EVENT_WAIT_MS) {
            return Err(ApiError::bad("invalid_event_wait"));
        }
        let expected_head = fields
            .get("expected_head")
            .map(|value| {
                if value.len() > 140 {
                    return Err(ApiError::bad("invalid_snapshot_token"));
                }
                issues::parse_snapshot(value)
            })
            .transpose()?;
        let disclosure_profile = match fields.get("profile").map(String::as_str) {
            None | Some("issues-pulls-v1") => ForgeEventDisclosureProfile::IssuesPullsV1,
            Some("collaboration-v2") => ForgeEventDisclosureProfile::CollaborationV2,
            Some(_) => return Err(ApiError::bad("invalid_event_profile")),
        };
        Ok(Self {
            repository_route,
            after,
            limit: limit as u16,
            wait_ms: wait_ms as u32,
            expected_head,
            disclosure_profile,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ReadGrant {
    principal: PrincipalId,
    grants: ForgeEventReadGrants,
}
#[cfg(test)]
fn authenticate(
    profile: &Profile,
    envelope: &Envelope<'_>,
    request: &Request<'_>,
) -> Result<ReadGrant, ApiError> {
    authenticate_head(profile, envelope, b"GET / HTTP/1.1\r\n\r\n", request)
}

fn authenticate_head(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    request: &Request<'_>,
) -> Result<ReadGrant, ApiError> {
    let grant = profile
        .credentials
        .authenticate_head(super::bearer_only(envelope.authorization()), raw_head)
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    if request.repository_route.as_bytes() != profile.route {
        return Err(ApiError::not_found());
    }
    let issues = profile.allow_issues() && grant.permits_issues(false);
    let pulls = profile.allow_pulls() && grant.permits_pulls(false);
    let collaboration = request.disclosure_profile == ForgeEventDisclosureProfile::CollaborationV2;
    let discussions = collaboration
        && profile.config.http_discussions_enabled()
        && grant.permits_discussions(false);
    let reviews = collaboration && profile.allow_pulls() && grant.permits_reviews(false);
    let grants = ForgeEventReadGrants::NONE
        .with_issues(issues)
        .with_pulls(pulls)
        .with_discussions(discussions)
        .with_reviews(reviews);
    if !grants.any() {
        return Err(ApiError::new(Status::Forbidden, "events_not_granted"));
    }
    Ok(ReadGrant {
        principal: grant.principal,
        grants,
    })
}

fn read_error(code: &'static str) -> ApiError {
    let status = match code {
        "invalid_event_limit" | "invalid_event_cursor" | "invalid_event_wait" => Status::BadRequest,
        "snapshot_moved" => Status::Conflict,
        "events_not_granted" => Status::Forbidden,
        "event_response_limit" => Status::TooLarge,
        "event_read_cancelled" => Status::Timeout,
        _ => return ApiError::new(Status::Unavailable, "event_read_unavailable"),
    };
    ApiError::new(status, code)
}

pub(super) struct ServeRequest<'a> {
    pub base_profile: &'a Profile,
    pub profile: &'a Profile,
    pub envelope: &'a Envelope<'a>,
    pub raw_head: &'a [u8],
    pub read_ahead: &'a [u8],
    pub deadline: &'a GitDaemonSessionDeadline,
}

/// A bounded wait can span credential rotation, PAT/collaborator revocation,
/// visibility flips, owner deletion, or principal deprovisioning. Do not
/// disclose a page (or snapshot movement) selected under a different principal,
/// revoked authority, or changed effective grant, even if the new grant is
/// broader: the caller must explicitly restart with the new cursor contract.
#[cfg(test)]
fn revalidate_wait_grant(
    profile: &Profile,
    envelope: &Envelope<'_>,
    request: &Request<'_>,
    original: ReadGrant,
) -> Result<(), ApiError> {
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    revalidate_wait_grant_head(
        profile,
        envelope,
        b"GET / HTTP/1.1\r\n\r\n",
        request,
        original,
        &deadline,
    )
}

fn revalidate_wait_grant_head(
    base_profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    request: &Request<'_>,
    original: ReadGrant,
    deadline: &GitDaemonSessionDeadline,
) -> Result<(), ApiError> {
    if request.wait_ms == 0 {
        return Ok(());
    }
    // Re-evaluate live canonical PAT auth and canonical repository access,
    // visibility, owner lifecycle, and deprovisioning from the unattenuated
    // route profile rather than trusting a pre-wait cached `CredentialSource`.
    let refreshed_canonical =
        super::canonical_tokens::authenticate(base_profile, envelope, deadline)
            .map_err(|status| ApiError::from_status(status, false))?;
    let live_profile = refreshed_canonical.as_ref().unwrap_or(base_profile);
    let refreshed_access = super::access::revalidate_live_route_access(
        live_profile,
        refreshed_canonical.is_some(),
        envelope,
        raw_head,
        deadline,
    )
    .map_err(|status| ApiError::from_status(status, false))?;
    let effective_profile = refreshed_access.as_ref().unwrap_or(live_profile);
    if authenticate_head(effective_profile, envelope, raw_head, request)? != original {
        return Err(ApiError::new(Status::Forbidden, "event_grant_changed"));
    }
    Ok(())
}

/// No node is opened/leased before credentials, independent endpoint ceilings,
/// request shape and the principal's bounded read quota have passed. This uses
/// the expensive-read quota, never mutation or outcome-recovery quota.
#[cfg(test)]
fn prepare(
    profile: &Profile,
    envelope: &Envelope<'_>,
    read_ahead: &[u8],
) -> Result<String, ApiError> {
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    prepare_head(&ServeRequest {
        base_profile: profile,
        profile,
        envelope,
        raw_head: b"GET / HTTP/1.1\r\n\r\n",
        read_ahead,
        deadline: &deadline,
    })
}

fn prepare_head(req: &ServeRequest<'_>) -> Result<String, ApiError> {
    let request = Request::parse(req.envelope)?;
    let grant = authenticate_head(req.profile, req.envelope, req.raw_head, &request)?;
    if !req.read_ahead.is_empty() {
        return Err(ApiError::bad("body_not_allowed"));
    }
    req.profile
        .source_quota
        .evaluate(&grant.principal)
        .map_err(|_| ApiError::new(Status::RateLimited, "rate_limited"))?;
    let lease_deadline =
        GitDaemonSessionDeadline::new(req.profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let node = req
        .profile
        .nodes
        .lease_with_cancel(&|| !lease_deadline.expired() && !req.deadline.expired())
        .map_err(|error| match error {
            crate::node_lanes::NodeLaneRefusal::Cancelled => {
                ApiError::new(Status::Timeout, "event_read_cancelled")
            }
            _ => ApiError::unavailable(),
        })?;
    let result = execute(
        &node,
        &request,
        grant,
        req.profile.maximum_response_bytes,
        req.deadline,
    );
    // Release or close the repository lane BEFORE post-wait revalidation so
    // single-node deployments (where `identity_lanes()` shares `profile.nodes`,
    // even with pool size 1) can lease a lane to re-verify live authority state
    // without deadlocking.
    let cleanup = if result.is_ok() {
        req.profile.nodes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(ApiError::unavailable());
    }
    // Recheck even a refused read: snapshot movement itself reveals repository
    // activity and must not outlive the credential, visibility, collaborator,
    // owner-lifecycle, or deprovisioning state that authorized the wait.
    revalidate_wait_grant_head(
        req.base_profile,
        req.envelope,
        req.raw_head,
        &request,
        grant,
        req.deadline,
    )?;
    result
}
fn execute(
    node: &OneNode,
    query: &Request<'_>,
    grant: ReadGrant,
    maximum_response: u64,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<String, ApiError> {
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let request = node.session_request_context(&deadline);
    let page = drive_request_while(
        node,
        &request,
        node.read_profiled_forge_events_wait_in(
            &request,
            query.after,
            query.limit,
            query.expected_head,
            query.disclosure_profile,
            grant.grants,
            query.wait_ms,
        ),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    )
    .map_err(|error| read_error(error.public_code()))?;
    let body = page
        .to_json()
        .map_err(|error| read_error(error.public_code()))?;
    if body.len() as u64 > maximum_response {
        return Err(ApiError::too_large());
    }
    Ok(body)
}

/// The outer connection already tracks whether a final response has started.
/// A refusal is serialized here before returning Err; a failed success write
/// never emits a contradictory second HTTP response.
#[cfg(test)]
pub(super) fn serve(
    profile: &Profile,
    envelope: &Envelope<'_>,
    read_ahead: &[u8],
    writer: &mut impl Write,
) -> Result<(), Status> {
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    serve_head(
        &ServeRequest {
            base_profile: profile,
            profile,
            envelope,
            raw_head: b"GET / HTTP/1.1\r\n\r\n",
            read_ahead,
            deadline: &deadline,
        },
        writer,
    )
}

pub(super) fn serve_head(req: &ServeRequest<'_>, writer: &mut impl Write) -> Result<(), Status> {
    let body = match prepare_head(req) {
        Ok(body) => body,
        Err(error) => {
            let body = format!(
                "{{\"type\":\"event_error\",\"schema_version\":1,\"code\":{},\"read_only\":true,\"outcome_unknown\":false}}",
                issues::quote(error.code),
            );
            let _ = send(writer, req.envelope.version, error.status, &body);
            return Err(error.status);
        }
    };
    send(writer, req.envelope.version, Status::Success, &body).map_err(|_| Status::Unavailable)
}
fn send(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    body: &str,
) -> io::Result<()> {
    let version = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let extra = match status {
        Status::Unauthorized => "WWW-Authenticate: Bearer realm=\"frankengit\"\r\n",
        Status::Method => "Allow: GET\r\n",
        Status::RateLimited => "Retry-After: 60\r\n",
        _ => "",
    };
    write!(
        writer,
        "{version} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nVary: Authorization\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{extra}\r\n{body}",
        status.line(),
        body.len(),
    )?;
    writer.flush()
}

#[cfg(test)]
mod tests;
