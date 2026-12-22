//! A canonical agent grant is authenticated anew for each request. Existing
//! route parsers and service switches then attenuate the one-request grant.

use super::{
    Profile, Status, credentials, discussions, graph_views, issues, pulls, releases_attachments,
    retry_key, source,
};
use crate::agent_credentials::{AgentRequest, MAX_REQUEST_BYTES, TOKEN_PREFIX};
use crate::smart_http::drive_request_while;
use crate::{GitDaemonSessionDeadline, GitDaemonSessionTimeout, GitDaemonSessionWorkScaling};
use fgit_authority::IdempotencyKey;
use fgit_identity::agent::{
    ATTACHMENTS_WRITE, DISCUSSIONS_READ, DISCUSSIONS_WRITE, ISSUES_WRITE, MILESTONES_WRITE,
    OUTCOMES_READ, PULLS_WRITE, RELEASES_WRITE, SOURCE_BRANCH_CREATE, SOURCE_CANDIDATES,
    SOURCE_PUBLISH, SOURCE_READ,
};
use fgit_wire::smart_http::head::Envelope;
use std::time::Duration;

fn operation(envelope: &Envelope<'_>) -> Result<u32, Status> {
    if let Some((op, _, _)) = releases_attachments::classify_agent_operation(envelope)? {
        return Ok(op);
    }
    if graph_views::is_route(envelope.target) {
        if envelope.method != "GET" {
            return Err(Status::Method);
        }
        return Ok(SOURCE_READ);
    }
    if let Some(request) = pulls::Request::parse(envelope).map_err(|error| error.status)? {
        return request.agent_operation().ok_or(Status::Forbidden);
    }
    if discussions::is_route(envelope.target) {
        let request = discussions::Request::parse(envelope).map_err(|error| error.status)?;
        return Ok(if request.is_mutation() {
            DISCUSSIONS_WRITE
        } else {
            DISCUSSIONS_READ
        });
    }
    if let Some(request) = issues::Request::parse(envelope).map_err(|error| error.status)? {
        return request.agent_operation().ok_or(Status::Forbidden);
    }
    if envelope.target.contains("/api/v1/source/") {
        return source::Request::parse(envelope)
            .map_err(|error| error.status)?
            .agent_operation()
            .ok_or(Status::Forbidden);
    }
    // Only exact-principal single-transaction recovery. Receive/session recovery and
    // Git, review, workflow, merge and administration routes stay closed.
    if envelope.method == "POST" && envelope.target.ends_with("/api/v1/outcomes") {
        return Ok(OUTCOMES_READ);
    }
    Err(Status::Forbidden)
}

pub(super) fn authenticate(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<Option<(Profile, AgentRequest)>, Status> {
    let Some((scheme, token)) = envelope
        .authorization()
        .and_then(|value| value.split_once(' '))
    else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("bearer") || !token.starts_with(TOKEN_PREFIX) {
        return Ok(None);
    }
    if !crate::agent_credentials::valid_agent_credential_token(token.as_bytes()) {
        return Err(Status::UnauthorizedMalformedToken);
    }
    let operation = operation(envelope)?;
    let mutation = operation
        & (ISSUES_WRITE
            | PULLS_WRITE
            | DISCUSSIONS_WRITE
            | MILESTONES_WRITE
            | SOURCE_PUBLISH
            | SOURCE_BRANCH_CREATE
            | RELEASES_WRITE
            | ATTACHMENTS_WRITE)
        != 0;
    let retry = retry_key(raw_head).map_err(|_| Status::BadRequest)?;
    let key = if mutation || operation == OUTCOMES_READ {
        retry.ok_or(Status::BadRequest)?
    } else {
        b"agent-metadata-read-no-publication".as_slice()
    };
    let key = IdempotencyKey::new(key.to_vec()).map_err(|_| Status::BadRequest)?;
    let mut selected = profile.clone();
    // These are the actual parser/response envelopes reserved by IntentRun.
    let maximum_body =
        if let Some((_, _, cap)) = releases_attachments::classify_agent_operation(envelope)? {
            cap
        } else if operation == SOURCE_CANDIDATES || operation == SOURCE_PUBLISH {
            let request = source::Request::parse(envelope).map_err(|error| error.status)?;
            if operation == SOURCE_PUBLISH {
                request.publication_upload_maximum()
            } else {
                request.candidate_upload_maximum()
            }
            .ok_or(Status::Forbidden)?
        } else {
            issues::MAX_FORM_BYTES as u64
        };
    // Source uploads may exceed the metadata form ceiling, but the whole
    // wire request (headers and chunk framing included) still fits the original
    // finite sponsored reservation and the operator's configured HTTP limits.
    let maximum_wire = MAX_REQUEST_BYTES
        .checked_sub(selected.http.max_head_bytes as u64)
        .ok_or(Status::TooLarge)?;
    selected.http.max_body_bytes = selected
        .http
        .max_body_bytes
        .min(maximum_body)
        .min(maximum_wire);
    selected.http.max_body_wire_bytes = selected
        .http
        .max_body_wire_bytes
        .min(selected.http.max_body_bytes + 64 * 1024)
        .min(maximum_wire);
    selected.maximum_response_bytes = selected
        .maximum_response_bytes
        .min(MAX_REQUEST_BYTES - 16 * 1024);
    let input_limit = selected.http.max_head_bytes as u64 + selected.http.max_body_wire_bytes;
    let output_limit = selected.maximum_response_bytes + 16 * 1024;
    let timeout = GitDaemonSessionTimeout::try_new(profile.timeout.duration().min(
        Duration::from_secs(crate::agent_credentials::MAX_REQUEST_SECONDS),
    ))
    .map_err(|_| Status::Unavailable)?;
    let deadline = GitDaemonSessionDeadline::new(timeout, GitDaemonSessionWorkScaling::FLAT);
    let node = profile.nodes.lease().ok_or(Status::Unavailable)?;
    let context = node.session_request_context(&deadline);
    let authenticated = drive_request_while(
        &node,
        &context,
        node.authenticate_agent_request_in(
            &context,
            token.as_bytes(),
            &key,
            operation,
            fgit_crypto::sha256_digest(raw_head),
            input_limit,
            output_limit,
        ),
        &mut || !deadline.expired(),
    );
    // A lane is an owned node, not an RAII lease. Close failed work and restore
    // successful work after its authority future completes; authentication
    // must not leak a SQLite connection/runtime on each request.
    drop(context);
    let cleanup = if authenticated.is_ok() {
        profile.nodes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    let mut request = authenticated.map_err(|error| match error {
        crate::NodeReceiveTransportRefusal::Unauthenticated => Status::Unauthorized,
        crate::NodeReceiveTransportRefusal::Admission(error) => match *error {
            fgit_admission::AdmissionError::AsyncProjectionUnavailable(
                fgit_types::RefusalCode::CapabilityScopeViolation,
            ) => Status::Forbidden,
            _ => Status::Unavailable,
        },
        _ => Status::Unavailable,
    })?;
    // Enforce live canonical ownership/visibility/collaborator/organisation
    // grants and account lifecycle against the route's identity authority
    // (which may be a shared authority separate from `profile.nodes` in
    // multi-repository deployments).
    let access_ctx = super::access::read_live_access_org_context(profile, transport_deadline)?;
    let requirement = crate::agent_credentials::agent_operation_access_requirement(operation);
    let sponsor = request.authentication.sponsor();
    let agent = request.authentication.agent();
    match crate::account_records::evaluate_repository_access_with_org(
        access_ctx.ownership.as_ref(),
        access_ctx.access.as_ref(),
        access_ctx.owner_organisation.as_ref(),
        Some(sponsor),
        requirement,
    ) {
        fgit_forge::event::repository_access::AccessDecision::Uncontrolled
        | fgit_forge::event::repository_access::AccessDecision::AllowOwner
        | fgit_forge::event::repository_access::AccessDecision::AllowCollaborator(_) => {}
        fgit_forge::event::repository_access::AccessDecision::AllowPublicRead => {
            if operation == OUTCOMES_READ {
                return Err(Status::Forbidden);
            }
        }
        fgit_forge::event::repository_access::AccessDecision::DenyPrivate => {
            return Err(Status::Unauthorized);
        }
        fgit_forge::event::repository_access::AccessDecision::DenyUnauthenticated
        | fgit_forge::event::repository_access::AccessDecision::DenyInsufficientPermission => {
            return Err(Status::Forbidden);
        }
    }
    if access_ctx.deleted_principals.contains(&sponsor)
        || access_ctx.deleted_principals.contains(&agent)
        || access_ctx
            .owner_account
            .as_ref()
            .is_some_and(|owner| owner.lifecycle.is_deleted())
    {
        return Err(Status::Unauthorized);
    }
    if requirement != fgit_forge::event::repository_access::AccessRequirement::Read
        && (access_ctx.write_blocked_principals.contains(&sponsor)
            || access_ctx.write_blocked_principals.contains(&agent)
            || access_ctx
                .owner_account
                .as_ref()
                .is_some_and(|owner| !owner.lifecycle.permits_writes()))
    {
        return Err(Status::Forbidden);
    }
    request.constrain_deadline(transport_deadline.started + transport_deadline.budget());
    request.constrain_deadline(deadline.started + deadline.budget());
    selected.credentials = credentials::CredentialSource::AgentRequest {
        digest: fgit_crypto::sha256_digest(token.as_bytes()),
        grant: credentials::Grant::agent(&request),
    };
    Ok(Some((selected, request)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_wire::smart_http::{HttpLimits, head};

    #[test]
    fn agent_routes_are_a_closed_metadata_and_recovery_set() {
        for (method, path, allowed) in [
            ("GET", "/repo/api/v1/issues", true),
            ("GET", "/repo/api/v1/pulls", true),
            ("POST", "/repo/api/v1/outcomes", true),
            ("POST", "/repo/api/v1/outcomes/receive", false),
            ("POST", "/repo/git-receive-pack", false),
            ("GET", "/repo/api/v1/source", false),
            ("GET", "/repo/api/v1/graph/views/graph-002", true),
            ("POST", "/repo/api/v1/graph/views/graph-002", false),
            ("GET", "/repo/api/v1/protection", false),
            ("GET", "/repo/api/v1/milestones", true),
        ] {
            let raw =
                format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n");
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(operation(&envelope).is_ok(), allowed, "{path}");
        }
    }

    #[test]
    fn sponsored_milestone_routes_require_their_own_read_or_write_operation() {
        use fgit_identity::agent::MILESTONES_READ;
        for (method, path, expected) in [
            ("GET", "/repo/api/v1/milestones", MILESTONES_READ),
            ("GET", "/repo/api/v1/milestones/7", MILESTONES_READ),
            ("POST", "/repo/api/v1/milestones/7/open", MILESTONES_WRITE),
            ("POST", "/repo/api/v1/milestones/7/edit", MILESTONES_WRITE),
            ("POST", "/repo/api/v1/milestones/7/close", MILESTONES_WRITE),
            ("POST", "/repo/api/v1/milestones/7/reopen", MILESTONES_WRITE),
            ("POST", "/repo/api/v1/issues/7/set-milestone", ISSUES_WRITE),
            (
                "POST",
                "/repo/api/v1/issues/7/clear-milestone",
                ISSUES_WRITE,
            ),
        ] {
            let length = usize::from(method != "GET");
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {length}\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(operation(&envelope).unwrap(), expected, "{path}");
        }
    }

    #[test]
    fn sponsored_source_read_uses_a_closed_read_only_route_set() {
        use fgit_identity::agent::SOURCE_READ;

        for action in [
            "tree",
            "blob",
            "search",
            "search-batch",
            "search-regex",
            "search-index",
            "search-symbols",
            "search-symbols-index",
            "search-initial",
            "context-initial",
            "agent-context",
            "refs",
            "tags/inspect",
        ] {
            let raw = format!(
                "POST /repo/api/v1/source/{action} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(operation(&envelope).unwrap(), SOURCE_READ, "{action}");
        }
        for action in ["log", "blame", "historical-tree", "historical-blob", "diff"] {
            let raw = format!(
                "POST /repo/api/v1/source/{action} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(
                operation(&envelope).unwrap(),
                fgit_identity::agent::SOURCE_HISTORY_READ,
                "{action}"
            );
        }
        for action in [
            "prepare",
            "apply",
            "initial",
            "history",
            "verified-blob",
            "branches/update",
            "branches/delete",
            "branches/rename",
            "branches/transaction",
            "tags/lightweight",
            "tags/annotated",
            "tags/delete",
            "bundle/export",
            "bundle/import",
            "bundle/fetch",
            "cherry-pick/prepare",
            "cherry-pick/resolve",
            "revert/prepare",
            "revert/resolve",
            "rebase/prepare",
            "rebase/resolve",
            "rebase/inspect",
            "rebase/apply",
            "unknown-read",
        ] {
            let raw = format!(
                "POST /repo/api/v1/source/{action} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert!(operation(&envelope).is_err(), "{action}");
        }
    }

    #[test]
    fn sponsored_branch_creation_selects_only_its_independent_form_operation() {
        for (action, expected) in [
            ("branches/create", Some(SOURCE_BRANCH_CREATE)),
            ("branches/update", None),
            ("branches/delete", None),
            ("branches/rename", None),
            ("branches/transaction", None),
            ("tags/lightweight", None),
            ("initial/apply", None),
        ] {
            let raw = format!(
                "POST /repo/api/v1/source/{action} HTTP/1.1\r\nHost: local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 1\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(operation(&envelope).ok(), expected, "{action}");
        }
    }

    #[test]
    fn sponsored_source_changes_select_only_their_exact_multipart_operation() {
        for (action, expected) in [
            ("prepare", Some(SOURCE_CANDIDATES)),
            ("inspect", Some(SOURCE_CANDIDATES)),
            ("apply", Some(SOURCE_PUBLISH)),
            ("initial", None),
            ("rebase/prepare", None),
            ("rebase/inspect", None),
            ("bundle/import", None),
        ] {
            let raw = format!(
                "POST /repo/api/v1/source/{action} HTTP/1.1\r\nHost: local\r\nContent-Type: multipart/form-data; boundary=source\r\nContent-Length: 1\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(operation(&envelope).ok(), expected, "{action}");
        }
    }

    #[test]
    fn sponsored_release_and_attachment_routes_are_closed_and_unspoofable() {
        use fgit_identity::agent::{
            ATTACHMENTS_READ, ATTACHMENTS_WRITE, RELEASES_READ, RELEASES_WRITE,
        };
        for (method, path, expected) in [
            ("GET", "/repo/api/v1/releases", Some(RELEASES_READ)),
            ("GET", "/repo/api/v1/releases/1", Some(RELEASES_READ)),
            (
                "GET",
                "/repo/api/v1/releases/1/assets/fg.bin",
                Some(RELEASES_READ),
            ),
            ("GET", "/repo/api/v1/releases/export", Some(RELEASES_READ)),
            ("GET", "/repo/api/v1/releases/totals", Some(RELEASES_READ)),
            ("POST", "/repo/api/v1/releases", Some(RELEASES_WRITE)),
            (
                "POST",
                "/repo/api/v1/releases/1/assets",
                Some(RELEASES_WRITE),
            ),
            ("DELETE", "/repo/api/v1/releases/1", Some(RELEASES_WRITE)),
            ("GET", "/repo/api/v1/attachments", Some(ATTACHMENTS_READ)),
            (
                "GET",
                "/repo/api/v1/attachments/1/content",
                Some(ATTACHMENTS_READ),
            ),
            ("POST", "/repo/api/v1/attachments", Some(ATTACHMENTS_WRITE)),
            (
                "DELETE",
                "/repo/api/v1/attachments/1",
                Some(ATTACHMENTS_WRITE),
            ),
            ("GET", "/repo/api/v1/releases/1/unknown-subpath", None),
            ("GET", "/repo/api/v1/attachments/1/unknown-subpath", None),
            ("PUT", "/repo/api/v1/releases", None),
            ("POST", "/repo/api/v1/source/tree/api/v1/releases/1", None),
        ] {
            let length = usize::from(method == "POST");
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: local\r\nContent-Length: {length}\r\n\r\n"
            );
            let envelope = head::parse(raw.as_bytes(), HttpLimits::default())
                .unwrap()
                .unwrap();
            assert_eq!(operation(&envelope).ok(), expected, "{method} {path}");
        }
    }
}
