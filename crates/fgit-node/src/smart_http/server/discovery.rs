//! Credential-filtered discovery of the fixed HTTP deployment catalog.
//!
//! These are routing hints, not a canonical repository registry or an authority
//! snapshot. Every row requires a fresh, independently bound read grant. The
//! complete catalog is checked before any successful response is written; a
//! broken credential source cannot silently turn into an incomplete listing.

use std::io::{self, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fgit_forge::event::repository_access::{
    AccessRequirement, RepositoryVisibility, effective_visibility,
};
use fgit_identity::entitlement::{
    MAX_ENTITLEMENT_FILE_BYTES, SupportEntitlementReport, SupportEntitlementVerifier,
};
use fgit_types::PrincipalId;
use fgit_wire::smart_http::{BodyFraming, HttpVersion, head::Envelope};

use super::super::drive_request_while;
use super::credentials::{CredentialFailure, CredentialSource, Grant, has_malformed_token};
use super::routing::{MAX_HTTP_REPOSITORY_ROUTES, Profiles};
use super::{Profile, Status, bearer_only, issues};
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling};

#[cfg(test)]
mod tests;

const API: &str = "/api/v1/repositories";
const PUBLIC_API: &str = "/api/v1/repositories/public";
const ENTITLEMENT_API: &str = "/api/v1/installation/entitlement";
const HOME: &str = "/ui/";
const SCRIPT_PATH: &str = "/ui/repositories.mjs";
const STYLE_PATH: &str = "/ui/repositories.css";
const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-node/", env!("CARGO_PKG_VERSION")),
};
const MAX_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_PATH_BYTES: usize = 512;
const HTML: &str = include_str!("discovery/index.html");
const SCRIPT: &str = include_str!("discovery/repositories.mjs");
const STYLE: &str = include_str!("discovery/repositories.css");
const SECURITY: &str = concat!(
    "Cache-Control: no-store\r\n",
    "Vary: Authorization\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Cross-Origin-Opener-Policy: same-origin\r\n",
    "Cross-Origin-Resource-Policy: same-origin\r\n",
    "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; ",
    "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n",
);

pub(super) fn is_route(target: &str) -> bool {
    matches!(
        target.split('?').next(),
        Some(API | PUBLIC_API | ENTITLEMENT_API | HOME | SCRIPT_PATH | STYLE_PATH)
    )
}

/// Called after the listener-wide cross-site check and before selecting a
/// repository. The caller retains the original deadline on its response writer.
#[cfg(test)]
pub(super) fn serve(
    ingress: &Profile,
    routes: Option<&Profiles>,
    request: &Envelope<'_>,
    trailing: &[u8],
    writer: &mut impl Write,
    deadline: &GitDaemonSessionDeadline,
) -> Result<(), Status> {
    serve_head(
        ingress,
        routes,
        request,
        b"GET / HTTP/1.1\r\n\r\n",
        trailing,
        writer,
        deadline,
    )
}

/// Request head and trailing-byte buffer passed to discovery serving.
pub(super) struct RequestInput<'a> {
    pub(super) envelope: &'a Envelope<'a>,
    pub(super) raw_head: &'a [u8],
    pub(super) trailing: &'a [u8],
}

/// Verification clock and verifier bound to one entitlement observation.
pub(super) struct EntitlementCheck<'a> {
    pub(super) verifier: &'a SupportEntitlementVerifier,
    pub(super) now_unix_secs: u64,
}

pub(super) fn serve_head(
    ingress: &Profile,
    routes: Option<&Profiles>,
    request: &Envelope<'_>,
    raw_head: &[u8],
    trailing: &[u8],
    writer: &mut impl Write,
    deadline: &GitDaemonSessionDeadline,
) -> Result<(), Status> {
    let verifier = SupportEntitlementVerifier::pinned();
    let check = EntitlementCheck {
        verifier: &verifier,
        now_unix_secs: current_unix_seconds(),
    };
    let input = RequestInput {
        envelope: request,
        raw_head,
        trailing,
    };
    serve_head_with_entitlement_check(ingress, routes, &input, writer, deadline, &check)
}

pub(super) fn serve_head_with_entitlement_check(
    ingress: &Profile,
    routes: Option<&Profiles>,
    input: &RequestInput<'_>,
    writer: &mut impl Write,
    deadline: &GitDaemonSessionDeadline,
    check: &EntitlementCheck<'_>,
) -> Result<(), Status> {
    let request = input.envelope;
    let maximum = usize::try_from(ingress.maximum_response_bytes)
        .unwrap_or(usize::MAX)
        .min(MAX_RESPONSE_BYTES);
    let result = (|| {
        validate_request(request, input.trailing)?;
        if deadline.expired() {
            return Err(Status::Timeout);
        }
        if request.target == PUBLIC_API {
            let body = collect_public_head(ingress, routes, maximum, deadline)?;
            return Ok((
                "application/json; charset=utf-8",
                std::borrow::Cow::Owned(body),
            ));
        }
        if request.target == API {
            let body = collect_head(
                ingress,
                routes,
                request.authorization(),
                input.raw_head,
                maximum,
                &mut || !deadline.expired(),
            )?;
            return Ok((
                "application/json; charset=utf-8",
                std::borrow::Cow::Owned(body),
            ));
        }
        if request.target == ENTITLEMENT_API {
            let body = collect_entitlement_head(
                ingress,
                routes,
                request.authorization(),
                input.raw_head,
                maximum,
                check,
                &mut || !deadline.expired(),
            )?;
            return Ok((
                "application/json; charset=utf-8",
                std::borrow::Cow::Owned(body),
            ));
        }
        let (media, body) = match request.target {
            HOME => ("text/html; charset=utf-8", HTML),
            SCRIPT_PATH => ("text/javascript; charset=utf-8", SCRIPT),
            STYLE_PATH => ("text/css; charset=utf-8", STYLE),
            _ => return Err(Status::NotFound),
        };
        if body.len() > maximum {
            return Err(Status::TooLarge);
        }
        Ok((media, std::borrow::Cow::Borrowed(body)))
    })();
    let result = result.and_then(|reply| {
        if deadline.expired() {
            Err(Status::Timeout)
        } else {
            Ok(reply)
        }
    });
    match result {
        Ok((media, body)) => send(writer, request.version, Status::Success, media, &body)
            .map_err(|_| Status::Unavailable),
        Err(status) => {
            let body = format!(
                "{{\"type\":\"repository_discovery_error\",\"schema_version\":1,\"code\":{},\"outcome_unknown\":false}}",
                issues::quote(error_code(status)),
            );
            send(
                writer,
                request.version,
                status,
                "application/json; charset=utf-8",
                &body,
            )
            .map_err(|_| Status::Unavailable)?;
            Err(status)
        }
    }
}

fn validate_request(request: &Envelope<'_>, trailing: &[u8]) -> Result<(), Status> {
    if request.method != "GET" {
        return Err(Status::Method);
    }
    if !is_route(request.target)
        || request.target.contains('?')
        || request.git_protocol.is_some()
        || request.expect_continue
        || !trailing.is_empty()
        || !matches!(
            request.body,
            BodyFraming::Empty | BodyFraming::ContentLength(0)
        )
    {
        return Err(Status::BadRequest);
    }
    Ok(())
}

#[cfg(test)]
fn collect(
    ingress: &Profile,
    routes: Option<&Profiles>,
    authorization: Option<&str>,
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, Status> {
    collect_head(
        ingress,
        routes,
        authorization,
        b"GET / HTTP/1.1\r\n\r\n",
        maximum,
        live,
    )
}

pub(super) fn authenticate_routes<'a>(
    ingress: &'a Profile,
    routes: Option<&'a Profiles>,
    authorization: Option<&str>,
    raw_head: &[u8],
    live: &mut impl FnMut() -> bool,
) -> Result<Vec<(&'a str, &'a Profile, PrincipalId)>, Status> {
    // Root discovery cannot select a repository in which to validate a sponsored
    // credential. Never downgrade one to a static token or probe other issuers.
    let authorization = bearer_only(authorization).ok_or(Status::Unauthorized)?;
    let (_, token) = authorization.split_once(' ').ok_or(Status::Unauthorized)?;
    let is_canonical_pat = crate::identity_records::valid_principal_token(token.as_bytes());
    let is_hex64 = token.len() == 64
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !is_canonical_pat && !is_hex64 {
        // An agent or session token has a valid format, only no use here.
        return Err(if has_malformed_token(Some(authorization)) {
            Status::UnauthorizedMalformedToken
        } else {
            Status::Unauthorized
        });
    }
    let mut profiles = Vec::new();
    profiles
        .try_reserve_exact(MAX_HTTP_REPOSITORY_ROUTES)
        .map_err(|_| Status::Unavailable)?;
    match routes {
        Some(Profiles::Routed { routes, .. }) => {
            if routes.is_empty() || routes.len() > MAX_HTTP_REPOSITORY_ROUTES {
                return Err(Status::Unavailable);
            }
            for (path, profile) in routes {
                if path.as_bytes() != profile.route {
                    return Err(Status::Unavailable);
                }
                profiles.push(profile);
            }
        }
        Some(Profiles::Single(profile)) => profiles.push(profile),
        None => profiles.push(ingress),
    }
    let mut matched = false;
    let mut visible = Vec::new();
    visible
        .try_reserve_exact(profiles.len())
        .map_err(|_| Status::Unavailable)?;
    let now_secs = current_unix_seconds();
    for profile in profiles {
        if !live() {
            return Err(Status::Timeout);
        }
        // Only startup-owned sources can participate in the deployment catalog.
        // A per-request canonical agent grant must never escape its bound route.
        if matches!(profile.credentials, CredentialSource::AgentRequest { .. }) {
            return Err(Status::Unavailable);
        }
        let grant = if is_canonical_pat {
            if !super::access::identity_authority_exists(profile) {
                continue;
            }
            let deadline =
                GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
            let lanes = profile.identity_lanes();
            let node =
                lanes
                    .lease_with_cancel(&|| !deadline.expired())
                    .map_err(|error| match error {
                        crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
                        _ => Status::Unavailable,
                    })?;
            let context = node.session_request_context(&deadline);
            let auth_res = drive_request_while(
                &node,
                &context,
                node.authenticate_principal_token_for_target_in(
                    &context,
                    token.as_bytes(),
                    now_secs,
                    profile.config.repository_id,
                ),
                &mut || !deadline.expired() && live(),
            );
            drop(context);
            let cleanup = if auth_res.is_ok()
                || matches!(
                    auth_res,
                    Err(crate::NodeReceiveTransportRefusal::Unauthenticated)
                ) {
                lanes.restore(node)
            } else {
                node.shutdown()
            };
            if let Err(error) = cleanup {
                super::log_cleanup(&error);
                return Err(Status::Unavailable);
            }
            let authenticated = match auth_res {
                Ok(auth) => auth,
                Err(crate::NodeReceiveTransportRefusal::Unauthenticated) => continue,
                Err(_) => return Err(Status::Unavailable),
            };
            Grant::canonical_token(&authenticated).map_err(Status::from)?
        } else {
            let grant = match profile
                .credentials
                .authenticate_head(Some(authorization), raw_head)
            {
                Ok(grant) => grant,
                Err(CredentialFailure::UnknownCredential) => continue,
                Err(CredentialFailure::MalformedTokenFormat) => {
                    return Err(Status::UnauthorizedMalformedToken);
                }
                Err(error) => return Err(Status::from(error)),
            };
            if super::access::identity_authority_exists(profile) {
                let deadline = GitDaemonSessionDeadline::new(
                    profile.timeout,
                    GitDaemonSessionWorkScaling::FLAT,
                );
                let access_ctx = super::access::read_live_access_org_context(profile, &deadline)?;
                if super::access::is_principal_deprovisioned(profile, grant.principal, &deadline)?
                    || access_ctx.deleted_principals.contains(&grant.principal)
                    || access_ctx
                        .owner_account
                        .as_ref()
                        .is_some_and(|owner| owner.lifecycle.is_deleted())
                    || !crate::account_records::evaluate_repository_access_with_org(
                        access_ctx.ownership.as_ref(),
                        access_ctx.access.as_ref(),
                        access_ctx.owner_organisation.as_ref(),
                        Some(grant.principal),
                        AccessRequirement::Read,
                    )
                    .is_allowed()
                {
                    continue;
                }
            }
            grant
        };
        if !live() {
            return Err(Status::Timeout);
        }
        matched = true;
        if grant.permits_source_read() {
            let path = std::str::from_utf8(&profile.route).map_err(|_| Status::Unavailable)?;
            if !safe_path(path) {
                return Err(Status::Unavailable);
            }
            visible.push((path, profile, grant.principal));
        }
    }
    if !live() {
        return Err(Status::Timeout);
    }
    if visible.is_empty() {
        return Err(if matched {
            Status::Forbidden
        } else {
            Status::Unauthorized
        });
    }
    visible.sort_unstable_by(|left, right| left.0.cmp(right.0));
    Ok(visible)
}

fn collect_public_head(
    ingress: &Profile,
    routes: Option<&Profiles>,
    maximum: usize,
    deadline: &GitDaemonSessionDeadline,
) -> Result<String, Status> {
    let mut profiles = Vec::new();
    profiles
        .try_reserve_exact(MAX_HTTP_REPOSITORY_ROUTES)
        .map_err(|_| Status::Unavailable)?;
    match routes {
        Some(Profiles::Routed { routes, .. }) => {
            if routes.is_empty() || routes.len() > MAX_HTTP_REPOSITORY_ROUTES {
                return Err(Status::Unavailable);
            }
            for (path, profile) in routes {
                if path.as_bytes() != profile.route {
                    return Err(Status::Unavailable);
                }
                profiles.push(profile);
            }
        }
        Some(Profiles::Single(profile)) => profiles.push(profile),
        None => profiles.push(ingress),
    }
    let mut public_routes = Vec::new();
    for profile in profiles {
        if deadline.expired() {
            return Err(Status::Timeout);
        }
        let (ownership, access, owner_account) =
            super::access::read_live_access_and_owner_context(profile, deadline)?;
        // Edge publication must stop at the close decision, before storage or
        // derived pages are purged. ReadOnly still permits public discovery;
        // Closing retains authorized recovery reads without public listing.
        if effective_visibility(ownership.as_ref(), access.as_ref())
            != Some(RepositoryVisibility::Public)
            || owner_account
                .as_ref()
                .is_some_and(|owner| owner.lifecycle.is_closing() || owner.lifecycle.is_deleted())
        {
            continue;
        }
        let path = std::str::from_utf8(&profile.route).map_err(|_| Status::Unavailable)?;
        if !safe_path(path) {
            return Err(Status::Unavailable);
        }
        let version = access.as_ref().map_or(0, |s| s.version.get());
        public_routes.push((path, profile, version));
    }
    public_routes.sort_unstable_by(|left, right| left.0.cmp(right.0));
    let mut body = String::new();
    append(
        &mut body,
        "{\"type\":\"public_repository_catalog\",\"schema_version\":1,\"complete\":true,\"repositories\":[",
        maximum,
    )?;
    for (index, (path, profile, version)) in public_routes.iter().enumerate() {
        if deadline.expired() {
            return Err(Status::Timeout);
        }
        if index != 0 {
            append(&mut body, ",", maximum)?;
        }
        let source_url = if profile.allow_source() {
            issues::quote(&format!("{path}/ui/"))
        } else {
            "null".to_owned()
        };
        append(
            &mut body,
            &format!(
                "{{\"path\":{},\"repository_id\":{},\"visibility\":\"public\",\"version\":{version},\"source_url\":{source_url}}}",
                issues::quote(path),
                issues::quote(&profile.config.repository_id.to_string()),
            ),
            maximum,
        )?;
    }
    append(&mut body, "]}", maximum)?;
    Ok(body)
}

fn collect_head(
    ingress: &Profile,
    routes: Option<&Profiles>,
    authorization: Option<&str>,
    raw_head: &[u8],
    maximum: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<String, Status> {
    let visible = authenticate_routes(ingress, routes, authorization, raw_head, live)?;
    let mut body = String::new();
    append(
        &mut body,
        "{\"type\":\"repository_catalog\",\"schema_version\":1,\"complete\":true,\"repositories\":[",
        maximum,
    )?;
    for (index, (path, profile, principal)) in visible.iter().enumerate() {
        if !live() {
            return Err(Status::Timeout);
        }
        profile
            .source_quota
            .evaluate(principal)
            .map_err(|_| Status::RateLimited)?;
        if index != 0 {
            append(&mut body, ",", maximum)?;
        }
        let source_url = if profile.allow_source() {
            issues::quote(&format!("{path}/ui/"))
        } else {
            "null".to_owned()
        };
        append(
            &mut body,
            &format!(
                "{{\"path\":{},\"source_url\":{source_url}}}",
                issues::quote(path)
            ),
            maximum,
        )?;
    }
    append(&mut body, "]}", maximum)?;
    if !live() {
        return Err(Status::Timeout);
    }
    Ok(body)
}

fn collect_entitlement_head(
    ingress: &Profile,
    routes: Option<&Profiles>,
    authorization: Option<&str>,
    raw_head: &[u8],
    maximum: usize,
    check: &EntitlementCheck<'_>,
    live: &mut impl FnMut() -> bool,
) -> Result<String, Status> {
    let visible = authenticate_routes(ingress, routes, authorization, raw_head, live)?;
    for (_, profile, principal) in &visible {
        if !live() {
            return Err(Status::Timeout);
        }
        profile
            .source_quota
            .evaluate(principal)
            .map_err(|_| Status::RateLimited)?;
    }
    let started = Instant::now();
    let report: SupportEntitlementReport = match ingress.config.support_entitlement_file() {
        None => check.verifier.report_absent(elapsed_ms(started)),
        Some(path) => match crate::bounded_file::read_private_regular_bytes_if_present(
            path,
            MAX_ENTITLEMENT_FILE_BYTES,
            "entitlement file",
        ) {
            Ok(None) => check.verifier.report_absent(elapsed_ms(started)),
            Ok(Some(bytes)) => {
                check
                    .verifier
                    .verify_bytes(Some(&bytes), check.now_unix_secs, elapsed_ms(started))
            }
            Err(error) => check
                .verifier
                .report_malformed(error, None, elapsed_ms(started)),
        },
    };
    if !live() {
        return Err(Status::Timeout);
    }
    eprintln!("{}", report.to_log_json(BUILD_SHA, "http_api", "displayed"));
    let body = report.to_json();
    if body.len() > maximum.min(MAX_RESPONSE_BYTES) {
        return Err(Status::TooLarge);
    }
    Ok(body)
}

fn current_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

// Catalog routes already satisfy this. Single-repository listeners may have a
// broader Git-daemon lookup key; discovery refuses keys that cannot safely be
// used as literal same-origin HTTP links, rather than normalizing or aliasing.
fn safe_path(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES
        && path.strip_prefix('/').is_some_and(|path| {
            path.split('/').all(|component| {
                !component.is_empty()
                    && component != "."
                    && component != ".."
                    && !component.starts_with('-')
                    && component
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            })
        })
}

fn append(body: &mut String, text: &str, maximum: usize) -> Result<(), Status> {
    if body
        .len()
        .checked_add(text.len())
        .is_none_or(|size| size > maximum.min(MAX_RESPONSE_BYTES))
    {
        return Err(Status::TooLarge);
    }
    body.try_reserve(text.len())
        .map_err(|_| Status::Unavailable)?;
    body.push_str(text);
    Ok(())
}

const fn error_code(status: Status) -> &'static str {
    match status {
        Status::Unauthorized | Status::UnauthorizedMalformedToken => "authentication_required",
        Status::Forbidden => "read_scope_required",
        Status::Method => "method_not_allowed",
        Status::Timeout => "request_timeout",
        Status::TooLarge => "response_too_large",
        Status::RateLimited => "rate_limited",
        Status::NotFound => "not_found",
        Status::Unavailable => "catalog_unavailable",
        _ => "invalid_request",
    }
}

fn send(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    media: &str,
    body: &str,
) -> io::Result<()> {
    let version = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let extra = match status {
        Status::Unauthorized | Status::UnauthorizedMalformedToken => {
            "WWW-Authenticate: Bearer realm=\"frankengit\"\r\n"
        }
        Status::RateLimited => "Retry-After: 60\r\n",
        Status::Method => "Allow: GET\r\n",
        _ => "",
    };
    write!(
        writer,
        "{version} {}\r\nContent-Type: {media}\r\nContent-Length: {}\r\n{SECURITY}{extra}Connection: close\r\n\r\n{body}",
        status.line(),
        body.len()
    )?;
    writer.flush()
}
