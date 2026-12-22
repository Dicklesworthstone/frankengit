//! Unified canonical repository privacy chokepoint and visibility/collaborator
//! HTTP API (`frankengit-epic-zy8q.28`).
//!
//! Two responsibilities live here:
//! 1. [`enforce_route_access`] runs immediately after route selection and
//!    canonical PAT authentication, BEFORE `stock_receive::adapt`, `browser`,
//!    `events`, `outcomes`, `releases_attachments`, `artifacts`, `lfs`,
//!    `agent`, and all native/Git handlers. For any canonically `Private`
//!    repository, anonymous, non-collaborator, and revoked-collaborator
//!    requests (including sponsored agent credentials) return
//!    `Err(Status::Unauthorized)` at the exact same control-flow point as an
//!    absent repository route, yielding byte-for-byte identical status,
//!    headers, and body across every `fg` route. For canonically `Public`
//!    repositories, eligible non-mutating anonymous requests receive a
//!    one-request strictly read-only `CredentialSource::PublicAnonymousRead`
//!    grant. Authenticated-only reads such as safety history stay excluded.
//! 2. [`serve`] handles:
//!    - `GET  <route>/api/v1/visibility` (authenticated read of live visibility)
//!    - `POST <route>/api/v1/visibility` (owner-only visibility change)
//!    - `GET  <route>/api/v1/collaborators` (owner-only list of active grants)
//!    - `POST <route>/api/v1/collaborators` (owner-only grant/update)
//!    - `DELETE <route>/api/v1/collaborators/<account>` and
//!      `POST <route>/api/v1/collaborators/<account>/revoke` (owner-only revoke)

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};
use std::net::SocketAddr;

use asupersync::util::{EntropySource, OsEntropy};
use fgit_admission::{AdmissionError, AdmissionLimits};
use fgit_authority::IdempotencyKey;
use fgit_forge::aggregate::{AccountNumber, AggregateVersion};
use fgit_forge::event::account::{
    ACCOUNT_SESSION_TOKEN_PREFIX, AccountLifecycleState, AccountSnapshot,
};
use fgit_forge::event::repository_access::{
    AccessDecision, AccessRequirement, CollaboratorPermission, RepositoryAccessSnapshot,
    RepositoryVisibility, effective_visibility,
};
use fgit_forge::event::repository_ownership::RepositoryOwnershipSnapshot;
use fgit_types::{DecisionOutcome, PrincipalId, RefusalCode};
use fgit_wire::smart_http::{
    BodyDecoder, BodyFraming, HttpError, HttpLimits, HttpVersion, Service, head::Envelope,
};

use super::super::drive_request_while;
use super::credentials::{CredentialFailure, CredentialSource, Grant};
use super::{Profile, Status, discussions, issues, pulls, queues, retry_key, source};
use crate::account_records::{
    AccountOperationRefusal, RepositoryAccessOrgContext, RepositoryAccessRefusal,
    evaluate_repository_access_with_org, valid_account_session_token,
};
use crate::plane_channel::json_quote;
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, LoopbackReceiveSession};

const VISIBILITY_SUFFIX: &[u8] = b"/api/v1/visibility";
const COLLABORATORS_SUFFIX: &[u8] = b"/api/v1/collaborators";
const MAX_ACCESS_API_BODY_BYTES: usize = 8 * 1024;
const SECURITY: &str = concat!(
    "Cache-Control: no-store\r\n",
    "Vary: Authorization\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Cross-Origin-Opener-Policy: same-origin\r\n",
    "Cross-Origin-Resource-Policy: same-origin\r\n",
    "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n",
);

/// Returns `true` iff `target` targets `<repository_route>/api/v1/visibility`
/// or `<repository_route>/api/v1/collaborators...`.
#[must_use]
pub(super) fn is_route(target: &str, repository_route: &[u8]) -> bool {
    let path = target.split('?').next().unwrap_or("");
    let Some(suffix) = path.as_bytes().strip_prefix(repository_route) else {
        return false;
    };
    suffix == VISIBILITY_SUFFIX
        || suffix == COLLABORATORS_SUFFIX
        || suffix.starts_with(b"/api/v1/collaborators/")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RoutePolicy {
    requirement: AccessRequirement,
    allow_anonymous_on_public: bool,
}

/// Pure route classification mapping every `fg` HTTP target + method to its
/// canonical [`AccessRequirement`] and whether anonymous access is permitted
/// when the repository is canonically `Public`.
fn classify_route_policy(envelope: &Envelope<'_>, repository_route: &[u8]) -> RoutePolicy {
    let (path, query) = envelope
        .target
        .split_once('?')
        .unwrap_or((envelope.target, ""));
    let suffix = path
        .as_bytes()
        .strip_prefix(repository_route)
        .and_then(|s| std::str::from_utf8(s).ok())
        .unwrap_or("");

    if suffix == "/api/v1/account/usage"
        || suffix == "/api/v1/usage"
        || suffix == "/ui/usage"
        || suffix == "/ui/usage/"
    {
        // Account and repository usage views disclose account-wide caps,
        // warnings, active agent credentials, and all owned repository IDs
        // (including private repositories). Restrict owned repositories strictly
        // to the repository owner (`Admin`): unauthorized callers on private
        // repositories still get byte-identical `401 Unauthorized`, while
        // non-owners and collaborators on public or private repositories get
        // `403 Forbidden`. Owner GET requests remain permitted while `ReadOnly`
        // or `Closing`.
        return RoutePolicy {
            requirement: AccessRequirement::Admin,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/visibility" {
        return match envelope.method {
            // Authenticated read per zy8q.28 contract (edge service / authorized callers).
            "GET" => RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: false,
            },
            _ => RoutePolicy {
                requirement: AccessRequirement::Admin,
                allow_anonymous_on_public: false,
            },
        };
    }
    if suffix == "/api/v1/collaborators" || suffix.starts_with("/api/v1/collaborators/") {
        return RoutePolicy {
            requirement: AccessRequirement::Admin,
            allow_anonymous_on_public: false,
        };
    }
    if suffix.starts_with("/.fgit-receive/")
        || suffix == "/git-receive-pack"
        || (suffix == "/info/refs" && query.contains("service=git-receive-pack"))
    {
        return RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/git-upload-pack"
        || (suffix == "/info/refs" && query.contains("service=git-upload-pack"))
    {
        return RoutePolicy {
            requirement: AccessRequirement::Read,
            allow_anonymous_on_public: true,
        };
    }
    if suffix.starts_with("/api/v1/graph/views/") {
        return RoutePolicy {
            requirement: AccessRequirement::Read,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/artifacts" || suffix.starts_with("/api/v1/artifacts/") {
        // Workflow artifact custody spans the complete repository namespace,
        // including hidden-ref outputs (`artifacts.rs`), so it is never
        // granted anonymously even on a `Public` repository.
        return RoutePolicy {
            requirement: AccessRequirement::Read,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/outcomes" || suffix.starts_with("/api/v1/outcomes/") {
        return RoutePolicy {
            requirement: AccessRequirement::Read,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/notifications" || suffix.starts_with("/api/v1/notifications/") {
        return match envelope.method {
            "GET" => RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: false,
            },
            _ => RoutePolicy {
                requirement: AccessRequirement::Write,
                allow_anonymous_on_public: false,
            },
        };
    }
    if suffix == "/api/v1/protection" || suffix == "/api/v1/default-branch" {
        return match envelope.method {
            "GET" => RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: true,
            },
            _ => RoutePolicy {
                requirement: AccessRequirement::Admin,
                allow_anonymous_on_public: false,
            },
        };
    }
    if suffix.starts_with("/api/v1/source/") {
        let request = source::Request::parse(envelope).ok();
        if envelope.method == "GET" || request.as_ref().is_some_and(|req| !req.is_mutation()) {
            return RoutePolicy {
                requirement: AccessRequirement::Read,
                // Safety history can disclose deleted and unreachable former
                // tips; public live-source access does not authorize it.
                allow_anonymous_on_public: !request
                    .as_ref()
                    .is_some_and(source::Request::requires_repository_read),
            };
        }
        return RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/issues" || suffix.starts_with("/api/v1/issues/") {
        if envelope.method == "GET"
            || issues::Request::parse(envelope)
                .ok()
                .flatten()
                .is_some_and(|req| !req.is_mutation())
        {
            return RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: true,
            };
        }
        return RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/pulls" || suffix.starts_with("/api/v1/pulls/") {
        if envelope.method == "GET"
            || pulls::Request::parse(envelope)
                .ok()
                .flatten()
                .is_some_and(|req| !req.is_mutation())
        {
            return RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: true,
            };
        }
        return RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/discussions" || suffix.starts_with("/api/v1/discussions/") {
        if envelope.method == "GET"
            || discussions::Request::parse(envelope).is_ok_and(|req| !req.is_mutation())
        {
            return RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: true,
            };
        }
        return RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/api/v1/queues" || suffix.starts_with("/api/v1/queues/") {
        if envelope.method == "GET"
            || queues::Request::parse(envelope).is_ok_and(|req| !req.is_mutation())
        {
            return RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: true,
            };
        }
        return RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        };
    }
    if suffix == "/info/lfs/objects/batch" && envelope.method == "POST" {
        // Git LFS download protocol uses POST /info/lfs/objects/batch with
        // operation="download". `lfs.rs` enforces `lfs-write` on upload batches
        // and PUT/verify/tus while attenuated read-only grants permit downloads.
        return RoutePolicy {
            requirement: AccessRequirement::Read,
            allow_anonymous_on_public: true,
        };
    }
    if suffix.starts_with("/info/lfs/") {
        return match envelope.method {
            "GET" => RoutePolicy {
                requirement: AccessRequirement::Read,
                allow_anonymous_on_public: true,
            },
            _ => RoutePolicy {
                requirement: AccessRequirement::Write,
                allow_anonymous_on_public: false,
            },
        };
    }
    if envelope.method == "GET" {
        RoutePolicy {
            requirement: AccessRequirement::Read,
            allow_anonymous_on_public: true,
        }
    } else {
        RoutePolicy {
            requirement: AccessRequirement::Write,
            allow_anonymous_on_public: false,
        }
    }
}

pub(super) fn identity_authority_exists(profile: &Profile) -> bool {
    if profile.config.identity_authority().is_some() {
        // An explicitly configured shared identity authority must fail closed
        // (`Status::Unavailable`) if its authority store is missing or
        // unreadable rather than silently downgrading to `Uncontrolled`.
        return true;
    }
    profile
        .config
        .storage_root
        .join(crate::AUTHORITY_DATABASE_FILE)
        .is_file()
}

/// Outcome returned by [`enforce_route_access`].
pub(super) enum RouteAccessOutcome {
    /// Proceed with normal request routing (optionally using an attenuated or
    /// public-anonymous-read profile).
    Continue(Option<Profile>),
    /// A typed account lifecycle refusal (`403 Forbidden`) has already been
    /// written to the HTTP response stream; stop processing this request.
    RefusedWritten,
}

/// Read live repository ownership, access, owner account, owning organisation,
/// and caller lifecycle sets at ONE authenticated `PublicationBasis` from
/// `profile.identity_lanes()`.
pub(super) fn read_live_access_org_context(
    profile: &Profile,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<RepositoryAccessOrgContext, Status> {
    if !identity_authority_exists(profile) {
        return Ok(RepositoryAccessOrgContext::default());
    }
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let lanes = profile.identity_lanes();
    let node = lanes
        .lease_with_cancel(&|| !deadline.expired() && !transport_deadline.expired())
        .map_err(|error| match error {
            crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
            _ => Status::Unavailable,
        })?;
    let context = node.session_request_context(&deadline);
    let result = drive_request_while(
        &node,
        &context,
        node.read_repository_access_org_context_in(&context, profile.config.repository_id),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    );
    drop(context);
    let cleanup = if result.is_ok() {
        lanes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    result.map_err(|_| Status::Unavailable)
}

pub type LiveAccessAndOwnerContext = (
    Option<RepositoryOwnershipSnapshot>,
    Option<RepositoryAccessSnapshot>,
    Option<AccountSnapshot>,
);

/// Read live `(ownership, access, owner_account)` snapshots for
/// `profile.config.repository_id` at one authenticated `PublicationBasis` from
/// `profile.identity_lanes()`.
pub(super) fn read_live_access_and_owner_context(
    profile: &Profile,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<LiveAccessAndOwnerContext, Status> {
    if !identity_authority_exists(profile) {
        return Ok((None, None, None));
    }
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let lanes = profile.identity_lanes();
    let node = lanes
        .lease_with_cancel(&|| !deadline.expired() && !transport_deadline.expired())
        .map_err(|error| match error {
            crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
            _ => Status::Unavailable,
        })?;
    let context = node.session_request_context(&deadline);
    let result = drive_request_while(
        &node,
        &context,
        node.read_repository_access_and_owner_context_in(&context, profile.config.repository_id),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    );
    drop(context);
    let cleanup = if result.is_ok() {
        lanes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    result.map_err(|_| Status::Unavailable)
}

/// Check live canonical `PrincipalLifecycleStatus::Deprovisioned` state for
/// `principal` against `profile.identity_lanes()` so restored/stale file or
/// static HTTP credentials cannot resurrect a deprovisioned principal.
pub(super) fn is_principal_deprovisioned(
    profile: &Profile,
    principal: PrincipalId,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<bool, Status> {
    if !identity_authority_exists(profile) {
        return Ok(false);
    }
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let lanes = profile.identity_lanes();
    let node = lanes
        .lease_with_cancel(&|| !deadline.expired() && !transport_deadline.expired())
        .map_err(|error| match error {
            crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
            _ => Status::Unavailable,
        })?;
    let context = node.session_request_context(&deadline);
    let result = drive_request_while(
        &node,
        &context,
        node.is_any_principal_deprovisioned_in(&context, &[principal]),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    );
    drop(context);
    let cleanup = if result.is_ok() {
        lanes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    result.map_err(|_| Status::Unavailable)
}

fn is_agent_bearer(authorization: &str) -> bool {
    authorization
        .split_once(' ')
        .is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("bearer")
                && token.starts_with(crate::agent_credentials::TOKEN_PREFIX)
        })
}

fn inspect_agent_sponsor(
    profile: &Profile,
    bearer_token: &str,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<PrincipalId, Status> {
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let node = profile
        .nodes
        .lease_with_cancel(&|| !deadline.expired() && !transport_deadline.expired())
        .map_err(|error| match error {
            crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
            _ => Status::Unavailable,
        })?;
    let context = node.session_request_context(&deadline);
    let result = drive_request_while(
        &node,
        &context,
        node.inspect_agent_sponsor_in(&context, bearer_token.as_bytes()),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    );
    drop(context);
    let cleanup = if result.is_ok()
        || matches!(
            result,
            Err(crate::NodeReceiveTransportRefusal::Unauthenticated)
        ) {
        profile.nodes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    result.map_err(|error| match error {
        crate::NodeReceiveTransportRefusal::Unauthenticated => Status::Unauthorized,
        _ => Status::Unavailable,
    })
}

/// Unified repository privacy chokepoint invoked right after route selection
/// and canonical PAT authentication, BEFORE `stock_receive::adapt`, `browser`,
/// `events`, `outcomes`, `releases_attachments`, `artifacts`, `lfs`, `agent`,
/// and all native/Git handlers.
///
/// Returns:
/// - `Ok(None)` when the active profile proceeds unchanged (uncontrolled repo,
///   owner, active write collaborator, or already-attenuated canonical PAT /
///   agent request).
/// - `Ok(Some(adjusted_profile))` when a one-request `PublicAnonymousRead` or
///   read-attenuated grant profile must be used downstream.
/// - `Err(Status::Unauthorized)` on `DenyPrivate` or `DenyUnauthenticated`
///   (producing the exact same response as an absent repository route).
/// - `Err(Status::Forbidden)` on `DenyInsufficientPermission`.
pub(super) fn enforce_route_access(
    profile: &Profile,
    canonical_authenticated: bool,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    writer: &mut impl Write,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<RouteAccessOutcome, Status> {
    let ctx = read_live_access_org_context(profile, transport_deadline)?;
    if effective_visibility(ctx.ownership.as_ref(), ctx.access.as_ref()).is_none() {
        // Legacy uncontrolled repository (no canonical ownership or access).
        // Even without canonical ownership/visibility records, a restored or
        // stale file/static HTTP credential for a canonically deprovisioned or
        // deleted-account principal must fail closed with 401 Unauthorized.
        if !canonical_authenticated
            && identity_authority_exists(profile)
            && let Some(auth) = envelope.authorization()
            && !is_agent_bearer(auth)
            && let Ok(grant) = profile.credentials.authenticate_head(Some(auth), raw_head)
            && (ctx.deleted_principals.contains(&grant.principal)
                || is_principal_deprovisioned(profile, grant.principal, transport_deadline)?)
        {
            return Err(Status::Unauthorized);
        }
        return Ok(RouteAccessOutcome::Continue(None));
    }

    let policy = classify_route_policy(envelope, &profile.route);

    // Resolve acting principal without disclosing existence on failure.
    let mut file_grant: Option<([u8; 32], Grant)> = None;
    let actor: Option<PrincipalId> = if canonical_authenticated {
        match &profile.credentials {
            CredentialSource::CanonicalToken { grant, .. } => Some(grant.principal),
            _ => return Err(Status::Unauthorized),
        }
    } else if let Some((scheme, token)) = envelope
        .authorization()
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("bearer")
                && token.starts_with(crate::agent_credentials::TOKEN_PREFIX)
        })
    {
        let _ = scheme;
        if !crate::agent_credentials::valid_agent_credential_token(token.as_bytes()) {
            return Err(Status::UnauthorizedMalformedToken);
        }
        let sponsor = inspect_agent_sponsor(profile, token, transport_deadline)?;
        Some(sponsor)
    } else if let Some(auth) = envelope.authorization() {
        match profile.credentials.authenticate_head(Some(auth), raw_head) {
            Ok(grant) => {
                if is_principal_deprovisioned(profile, grant.principal, transport_deadline)? {
                    return Err(Status::Unauthorized);
                }
                let digest =
                    super::credentials::credential_digest(Some(auth)).map_err(Status::from)?;
                let principal = grant.principal;
                file_grant = Some((digest, grant));
                Some(principal)
            }
            Err(CredentialFailure::UnknownCredential) => return Err(Status::Unauthorized),
            Err(error) => return Err(Status::from(error)),
        }
    } else {
        None
    };

    let owner_principal = ctx.ownership.as_ref().map(|own| own.owner_principal);
    let attach_owner = |mut p: Profile| -> Profile {
        if let Some(owner) = owner_principal {
            p.credentials = p.credentials.with_capacity_storage_account(owner);
        }
        p
    };
    let decision = evaluate_repository_access_with_org(
        ctx.ownership.as_ref(),
        ctx.access.as_ref(),
        ctx.owner_organisation.as_ref(),
        actor,
        policy.requirement,
    );
    // Evaluate private/unauthenticated access BEFORE lifecycle state so
    // unauthorized callers never get an existence oracle on closing/read-only
    // private repositories.
    match decision {
        AccessDecision::DenyPrivate | AccessDecision::DenyUnauthenticated => {
            return Err(Status::Unauthorized);
        }
        AccessDecision::DenyInsufficientPermission => {
            return Err(Status::Forbidden);
        }
        AccessDecision::Uncontrolled
        | AccessDecision::AllowOwner
        | AccessDecision::AllowCollaborator(_)
        | AccessDecision::AllowPublicRead => {}
    }

    if let Some(ref owner_acc) = ctx.owner_account
        && write_lifecycle_refusal_if_blocked(
            writer,
            envelope.version,
            envelope.method,
            owner_acc,
            policy.requirement,
        )?
    {
        return Ok(RouteAccessOutcome::RefusedWritten);
    }

    if actor.is_some_and(|p| ctx.deleted_principals.contains(&p)) {
        return Err(Status::Unauthorized);
    }

    let caller_read_only = actor.is_some_and(|p| ctx.write_blocked_principals.contains(&p));
    if caller_read_only
        && !(policy.requirement == AccessRequirement::Read
            || (policy.requirement == AccessRequirement::Admin && envelope.method == "GET"))
    {
        return Err(Status::Forbidden);
    }

    let owner_read_only = ctx
        .owner_account
        .as_ref()
        .is_some_and(|acc| !acc.lifecycle.permits_writes())
        || caller_read_only;
    let attenuate_profile_to_read_only =
        |mut p: Profile, fg: Option<([u8; 32], Grant)>| -> Profile {
            match &mut p.credentials {
                CredentialSource::CanonicalToken { grant, .. }
                | CredentialSource::AttenuatedGrant { grant, .. } => grant.attenuate_to_read_only(),
                _ => {
                    if let Some((digest, mut g)) = fg {
                        g.attenuate_to_read_only();
                        p.credentials = CredentialSource::AttenuatedGrant { digest, grant: g };
                    }
                }
            }
            p
        };
    let attenuate_profile_to_public_read_only =
        |mut p: Profile, fg: Option<([u8; 32], Grant)>| -> Profile {
            match &mut p.credentials {
                CredentialSource::CanonicalToken { grant, .. }
                | CredentialSource::AttenuatedGrant { grant, .. } => {
                    grant.attenuate_to_public_read_only();
                }
                _ => {
                    if let Some((digest, mut g)) = fg {
                        g.attenuate_to_public_read_only();
                        p.credentials = CredentialSource::AttenuatedGrant { digest, grant: g };
                    }
                }
            }
            p
        };

    match decision {
        AccessDecision::Uncontrolled => Ok(RouteAccessOutcome::Continue(
            owner_principal.map(|_| attach_owner(profile.clone())),
        )),
        AccessDecision::AllowOwner
        | AccessDecision::AllowCollaborator(CollaboratorPermission::Write) => {
            if owner_read_only {
                Ok(RouteAccessOutcome::Continue(Some(attach_owner(
                    attenuate_profile_to_read_only(profile.clone(), file_grant),
                ))))
            } else {
                Ok(RouteAccessOutcome::Continue(
                    owner_principal.map(|_| attach_owner(profile.clone())),
                ))
            }
        }
        AccessDecision::AllowCollaborator(CollaboratorPermission::Read) => {
            Ok(RouteAccessOutcome::Continue(Some(attach_owner(
                attenuate_profile_to_read_only(profile.clone(), file_grant),
            ))))
        }
        AccessDecision::AllowPublicRead => {
            if actor.is_none() {
                if !policy.allow_anonymous_on_public {
                    return Err(Status::Unauthorized);
                }
                let mut adjusted = profile.clone();
                adjusted.credentials = CredentialSource::PublicAnonymousRead {
                    grant: Grant::public_anonymous_read(),
                };
                Ok(RouteAccessOutcome::Continue(Some(attach_owner(adjusted))))
            } else {
                Ok(RouteAccessOutcome::Continue(Some(attach_owner(
                    attenuate_profile_to_public_read_only(profile.clone(), file_grant),
                ))))
            }
        }
        AccessDecision::DenyPrivate
        | AccessDecision::DenyUnauthenticated
        | AccessDecision::DenyInsufficientPermission => Err(Status::Forbidden),
    }
}

/// Re-evaluate live canonical repository visibility, collaborator grants, owner
/// lifecycle, and principal deprovisioning for an already-admitted long-poll
/// wait (such as `GET /api/v1/events?wait_ms=...`) starting from the
/// unattenuated route `profile`.
///
/// Returns `Ok(None)` without opening storage when neither canonical PAT auth
/// nor an authority database exists (preserving isolated file-credential unit
/// tests), `Ok(adjusted)` when access remains permitted, or `Err(Status)` on
/// revocation, privacy flip, deprovisioning, or owner account deletion.
pub(super) fn revalidate_live_route_access(
    profile: &Profile,
    canonical_authenticated: bool,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<Option<Profile>, Status> {
    if !canonical_authenticated && !identity_authority_exists(profile) {
        return Ok(None);
    }
    let mut sink = Vec::new();
    match enforce_route_access(
        profile,
        canonical_authenticated,
        envelope,
        raw_head,
        &mut sink,
        transport_deadline,
    )? {
        RouteAccessOutcome::Continue(adjusted) => Ok(adjusted),
        RouteAccessOutcome::RefusedWritten => Err(Status::Forbidden),
    }
}

fn write_lifecycle_refusal_if_blocked(
    writer: &mut impl Write,
    version: HttpVersion,
    method: &str,
    owner: &AccountSnapshot,
    requirement: AccessRequirement,
) -> Result<bool, Status> {
    let is_read_only_request = requirement == AccessRequirement::Read
        || (requirement == AccessRequirement::Admin && method == "GET");
    let (cause, state_str, deletion_date, message) = match &owner.lifecycle {
        AccountLifecycleState::Active => return Ok(false),
        AccountLifecycleState::ReadOnly { .. } => {
            if is_read_only_request {
                return Ok(false);
            }
            (
                "account_read_only",
                "read_only",
                None,
                "account is read-only; writes are refused while reads, clone, fetch, UI and export remain permitted",
            )
        }
        AccountLifecycleState::Closing { deletion_date, .. } => {
            if is_read_only_request {
                return Ok(false);
            }
            (
                "account_closing",
                "closing",
                Some(*deletion_date),
                "account is closing; writes are refused while reads, clone, fetch, UI and export remain permitted",
            )
        }
        AccountLifecycleState::Deleted { deletion_date, .. } => (
            "account_deleted",
            "deleted",
            Some(*deletion_date),
            "account has been deleted through an authenticated retention decision",
        ),
    };
    let del_json = deletion_date.map_or_else(|| "null".to_owned(), |ts| ts.to_string());
    let body = format!(
        concat!(
            "{{\"type\":\"account_lifecycle_refusal\",\"schema_version\":1,",
            "\"refusal_cause\":{},\"account_number\":{},\"state\":{},",
            "\"deletion_date\":{},\"message\":{}}}"
        ),
        json_quote(cause),
        owner.number.get(),
        json_quote(state_str),
        del_json,
        json_quote(message),
    );
    let proto = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    write!(
        writer,
        "{proto} 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-FrankenGit-Refusal-Cause: {cause}\r\n{SECURITY}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .and_then(|()| writer.flush())
    .map_err(|_| Status::Unavailable)?;
    Ok(true)
}

/// Fail-closed privacy guard for repository-mounted special routes
/// (`accounts::is_route` and `plane_channel::is_route`, `frankengit-epic-zy8q.28`).
///
/// On a canonically `Private` repository, any request to `<route>/api/v1/account*`,
/// `<route>/ui/account[/]`, or `<route>/api/v1/plane/intent` that cannot prove
/// authorized private-repository access MUST return `Err(Status::Unauthorized)`
/// before query/method/path parsing or handler-specific 400/401-JSON/404/405
/// responses, yielding byte-for-byte identical output to an absent repository route.
/// Returns `Ok(true)` when the repository is canonically `Private` (so
/// downstream special-route handlers like `plane_channel::serve` also suppress
/// unauthenticated format/signature diagnostics as `Status::Unauthorized`), and
/// `Ok(false)` when the repository is `Public` or uncontrolled.
pub(super) fn enforce_private_special_route_access(
    profile: &Profile,
    is_account_route: bool,
    is_plane_route: bool,
    envelope: &Envelope<'_>,
    local: Option<SocketAddr>,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<bool, Status> {
    let ctx = read_live_access_org_context(profile, transport_deadline)?;
    if effective_visibility(ctx.ownership.as_ref(), ctx.access.as_ref())
        != Some(RepositoryVisibility::Private)
    {
        return Ok(false);
    }

    if is_plane_route {
        if profile.config.plane_channel().is_none()
            || !local.is_some_and(|addr| addr.ip().is_loopback())
            || envelope.method != "POST"
            || envelope.target.contains('?')
            || matches!(
                envelope.body,
                BodyFraming::Empty | BodyFraming::ContentLength(0)
            )
        {
            return Err(Status::Unauthorized);
        }
        return Ok(true);
    }

    if is_account_route {
        let Some(raw_session) = envelope
            .authorization()
            .and_then(|header| header.split_once(' '))
            .filter(|(scheme, token)| {
                scheme.eq_ignore_ascii_case("bearer")
                    && token.trim().starts_with(ACCOUNT_SESSION_TOKEN_PREFIX)
            })
            .map(|(_, token)| token.trim().as_bytes())
        else {
            return Err(Status::Unauthorized);
        };
        if !valid_account_session_token(raw_session) {
            return Err(Status::Unauthorized);
        }
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Status::Unavailable)?
            .as_secs();
        let deadline =
            GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
        let lanes = profile.identity_lanes();
        let node = lanes
            .lease_with_cancel(&|| !deadline.expired() && !transport_deadline.expired())
            .map_err(|error| match error {
                crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
                _ => Status::Unavailable,
            })?;
        let context = node.session_request_context(&deadline);
        let auth_result = drive_request_while(
            &node,
            &context,
            node.authenticate_account_session_in(
                &context,
                raw_session,
                now_secs,
                Some(profile.config.repository_id),
            ),
            &mut || !deadline.expired() && !transport_deadline.expired(),
        );
        drop(context);
        let cleanup = match &auth_result {
            Err(AccountOperationRefusal::Transport(_)) => node.shutdown(),
            _ => lanes.restore(node),
        };
        if let Err(err) = cleanup {
            super::log_cleanup(&err);
            return Err(Status::Unavailable);
        }
        let session = auth_result.map_err(|_| Status::Unauthorized)?;
        match evaluate_repository_access_with_org(
            ctx.ownership.as_ref(),
            ctx.access.as_ref(),
            ctx.owner_organisation.as_ref(),
            Some(session.principal),
            AccessRequirement::Read,
        ) {
            AccessDecision::AllowOwner | AccessDecision::AllowCollaborator(_) => return Ok(true),
            _ => return Err(Status::Unauthorized),
        }
    }

    Ok(true)
}

#[derive(Debug, Eq, PartialEq)]
enum Endpoint {
    GetVisibility,
    SetVisibility,
    ListCollaborators,
    GrantCollaborator,
    RevokeCollaborator(AccountNumber),
}

fn parse_endpoint(method: &str, target: &str, repository_route: &[u8]) -> Result<Endpoint, Status> {
    if target.contains('?') {
        return Err(Status::BadRequest);
    }
    let Some(suffix) = target.as_bytes().strip_prefix(repository_route) else {
        return Err(Status::NotFound);
    };
    if suffix == VISIBILITY_SUFFIX {
        return match method {
            "GET" => Ok(Endpoint::GetVisibility),
            "POST" => Ok(Endpoint::SetVisibility),
            _ => Err(Status::Method),
        };
    }
    if suffix == COLLABORATORS_SUFFIX {
        return match method {
            "GET" => Ok(Endpoint::ListCollaborators),
            "POST" => Ok(Endpoint::GrantCollaborator),
            _ => Err(Status::Method),
        };
    }
    let Some(rest) = suffix.strip_prefix(b"/api/v1/collaborators/") else {
        return Err(Status::NotFound);
    };
    let rest = std::str::from_utf8(rest).map_err(|_| Status::BadRequest)?;
    let segments: Vec<&str> = rest.split('/').collect();
    match segments.as_slice() {
        [id] if method == "DELETE" => {
            let num = id
                .parse::<u64>()
                .ok()
                .and_then(AccountNumber::try_new)
                .ok_or(Status::BadRequest)?;
            Ok(Endpoint::RevokeCollaborator(num))
        }
        [id] if id
            .parse::<u64>()
            .ok()
            .and_then(AccountNumber::try_new)
            .is_some() =>
        {
            Err(Status::Method)
        }
        [id, "revoke"] => match method {
            "POST" => {
                let num = id
                    .parse::<u64>()
                    .ok()
                    .and_then(AccountNumber::try_new)
                    .ok_or(Status::BadRequest)?;
                Ok(Endpoint::RevokeCollaborator(num))
            }
            _ => Err(Status::Method),
        },
        _ => Err(Status::NotFound),
    }
}

/// Serve canonical repository visibility and collaborator endpoints:
/// - `GET  <route>/api/v1/visibility`
/// - `POST <route>/api/v1/visibility`
/// - `GET  <route>/api/v1/collaborators`
/// - `POST <route>/api/v1/collaborators`
/// - `DELETE <route>/api/v1/collaborators/<account>`
/// - `POST   <route>/api/v1/collaborators/<account>/revoke`
pub(super) fn serve(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    trailing: &[u8],
    reader: &mut impl Read,
    writer: &mut impl Write,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<(), Status> {
    let endpoint = parse_endpoint(envelope.method, envelope.target, &profile.route)?;
    let is_mutation = matches!(
        endpoint,
        Endpoint::SetVisibility | Endpoint::GrantCollaborator | Endpoint::RevokeCollaborator(_)
    );
    if !is_mutation
        && (!trailing.is_empty()
            || !matches!(
                envelope.body,
                BodyFraming::Empty | BodyFraming::ContentLength(0)
            )
            || envelope.expect_continue)
    {
        return Err(Status::BadRequest);
    }

    // Require an authenticated caller (never PublicAnonymousRead, even when
    // wrapped in `WithCapacityAccount`).
    if matches!(
        profile.credentials,
        CredentialSource::PublicAnonymousRead { .. }
    ) {
        return Err(Status::Unauthorized);
    }
    let grant = profile
        .credentials
        .authenticate_head(super::bearer_only(envelope.authorization()), raw_head)
        .map_err(Status::from)?;
    if grant.principal == Grant::PUBLIC_ANONYMOUS_PRINCIPAL {
        return Err(Status::Unauthorized);
    }
    if is_mutation && !(grant.permits(Service::ReceivePack) || grant.permits_protection(true)) {
        return Err(Status::Forbidden);
    }

    let route_str = std::str::from_utf8(&profile.route).map_err(|_| Status::Unavailable)?;
    let repo_id = profile.config.repository_id;

    let body_bytes = if is_mutation {
        read_bounded_body(envelope, trailing, reader, profile.http)?
    } else {
        Vec::new()
    };

    // Parse and validate all caller inputs BEFORE leasing a pooled identity
    // node so a malformed request can never leak a leased lane on early `?`.
    enum ParsedAction {
        GetVisibility,
        ListCollaborators,
        SetVisibility {
            visibility: RepositoryVisibility,
            expected_version: Option<AggregateVersion>,
            session: LoopbackReceiveSession,
        },
        GrantCollaborator {
            account: AccountNumber,
            permission: CollaboratorPermission,
            expected_version: Option<AggregateVersion>,
            session: LoopbackReceiveSession,
        },
        RevokeCollaborator {
            account: AccountNumber,
            expected_version: Option<AggregateVersion>,
            session: LoopbackReceiveSession,
        },
    }

    let action = match endpoint {
        Endpoint::GetVisibility => ParsedAction::GetVisibility,
        Endpoint::ListCollaborators => ParsedAction::ListCollaborators,
        Endpoint::SetVisibility => {
            let fields = parse_fields(&body_bytes)?;
            let Some(visibility) = fields
                .get("visibility")
                .and_then(|raw| RepositoryVisibility::parse(raw))
            else {
                let body = error_json("invalid_visibility", "visibility must be private or public");
                send_json(writer, envelope.version, Status::BadRequest, &body)
                    .map_err(|_| Status::Unavailable)?;
                return Err(Status::BadRequest);
            };
            let expected_version = parse_optional_version(&fields)?;
            let session = make_mutation_session(&grant, raw_head, "repo-vis")?;
            ParsedAction::SetVisibility {
                visibility,
                expected_version,
                session,
            }
        }
        Endpoint::GrantCollaborator => {
            let fields = parse_fields(&body_bytes)?;
            let Some(account) = fields
                .get("account")
                .and_then(|raw| raw.trim().parse::<u64>().ok())
                .and_then(AccountNumber::try_new)
            else {
                let body = error_json("invalid_account", "account must be a positive integer");
                send_json(writer, envelope.version, Status::BadRequest, &body)
                    .map_err(|_| Status::Unavailable)?;
                return Err(Status::BadRequest);
            };
            let Some(permission) = fields
                .get("permission")
                .and_then(|raw| CollaboratorPermission::parse(raw))
            else {
                let body = error_json("invalid_permission", "permission must be read or write");
                send_json(writer, envelope.version, Status::BadRequest, &body)
                    .map_err(|_| Status::Unavailable)?;
                return Err(Status::BadRequest);
            };
            let expected_version = parse_optional_version(&fields)?;
            let session = make_mutation_session(&grant, raw_head, "repo-collab-grant")?;
            ParsedAction::GrantCollaborator {
                account,
                permission,
                expected_version,
                session,
            }
        }
        Endpoint::RevokeCollaborator(account) => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_fields(&body_bytes)?
            };
            let expected_version = parse_optional_version(&fields)?;
            let session = make_mutation_session(&grant, raw_head, "repo-collab-revoke")?;
            ParsedAction::RevokeCollaborator {
                account,
                expected_version,
                session,
            }
        }
    };

    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let lanes = profile.identity_lanes();
    let node = lanes
        .lease_with_cancel(&|| !deadline.expired() && !transport_deadline.expired())
        .map_err(|error| match error {
            crate::node_lanes::NodeLaneRefusal::Cancelled => Status::Timeout,
            _ => Status::Unavailable,
        })?;
    let context = node.session_request_context(&deadline);

    let outcome = match action {
        ParsedAction::GetVisibility => {
            let res = drive_request_while(
                &node,
                &context,
                node.read_repository_access_and_owner_context_in(&context, repo_id),
                &mut || !deadline.expired() && !transport_deadline.expired(),
            );
            match res {
                Ok((ownership, access, owner_account)) => {
                    let eff = effective_visibility(ownership.as_ref(), access.as_ref());
                    let (controlled, vis_str, version) = match eff {
                        Some(vis) => (
                            true,
                            vis.as_str(),
                            access.as_ref().map_or(0, |s| s.version.get()),
                        ),
                        None => (false, "uncontrolled", 0),
                    };
                    let account_state_json = owner_account.as_ref().map_or_else(
                        || "null".to_owned(),
                        |acc| json_quote(acc.lifecycle.as_str()),
                    );
                    let deletion_date_json = owner_account
                        .as_ref()
                        .and_then(|acc| acc.lifecycle.deletion_date())
                        .map_or_else(|| "null".to_owned(), |ts| ts.to_string());
                    let body = format!(
                        "{{\"type\":\"repository_visibility\",\"schema_version\":1,\"repository_id\":{},\"route\":{},\"visibility\":{},\"version\":{version},\"controlled\":{controlled},\"account_state\":{account_state_json},\"deletion_date\":{deletion_date_json}}}",
                        json_quote(&repo_id.to_string()),
                        json_quote(route_str),
                        json_quote(vis_str),
                    );
                    Ok((Status::Success, body))
                }
                Err(_) => Err(Status::Unavailable),
            }
        }
        ParsedAction::ListCollaborators => {
            let res = drive_request_while(
                &node,
                &context,
                node.read_repository_access_org_context_in(&context, repo_id),
                &mut || !deadline.expired() && !transport_deadline.expired(),
            );
            match res {
                Ok(ctx) => {
                    let Some(own) = ctx.ownership else {
                        return finish_access_response(
                            lanes,
                            node,
                            context,
                            envelope.version,
                            writer,
                            Err(Status::NotFound),
                        );
                    };
                    if !evaluate_repository_access_with_org(
                        Some(&own),
                        ctx.access.as_ref(),
                        ctx.owner_organisation.as_ref(),
                        Some(grant.principal),
                        AccessRequirement::Admin,
                    )
                    .is_allowed()
                    {
                        return finish_access_response(
                            lanes,
                            node,
                            context,
                            envelope.version,
                            writer,
                            Err(Status::Forbidden),
                        );
                    }
                    let vis = ctx
                        .access
                        .as_ref()
                        .map_or(RepositoryVisibility::Private, |s| s.visibility);
                    let version = ctx.access.as_ref().map_or(0, |s| s.version.get());
                    let body = format_collaborators_json(
                        repo_id,
                        route_str,
                        vis,
                        version,
                        ctx.access.as_ref(),
                    );
                    Ok((Status::Success, body))
                }
                Err(_) => Err(Status::Unavailable),
            }
        }
        ParsedAction::SetVisibility {
            visibility: vis,
            expected_version,
            session,
        } => {
            let res = drive_request_while(
                &node,
                &context,
                node.set_repository_visibility_in(
                    &context,
                    &session,
                    repo_id,
                    vis,
                    expected_version,
                    AdmissionLimits::default(),
                ),
                &mut || !deadline.expired() && !transport_deadline.expired(),
            );
            match res {
                Ok((tx_id, terminal)) => match terminal.outcome {
                    DecisionOutcome::Refused { code, .. } => Ok((
                        map_refusal_status(Some(code)),
                        error_json(code.as_str(), "visibility change refused"),
                    )),
                    DecisionOutcome::Committed { .. } => {
                        let after = drive_request_while(
                            &node,
                            &context,
                            node.read_repository_access_in(&context, repo_id),
                            &mut || !deadline.expired() && !transport_deadline.expired(),
                        )
                        .ok()
                        .flatten();
                        let version = after.as_ref().map_or(0, |s| s.version.get());
                        let body = format!(
                            "{{\"type\":\"repository_visibility\",\"schema_version\":1,\"repository_id\":{},\"route\":{},\"visibility\":{},\"version\":{version},\"controlled\":true,\"tx_id\":{}}}",
                            json_quote(&repo_id.to_string()),
                            json_quote(route_str),
                            json_quote(vis.as_str()),
                            json_quote(&tx_id.to_string()),
                        );
                        Ok((Status::Success, body))
                    }
                },
                Err(refusal) => Ok(map_access_refusal(&refusal)),
            }
        }
        ParsedAction::GrantCollaborator {
            account,
            permission,
            expected_version,
            session,
        } => {
            let res = drive_request_while(
                &node,
                &context,
                node.grant_repository_collaborator_in(
                    &context,
                    &session,
                    repo_id,
                    account,
                    permission,
                    expected_version,
                    AdmissionLimits::default(),
                ),
                &mut || !deadline.expired() && !transport_deadline.expired(),
            );
            match res {
                Ok((tx_id, terminal)) => match terminal.outcome {
                    DecisionOutcome::Refused { code, .. } => Ok((
                        map_refusal_status(Some(code)),
                        error_json(code.as_str(), "collaborator grant refused"),
                    )),
                    DecisionOutcome::Committed { .. } => {
                        let after = drive_request_while(
                            &node,
                            &context,
                            node.read_repository_access_in(&context, repo_id),
                            &mut || !deadline.expired() && !transport_deadline.expired(),
                        )
                        .ok()
                        .flatten();
                        let version = after.as_ref().map_or(0, |s| s.version.get());
                        let body = format!(
                            "{{\"type\":\"repository_collaborator_granted\",\"schema_version\":1,\"repository_id\":{},\"route\":{},\"account\":{},\"permission\":{},\"version\":{version},\"tx_id\":{}}}",
                            json_quote(&repo_id.to_string()),
                            json_quote(route_str),
                            account.get(),
                            json_quote(permission.as_str()),
                            json_quote(&tx_id.to_string()),
                        );
                        Ok((Status::Success, body))
                    }
                },
                Err(refusal) => Ok(map_access_refusal(&refusal)),
            }
        }
        ParsedAction::RevokeCollaborator {
            account,
            expected_version,
            session,
        } => {
            let res = drive_request_while(
                &node,
                &context,
                node.revoke_repository_collaborator_in(
                    &context,
                    &session,
                    repo_id,
                    account,
                    expected_version,
                    AdmissionLimits::default(),
                ),
                &mut || !deadline.expired() && !transport_deadline.expired(),
            );
            match res {
                Ok((tx_id, terminal)) => match terminal.outcome {
                    DecisionOutcome::Refused { code, .. } => Ok((
                        map_refusal_status(Some(code)),
                        error_json(code.as_str(), "collaborator revoke refused"),
                    )),
                    DecisionOutcome::Committed { .. } => {
                        let after = drive_request_while(
                            &node,
                            &context,
                            node.read_repository_access_in(&context, repo_id),
                            &mut || !deadline.expired() && !transport_deadline.expired(),
                        )
                        .ok()
                        .flatten();
                        let version = after.as_ref().map_or(0, |s| s.version.get());
                        let body = format!(
                            "{{\"type\":\"repository_collaborator_revoked\",\"schema_version\":1,\"repository_id\":{},\"route\":{},\"revoked_account\":{},\"version\":{version},\"tx_id\":{}}}",
                            json_quote(&repo_id.to_string()),
                            json_quote(route_str),
                            account.get(),
                            json_quote(&tx_id.to_string()),
                        );
                        Ok((Status::Success, body))
                    }
                },
                Err(refusal) => Ok(map_access_refusal(&refusal)),
            }
        }
    };

    finish_access_response(lanes, node, context, envelope.version, writer, outcome)
}

fn finish_access_response(
    lanes: &crate::node_lanes::NodeLanes,
    node: crate::OneNode,
    context: crate::NodeRequestContext,
    version: HttpVersion,
    writer: &mut impl Write,
    outcome: Result<(Status, String), Status>,
) -> Result<(), Status> {
    drop(context);
    let restore_ok = outcome.is_ok();
    let cleanup = if restore_ok {
        lanes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    match outcome {
        Ok((status, body)) => {
            send_json(writer, version, status, &body).map_err(|_| Status::Unavailable)?;
            if status == Status::Success {
                Ok(())
            } else {
                Err(status)
            }
        }
        Err(status) => Err(status),
    }
}

fn format_collaborators_json(
    repo_id: fgit_types::RepositoryId,
    route: &str,
    visibility: RepositoryVisibility,
    version: u64,
    snapshot: Option<&RepositoryAccessSnapshot>,
) -> String {
    let mut body = format!(
        "{{\"type\":\"repository_collaborators\",\"schema_version\":1,\"repository_id\":{},\"route\":{},\"visibility\":{},\"version\":{version},\"collaborators\":[",
        json_quote(&repo_id.to_string()),
        json_quote(route),
        json_quote(visibility.as_str()),
    );
    if let Some(snap) = snapshot {
        for (idx, grant) in snap.collaborators.values().enumerate() {
            if idx != 0 {
                body.push(',');
            }
            let _ = write!(
                body,
                "{{\"account\":{},\"principal\":{},\"permission\":{},\"granted_by\":{}}}",
                grant.account.get(),
                json_quote(&grant.principal.to_string()),
                json_quote(grant.permission.as_str()),
                json_quote(&grant.granted_by.to_string()),
            );
        }
    }
    body.push_str("]}");
    body
}

fn read_bounded_body(
    envelope: &Envelope<'_>,
    trailing: &[u8],
    reader: &mut impl Read,
    limits: HttpLimits,
) -> Result<Vec<u8>, Status> {
    if matches!(
        envelope.body,
        BodyFraming::Empty | BodyFraming::ContentLength(0)
    ) {
        return Ok(Vec::new());
    }
    let cap = limits.max_body_bytes.min(MAX_ACCESS_API_BODY_BYTES as u64) as usize;
    let body_limits = HttpLimits {
        max_body_bytes: cap as u64,
        max_body_wire_bytes: (cap + 2048) as u64,
        max_chunks: limits.max_chunks.min(64),
        ..limits
    };
    let mut decoder = BodyDecoder::new(envelope.body, body_limits).map_err(map_http_err)?;
    let mut buf = Vec::new();
    let feed = |dec: &mut BodyDecoder, dest: &mut Vec<u8>, chunk: &[u8]| -> Result<(), Status> {
        let mut cursor = chunk;
        while !cursor.is_empty() && !dec.is_complete() {
            let step = dec.push(cursor).map_err(map_http_err)?;
            if dest.len().saturating_add(step.data.len()) > cap {
                return Err(Status::TooLarge);
            }
            dest.extend_from_slice(step.data);
            if step.consumed == 0 {
                break;
            }
            cursor = &cursor[step.consumed..];
        }
        Ok(())
    };
    if !trailing.is_empty() {
        feed(&mut decoder, &mut buf, trailing)?;
    }
    let mut chunk = [0_u8; 4096];
    while !decoder.is_complete() {
        let n = reader.read(&mut chunk).map_err(|_| Status::BadRequest)?;
        if n == 0 {
            return Err(Status::BadRequest);
        }
        feed(&mut decoder, &mut buf, &chunk[..n])?;
    }
    decoder.finish().map_err(map_http_err)?;
    Ok(buf)
}

const fn map_http_err(err: HttpError) -> Status {
    match err {
        HttpError::BodyTooLarge
        | HttpError::HeadTooLarge
        | HttpError::WireBudgetExceeded
        | HttpError::TooManyChunks => Status::TooLarge,
        _ => Status::BadRequest,
    }
}

fn parse_fields(raw: &[u8]) -> Result<BTreeMap<String, String>, Status> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| Status::BadRequest)?
        .trim();
    if text.is_empty() {
        return Ok(BTreeMap::new());
    }
    if text.starts_with('{') {
        let value = fgit_schema::json::parse(text.as_bytes()).map_err(|_| Status::BadRequest)?;
        let Some(map) = value.object() else {
            return Err(Status::BadRequest);
        };
        if map.len() > 8 {
            return Err(Status::BadRequest);
        }
        let mut out = BTreeMap::new();
        for (k, v) in map {
            let rendered = match v {
                fgit_schema::json::Value::String(s) | fgit_schema::json::Value::Number(s) => {
                    s.clone()
                }
                fgit_schema::json::Value::Bool(b) => b.to_string(),
                _ => return Err(Status::BadRequest),
            };
            out.insert(k.clone(), rendered);
        }
        return Ok(out);
    }
    let pairs = issues::parse_form(text.as_bytes(), 8).map_err(|_| Status::BadRequest)?;
    let mut out = BTreeMap::new();
    for (k, v) in pairs {
        if out.insert(k, v).is_some() {
            return Err(Status::BadRequest);
        }
    }
    Ok(out)
}

fn parse_optional_version(
    fields: &BTreeMap<String, String>,
) -> Result<Option<AggregateVersion>, Status> {
    let Some(raw) = fields.get("expected_version") else {
        return Ok(None);
    };
    let num = raw
        .trim()
        .parse::<u64>()
        .ok()
        .and_then(AggregateVersion::try_new)
        .ok_or(Status::BadRequest)?;
    Ok(Some(num))
}

fn make_mutation_session(
    grant: &Grant,
    raw_head: &[u8],
    prefix: &str,
) -> Result<LoopbackReceiveSession, Status> {
    let key = if let Some(explicit) = retry_key(raw_head)? {
        IdempotencyKey::new(explicit.to_vec()).map_err(|_| Status::BadRequest)?
    } else {
        let mut nonce = [0_u8; 16];
        OsEntropy.fill_bytes(&mut nonce);
        let mut key_str = format!("{prefix}-");
        for b in nonce {
            let _ = write!(key_str, "{b:02x}");
        }
        IdempotencyKey::new(key_str.into_bytes()).map_err(|_| Status::Unavailable)?
    };
    Ok(grant.session(key))
}

const fn map_refusal_status(refusal: Option<RefusalCode>) -> Status {
    match refusal {
        Some(RefusalCode::EvidenceStale) => Status::Conflict,
        Some(RefusalCode::ProtectedRefTransitionDenied | RefusalCode::CapabilityScopeViolation) => {
            Status::Forbidden
        }
        Some(RefusalCode::CanonicalFramingInvalid | RefusalCode::EvidenceInvalid) => {
            Status::BadRequest
        }
        _ => Status::Unavailable,
    }
}

fn map_access_refusal(refusal: &RepositoryAccessRefusal) -> (Status, String) {
    let status = match refusal {
        RepositoryAccessRefusal::RepositoryNotOwned(_)
        | RepositoryAccessRefusal::UnknownAccount(_)
        | RepositoryAccessRefusal::CollaboratorNotFound { .. } => Status::NotFound,
        RepositoryAccessRefusal::NotRepositoryOwner { .. }
        | RepositoryAccessRefusal::AccountReadOnly(_)
        | RepositoryAccessRefusal::AccountClosing { .. }
        | RepositoryAccessRefusal::AccountDeleted(_) => Status::Forbidden,
        RepositoryAccessRefusal::CannotGrantOwnerAsCollaborator { .. } => Status::BadRequest,
        RepositoryAccessRefusal::VersionConflict { .. } => Status::Conflict,
        RepositoryAccessRefusal::Transport(err) => match err.as_ref() {
            crate::NodeReceiveTransportRefusal::Unauthenticated => Status::Unauthorized,
            crate::NodeReceiveTransportRefusal::Admission(adm) => match adm.as_ref() {
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::EvidenceStale) => {
                    Status::Conflict
                }
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::ProtectedRefTransitionDenied
                    | RefusalCode::CapabilityScopeViolation,
                ) => Status::Forbidden,
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid | RefusalCode::EvidenceInvalid,
                ) => Status::BadRequest,
                _ => Status::Unavailable,
            },
            _ => Status::Unavailable,
        },
    };
    (
        status,
        error_json(refusal.refusal_cause(), &refusal.to_string()),
    )
}

fn error_json(code: &str, message: &str) -> String {
    format!(
        "{{\"type\":\"repository_access_error\",\"schema_version\":1,\"code\":{},\"message\":{},\"outcome_unknown\":false}}",
        json_quote(code),
        json_quote(message),
    )
}

fn send_json(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    body: &str,
) -> io::Result<()> {
    let version = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    write!(
        writer,
        "{version} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n{SECURITY}Connection: close\r\n\r\n{body}",
        status.line(),
        body.len(),
    )?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fgit_wire::smart_http::head;

    fn parse(raw: &str) -> Envelope<'_> {
        head::parse(raw.as_bytes(), HttpLimits::default())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn route_policy_classifies_reads_writes_admin_and_anonymous_public_eligibility() {
        let cases: &[(&str, AccessRequirement, bool)] = &[
            (
                "GET /r.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                true,
            ),
            (
                "POST /r.git/git-upload-pack HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Read,
                true,
            ),
            (
                "GET /r.git/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Write,
                false,
            ),
            (
                "GET /r.git/.fgit-receive/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/info/refs?service=git-receive-pack HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Write,
                false,
            ),
            (
                "GET /r.git/ui/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                true,
            ),
            (
                "GET /r.git/api/v1/source/search?q=needle HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                true,
            ),
            (
                "POST /r.git/api/v1/source/ref-history HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\n",
                AccessRequirement::Read,
                false,
            ),
            (
                "GET /r.git/api/v1/events HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                true,
            ),
            (
                "POST /r.git/api/v1/outcomes HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Read,
                false,
            ),
            (
                "GET /r.git/api/v1/artifacts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                false,
            ),
            (
                "GET /r.git/api/v1/artifacts/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/content HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                false,
            ),
            (
                "GET /r.git/api/v1/notifications HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                false,
            ),
            (
                "GET /r.git/api/v1/visibility HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Read,
                false,
            ),
            (
                "POST /r.git/api/v1/visibility HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Admin,
                false,
            ),
            (
                "GET /r.git/api/v1/collaborators HTTP/1.1\r\nHost: localhost\r\n\r\n",
                AccessRequirement::Admin,
                false,
            ),
            (
                "POST /r.git/api/v1/issues HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Write,
                false,
            ),
            (
                "POST /r.git/info/lfs/objects/batch HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Read,
                true,
            ),
            (
                "PUT /r.git/info/lfs/objects/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Write,
                false,
            ),
            (
                "POST /r.git/info/lfs/verify HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                AccessRequirement::Write,
                false,
            ),
        ];
        for &(raw, expected_req, expected_anon) in cases {
            let env = parse(raw);
            let policy = classify_route_policy(&env, b"/r.git");
            assert_eq!(policy.requirement, expected_req, "{raw}");
            assert_eq!(policy.allow_anonymous_on_public, expected_anon, "{raw}");
        }
    }
}
