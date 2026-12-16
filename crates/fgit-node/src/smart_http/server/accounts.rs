//! Authenticated HTTP self-management routes for canonical accounts
//! (`frankengit-epic-zy8q.26`):
//!
//! - `GET  <route>/api/v1/account`
//! - `GET  <route>/api/v1/account/tokens`
//! - `POST <route>/api/v1/account/tokens`
//! - `DELETE <route>/api/v1/account/tokens/<number>` (and `POST .../tokens/<number>/revoke`)
//! - `GET  <route>/api/v1/account/ssh-keys`
//! - `POST <route>/api/v1/account/ssh-keys`
//! - `DELETE <route>/api/v1/account/ssh-keys/<key_id>` (and `POST .../ssh-keys/<key_id>/remove`)
//! - `POST <route>/api/v1/account/sessions/end`
//! - `POST <route>/api/v1/account/sessions/end-all`
//!
//! Authentication uses ONLY a current, non-expired, non-revoked account session
//! (`Authorization: Bearer fg_ses_<64hex>`) verified live against canonical
//! state via `fgit_identity::session::Session` (zero caching). Every operation
//! acts strictly on the session's own account.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read, Write};

use fgit_admission::{AdmissionError, AdmissionLimits};
use fgit_authority::IdempotencyKey;
use fgit_forge::aggregate::{ExpectedVersion, PrincipalTokenNumber};
use fgit_forge::event::account::{
    ACCOUNT_SESSION_TOKEN_PREFIX, AccountAction, AccountCommand, AccountIdentityKey,
    AccountLifecycleState, AccountSnapshot, DEFAULT_ACCOUNT_CLOSE_NOTICE_SECS,
};
use fgit_forge::event::principal_token::{
    KNOWN_TOKEN_SCOPES, PrincipalTokenAction, PrincipalTokenState,
};
use fgit_types::{DecisionOutcome, RefusalCode};
use fgit_wire::smart_http::{
    BodyDecoder, BodyFraming, HttpError, HttpLimits, HttpVersion, head::Envelope,
};

use super::super::drive_request_while;
use super::{Profile, Status};
use crate::account_records::{
    AccountOperationRefusal, AuthenticatedAccountSession, valid_account_session_token,
};
use crate::plane_channel::{hex_32, json_quote};
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, OneNode};

const ROUTE_PREFIX: &[u8] = b"/api/v1/account";
const UI_ACCOUNT_SUFFIX: &[u8] = b"/ui/account";
const UI_ACCOUNT_SLASH_SUFFIX: &[u8] = b"/ui/account/";
const MAX_ACCOUNT_API_BODY_BYTES: usize = 16 * 1024;
const ACCOUNT_API_SCHEMA: &str = "frankengit.account-api.v1";

/// Returns `true` iff `target` targets `<repository_route>/api/v1/account`,
/// any sub-path beneath it (excluding `/api/v1/account/usage`), or
/// `<repository_route>/ui/account[/]`.
#[must_use]
pub(super) fn is_route(target: &str, repository_route: &[u8]) -> bool {
    let path = target.split('?').next().unwrap_or("");
    let Some(suffix) = path.as_bytes().strip_prefix(repository_route) else {
        return false;
    };
    ((suffix == ROUTE_PREFIX || suffix.starts_with(b"/api/v1/account/"))
        && suffix != b"/api/v1/account/usage")
        || suffix == UI_ACCOUNT_SUFFIX
        || suffix == UI_ACCOUNT_SLASH_SUFFIX
}

#[derive(Debug, Eq, PartialEq)]
enum Endpoint {
    ShowAccount,
    UiAccount,
    RequestClose,
    CancelClose,
    ListTokens,
    CreateToken,
    RevokeToken(PrincipalTokenNumber),
    ListSshKeys,
    AddSshKey,
    RemoveSshKey(u64),
    EndCurrentSession,
    EndAllSessions,
}

fn parse_endpoint(method: &str, target: &str, repository_route: &[u8]) -> Result<Endpoint, Status> {
    if target.contains('?') {
        return Err(Status::BadRequest);
    }
    let Some(suffix) = target.as_bytes().strip_prefix(repository_route) else {
        return Err(Status::NotFound);
    };
    if suffix == UI_ACCOUNT_SUFFIX || suffix == UI_ACCOUNT_SLASH_SUFFIX {
        return match method {
            "GET" => Ok(Endpoint::UiAccount),
            _ => Err(Status::Method),
        };
    }
    let rest = suffix.strip_prefix(ROUTE_PREFIX).ok_or(Status::NotFound)?;
    let rest = std::str::from_utf8(rest).map_err(|_| Status::BadRequest)?;
    if rest.is_empty() {
        return match method {
            "GET" => Ok(Endpoint::ShowAccount),
            _ => Err(Status::Method),
        };
    }
    let Some(trimmed) = rest.strip_prefix('/') else {
        return Err(Status::NotFound);
    };
    let segments: Vec<&str> = trimmed.split('/').collect();
    match segments.as_slice() {
        ["close"] => match method {
            "POST" => Ok(Endpoint::RequestClose),
            _ => Err(Status::Method),
        },
        ["close", "cancel"] => match method {
            "POST" => Ok(Endpoint::CancelClose),
            _ => Err(Status::Method),
        },
        ["tokens"] => match method {
            "GET" => Ok(Endpoint::ListTokens),
            "POST" => Ok(Endpoint::CreateToken),
            _ => Err(Status::Method),
        },
        ["tokens", id] if method == "DELETE" => {
            let num = parse_u64_id(id)
                .and_then(PrincipalTokenNumber::try_new)
                .ok_or(Status::BadRequest)?;
            Ok(Endpoint::RevokeToken(num))
        }
        ["tokens", id] if parse_u64_id(id).is_some() => Err(Status::Method),
        ["tokens", id, "revoke"] => match method {
            "POST" => {
                let num = parse_u64_id(id)
                    .and_then(PrincipalTokenNumber::try_new)
                    .ok_or(Status::BadRequest)?;
                Ok(Endpoint::RevokeToken(num))
            }
            _ => Err(Status::Method),
        },
        ["ssh-keys"] => match method {
            "GET" => Ok(Endpoint::ListSshKeys),
            "POST" => Ok(Endpoint::AddSshKey),
            _ => Err(Status::Method),
        },
        ["ssh-keys", id] if method == "DELETE" => {
            let key_id = parse_u64_id(id).ok_or(Status::BadRequest)?;
            Ok(Endpoint::RemoveSshKey(key_id))
        }
        ["ssh-keys", id] if parse_u64_id(id).is_some() => Err(Status::Method),
        ["ssh-keys", id, "remove"] => match method {
            "POST" => {
                let key_id = parse_u64_id(id).ok_or(Status::BadRequest)?;
                Ok(Endpoint::RemoveSshKey(key_id))
            }
            _ => Err(Status::Method),
        },
        ["sessions", "end"] => match method {
            "POST" => Ok(Endpoint::EndCurrentSession),
            _ => Err(Status::Method),
        },
        ["sessions", "end-all"] => match method {
            "POST" => Ok(Endpoint::EndAllSessions),
            _ => Err(Status::Method),
        },
        _ => Err(Status::NotFound),
    }
}

fn parse_u64_id(raw: &str) -> Option<u64> {
    if raw.is_empty() || raw.len() > 20 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return None;
    }
    raw.parse::<u64>().ok().filter(|&n| n > 0)
}

fn extract_session_bearer(authorization: Option<&str>) -> Option<&[u8]> {
    let header = authorization?;
    let (scheme, token) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim();
    if token.starts_with(ACCOUNT_SESSION_TOKEN_PREFIX) {
        Some(token.as_bytes())
    } else {
        None
    }
}

/// Serve one authenticated account self-management HTTP request.
pub(super) fn serve(
    profile: &Profile,
    envelope: &Envelope<'_>,
    read_ahead: &[u8],
    reader: &mut impl Read,
    writer: &mut impl Write,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<(), Status> {
    let endpoint = parse_endpoint(envelope.method, envelope.target, &profile.route)?;

    let Some(raw_session) = extract_session_bearer(envelope.authorization()) else {
        return write_refusal(
            writer,
            envelope.version,
            401,
            "401 Unauthorized",
            "unauthenticated",
            "account self-management requires an active Bearer fg_ses_ session",
        );
    };
    if !valid_account_session_token(raw_session) {
        return write_refusal(
            writer,
            envelope.version,
            401,
            "401 Unauthorized",
            "unauthenticated",
            "malformed account session token",
        );
    }

    let body_bytes = if matches!(
        endpoint,
        Endpoint::RequestClose
            | Endpoint::CancelClose
            | Endpoint::CreateToken
            | Endpoint::AddSshKey
            | Endpoint::RevokeToken(_)
            | Endpoint::RemoveSshKey(_)
            | Endpoint::EndCurrentSession
            | Endpoint::EndAllSessions
    ) {
        match read_optional_bounded_body(read_ahead, reader, envelope.body, profile.http) {
            Ok(bytes) => bytes,
            Err((status_code, status_line, cause, msg)) => {
                return write_refusal(
                    writer,
                    envelope.version,
                    status_code,
                    status_line,
                    cause,
                    &msg,
                );
            }
        }
    } else {
        Vec::new()
    };

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Status::Unavailable)?
        .as_secs();
    let deadline =
        GitDaemonSessionDeadline::new(profile.timeout, GitDaemonSessionWorkScaling::FLAT);
    let lanes = profile.identity_lanes();
    let node = lanes
        .lease_with_cancel(&|| !deadline.expired())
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

    let session = match auth_result {
        Ok(session) => session,
        Err(refusal) => {
            drop(context);
            let cleanup = if matches!(refusal, AccountOperationRefusal::Transport(_)) {
                node.shutdown()
            } else {
                lanes.restore(node)
            };
            if let Err(err) = cleanup {
                super::log_cleanup(&err);
            }
            return write_account_refusal(writer, envelope.version, &refusal);
        }
    };

    let is_html = matches!(endpoint, Endpoint::UiAccount);
    let response = execute_endpoint(
        EndpointContext {
            node: &node,
            context: &context,
            session: &session,
            now_secs,
            deadline: &deadline,
            transport_deadline,
        },
        endpoint,
        &body_bytes,
    );
    drop(context);

    let cleanup = match &response {
        Ok(_) | Err(EndpointError::Client { .. }) => lanes.restore(node),
        Err(EndpointError::Unavailable(_)) => node.shutdown(),
    };
    if let Err(err) = cleanup {
        super::log_cleanup(&err);
        return Err(Status::Unavailable);
    }

    match response {
        Ok((code, line, body)) if is_html => {
            write_html_response(writer, envelope.version, code, line, &body)
                .map_err(|_| Status::Unavailable)
        }
        Ok((code, line, body)) => write_json_response(writer, envelope.version, code, line, &body)
            .map_err(|_| Status::Unavailable),
        Err(EndpointError::Client {
            code,
            line,
            cause,
            message,
        }) => write_refusal(writer, envelope.version, code, line, cause, &message),
        Err(EndpointError::Unavailable(detail)) => {
            eprintln!("account HTTP route unavailable: {detail}");
            Err(Status::Unavailable)
        }
    }
}

enum EndpointError {
    Client {
        code: u16,
        line: &'static str,
        cause: &'static str,
        message: String,
    },
    Unavailable(String),
}

impl EndpointError {
    fn bad_request(cause: &'static str, msg: impl Into<String>) -> Self {
        Self::Client {
            code: 400,
            line: "400 Bad Request",
            cause,
            message: msg.into(),
        }
    }

    fn conflict(cause: &'static str, msg: impl Into<String>) -> Self {
        Self::Client {
            code: 409,
            line: "409 Conflict",
            cause,
            message: msg.into(),
        }
    }

    fn forbidden(cause: &'static str, msg: impl Into<String>) -> Self {
        Self::Client {
            code: 403,
            line: "403 Forbidden",
            cause,
            message: msg.into(),
        }
    }

    fn from_account_refusal(refusal: AccountOperationRefusal) -> Self {
        let cause = refusal.refusal_cause();
        let message = refusal.to_string();
        match refusal {
            AccountOperationRefusal::UnknownAccount(_)
            | AccountOperationRefusal::UnknownAccountPrincipal(_) => Self::Client {
                code: 404,
                line: "404 Not Found",
                cause,
                message,
            },
            AccountOperationRefusal::SessionExpired { .. }
            | AccountOperationRefusal::SessionRevoked
            | AccountOperationRefusal::SessionUnauthenticated => Self::Client {
                code: 401,
                line: "401 Unauthorized",
                cause,
                message,
            },
            AccountOperationRefusal::DuplicateSshKey
            | AccountOperationRefusal::RepositoryAlreadyOwned(_) => Self::conflict(cause, message),
            AccountOperationRefusal::RepositoryNotOwnedByAccount { .. }
            | AccountOperationRefusal::TokenNotOwnedByAccount { .. }
            | AccountOperationRefusal::CredentialNotOwnedByAccount { .. }
            | AccountOperationRefusal::ScopeNotGranted { .. }
            | AccountOperationRefusal::AccountReadOnly(_)
            | AccountOperationRefusal::AccountClosing { .. }
            | AccountOperationRefusal::AccountDeleted(_) => Self::forbidden(cause, message),
            AccountOperationRefusal::InvalidLifecycleTransition { .. }
            | AccountOperationRefusal::CloseCancelWindowExpired { .. }
            | AccountOperationRefusal::DeletionDateNotReached { .. } => {
                Self::conflict(cause, message)
            }
            AccountOperationRefusal::AgentCredentialLifetimeExceeded { .. }
            | AccountOperationRefusal::NoticePeriodTooShort { .. } => {
                Self::bad_request(cause, message)
            }
            AccountOperationRefusal::CapacityCapExceeded(refusal) => match refusal.cap_kind {
                crate::capacity_quota::CapacityCapKind::WriteCeiling => Self::Client {
                    code: 429,
                    line: "429 Too Many Requests",
                    cause,
                    message,
                },
                crate::capacity_quota::CapacityCapKind::AccountStoredBytes
                | crate::capacity_quota::CapacityCapKind::RepositorySize => Self::Client {
                    code: 413,
                    line: "413 Content Too Large",
                    cause,
                    message,
                },
                crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => {
                    Self::forbidden(cause, message)
                }
            },
            AccountOperationRefusal::Transport(err) => Self::from_transport(*err),
        }
    }

    fn from_transport(err: crate::NodeReceiveTransportRefusal) -> Self {
        match &err {
            crate::NodeReceiveTransportRefusal::Admission(adm) => match adm.as_ref() {
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::CanonicalFramingInvalid | RefusalCode::EvidenceInvalid,
                )
                | AdmissionError::Request(_)
                | AdmissionError::Identity(_) => {
                    Self::bad_request("invalid_input", err.to_string())
                }
                AdmissionError::AsyncProjectionUnavailable(RefusalCode::EvidenceStale) => {
                    Self::conflict("conflict", err.to_string())
                }
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::ProtectedRefTransitionDenied
                    | RefusalCode::CapabilityScopeViolation,
                ) => Self::forbidden("scope_not_granted", err.to_string()),
                _ => Self::Unavailable(err.to_string()),
            },
            crate::NodeReceiveTransportRefusal::Unauthenticated => Self::Client {
                code: 401,
                line: "401 Unauthorized",
                cause: "unauthenticated",
                message: err.to_string(),
            },
            crate::NodeReceiveTransportRefusal::CapacityCapExceeded(refusal) => {
                let (code, line) = match refusal.cap_kind {
                    crate::capacity_quota::CapacityCapKind::WriteCeiling => {
                        (429, "429 Too Many Requests")
                    }
                    crate::capacity_quota::CapacityCapKind::AccountStoredBytes
                    | crate::capacity_quota::CapacityCapKind::RepositorySize => {
                        (413, "413 Content Too Large")
                    }
                    crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => {
                        (403, "403 Forbidden")
                    }
                };
                Self::Client {
                    code,
                    line,
                    cause: refusal.refusal_cause(),
                    message: refusal.to_string(),
                }
            }
            _ => Self::Unavailable(err.to_string()),
        }
    }
}

struct EndpointContext<'a> {
    node: &'a OneNode,
    context: &'a crate::NodeRequestContext,
    session: &'a AuthenticatedAccountSession,
    now_secs: u64,
    deadline: &'a GitDaemonSessionDeadline,
    transport_deadline: &'a GitDaemonSessionDeadline,
}

fn execute_endpoint(
    ctx: EndpointContext<'_>,
    endpoint: Endpoint,
    body_bytes: &[u8],
) -> Result<(u16, &'static str, String), EndpointError> {
    let EndpointContext {
        node,
        context,
        session,
        now_secs,
        deadline,
        transport_deadline,
    } = ctx;
    let mut keep_running = || !deadline.expired() && !transport_deadline.expired();
    match endpoint {
        Endpoint::ShowAccount => {
            let account = drive_request_while(
                node,
                context,
                node.read_account_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(|e| EndpointError::Unavailable(e.to_string()))?
            .ok_or_else(|| {
                EndpointError::from_account_refusal(AccountOperationRefusal::UnknownAccount(
                    session.account_number,
                ))
            })?;
            let repos = drive_request_while(
                node,
                context,
                node.list_account_repositories_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            let tokens = drive_request_while(
                node,
                context,
                node.list_account_tokens_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            let active_tokens = tokens
                .iter()
                .filter(|t| t.is_active() && t.expires_at.is_none_or(|e| now_secs < e))
                .count();
            let active_sessions = account
                .sessions
                .values()
                .filter(|s| s.is_active_at(now_secs))
                .count();
            let active_ssh_keys = account.active_ssh_key_count();
            let mut repo_json = String::from("[");
            for (idx, repo) in repos.iter().enumerate() {
                if idx > 0 {
                    repo_json.push(',');
                }
                let _ = write!(
                    repo_json,
                    "{{\"repository_id\":{},\"route\":{}}}",
                    json_quote(&repo.repository_id.to_string()),
                    json_quote(&repo.route),
                );
            }
            repo_json.push(']');
            let (read_only_json, close_notice_json, deletion_record_json) =
                render_lifecycle_fields(&account.lifecycle);
            let body = format!(
                "{{\"schema\":{},\"account_number\":{},\"principal_id\":{},\"kind\":{},\"state\":{},\"writes_permitted\":{},\"read_only_notice\":{},\"close_notice\":{},\"deletion_record\":{},\"identity\":{},\"owned_repositories\":{},\"active_sessions\":{},\"active_tokens\":{},\"active_ssh_keys\":{}}}",
                json_quote(ACCOUNT_API_SCHEMA),
                account.number.get(),
                json_quote(&account.principal.to_string()),
                json_quote(account.kind.as_str()),
                json_quote(account.lifecycle.as_str()),
                account.lifecycle.permits_writes(),
                read_only_json,
                close_notice_json,
                deletion_record_json,
                render_identity_json(&account.identity),
                repo_json,
                active_sessions,
                active_tokens,
                active_ssh_keys,
            );
            Ok((200, "200 OK", body))
        }
        Endpoint::UiAccount => {
            let account = load_account_required(node, context, session, &mut keep_running)?;
            let repos = drive_request_while(
                node,
                context,
                node.list_account_repositories_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            let html = render_account_ui_html(&account, repos.len());
            Ok((200, "200 OK", html))
        }
        Endpoint::RequestClose => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_flat_json_object(body_bytes)
                    .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?
            };
            let notice_period_secs = match fields.get("notice_period_secs") {
                Some(JsonValue::U64(v)) => *v,
                Some(_) => {
                    return Err(EndpointError::bad_request(
                        "invalid_input",
                        "notice_period_secs must be an integer",
                    ));
                }
                None => DEFAULT_ACCOUNT_CLOSE_NOTICE_SECS,
            };
            let deletion_date = match fields.get("deletion_date") {
                Some(JsonValue::U64(v)) => *v,
                Some(_) => {
                    return Err(EndpointError::bad_request(
                        "invalid_input",
                        "deletion_date must be a Unix timestamp integer",
                    ));
                }
                None => now_secs.saturating_add(notice_period_secs),
            };
            let reason = fields
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("requested by account owner")
                .to_owned();
            let idem_key = resolve_idempotency_key(&fields, "acct-close")?;
            let recv_session = session.receive_session(idem_key);
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.request_account_close_in(
                    context,
                    &recv_session,
                    session.account_number,
                    now_secs,
                    deletion_date,
                    notice_period_secs,
                    reason.clone(),
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"account_number\":{},\"state\":\"closing\",\"requested_by\":{},\"requested_at\":{},\"deletion_date\":{},\"notice_period_secs\":{},\"reason\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        session.account_number.get(),
                        json_quote(&session.principal.to_string()),
                        now_secs,
                        deletion_date,
                        notice_period_secs,
                        json_quote(&reason),
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((200, "200 OK", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::CancelClose => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_flat_json_object(body_bytes)
                    .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?
            };
            let reason = fields
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("cancelled by account owner")
                .to_owned();
            let idem_key = resolve_idempotency_key(&fields, "acct-close-cancel")?;
            let recv_session = session.receive_session(idem_key);
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.cancel_account_close_in(
                    context,
                    &recv_session,
                    session.account_number,
                    now_secs,
                    reason,
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let updated = load_account_required(node, context, session, &mut keep_running)?;
                    let body = format!(
                        "{{\"schema\":{},\"cancelled\":true,\"account_number\":{},\"state\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        session.account_number.get(),
                        json_quote(updated.lifecycle.as_str()),
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((200, "200 OK", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::ListTokens => {
            let tokens = drive_request_while(
                node,
                context,
                node.list_account_tokens_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            let mut items = String::from("[");
            for (idx, tok) in tokens.iter().enumerate() {
                if idx > 0 {
                    items.push(',');
                }
                let state = match tok.state {
                    PrincipalTokenState::Active => "active",
                    PrincipalTokenState::Revoked => "revoked",
                };
                let scopes_json = render_string_array(&tok.scopes);
                let exp_json = match tok.expires_at {
                    Some(ts) => ts.to_string(),
                    None => "null".to_owned(),
                };
                let _ = write!(
                    items,
                    "{{\"number\":{},\"version\":{},\"state\":{},\"scopes\":{},\"ref_scope\":{},\"expires_at\":{},\"label\":{}}}",
                    tok.number.get(),
                    tok.version.get(),
                    json_quote(state),
                    scopes_json,
                    json_quote(&tok.ref_scope_spec),
                    exp_json,
                    json_quote(&tok.label),
                );
            }
            items.push(']');
            let body = format!(
                "{{\"schema\":{},\"account_number\":{},\"principal_id\":{},\"tokens\":{}}}",
                json_quote(ACCOUNT_API_SCHEMA),
                session.account_number.get(),
                json_quote(&session.principal.to_string()),
                items,
            );
            Ok((200, "200 OK", body))
        }
        Endpoint::CreateToken => {
            let fields = parse_flat_json_object(body_bytes)
                .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?;
            let scopes = fields
                .get("scopes")
                .and_then(JsonValue::as_string_list)
                .ok_or_else(|| {
                    EndpointError::bad_request("invalid_scopes", "scopes array is required")
                })?;
            if scopes.is_empty() {
                return Err(EndpointError::bad_request(
                    "invalid_scopes",
                    "at least one scope is required",
                ));
            }
            for scope in &scopes {
                if !KNOWN_TOKEN_SCOPES.contains(&scope.as_str()) {
                    return Err(EndpointError::bad_request(
                        "scope_not_granted",
                        format!("unknown token scope {scope:?}"),
                    ));
                }
                if scope == "protection-write" {
                    return Err(EndpointError::forbidden(
                        "scope_not_granted",
                        "self-service sessions cannot mint protection-write tokens",
                    ));
                }
            }
            let label = fields
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or("self-service-pat")
                .to_owned();
            let ref_scope = fields
                .get("ref_scope")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_owned();
            let expires_at = match fields.get("expires_at") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::U64(ts)) if *ts > now_secs => Some(*ts),
                Some(_) => {
                    return Err(EndpointError::bad_request(
                        "invalid_expires_at",
                        "expires_at must be a future Unix timestamp",
                    ));
                }
            };
            let mut normalized_scopes = scopes.clone();
            normalized_scopes.sort();
            normalized_scopes.dedup();
            PrincipalTokenAction::Create {
                principal: session.principal,
                token_sha256: [1_u8; 32],
                scopes: normalized_scopes,
                ref_scope_spec: ref_scope.clone(),
                expires_at,
                label: label.clone(),
            }
            .validate()
            .map_err(|err| {
                EndpointError::bad_request("invalid_input", format!("invalid token request: {err}"))
            })?;
            let idem_key = resolve_idempotency_key(&fields, "acct-tok-create")?;
            let recv_session = session.receive_session(idem_key);
            let issued = drive_request_while(
                node,
                context,
                node.create_account_token_in(
                    context,
                    &recv_session,
                    crate::CreateAccountTokenRequest {
                        account_number: session.account_number,
                        explicit_number: None,
                        scopes: scopes.clone(),
                        ref_scope_spec: ref_scope,
                        expires_at,
                        label: label.clone(),
                    },
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            match issued.outcome.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"account_number\":{},\"principal_id\":{},\"number\":{},\"token\":{},\"token_sha256\":{},\"scopes\":{},\"label\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        session.account_number.get(),
                        json_quote(&session.principal.to_string()),
                        issued.number.get(),
                        json_quote(&issued.raw_token),
                        json_quote(&hex_32(&issued.token_sha256)),
                        render_string_array(&scopes),
                        json_quote(&label),
                        json_quote(&issued.tx_id.to_string()),
                    );
                    Ok((201, "201 Created", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::RevokeToken(token_number) => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_flat_json_object(body_bytes)
                    .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?
            };
            let reason = fields
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("revoked by account session")
                .to_owned();
            PrincipalTokenAction::Revoke {
                reason: reason.clone(),
            }
            .validate()
            .map_err(|err| {
                EndpointError::bad_request(
                    "invalid_input",
                    format!("invalid revoke request: {err}"),
                )
            })?;
            let idem_key = resolve_idempotency_key(&fields, "acct-tok-revoke")?;
            let recv_session = session.receive_session(idem_key);
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.revoke_account_token_in(
                    context,
                    &recv_session,
                    session.account_number,
                    token_number,
                    None,
                    reason,
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_account_refusal)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"revoked\":true,\"account_number\":{},\"number\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        session.account_number.get(),
                        token_number.get(),
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((200, "200 OK", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::ListSshKeys => {
            let account = drive_request_while(
                node,
                context,
                node.read_account_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(|e| EndpointError::Unavailable(e.to_string()))?
            .ok_or_else(|| {
                EndpointError::from_account_refusal(AccountOperationRefusal::UnknownAccount(
                    session.account_number,
                ))
            })?;
            let mut items = String::from("[");
            for (idx, key) in account.ssh_keys.values().enumerate() {
                if idx > 0 {
                    items.push(',');
                }
                let _ = write!(
                    items,
                    "{{\"key_id\":{},\"public_key\":{},\"label\":{},\"active\":{}}}",
                    key.key_id,
                    json_quote(&hex_32(&key.public_key)),
                    json_quote(&key.label),
                    key.is_active(),
                );
            }
            items.push(']');
            let body = format!(
                "{{\"schema\":{},\"account_number\":{},\"principal_id\":{},\"ssh_keys\":{}}}",
                json_quote(ACCOUNT_API_SCHEMA),
                account.number.get(),
                json_quote(&account.principal.to_string()),
                items,
            );
            Ok((200, "200 OK", body))
        }
        Endpoint::AddSshKey => {
            let fields = parse_flat_json_object(body_bytes)
                .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?;
            let raw_key = fields
                .get("public_key")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    EndpointError::bad_request("invalid_public_key", "public_key is required")
                })?;
            let public_key = parse_ed25519_key_input(raw_key)
                .map_err(|msg| EndpointError::bad_request("invalid_public_key", msg))?;
            let label = fields
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or("account-ssh-key")
                .to_owned();
            let all_accounts = drive_request_while(
                node,
                context,
                node.read_accounts_in(context),
                &mut keep_running,
            )
            .map_err(|e| EndpointError::Unavailable(e.to_string()))?;
            if all_accounts
                .iter()
                .any(|acc| acc.ssh_keys.values().any(|k| k.public_key == public_key))
            {
                return Err(EndpointError::from_account_refusal(
                    AccountOperationRefusal::DuplicateSshKey,
                ));
            }
            let account = all_accounts
                .into_iter()
                .find(|a| a.number == session.account_number)
                .ok_or_else(|| {
                    EndpointError::from_account_refusal(AccountOperationRefusal::UnknownAccount(
                        session.account_number,
                    ))
                })?;
            match &account.lifecycle {
                AccountLifecycleState::Active => {}
                AccountLifecycleState::ReadOnly { .. } => {
                    return Err(EndpointError::from_account_refusal(
                        AccountOperationRefusal::AccountReadOnly(account.number),
                    ));
                }
                AccountLifecycleState::Closing { deletion_date, .. } => {
                    return Err(EndpointError::from_account_refusal(
                        AccountOperationRefusal::AccountClosing {
                            account: account.number,
                            deletion_date: *deletion_date,
                        },
                    ));
                }
                AccountLifecycleState::Deleted { .. } => {
                    return Err(EndpointError::from_account_refusal(
                        AccountOperationRefusal::AccountDeleted(account.number),
                    ));
                }
            }
            let key_id = account.next_ssh_key_id().ok_or_else(|| {
                EndpointError::bad_request("resource_budget_exceeded", "SSH key IDs exhausted")
            })?;
            let idem_key = resolve_idempotency_key(&fields, "acct-ssh-add")?;
            let recv_session = session.receive_session(idem_key);
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::AddSshKey {
                    key_id,
                    public_key,
                    label: label.clone(),
                },
            };
            command.action.validate().map_err(|err| {
                EndpointError::bad_request(
                    "invalid_input",
                    format!("invalid SSH key request: {err}"),
                )
            })?;
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.admit_account_durable_in(
                    context,
                    &recv_session,
                    &command,
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_transport)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"account_number\":{},\"key_id\":{},\"public_key\":{},\"label\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        account.number.get(),
                        key_id,
                        json_quote(&hex_32(&public_key)),
                        json_quote(&label),
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((201, "201 Created", body))
                }
                DecisionOutcome::Refused {
                    code: RefusalCode::EvidenceStale,
                    ..
                } => Err(EndpointError::conflict(
                    "duplicate_ssh_key",
                    "SSH key conflict or stale account version",
                )),
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::RemoveSshKey(key_id) => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_flat_json_object(body_bytes)
                    .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?
            };
            let reason = fields
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("removed by account session")
                .to_owned();
            let account = drive_request_while(
                node,
                context,
                node.read_account_in(context, session.account_number),
                &mut keep_running,
            )
            .map_err(|e| EndpointError::Unavailable(e.to_string()))?
            .ok_or_else(|| {
                EndpointError::from_account_refusal(AccountOperationRefusal::UnknownAccount(
                    session.account_number,
                ))
            })?;
            let Some(existing) = account.ssh_keys.get(&key_id) else {
                return Err(EndpointError::Client {
                    code: 404,
                    line: "404 Not Found",
                    cause: "unknown_ssh_key",
                    message: format!("SSH key {key_id} does not belong to this account"),
                });
            };
            if !existing.is_active() {
                return Err(EndpointError::conflict(
                    "ssh_key_already_removed",
                    format!("SSH key {key_id} is already removed"),
                ));
            }
            let idem_key = resolve_idempotency_key(&fields, "acct-ssh-remove")?;
            let recv_session = session.receive_session(idem_key);
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::RemoveSshKey { key_id, reason },
            };
            command.action.validate().map_err(|err| {
                EndpointError::bad_request(
                    "invalid_input",
                    format!("invalid remove SSH key request: {err}"),
                )
            })?;
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.admit_account_durable_in(
                    context,
                    &recv_session,
                    &command,
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_transport)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"removed\":true,\"account_number\":{},\"key_id\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        account.number.get(),
                        key_id,
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((200, "200 OK", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::EndCurrentSession => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_flat_json_object(body_bytes)
                    .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?
            };
            let reason = fields
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("ended by session holder")
                .to_owned();
            let account = load_account_required(node, context, session, &mut keep_running)?;
            let idem_key = resolve_idempotency_key(&fields, "acct-ses-end")?;
            let recv_session = session.receive_session(idem_key);
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::EndSession {
                    session_id: session.session_id,
                    reason,
                },
            };
            command.action.validate().map_err(|err| {
                EndpointError::bad_request(
                    "invalid_input",
                    format!("invalid end session request: {err}"),
                )
            })?;
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.admit_account_durable_in(
                    context,
                    &recv_session,
                    &command,
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_transport)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"ended\":true,\"account_number\":{},\"session_id\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        account.number.get(),
                        session.session_id,
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((200, "200 OK", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
        Endpoint::EndAllSessions => {
            let fields = if body_bytes.is_empty() {
                BTreeMap::new()
            } else {
                parse_flat_json_object(body_bytes)
                    .map_err(|msg| EndpointError::bad_request("invalid_json", msg))?
            };
            let reason = fields
                .get("reason")
                .and_then(JsonValue::as_str)
                .unwrap_or("end all sessions")
                .to_owned();
            let account = load_account_required(node, context, session, &mut keep_running)?;
            let idem_key = resolve_idempotency_key(&fields, "acct-ses-end-all")?;
            let recv_session = session.receive_session(idem_key);
            let command = AccountCommand {
                number: account.number,
                expected_version: ExpectedVersion::Exactly(account.version),
                action: AccountAction::EndAllSessions { reason },
            };
            command.action.validate().map_err(|err| {
                EndpointError::bad_request(
                    "invalid_input",
                    format!("invalid end-all sessions request: {err}"),
                )
            })?;
            let (tx_id, terminal) = drive_request_while(
                node,
                context,
                node.admit_account_durable_in(
                    context,
                    &recv_session,
                    &command,
                    AdmissionLimits::default(),
                ),
                &mut keep_running,
            )
            .map_err(EndpointError::from_transport)?;
            match terminal.outcome {
                DecisionOutcome::Committed { .. } => {
                    let body = format!(
                        "{{\"schema\":{},\"ended_all\":true,\"account_number\":{},\"tx_id\":{}}}",
                        json_quote(ACCOUNT_API_SCHEMA),
                        account.number.get(),
                        json_quote(&tx_id.to_string()),
                    );
                    Ok((200, "200 OK", body))
                }
                DecisionOutcome::Refused { code, .. } => Err(map_admission_refusal(code)),
            }
        }
    }
}

fn load_account_required(
    node: &OneNode,
    context: &crate::NodeRequestContext,
    session: &AuthenticatedAccountSession,
    keep_running: &mut impl FnMut() -> bool,
) -> Result<AccountSnapshot, EndpointError> {
    drive_request_while(
        node,
        context,
        node.read_account_in(context, session.account_number),
        keep_running,
    )
    .map_err(|e| EndpointError::Unavailable(e.to_string()))?
    .ok_or_else(|| {
        EndpointError::from_account_refusal(AccountOperationRefusal::UnknownAccount(
            session.account_number,
        ))
    })
}

fn resolve_idempotency_key(
    fields: &BTreeMap<String, JsonValue>,
    prefix: &str,
) -> Result<IdempotencyKey, EndpointError> {
    if let Some(raw) = fields.get("idempotency_key").and_then(JsonValue::as_str) {
        return IdempotencyKey::new(raw.as_bytes().to_vec()).map_err(|_| {
            EndpointError::bad_request("invalid_idempotency_key", "invalid idempotency_key")
        });
    }
    use asupersync::util::{EntropySource, OsEntropy};
    let mut nonce = [0_u8; 16];
    OsEntropy.fill_bytes(&mut nonce);
    let mut key = String::with_capacity(prefix.len() + 1 + 32);
    key.push_str(prefix);
    key.push('-');
    for byte in nonce {
        let _ = write!(key, "{byte:02x}");
    }
    IdempotencyKey::new(key.into_bytes())
        .map_err(|_| EndpointError::Unavailable("failed to build idempotency key".into()))
}

fn map_admission_refusal(code: RefusalCode) -> EndpointError {
    match code {
        RefusalCode::ProtectedRefTransitionDenied | RefusalCode::CapabilityScopeViolation => {
            EndpointError::forbidden("scope_not_granted", format!("admission refused: {code:?}"))
        }
        RefusalCode::EvidenceStale => {
            EndpointError::conflict("conflict", format!("admission conflict: {code:?}"))
        }
        other => {
            EndpointError::bad_request("admission_refused", format!("admission refused: {other:?}"))
        }
    }
}

fn render_identity_json(identity: &AccountIdentityKey) -> String {
    match identity {
        AccountIdentityKey::ExternalNumericId {
            provider,
            external_id,
            login,
        } => format!(
            "{{\"kind\":\"external_numeric_id\",\"provider\":{},\"external_id\":{},\"login\":{}}}",
            json_quote(provider),
            external_id,
            json_quote(login),
        ),
        AccountIdentityKey::VerifiedEmail { email } => format!(
            "{{\"kind\":\"verified_email\",\"email\":{}}}",
            json_quote(email),
        ),
        AccountIdentityKey::OperatorHandle { handle } => format!(
            "{{\"kind\":\"operator_handle\",\"handle\":{}}}",
            json_quote(handle),
        ),
    }
}

fn render_string_array(values: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, item) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&json_quote(item));
    }
    out.push(']');
    out
}

fn write_account_refusal(
    writer: &mut impl Write,
    version: HttpVersion,
    refusal: &AccountOperationRefusal,
) -> Result<(), Status> {
    let (code, line) = match refusal {
        AccountOperationRefusal::SessionExpired { .. }
        | AccountOperationRefusal::SessionRevoked
        | AccountOperationRefusal::SessionUnauthenticated => (401, "401 Unauthorized"),
        AccountOperationRefusal::RepositoryNotOwnedByAccount { .. }
        | AccountOperationRefusal::TokenNotOwnedByAccount { .. }
        | AccountOperationRefusal::CredentialNotOwnedByAccount { .. }
        | AccountOperationRefusal::ScopeNotGranted { .. }
        | AccountOperationRefusal::AccountReadOnly(_)
        | AccountOperationRefusal::AccountClosing { .. }
        | AccountOperationRefusal::AccountDeleted(_) => (403, "403 Forbidden"),
        AccountOperationRefusal::UnknownAccount(_)
        | AccountOperationRefusal::UnknownAccountPrincipal(_) => (404, "404 Not Found"),
        AccountOperationRefusal::DuplicateSshKey
        | AccountOperationRefusal::RepositoryAlreadyOwned(_)
        | AccountOperationRefusal::InvalidLifecycleTransition { .. }
        | AccountOperationRefusal::CloseCancelWindowExpired { .. }
        | AccountOperationRefusal::DeletionDateNotReached { .. } => (409, "409 Conflict"),
        AccountOperationRefusal::AgentCredentialLifetimeExceeded { .. }
        | AccountOperationRefusal::NoticePeriodTooShort { .. } => (400, "400 Bad Request"),
        AccountOperationRefusal::CapacityCapExceeded(refusal) => match refusal.cap_kind {
            crate::capacity_quota::CapacityCapKind::WriteCeiling => (429, "429 Too Many Requests"),
            crate::capacity_quota::CapacityCapKind::AccountStoredBytes
            | crate::capacity_quota::CapacityCapKind::RepositorySize => {
                (413, "413 Content Too Large")
            }
            crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => {
                (403, "403 Forbidden")
            }
        },
        AccountOperationRefusal::Transport(_) => return Err(Status::Unavailable),
    };
    write_refusal(
        writer,
        version,
        code,
        line,
        refusal.refusal_cause(),
        &refusal.to_string(),
    )
}

fn write_refusal(
    writer: &mut impl Write,
    version: HttpVersion,
    code: u16,
    status_line: &str,
    cause: &str,
    message: &str,
) -> Result<(), Status> {
    let body = format!(
        "{{\"schema\":{},\"outcome\":\"refused\",\"refusal_cause\":{},\"error\":{}}}",
        json_quote(ACCOUNT_API_SCHEMA),
        json_quote(cause),
        json_quote(message),
    );
    write_json_response(writer, version, code, status_line, &body).map_err(|_| Status::Unavailable)
}

fn render_lifecycle_fields(lifecycle: &AccountLifecycleState) -> (String, String, String) {
    match lifecycle {
        AccountLifecycleState::Active => ("null".to_owned(), "null".to_owned(), "null".to_owned()),
        AccountLifecycleState::ReadOnly {
            changed_by,
            changed_at,
            reason,
        } => (
            format!(
                "{{\"changed_by\":{},\"changed_at\":{},\"reason\":{}}}",
                json_quote(&changed_by.to_string()),
                changed_at,
                json_quote(reason),
            ),
            "null".to_owned(),
            "null".to_owned(),
        ),
        AccountLifecycleState::Closing {
            requested_by,
            requested_at,
            deletion_date,
            notice_period_secs,
            prior_read_only,
            reason,
        } => (
            "null".to_owned(),
            format!(
                "{{\"requested_by\":{},\"requested_at\":{},\"deletion_date\":{},\"notice_period_secs\":{},\"prior_read_only\":{},\"reason\":{}}}",
                json_quote(&requested_by.to_string()),
                requested_at,
                deletion_date,
                notice_period_secs,
                prior_read_only,
                json_quote(reason),
            ),
            "null".to_owned(),
        ),
        AccountLifecycleState::Deleted {
            decided_by,
            decided_at,
            deletion_date,
            retention_root_sha256,
            reason,
        } => (
            "null".to_owned(),
            "null".to_owned(),
            format!(
                "{{\"decided_by\":{},\"decided_at\":{},\"deletion_date\":{},\"retention_root_sha256\":{},\"reason\":{}}}",
                json_quote(&decided_by.to_string()),
                decided_at,
                deletion_date,
                json_quote(&hex_32(retention_root_sha256)),
                json_quote(reason),
            ),
        ),
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn render_account_ui_html(account: &AccountSnapshot, repo_count: usize) -> String {
    let state = account.lifecycle.as_str();
    let notice_section = match &account.lifecycle {
        AccountLifecycleState::Active => {
            "<p>Account is active. Reads and writes are permitted.</p>".to_owned()
        }
        AccountLifecycleState::ReadOnly {
            changed_by,
            changed_at,
            reason,
        } => format!(
            "<section id=\"account-notice\"><h2>Read-Only Notice</h2><p>Writes are disabled; clone, fetch, UI reads, and export remain available.</p><dl><dt>Changed By</dt><dd>{}</dd><dt>Changed At</dt><dd>{changed_at}</dd><dt>Reason</dt><dd>{}</dd></dl></section>",
            html_escape(&changed_by.to_string()),
            html_escape(reason),
        ),
        AccountLifecycleState::Closing {
            requested_by,
            requested_at,
            deletion_date,
            notice_period_secs,
            reason,
            ..
        } => format!(
            "<section id=\"account-close-notice\"><h2>Account Close Notice</h2><p>This account is scheduled for closure. Writes are disabled; clone, fetch, UI reads, and export remain available until deletion.</p><dl><dt>Requested By</dt><dd>{}</dd><dt>Notice Recorded At</dt><dd>{requested_at}</dd><dt>Scheduled Deletion Date</dt><dd>{deletion_date}</dd><dt>Notice Period (s)</dt><dd>{notice_period_secs}</dd><dt>Reason</dt><dd>{}</dd></dl></section>",
            html_escape(&requested_by.to_string()),
            html_escape(reason),
        ),
        AccountLifecycleState::Deleted {
            decided_by,
            decided_at,
            deletion_date,
            ..
        } => format!(
            "<section id=\"account-deleted-notice\"><h2>Account Deleted</h2><dl><dt>Decided By</dt><dd>{}</dd><dt>Decided At</dt><dd>{decided_at}</dd><dt>Deletion Date</dt><dd>{deletion_date}</dd></dl></section>",
            html_escape(&decided_by.to_string()),
        ),
    };
    format!(
        concat!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<title>FrankenGit Account #{}</title></head><body>",
            "<h1>Account #{}</h1>",
            "<dl><dt>Principal</dt><dd>{}</dd><dt>State</dt><dd id=\"account-state\">{}</dd>",
            "<dt>Owned Repositories</dt><dd>{}</dd></dl>",
            "{}",
            "</body></html>\n"
        ),
        account.number.get(),
        account.number.get(),
        html_escape(&account.principal.to_string()),
        html_escape(state),
        repo_count,
        notice_section,
    )
}

fn write_html_response(
    writer: &mut impl Write,
    version: HttpVersion,
    code: u16,
    status_line: &str,
    body: &str,
) -> io::Result<()> {
    let proto = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let _ = code;
    write!(
        writer,
        concat!(
            "{proto} {status_line}\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Content-Length: {len}\r\n",
            "Cache-Control: no-store\r\n",
            "Vary: Authorization\r\n",
            "X-Content-Type-Options: nosniff\r\n",
            "Referrer-Policy: no-referrer\r\n",
            "Cross-Origin-Opener-Policy: same-origin\r\n",
            "Cross-Origin-Resource-Policy: same-origin\r\n",
            "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n",
            "Connection: close\r\n\r\n",
            "{body}"
        ),
        proto = proto,
        status_line = status_line,
        len = body.len(),
        body = body,
    )?;
    writer.flush()
}

fn write_json_response(
    writer: &mut impl Write,
    version: HttpVersion,
    code: u16,
    status_line: &str,
    body: &str,
) -> io::Result<()> {
    let proto = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let www_auth = if code == 401 {
        "WWW-Authenticate: Bearer realm=\"frankengit\"\r\n"
    } else {
        ""
    };
    let head = format!(
        "{proto} {status_line}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nContent-Length: {}\r\n{www_auth}Connection: close\r\n\r\n",
        body.len(),
    );
    writer.write_all(head.as_bytes())?;
    writer.write_all(body.as_bytes())?;
    writer.flush()
}

fn read_optional_bounded_body(
    read_ahead: &[u8],
    reader: &mut impl Read,
    framing: BodyFraming,
    http_limits: HttpLimits,
) -> Result<Vec<u8>, (u16, &'static str, &'static str, String)> {
    match framing {
        BodyFraming::Empty | BodyFraming::ContentLength(0) => return Ok(Vec::new()),
        BodyFraming::ContentLength(n) if n > MAX_ACCOUNT_API_BODY_BYTES as u64 => {
            return Err((
                413,
                "413 Payload Too Large",
                "body_too_large",
                format!("request body exceeds {MAX_ACCOUNT_API_BODY_BYTES} bytes"),
            ));
        }
        _ => {}
    }
    let limits = HttpLimits {
        max_body_bytes: MAX_ACCOUNT_API_BODY_BYTES as u64,
        max_body_wire_bytes: (MAX_ACCOUNT_API_BODY_BYTES + 2048) as u64,
        max_chunks: http_limits.max_chunks.min(64),
        ..http_limits
    };
    let mut decoder = BodyDecoder::new(framing, limits).map_err(|err| match err {
        HttpError::BodyTooLarge | HttpError::WireBudgetExceeded | HttpError::TooManyChunks => (
            413,
            "413 Payload Too Large",
            "body_too_large",
            "request body exceeds limit".to_owned(),
        ),
        other => (400, "400 Bad Request", "invalid_body", other.to_string()),
    })?;
    let mut out = Vec::new();
    let feed = |dec: &mut BodyDecoder,
                dest: &mut Vec<u8>,
                chunk: &[u8]|
     -> Result<(), (u16, &'static str, &'static str, String)> {
        let mut cursor = chunk;
        while !cursor.is_empty() && !dec.is_complete() {
            let step = dec.push(cursor).map_err(|err| match err {
                HttpError::BodyTooLarge | HttpError::WireBudgetExceeded => (
                    413,
                    "413 Payload Too Large",
                    "body_too_large",
                    "request body exceeds limit".to_owned(),
                ),
                other => (400, "400 Bad Request", "invalid_body", other.to_string()),
            })?;
            if dest.len().saturating_add(step.data.len()) > MAX_ACCOUNT_API_BODY_BYTES {
                return Err((
                    413,
                    "413 Payload Too Large",
                    "body_too_large",
                    "request body exceeds limit".to_owned(),
                ));
            }
            dest.extend_from_slice(step.data);
            if step.consumed == 0 {
                break;
            }
            cursor = &cursor[step.consumed..];
        }
        Ok(())
    };
    if !read_ahead.is_empty() {
        feed(&mut decoder, &mut out, read_ahead)?;
    }
    let mut buf = [0_u8; 4096];
    while !decoder.is_complete() {
        let n = loop {
            match reader.read(&mut buf) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    return Err((
                        400,
                        "400 Bad Request",
                        "invalid_body",
                        format!("read request body: {err}"),
                    ));
                }
            }
        };
        if n == 0 {
            return Err((
                400,
                "400 Bad Request",
                "invalid_body",
                "truncated HTTP request body".to_owned(),
            ));
        }
        feed(&mut decoder, &mut out, &buf[..n])?;
    }
    decoder.finish().map_err(|err| match err {
        HttpError::BodyTooLarge | HttpError::WireBudgetExceeded | HttpError::TooManyChunks => (
            413,
            "413 Payload Too Large",
            "body_too_large",
            "request body exceeds limit".to_owned(),
        ),
        other => (400, "400 Bad Request", "invalid_body", other.to_string()),
    })?;
    Ok(out)
}

/// Parses either a 64-character lowercase hex Ed25519 public key or an OpenSSH
/// `ssh-ed25519 <base64>[ comment]` public key line.
pub fn parse_ed25519_key_input(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0_u8; 32];
        for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex Ed25519 key".to_owned())?;
            let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex Ed25519 key".to_owned())?;
            out[idx] = (hi << 4) | lo;
        }
        return Ok(out);
    }
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(algo) = parts.next() else {
        return Err("empty SSH public key".to_owned());
    };
    if algo != "ssh-ed25519" {
        return Err("expected 64-hex Ed25519 key or ssh-ed25519 <base64>".to_owned());
    }
    let b64 = parts
        .next()
        .ok_or_else(|| "missing base64 payload in ssh-ed25519 key".to_owned())?;
    let blob = decode_base64_strict(b64)?;
    // Wire format: u32(11) || "ssh-ed25519" || u32(32) || <32-byte key>
    const PREFIX: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    if blob.len() != PREFIX.len() + 32 || !blob.starts_with(PREFIX) {
        return Err("malformed OpenSSH ssh-ed25519 key blob".to_owned());
    }
    let mut key = [0_u8; 32];
    key.copy_from_slice(&blob[PREFIX.len()..]);
    Ok(key)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_base64_strict(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() > 512 || !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (chunk_idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = (chunk_idx + 1) * 4 == bytes.len();
        let a = b64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let b = b64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if !last || chunk[3] != b'=' || (b & 0x0f) != 0 {
                return Err("invalid base64 padding".to_owned());
            }
            break;
        }
        let c = b64_val(chunk[2]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((b << 4) | (c >> 2));
        if chunk[3] == b'=' {
            if !last || (c & 0x03) != 0 {
                return Err("invalid base64 padding".to_owned());
            }
            break;
        }
        let d = b64_val(chunk[3]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((c << 6) | d);
    }
    Ok(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[derive(Debug, Eq, PartialEq)]
enum JsonValue {
    Null,
    Str(String),
    U64(u64),
    StrArray(Vec<String>),
}

impl JsonValue {
    const fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_string_list(&self) -> Option<Vec<String>> {
        match self {
            Self::StrArray(list) => Some(list.clone()),
            _ => None,
        }
    }
}

fn parse_flat_json_object(bytes: &[u8]) -> Result<BTreeMap<String, JsonValue>, String> {
    if bytes.len() > MAX_ACCOUNT_API_BODY_BYTES {
        return Err("JSON body exceeds limit".into());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "JSON body must be valid UTF-8")?;
    let mut parser = JsonParser::new(text);
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();
    let mut map = BTreeMap::new();
    if parser.peek() == Some(b'}') {
        parser.pos += 1;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err("trailing bytes after JSON object".into());
        }
        return Ok(map);
    }
    loop {
        if map.len() >= 32 {
            return Err("too many JSON fields".into());
        }
        parser.skip_ws();
        let key = parser.parse_string()?;
        parser.skip_ws();
        parser.expect_byte(b':')?;
        parser.skip_ws();
        let value = parser.parse_value()?;
        if map.insert(key, value).is_some() {
            return Err("duplicate JSON field".into());
        }
        parser.skip_ws();
        match parser.peek() {
            Some(b',') => {
                parser.pos += 1;
            }
            Some(b'}') => {
                parser.pos += 1;
                break;
            }
            _ => return Err("expected ',' or '}' in JSON object".into()),
        }
    }
    parser.skip_ws();
    if !parser.is_eof() {
        return Err("trailing bytes after JSON object".into());
    }
    Ok(map)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    const fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), String> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}'", char::from(expected)))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self
                        .peek()
                        .ok_or_else(|| "unterminated JSON escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("unsupported JSON escape sequence".into()),
                    }
                }
                c if c < 0x20 => return Err("unescaped control byte in JSON string".into()),
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len()
                        && !matches!(self.bytes[self.pos], b'"' | b'\\')
                        && self.bytes[self.pos] >= 0x20
                    {
                        self.pos += 1;
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid UTF-8 in JSON string")?;
                    out.push_str(slice);
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        match self.peek() {
            Some(b'"') => Ok(JsonValue::Str(self.parse_string()?)),
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                let mut list = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(JsonValue::StrArray(list));
                }
                loop {
                    if list.len() >= 64 {
                        return Err("JSON array exceeds bound".into());
                    }
                    self.skip_ws();
                    list.push(self.parse_string()?);
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(JsonValue::StrArray(list));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".into()),
                    }
                }
            }
            Some(b'0'..=b'9') => {
                let start = self.pos;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
                let text = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid integer")?;
                let val = text
                    .parse::<u64>()
                    .map_err(|_| "integer out of u64 range")?;
                Ok(JsonValue::U64(val))
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JsonValue::Null)
            }
            _ => Err("unsupported JSON value type".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_flat_json_handles_strings_arrays_and_u64() {
        let body = br#"{"scopes":["read","receive"],"label":"laptop","expires_at":1700003600}"#;
        let map = parse_flat_json_object(body).unwrap();
        assert_eq!(
            map.get("scopes").and_then(JsonValue::as_string_list),
            Some(vec!["read".into(), "receive".into()])
        );
        assert_eq!(map.get("label").and_then(JsonValue::as_str), Some("laptop"));
        assert_eq!(map.get("expires_at"), Some(&JsonValue::U64(1_700_003_600)));
    }

    #[test]
    fn parse_ed25519_accepts_hex_and_openssh_format() {
        let raw = [0x42_u8; 32];
        let hex_key = hex_32(&raw);
        assert_eq!(parse_ed25519_key_input(&hex_key).unwrap(), raw);
        // OpenSSH blob: 0000000b "ssh-ed25519" 00000020 <32x 0x42>
        // Prefix (19 bytes) + 32 bytes = 51 bytes (divisible by 3 -> 68 base64 chars, no padding)
        let mut blob = Vec::from(&b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"[..]);
        blob.extend_from_slice(&raw);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in blob.as_chunks::<3>().0 {
            let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
            b64.push(char::from(alphabet[((n >> 18) & 63) as usize]));
            b64.push(char::from(alphabet[((n >> 12) & 63) as usize]));
            b64.push(char::from(alphabet[((n >> 6) & 63) as usize]));
            b64.push(char::from(alphabet[(n & 63) as usize]));
        }
        let line = format!("ssh-ed25519 {b64} alice@host");
        assert_eq!(parse_ed25519_key_input(&line).unwrap(), raw);
    }

    #[test]
    fn parse_endpoint_never_panics_on_missing_or_empty_id_segments() {
        let route = b"/acme/repo.git";
        // Exact crash reproducers from batch_verify (must never slice backwards or panic).
        assert_eq!(
            parse_endpoint("POST", "/acme/repo.git/api/v1/account/tokens/revoke", route),
            Err(Status::NotFound)
        );
        assert_eq!(
            parse_endpoint(
                "POST",
                "/acme/repo.git/api/v1/account/tokens//revoke",
                route
            ),
            Err(Status::BadRequest)
        );
        assert_eq!(
            parse_endpoint(
                "POST",
                "/acme/repo.git/api/v1/account/ssh-keys/remove",
                route
            ),
            Err(Status::NotFound)
        );
        assert_eq!(
            parse_endpoint(
                "POST",
                "/acme/repo.git/api/v1/account/ssh-keys//remove",
                route
            ),
            Err(Status::BadRequest)
        );
        assert_eq!(
            parse_endpoint("DELETE", "/acme/repo.git/api/v1/account/tokens/", route),
            Err(Status::BadRequest)
        );
        assert_eq!(
            parse_endpoint("DELETE", "/acme/repo.git/api/v1/account/ssh-keys/", route),
            Err(Status::BadRequest)
        );
        assert_eq!(
            parse_endpoint(
                "POST",
                "/acme/repo.git/api/v1/account/tokens/0/revoke",
                route
            ),
            Err(Status::BadRequest)
        );
        assert_eq!(
            parse_endpoint(
                "GET",
                "/acme/repo.git/api/v1/account/tokens/1/revoke",
                route
            ),
            Err(Status::Method)
        );
        assert_eq!(
            parse_endpoint("GET", "/acme/repo.git/api/v1/account/tokens/1", route),
            Err(Status::Method)
        );
        // Valid positive twins.
        assert_eq!(
            parse_endpoint(
                "POST",
                "/acme/repo.git/api/v1/account/tokens/1/revoke",
                route
            ),
            Ok(Endpoint::RevokeToken(PrincipalTokenNumber::FIRST))
        );
        assert_eq!(
            parse_endpoint("DELETE", "/acme/repo.git/api/v1/account/tokens/1", route),
            Ok(Endpoint::RevokeToken(PrincipalTokenNumber::FIRST))
        );
        assert_eq!(
            parse_endpoint(
                "POST",
                "/acme/repo.git/api/v1/account/ssh-keys/7/remove",
                route
            ),
            Ok(Endpoint::RemoveSshKey(7))
        );
        assert_eq!(
            parse_endpoint("DELETE", "/acme/repo.git/api/v1/account/ssh-keys/7", route),
            Ok(Endpoint::RemoveSshKey(7))
        );
        assert_eq!(
            parse_endpoint("GET", "/acme/repo.git/api/v1/account", route),
            Ok(Endpoint::ShowAccount)
        );
    }
}
