//! Authenticated repository issue API. The gateway owns credential grants;
//! the existing issue admission driver owns seals, policy, RCR/outbox state,
//! exact-version decisions and retry recovery. No HTTP-local issue state exists.

mod milestones;
mod notifications;
mod output;
mod rendered;
mod request;
mod search;

use std::io::{self, Read, Write};

use fgit_admission::AdmissionError;
use fgit_authority::{IdempotencyKey, SealFailure, TerminalOutcome};
use fgit_types::{DecisionOutcome, TxId};
use fgit_wire::WireError;
use fgit_wire::smart_http::rpc::{RpcError, RpcProgress};
use fgit_wire::smart_http::{
    BodyDecoder, BodyFraming, HttpError, HttpLimits, HttpVersion, head::Envelope,
};

use super::super::{drive_request_while, ingress::BodyInput};
use super::{Profile, Status, retry_key};
use crate::{
    GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, IssueReadRefusal,
    LoopbackReceiveSession, NodeReceiveTransportRefusal, OneNode,
};
pub(super) use rendered::Rendering;
use request::{Command, Operation, ParsedCommand};
pub(super) use request::{Page, Request};

impl Request<'_> {
    pub(super) const fn agent_operation(&self) -> Option<u32> {
        use fgit_identity::agent::{ISSUES_READ, ISSUES_WRITE, MILESTONES_READ, MILESTONES_WRITE};
        match self.operation {
            Operation::List(_) | Operation::Show { .. } | Operation::Search => Some(ISSUES_READ),
            Operation::Mutate { .. } => Some(ISSUES_WRITE),
            Operation::MilestoneList(_) | Operation::MilestoneShow { .. } => Some(MILESTONES_READ),
            Operation::MilestoneMutate { .. } => Some(MILESTONES_WRITE),
            _ => None,
        }
    }
}

// Sibling forge adapters reuse the same hostile-input and JSON primitives.
// These helpers confer no identity, visibility, or publication permission.
pub(super) const MAX_FORM_BYTES: usize = request::MAX_FORM_BYTES;
pub(super) fn parse_form(
    bytes: &[u8],
    maximum_fields: usize,
) -> Result<Vec<(String, String)>, ApiError> {
    request::form(bytes, maximum_fields)
}
pub(super) fn parse_form_with_field_limit(
    bytes: &[u8],
    maximum_fields: usize,
    field_name: &str,
    maximum_value: usize,
) -> Result<Vec<(String, String)>, ApiError> {
    request::form_with_field_limit(bytes, maximum_fields, Some((field_name, maximum_value)))
}
pub(super) fn parse_decimal(text: &str) -> Result<u64, ApiError> {
    request::decimal(text)
}
pub(super) fn parse_page(query: Option<&str>, cursor: &str) -> Result<Page, ApiError> {
    request::page(query, cursor)
}
pub(super) fn parse_snapshot(
    text: &str,
) -> Result<fgit_types::RepositoryAuthorityHeadId, ApiError> {
    request::parse_head_token(text)
}
pub(super) fn quote(text: &str) -> String {
    output::quote(text)
}
pub(super) fn response_header(
    node: &OneNode,
    page: Page,
    head: fgit_types::RepositoryAuthorityHeadId,
) -> Result<String, ApiError> {
    output::header(node, page, head)
}
pub(super) fn append_json(
    output: &mut String,
    value: &str,
    maximum: usize,
) -> Result<(), ApiError> {
    self::output::append(output, value, maximum)
}
pub(super) fn optional_number(value: Option<u64>) -> String {
    output::optional(value)
}
/// Derive a safe presentation only after the caller has selected and authorized
/// the canonical text. Issue and PR responses share the same parser, profile,
/// source commitment and typed rendering refusals; HTML never grants authority.
pub(super) fn render_body(source: &str, rendering: Rendering) -> String {
    rendered::body(source, rendering)
}
pub(super) fn ref_fields(name: &'static str, reference: &fgit_types::RefName) -> String {
    output::ref_fields(name, reference)
}

/// Pure read-only archive JSON encoders shared with `crate::account_export` so
/// Rust-generated issue/milestone read archives match the live HTTP API byte-for-byte.
pub fn encode_issue_list_page_for_archive(
    node: &OneNode,
    after: u64,
    limit: u16,
    expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
    result: &fgit_admission::merge::native::issues::IssuePage,
    maximum: usize,
) -> Result<String, ApiError> {
    output::list(
        node,
        Page {
            after,
            limit,
            expected_head,
            render: None,
        },
        result,
        maximum,
    )
}

pub fn encode_issue_history_page_for_archive(
    node: &OneNode,
    number: fgit_forge::IssueNumber,
    after_version: u64,
    limit: u16,
    expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
    result: &fgit_admission::merge::native::issues::IssueHistoryPage,
    maximum: usize,
) -> Result<String, ApiError> {
    output::history(
        node,
        number,
        Page {
            after: after_version,
            limit,
            expected_head,
            render: None,
        },
        result,
        maximum,
    )
}

pub fn encode_milestone_list_page_for_archive(
    node: &OneNode,
    after: u64,
    limit: u16,
    expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
    result: &fgit_admission::merge::native::milestones::MilestonePage,
    maximum: usize,
) -> Result<String, ApiError> {
    milestones::list(
        node,
        Page {
            after,
            limit,
            expected_head,
            render: None,
        },
        result,
        maximum,
    )
}

pub fn encode_milestone_history_page_for_archive(
    node: &OneNode,
    number: fgit_forge::MilestoneNumber,
    after_version: u64,
    limit: u16,
    expected_head: Option<fgit_types::RepositoryAuthorityHeadId>,
    result: &fgit_admission::merge::native::milestones::MilestoneHistoryPage,
    maximum: usize,
) -> Result<String, ApiError> {
    milestones::history(
        node,
        number,
        Page {
            after: after_version,
            limit,
            expected_head,
            render: None,
        },
        result,
        maximum,
    )
}

#[derive(Clone, Debug)]
pub struct ApiError {
    pub(super) status: Status,
    pub(super) code: &'static str,
    pub(super) outcome_unknown: bool,
    pub(super) degradation: Option<(crate::degradation_runtime::FailureClass, bool)>,
    pub(super) detail: Option<String>,
}

/// Answering node context used to evaluate HTTP degradation receipts.
///
/// When `None`, no answering node is known (for example pre-route refusals or
/// unit helpers outside a listener), so degradation metadata is omitted rather
/// than inventing a deployment profile (`frankengit-api-errors-say-hosted-cktaw`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct HttpErrorContext {
    pub(in super::super) deployment_profile: crate::degradation_runtime::DeploymentProfile,
    pub(in super::super) allow_writes: bool,
}

impl HttpErrorContext {
    pub(in super::super) const fn from_profile(profile: &Profile) -> Self {
        Self {
            deployment_profile: profile.config.deployment_profile(),
            allow_writes: profile.allow_receive()
                || profile.allow_issues()
                || profile.allow_pulls()
                || profile.config.http_discussions_enabled()
                || profile.config.http_protection_admin_enabled()
                || profile.config.http_default_branch_admin_enabled()
                || profile.config.http_queue_management_enabled()
                || profile.config.http_queue_landings_enabled(),
        }
    }
}

pub(in super::super) fn evaluate_http_degradation_receipt(
    context: HttpErrorContext,
    failure_class: crate::degradation_runtime::FailureClass,
    refused: bool,
) -> crate::degradation_runtime::DegradationDecisionReceipt {
    let policy = crate::degradation_runtime::DegradationPolicy::canonical();
    let action = if refused {
        crate::degradation_runtime::ServiceAction::Forbidden(
            failure_class.required_forbidden_behavior(),
        )
    } else {
        crate::degradation_runtime::ServiceAction::Allowed(failure_class.required_allowed_mode())
    };
    let mut receipt =
        match policy.evaluate_decision(failure_class, context.deployment_profile, action) {
            Ok(receipt) | Err(receipt) => receipt,
        };
    // List only operations that this HTTP listener can actually perform in
    // this degraded state (`frankengit-api-errors-say-hosted-cktaw`).
    receipt.allowed_operations = match failure_class {
        // Every HTTP endpoint opens and authenticates canonical authority;
        // neither verified snapshot reads nor bounded stale reads are offered
        // over HTTP while authority is unavailable.
        crate::degradation_runtime::FailureClass::AuthorityUnavailable => &[],
        crate::degradation_runtime::FailureClass::CasLoss => {
            &["same_seal_revalidation", "deterministic_retry"]
        }
        crate::degradation_runtime::FailureClass::ProjectionGenerationLost => {
            if context.allow_writes {
                &[
                    "canonical_authority_read",
                    "canonical_authority_write",
                    "derived_index_rebuild",
                ]
            } else {
                &["canonical_authority_read", "derived_index_rebuild"]
            }
        }
        _ => receipt.allowed_operations,
    };
    receipt
}

impl ApiError {
    pub(super) const fn new(status: Status, code: &'static str) -> Self {
        Self {
            status,
            code,
            outcome_unknown: false,
            degradation: None,
            detail: None,
        }
    }
    pub(super) fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
    pub(super) const fn with_degradation(
        mut self,
        failure_class: crate::degradation_runtime::FailureClass,
        refused: bool,
    ) -> Self {
        self.degradation = Some((failure_class, refused));
        self
    }
    pub(super) const fn bad(code: &'static str) -> Self {
        Self::new(Status::BadRequest, code)
    }
    pub(super) const fn not_found() -> Self {
        Self::new(Status::NotFound, "not_found")
    }
    pub(super) const fn too_large() -> Self {
        Self::new(Status::TooLarge, "resource_limit")
    }
    pub(super) const fn media() -> Self {
        Self::new(Status::MediaType, "unsupported_media_type")
    }
    pub(super) const fn method() -> Self {
        Self::new(Status::Method, "method_not_allowed")
    }
    pub(super) const fn unavailable() -> Self {
        Self::new(Status::Unavailable, "repository_unavailable").with_degradation(
            crate::degradation_runtime::FailureClass::AuthorityUnavailable,
            false,
        )
    }
    pub(super) const fn snapshot_moved() -> Self {
        Self::new(Status::Conflict, "snapshot_moved")
            .with_degradation(crate::degradation_runtime::FailureClass::CasLoss, false)
    }
    pub(super) const fn unknown() -> Self {
        Self {
            status: Status::Unavailable,
            code: "outcome_unknown",
            outcome_unknown: true,
            degradation: Some((
                crate::degradation_runtime::FailureClass::AuthorityUnavailable,
                true,
            )),
            detail: None,
        }
    }

    pub(super) const fn from_status(status: Status, mutation: bool) -> Self {
        let code = match status {
            Status::Unauthorized | Status::UnauthorizedMalformedToken => "unauthorized",
            Status::Forbidden => "forbidden",
            Status::NotFound => "not_found",
            Status::TooLarge | Status::HeaderTooLarge => "resource_limit",
            Status::Timeout => "request_timeout",
            Status::RateLimited => "rate_limited",
            Status::Unavailable => {
                if mutation {
                    "outcome_unknown"
                } else {
                    "repository_unavailable"
                }
            }
            _ => "invalid_request",
        };
        let degradation = if matches!(status, Status::Unavailable) {
            Some((
                crate::degradation_runtime::FailureClass::AuthorityUnavailable,
                mutation,
            ))
        } else {
            None
        };
        Self {
            status,
            code,
            outcome_unknown: mutation && matches!(status, Status::Unavailable),
            degradation,
            detail: None,
        }
    }
    #[cfg(test)]
    pub(super) fn send(self, writer: &mut impl Write, version: HttpVersion) -> io::Result<()> {
        self.send_named_for_context(writer, version, "issue_error", None)
    }
    pub(super) fn send_for_context(
        self,
        writer: &mut impl Write,
        version: HttpVersion,
        context: Option<HttpErrorContext>,
    ) -> io::Result<()> {
        self.send_named_for_context(writer, version, "issue_error", context)
    }
    #[cfg(test)]
    pub(super) fn send_named(
        self,
        writer: &mut impl Write,
        version: HttpVersion,
        family: &'static str,
    ) -> io::Result<()> {
        self.send_named_for_context(writer, version, family, None)
    }
    pub(super) fn send_named_for_context(
        self,
        writer: &mut impl Write,
        version: HttpVersion,
        family: &'static str,
        context: Option<HttpErrorContext>,
    ) -> io::Result<()> {
        let evaluated = context.and_then(|ctx| {
            self.degradation
                .map(|(class, refused)| evaluate_http_degradation_receipt(ctx, class, refused))
        });
        let format_detail = if let Some(detail) = &self.detail {
            format!(",\"detail\":{}", output::quote(detail))
        } else if matches!(self.status, Status::UnauthorizedMalformedToken) {
            ",\"detail\":\"token has an unsupported format; accepted token formats are 64 lowercase hexadecimal characters, fg_pat_<64 lowercase hex>, or fgagent_<64 lowercase hex>\"".to_owned()
        } else {
            String::new()
        };
        let body = match evaluated {
            Some(receipt) => format!(
                "{{\"type\":{},\"schema_version\":1,\"code\":{},\"outcome_unknown\":{}{},{}}}",
                output::quote(family),
                output::quote(self.code),
                self.outcome_unknown,
                format_detail,
                receipt.to_json_fields()
            ),
            None => format!(
                "{{\"type\":{},\"schema_version\":1,\"code\":{},\"outcome_unknown\":{}{}}}",
                output::quote(family),
                output::quote(self.code),
                self.outcome_unknown,
                format_detail
            ),
        };
        write_json_with_degradation(
            writer,
            version,
            self.status,
            &body,
            evaluated.map(|r| r.degradation_mode.tag()),
        )
    }
}
impl From<IssueReadRefusal> for ApiError {
    fn from(error: IssueReadRefusal) -> Self {
        match error {
            IssueReadRefusal::SnapshotMoved => Self::snapshot_moved(),
            IssueReadRefusal::SnapshotRequired => Self::bad("snapshot_required"),
            IssueReadRefusal::InvalidLimit => Self::bad("invalid_page_limit"),
            _ => Self::unavailable(),
        }
    }
}

pub(super) struct Reply {
    pub(super) status: Status,
    pub(super) body: String,
    pub(super) terminal: Option<(TxId, TerminalOutcome)>,
}
impl Reply {
    pub(super) fn send(&self, writer: &mut impl Write, version: HttpVersion) -> io::Result<()> {
        let delivered = write_json(writer, version, self.status, &self.body);
        if delivered.is_err()
            && let Some((tx, _)) = self.terminal
        {
            eprintln!(
                "Forge HTTP reply lost after canonical outcome for transaction {tx}; retry the identical command and Idempotency-Key"
            );
        }
        delivered
    }
}
fn write_json(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    body: &str,
) -> io::Result<()> {
    write_json_with_degradation(writer, version, status, body, None)
}

fn write_json_with_degradation(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    body: &str,
    degradation_mode: Option<&'static str>,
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
        Status::Method => "Allow: GET, POST\r\n",
        _ => "",
    };
    let deg_header = match degradation_mode {
        Some(mode) => format!("X-FrankenGit-Degradation-Mode: {mode}\r\n"),
        None => String::new(),
    };
    write!(
        writer,
        "{version} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nVary: Authorization\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{extra}{deg_header}\r\n{body}",
        status.line(),
        body.len()
    )?;
    writer.flush()
}

pub(super) fn authenticate(
    request: &Request<'_>,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    profile: &Profile,
) -> Result<LoopbackReceiveSession, ApiError> {
    let grant = profile
        .credentials
        .authenticate_head(super::bearer_only(envelope.authorization()), raw_head)
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    if request.repository_route.as_bytes() != profile.route {
        return Err(ApiError::not_found());
    }
    let notification_kind = match request.operation {
        Operation::NotificationList { kind, .. } => Some(kind),
        Operation::NotificationShow { target, .. }
        | Operation::NotificationMutate { target, .. } => Some(target.kind()),
        _ => None,
    };
    let (enabled, allowed) = if let Some(kind) = notification_kind {
        let enabled = match kind {
            fgit_forge::event::notification::NotificationTargetKind::Issue => {
                profile.allow_issues()
            }
            fgit_forge::event::notification::NotificationTargetKind::Discussion => {
                profile.config.http_discussions_enabled()
            }
            fgit_forge::event::notification::NotificationTargetKind::PullRequest => {
                profile.allow_pulls()
            }
        };
        (
            enabled,
            grant.permits_notifications_for(kind, request.is_mutation()),
        )
    } else {
        (
            profile.allow_issues(),
            grant.permits_issues(request.is_mutation()),
        )
    };
    if !enabled || !allowed {
        return Err(ApiError::new(Status::Forbidden, "forbidden"));
    }
    let key = retry_key(raw_head).map_err(|_| ApiError::bad("invalid_idempotency_key"))?;
    if matches!(&request.operation, Operation::Search) && key.is_some() {
        return Err(ApiError::bad("idempotency_key_not_allowed"));
    }
    let key = if request.is_mutation() {
        key.ok_or_else(|| ApiError::bad("idempotency_key_required"))?
    } else {
        b"issue-read-no-publication".as_slice()
    };
    let key =
        IdempotencyKey::new(key.to_vec()).map_err(|_| ApiError::bad("invalid_idempotency_key"))?;
    Ok(grant.session(key))
}

pub(super) fn admission_error(error: NodeReceiveTransportRefusal) -> ApiError {
    if let NodeReceiveTransportRefusal::CapacityCapExceeded(refusal) = &error {
        let status = match refusal.cap_kind {
            crate::capacity_quota::CapacityCapKind::WriteCeiling => Status::RateLimited,
            crate::capacity_quota::CapacityCapKind::AccountStoredBytes
            | crate::capacity_quota::CapacityCapKind::RepositorySize => Status::TooLarge,
            crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => Status::Forbidden,
        };
        return ApiError::new(status, refusal.refusal_cause());
    }
    // Reusing a key is a request rejection, not a new terminal refusal.
    // Infrastructure failures remain ambiguous even after earlier work.
    if let NodeReceiveTransportRefusal::Admission(error) = &error
        && matches!(error.as_ref(), AdmissionError::Seal(source)
            if matches!(source.as_ref(), SealFailure::Rejected(_)))
    {
        return ApiError::new(Status::Conflict, "idempotency_key_reuse");
    }
    // Other transactions were published during every check of this request.
    // Nothing was decided, so the identical request may be sent again.
    if let NodeReceiveTransportRefusal::Admission(error) = &error
        && matches!(error.as_ref(), AdmissionError::ValidationBasisMoved)
    {
        return ApiError::new(Status::Unavailable, "overtaken_retry_same_key");
    }
    // The client only learns that the outcome is unknown; the operator gets
    // the typed cause, which is what separates contention from a fault.
    eprintln!(
        "Forge HTTP outcome unknown: {error}; retry the identical command and Idempotency-Key"
    );
    ApiError::unknown()
}

/// Body framing is finished before admission. Once admission starts, its exact
/// terminal result wins over local timeout or connection status.
pub(super) fn execute(
    node: &OneNode,
    request: &Request<'_>,
    session: &LoopbackReceiveSession,
    framing: BodyFraming,
    reader: &mut impl Read,
    limits: HttpLimits,
    maximum_response: u64,
) -> Result<Reply, ApiError> {
    let principal = session
        .authenticated_session()
        .ok_or_else(|| ApiError::new(Status::Unauthorized, "unauthorized"))?
        .principal_id();
    let command = if request.is_mutation() {
        Some(request.command(&read_form(reader, framing, limits)?)?)
    } else {
        None
    };
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let context = node.authenticated_session_request_context(&deadline, session);
    let mut live = || !deadline.expired();
    let maximum = usize::try_from(maximum_response)
        .unwrap_or(usize::MAX)
        .min(output::MAX_REPLY_BYTES);
    match &request.operation {
        Operation::List(page) => {
            let result = drive_request_while(
                node,
                &context,
                node.read_issues_in(&context, page.after, page.limit, page.expected_head),
                &mut live,
            )?;
            Ok(Reply {
                status: Status::Success,
                body: output::list(node, *page, &result, maximum)?,
                terminal: None,
            })
        }
        Operation::Show { number, page } => {
            let result = drive_request_while(
                node,
                &context,
                node.read_issue_history_in(
                    &context,
                    *number,
                    page.after,
                    page.limit,
                    page.expected_head,
                ),
                &mut live,
            )?;
            Ok(Reply {
                status: if result.issue.is_some() {
                    Status::Success
                } else {
                    Status::NotFound
                },
                body: output::history(node, *number, *page, &result, maximum)?,
                terminal: None,
            })
        }
        Operation::Search => {
            let (query, parameters) = search::parse(&read_form(reader, framing, limits)?)?;
            let result = fgit_forge::issue_search::search(
                &query,
                parameters,
                |after, limit, expected_head| {
                    let page = drive_request_while(
                        node,
                        &context,
                        node.read_issues_in(&context, after, limit, expected_head),
                        &mut live,
                    )
                    .map_err(ApiError::from)?;
                    Ok::<_, ApiError>(fgit_forge::issue_search::SourcePage {
                        source_head: page.source_head,
                        issues: page.issues,
                        next_after: page.next_after,
                    })
                },
            )
            .map_err(search::error)?;
            Ok(Reply {
                status: Status::Success,
                body: output::search(node, parameters, &query, &result, maximum, &mut live)?,
                terminal: None,
            })
        }
        Operation::MilestoneList(page) => {
            let result = drive_request_while(
                node,
                &context,
                node.read_milestones_in(&context, page.after, page.limit, page.expected_head),
                &mut live,
            )
            .map_err(milestones::read_error)?;
            Ok(Reply {
                status: Status::Success,
                body: milestones::list(node, *page, &result, maximum)?,
                terminal: None,
            })
        }
        Operation::MilestoneShow { number, page } => {
            let result = drive_request_while(
                node,
                &context,
                node.read_milestone_history_in(
                    &context,
                    *number,
                    page.after,
                    page.limit,
                    page.expected_head,
                ),
                &mut live,
            )
            .map_err(milestones::read_error)?;
            Ok(Reply {
                status: if result.milestone.is_some() {
                    Status::Success
                } else {
                    Status::NotFound
                },
                body: milestones::history(node, *number, *page, &result, maximum)?,
                terminal: None,
            })
        }
        Operation::NotificationList {
            kind,
            page,
            unread_only,
            include_muted,
        } => {
            let result = drive_request_while(
                node,
                &context,
                node.read_notification_inbox_for_kind_in(
                    &context,
                    session,
                    *kind,
                    page.after,
                    page.limit,
                    page.expected_head,
                    *unread_only,
                    *include_muted,
                ),
                &mut live,
            )
            .map_err(notifications::read_error)?;
            Ok(Reply {
                status: Status::Success,
                body: notifications::list(
                    node,
                    *page,
                    *unread_only,
                    *include_muted,
                    &result,
                    maximum,
                )?,
                terminal: None,
            })
        }
        Operation::NotificationShow { target, page } => {
            let result = drive_request_while(
                node,
                &context,
                node.read_notification_target_in(&context, session, *target, page.expected_head),
                &mut live,
            )
            .map_err(notifications::read_error)?;
            Ok(Reply {
                status: if result.threads.is_empty() {
                    Status::NotFound
                } else {
                    Status::Success
                },
                body: notifications::show(node, *target, *page, &result, maximum)?,
                terminal: None,
            })
        }
        Operation::Mutate { .. }
        | Operation::MilestoneMutate { .. }
        | Operation::NotificationMutate { .. } => {
            let ParsedCommand {
                command,
                issue_scope,
            } = command.ok_or_else(|| ApiError::bad("missing_command"))?;
            if issue_scope.is_some_and(|scope| {
                scope.expected_principal != principal
                    || scope.expected_incarnation != node.repository_incarnation_id
            }) {
                return Err(ApiError::new(Status::Conflict, "issue_identity_changed"));
            }
            let result = match &command {
                Command::Versioned(command) => {
                    command
                        .proposed_event(principal)
                        .map_err(|_| ApiError::bad("invalid_issue_command"))?;
                    drive_request_while(
                        node,
                        &context,
                        node.admit_issue_durable_in(&context, session, command, Default::default()),
                        &mut live,
                    )
                }
                Command::AppendComment(intent) => drive_request_while(
                    node,
                    &context,
                    node.admit_issue_comment_durable_in(
                        &context,
                        session,
                        intent,
                        Default::default(),
                    ),
                    &mut live,
                ),
                Command::AddAssignees(intent) => drive_request_while(
                    node,
                    &context,
                    node.admit_issue_assignees_durable_in(
                        &context,
                        session,
                        intent,
                        Default::default(),
                    ),
                    &mut live,
                ),
                Command::AddLabels(intent) => drive_request_while(
                    node,
                    &context,
                    node.admit_issue_labels_durable_in(
                        &context,
                        session,
                        intent,
                        Default::default(),
                    ),
                    &mut live,
                ),
                Command::Milestone(command) => {
                    command
                        .proposed_event(principal)
                        .map_err(|_| ApiError::bad("invalid_milestone_command"))?;
                    drive_request_while(
                        node,
                        &context,
                        node.admit_milestone_durable_in(
                            &context,
                            session,
                            command,
                            Default::default(),
                        ),
                        &mut live,
                    )
                }
                Command::Notification(command) => {
                    // Equality guards constrain the authenticated identity;
                    // neither field can select another recipient.
                    if command.expected_principal != principal
                        || command.expected_incarnation != node.repository_incarnation_id
                    {
                        return Err(ApiError::new(
                            Status::Conflict,
                            "notification_identity_changed",
                        ));
                    }
                    command
                        .canonical
                        .proposed_event(principal)
                        .map_err(|_| ApiError::bad("invalid_notification_command"))?;
                    drive_request_while(
                        node,
                        &context,
                        node.admit_notification_durable_in(
                            &context,
                            session,
                            &command.canonical,
                            Default::default(),
                        ),
                        &mut live,
                    )
                }
            };
            let (tx, terminal) = result.map_err(admission_error)?;
            let body = output::mutation(
                node,
                principal,
                &command,
                issue_scope.is_some(),
                tx,
                terminal,
            );
            if body.len() > maximum {
                eprintln!("Issue HTTP response limit after canonical outcome for transaction {tx}");
                return Err(ApiError::unknown());
            }
            Ok(Reply {
                status: match terminal.outcome {
                    DecisionOutcome::Committed { .. } => Status::Success,
                    DecisionOutcome::Refused { .. } => Status::Conflict,
                },
                body,
                terminal: Some((tx, terminal)),
            })
        }
    }
}

pub(super) fn read_form(
    reader: &mut impl Read,
    framing: BodyFraming,
    limits: HttpLimits,
) -> Result<Vec<u8>, ApiError> {
    let limits = HttpLimits {
        max_body_bytes: limits.max_body_bytes.min(request::MAX_FORM_BYTES as u64),
        max_body_wire_bytes: limits
            .max_body_wire_bytes
            .min((request::MAX_FORM_BYTES + 64 * 1024) as u64),
        max_chunks: limits.max_chunks.min(16_384),
        ..limits
    };
    let mut decoder = BodyDecoder::new(framing, limits)
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    let mut form = Vec::new();
    BodyInput::Reader(reader)
        .consume(&mut || true, |bytes, _| {
            let mut cursor = 0;
            while cursor < bytes.len() && !decoder.is_complete() {
                let step = decoder.push(&bytes[cursor..])?;
                if step.consumed == 0 {
                    return Err(RpcError::IncompleteRequest);
                }
                let length = form
                    .len()
                    .checked_add(step.data.len())
                    .ok_or(HttpError::BodyTooLarge)?;
                if length > request::MAX_FORM_BYTES {
                    return Err(HttpError::BodyTooLarge.into());
                }
                form.try_reserve_exact(step.data.len())
                    .map_err(|_| WireError::AllocationFailure)?;
                form.extend_from_slice(step.data);
                cursor += step.consumed;
            }
            Ok(RpcProgress {
                consumed: cursor,
                body_complete: decoder.is_complete(),
                decoded_body_bytes: decoder.decoded_bytes(),
            })
        })
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    decoder
        .finish()
        .map_err(|error| ApiError::from_status(Status::from(error), false))?;
    Ok(form)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[test]
    fn form_intake_requires_the_complete_http_boundary_and_no_buffered_suffix() {
        for body in [
            b"3\r\na=b\r\n0\r\n\r\nNEXT".as_slice(),
            b"3\r\na=b\r\n0\r\n",
            b"3\r\na=b\r\n0\r\nX: y\r\n\r\n",
        ] {
            assert!(
                read_form(
                    &mut Cursor::new(body),
                    BodyFraming::Chunked,
                    HttpLimits::default()
                )
                .is_err()
            );
        }
        assert_eq!(
            read_form(
                &mut Cursor::new(b"3\r\na=b\r\n0\r\n\r\n"),
                BodyFraming::Chunked,
                HttpLimits::default()
            )
            .unwrap(),
            b"a=b"
        );
    }
    #[test]
    fn error_replies_are_json_self_delimited_and_do_not_invent_terminal_outcomes() {
        let mut out = Vec::new();
        ApiError::unknown()
            .send(&mut out, HttpVersion::Http11)
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        let (head, body) = text.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 503"));
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert!(body.contains("\"outcome_unknown\":true"));
        assert!(!body.contains("\"outcome\":\"refused\""));
        assert!(!head.contains("X-FrankenGit-Degradation-Mode"));
        assert_eq!(
            body,
            "{\"type\":\"issue_error\",\"schema_version\":1,\"code\":\"outcome_unknown\",\"outcome_unknown\":true}"
        );
    }

    #[test]
    fn degradation_fields_follow_answering_node_profile_and_omit_when_no_node_is_known() {
        use crate::degradation_runtime::{DeploymentProfile, FailureClass};

        // Without an answering node, degradation fields and header are omitted.
        let mut unknown_node = Vec::new();
        ApiError::unavailable()
            .send_named_for_context(&mut unknown_node, HttpVersion::Http11, "issue_error", None)
            .unwrap();
        let unknown_text = String::from_utf8(unknown_node).unwrap();
        let (unknown_head, unknown_body) = unknown_text.split_once("\r\n\r\n").unwrap();
        assert!(unknown_head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(!unknown_head.contains("X-FrankenGit-Degradation-Mode:"));
        assert_eq!(
            unknown_body,
            "{\"type\":\"issue_error\",\"schema_version\":1,\"code\":\"repository_unavailable\",\"outcome_unknown\":false}"
        );

        // Embedded vs Hosted MUST produce distinct deployment_profile labels
        // (fails immediately if the error path hardcodes a constant profile).
        let embedded_ctx = HttpErrorContext {
            deployment_profile: DeploymentProfile::Embedded,
            allow_writes: false,
        };
        let hosted_ctx = HttpErrorContext {
            deployment_profile: DeploymentProfile::Hosted,
            allow_writes: false,
        };

        let render = |error: ApiError, family: &'static str, ctx: HttpErrorContext| {
            let mut out = Vec::new();
            error
                .send_named_for_context(&mut out, HttpVersion::Http11, family, Some(ctx))
                .unwrap();
            String::from_utf8(out).unwrap()
        };

        let emb_raw = render(ApiError::unavailable(), "issue_error", embedded_ctx);
        let host_raw = render(ApiError::unavailable(), "issue_error", hosted_ctx);
        let (emb_head, emb_body) = emb_raw.split_once("\r\n\r\n").unwrap();
        let (host_head, host_body) = host_raw.split_once("\r\n\r\n").unwrap();
        assert_ne!(
            emb_body, host_body,
            "embedded and hosted profiles must not share a constant label"
        );
        assert!(emb_head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(host_head.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert_eq!(
            emb_body,
            concat!(
                "{\"type\":\"issue_error\",\"schema_version\":1,\"code\":\"repository_unavailable\",",
                "\"outcome_unknown\":false,\"failure_class\":\"authority_unavailable\",",
                "\"deployment_profile\":\"embedded\",",
                "\"degradation_mode\":\"verified_snapshot_or_bounded_stale_reads\",",
                "\"allowed_operations\":[],\"refused_operation\":null,",
                "\"forbidden_behavior\":\"canonical_mutation\",\"admitted\":true}"
            )
        );
        assert_eq!(
            host_body,
            concat!(
                "{\"type\":\"issue_error\",\"schema_version\":1,\"code\":\"repository_unavailable\",",
                "\"outcome_unknown\":false,\"failure_class\":\"authority_unavailable\",",
                "\"deployment_profile\":\"hosted\",",
                "\"degradation_mode\":\"verified_snapshot_or_bounded_stale_reads\",",
                "\"allowed_operations\":[],\"refused_operation\":null,",
                "\"forbidden_behavior\":\"canonical_mutation\",\"admitted\":true}"
            )
        );

        // ProjectionGenerationLost omits canonical_authority_write on read-only
        // listeners and includes it when writes are enabled.
        let proj_ro = render(
            ApiError::new(Status::Conflict, "source_index_uninitialized")
                .with_degradation(FailureClass::ProjectionGenerationLost, true),
            "source_error",
            embedded_ctx,
        );
        let proj_rw = render(
            ApiError::new(Status::Conflict, "source_index_uninitialized")
                .with_degradation(FailureClass::ProjectionGenerationLost, true),
            "source_error",
            HttpErrorContext {
                deployment_profile: DeploymentProfile::Embedded,
                allow_writes: true,
            },
        );
        assert!(
            proj_ro.contains(
                "\"allowed_operations\":[\"canonical_authority_read\",\"derived_index_rebuild\"]"
            ),
            "read-only listener must not advertise canonical_authority_write: {proj_ro}"
        );
        assert!(
            proj_rw.contains(
                "\"allowed_operations\":[\"canonical_authority_read\",\"canonical_authority_write\",\"derived_index_rebuild\"]"
            ),
            "write-enabled listener should advertise canonical_authority_write: {proj_rw}"
        );

        // CasLoss lists only operations supported over HTTP in that state.
        let cas = render(ApiError::snapshot_moved(), "issue_error", embedded_ctx);
        assert!(
            cas.contains("\"deployment_profile\":\"embedded\"")
                && cas.contains(
                    "\"allowed_operations\":[\"same_seal_revalidation\",\"deterministic_retry\"]"
                ),
            "{cas}"
        );

        // Existing non-degradation errors preserve status, code, and outcome_unknown unchanged.
        for (error, expected_status, expected_code) in [
            (
                ApiError::bad("invalid_query"),
                "400 Bad Request",
                "invalid_query",
            ),
            (
                ApiError::from_status(Status::Unauthorized, false),
                "401 Unauthorized",
                "unauthorized",
            ),
            (
                ApiError::from_status(Status::Forbidden, false),
                "403 Forbidden",
                "forbidden",
            ),
            (ApiError::not_found(), "404 Not Found", "not_found"),
            (
                ApiError::method(),
                "405 Method Not Allowed",
                "method_not_allowed",
            ),
            (
                ApiError::from_status(Status::Timeout, false),
                "408 Request Timeout",
                "request_timeout",
            ),
            (
                ApiError::too_large(),
                "413 Content Too Large",
                "resource_limit",
            ),
            (
                ApiError::media(),
                "415 Unsupported Media Type",
                "unsupported_media_type",
            ),
            (
                ApiError::from_status(Status::RateLimited, false),
                "429 Too Many Requests",
                "rate_limited",
            ),
        ] {
            let raw = render(error, "issue_error", embedded_ctx);
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            assert!(
                head.starts_with(&format!("HTTP/1.1 {expected_status}\r\n")),
                "{head}"
            );
            assert!(!head.contains("X-FrankenGit-Degradation-Mode:"), "{head}");
            assert_eq!(
                body,
                format!(
                    "{{\"type\":\"issue_error\",\"schema_version\":1,\"code\":\"{expected_code}\",\"outcome_unknown\":false}}"
                )
            );
        }
    }
}
