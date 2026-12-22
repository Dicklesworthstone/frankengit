//! Account and repository capacity usage HTTP API (`GET /api/v1/account/usage`,
//! `GET /api/v1/usage`) and strict-CSP HTML usage view (`GET /ui/usage`)
//! (`frankengit-epic-zy8q.38`).
//!
//! Every route here runs AFTER [`super::access::enforce_route_access`], so
//! unauthorized callers on a private repository receive the exact same
//! `401 Unauthorized` response as an absent repository route, anonymous
//! requests are never granted usage access, and authentication requires an
//! explicit `Authorization: Bearer` credential (never browser-cached `Basic`).

use std::fmt::Write as _;
use std::io::Write;

use fgit_types::PrincipalId;
use fgit_wire::smart_http::{HttpVersion, head::Envelope};

use super::super::drive_request_while;
use super::credentials::{CredentialFailure, Grant};
use super::{Profile, Status};
use crate::capacity_quota::{
    AccountCapacityCaps, AccountUsageView, CapacityQuotaStore, RepositoryUsageView,
    StoredBytesBreakdown,
};
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling};

const ACCOUNT_USAGE_SUFFIX: &[u8] = b"/api/v1/account/usage";
const REPO_USAGE_SUFFIX: &[u8] = b"/api/v1/usage";
const UI_USAGE_SUFFIX: &[u8] = b"/ui/usage";
const UI_USAGE_SLASH_SUFFIX: &[u8] = b"/ui/usage/";

const JSON_SECURITY: &str = concat!(
    "Cache-Control: no-store\r\n",
    "Vary: Authorization\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Cross-Origin-Opener-Policy: same-origin\r\n",
    "Cross-Origin-Resource-Policy: same-origin\r\n",
    "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n",
);

const HTML_SECURITY: &str = concat!(
    "Cache-Control: no-store\r\n",
    "Vary: Authorization\r\n",
    "X-Content-Type-Options: nosniff\r\n",
    "Referrer-Policy: no-referrer\r\n",
    "Cross-Origin-Opener-Policy: same-origin\r\n",
    "Cross-Origin-Resource-Policy: same-origin\r\n",
    "Content-Security-Policy: default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'\r\n",
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UsageEndpoint {
    AccountJson,
    RepositoryJson,
    HtmlPage,
}

/// Returns `true` iff `target` targets one of the capacity usage routes under
/// `repository_route`.
#[must_use]
pub(super) fn is_route(target: &str, repository_route: &[u8]) -> bool {
    let path = target.split('?').next().unwrap_or("");
    let Some(suffix) = path.as_bytes().strip_prefix(repository_route) else {
        return false;
    };
    suffix == ACCOUNT_USAGE_SUFFIX
        || suffix == REPO_USAGE_SUFFIX
        || suffix == UI_USAGE_SUFFIX
        || suffix == UI_USAGE_SLASH_SUFFIX
}

fn parse_endpoint(
    method: &str,
    target: &str,
    repository_route: &[u8],
) -> Result<UsageEndpoint, Status> {
    let path = target.split('?').next().unwrap_or("");
    let Some(suffix) = path.as_bytes().strip_prefix(repository_route) else {
        return Err(Status::NotFound);
    };
    let endpoint = if suffix == ACCOUNT_USAGE_SUFFIX {
        UsageEndpoint::AccountJson
    } else if suffix == REPO_USAGE_SUFFIX {
        UsageEndpoint::RepositoryJson
    } else if suffix == UI_USAGE_SUFFIX || suffix == UI_USAGE_SLASH_SUFFIX {
        UsageEndpoint::HtmlPage
    } else {
        return Err(Status::NotFound);
    };
    if method != "GET" {
        return Err(Status::Method);
    }
    Ok(endpoint)
}

pub(super) fn serve(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    writer: &mut impl Write,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<(), Status> {
    let endpoint = parse_endpoint(envelope.method, envelope.target, &profile.route)?;
    let grant = profile
        .credentials
        .authenticate_head(super::bearer_only(envelope.authorization()), raw_head)
        .map_err(|err| match err {
            CredentialFailure::UnknownCredential => Status::Unauthorized,
            CredentialFailure::MalformedTokenFormat => Status::UnauthorizedMalformedToken,
            other => Status::from(other),
        })?;
    if grant.principal == Grant::PUBLIC_ANONYMOUS_PRINCIPAL {
        return Err(Status::Unauthorized);
    }
    let account = grant
        .capacity_storage_account
        .or_else(|| profile.credentials.capacity_storage_account())
        .or_else(|| {
            profile
                .config
                .capacity_quota()
                .and_then(|cfg| cfg.fallback_account)
        })
        .unwrap_or(grant.principal);

    let view = load_account_usage_view(profile, account, transport_deadline)?;
    let repo_id = profile.config.repository_id;
    match endpoint {
        UsageEndpoint::AccountJson => {
            let mut body = view.to_json();
            body.push('\n');
            write_response(
                writer,
                envelope.version,
                "200 OK",
                "application/json; charset=utf-8",
                JSON_SECURITY,
                body.as_bytes(),
            )
        }
        UsageEndpoint::RepositoryJson => {
            let mut body = render_repository_usage_json(&view, repo_id);
            body.push('\n');
            write_response(
                writer,
                envelope.version,
                "200 OK",
                "application/json; charset=utf-8",
                JSON_SECURITY,
                body.as_bytes(),
            )
        }
        UsageEndpoint::HtmlPage => {
            let body = render_usage_html(&view, repo_id);
            write_response(
                writer,
                envelope.version,
                "200 OK",
                "text/html; charset=utf-8",
                HTML_SECURITY,
                body.as_bytes(),
            )
        }
    }
}

fn load_account_usage_view(
    profile: &Profile,
    account: PrincipalId,
    transport_deadline: &GitDaemonSessionDeadline,
) -> Result<AccountUsageView, Status> {
    if let Some(cfg) = profile.config.capacity_quota() {
        let store =
            CapacityQuotaStore::open(cfg.state_dir.clone()).map_err(|_| Status::Unavailable)?;
        return store
            .read_account_usage(account)
            .map_err(|_| Status::Unavailable);
    }
    // When `--capacity-state-dir` is not configured, still serve exact live
    // repository accounting with uncapped limits.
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
    let measured = drive_request_while(
        &node,
        &context,
        node.measure_repository_stored_bytes_in(&context),
        &mut || !deadline.expired() && !transport_deadline.expired(),
    );
    drop(context);
    let cleanup = if measured.is_ok() {
        profile.nodes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(error) = cleanup {
        super::log_cleanup(&error);
        return Err(Status::Unavailable);
    }
    let breakdown = measured.map_err(|_| Status::Unavailable)?;
    Ok(AccountUsageView {
        account,
        caps: AccountCapacityCaps::default(),
        total_breakdown: breakdown,
        active_reserved_bytes: 0,
        active_reservation_count: 0,
        writes_in_window: 0,
        accepted_writes_today: 0,
        active_agent_credentials: 0,
        repositories: vec![RepositoryUsageView {
            repository_id: profile.config.repository_id,
            breakdown,
            reserved_bytes: 0,
            repo_stored_bytes_cap: None,
            utilization_percent: None,
        }],
        warnings: Vec::new(),
    })
}

fn render_repository_usage_json(
    view: &AccountUsageView,
    repository_id: fgit_types::RepositoryId,
) -> String {
    let repo_entry = view
        .repositories
        .iter()
        .find(|r| r.repository_id == repository_id);
    let breakdown = repo_entry.map_or(StoredBytesBreakdown::default(), |r| r.breakdown);
    let reserved_bytes = repo_entry.map_or(0, |r| r.reserved_bytes);
    let repo_util = repo_entry.and_then(|r| r.utilization_percent);
    let mut warns_json = String::from("[");
    let mut first = true;
    for warn in &view.warnings {
        if warn.repository.is_none() || warn.repository == Some(repository_id) {
            if !first {
                warns_json.push(',');
            }
            first = false;
            warns_json.push_str(&warn.to_json());
        }
    }
    warns_json.push(']');
    format!(
        "{{\"type\":\"repository_usage\",\"schema_version\":1,\"account_id\":\"{}\",\"repository_id\":\"{}\",\"stored_bytes\":{},\"breakdown\":{},\"reserved_bytes\":{},\"repo_stored_bytes_cap\":{},\"utilization_percent\":{},\"account_stored_bytes\":{},\"account_stored_bytes_cap\":{},\"account_active_reserved_bytes\":{},\"writes_in_window\":{},\"writes_per_window_cap\":{},\"write_window_secs\":{},\"accepted_writes_today\":{},\"active_agent_credentials\":{},\"active_agent_credentials_cap\":{},\"warnings\":{warns_json}}}",
        view.account,
        repository_id,
        breakdown.total(),
        breakdown.to_json(),
        reserved_bytes,
        fmt_opt_json(view.caps.repo_stored_bytes_cap),
        fmt_opt_json(repo_util),
        view.total_breakdown.total(),
        fmt_opt_json(view.caps.account_stored_bytes_cap),
        view.active_reserved_bytes,
        view.writes_in_window,
        fmt_opt_json(view.caps.writes_per_window_cap),
        view.caps.effective_write_window_secs(),
        view.accepted_writes_today,
        view.active_agent_credentials,
        fmt_opt_json(view.caps.active_agent_credentials_cap),
    )
}

fn render_usage_html(view: &AccountUsageView, current_repo: fgit_types::RepositoryId) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    out.push_str("<title>FrankenGit Account Capacity Usage</title></head><body>");
    out.push_str("<h1>Account Capacity Usage</h1>");
    let _ = writeln!(
        out,
        "<p>Account: <code>{}</code> | Current repository: <code>{}</code></p>",
        view.account, current_repo
    );
    out.push_str("<h2>Account Totals and Hard Caps</h2>");
    out.push_str("<table><thead><tr><th>Dimension</th><th>Usage</th><th>Cap</th><th>Utilization</th></tr></thead><tbody>");
    let _ = writeln!(
        out,
        "<tr><td>Account Stored Bytes</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        view.total_breakdown.total(),
        fmt_opt_html(view.caps.account_stored_bytes_cap),
        fmt_pct_html(view.utilization_percent()),
    );
    let _ = writeln!(
        out,
        "<tr><td>Per-Repository Size Cap</td><td>-</td><td>{}</td><td>-</td></tr>",
        fmt_opt_html(view.caps.repo_stored_bytes_cap),
    );
    let _ = writeln!(
        out,
        "<tr><td>Writes in {}s Window</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        view.caps.effective_write_window_secs(),
        view.writes_in_window,
        fmt_opt_html(view.caps.writes_per_window_cap),
        fmt_ratio_pct_html(view.writes_in_window, view.caps.writes_per_window_cap),
    );
    let _ = writeln!(
        out,
        "<tr><td>Active Sponsored Agent Credentials</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        view.active_agent_credentials,
        fmt_opt_html(view.caps.active_agent_credentials_cap),
        fmt_ratio_pct_html(
            view.active_agent_credentials,
            view.caps.active_agent_credentials_cap
        ),
    );
    out.push_str("</tbody></table>");

    out.push_str("<h2>Stored Bytes Breakdown</h2>");
    out.push_str("<table><thead><tr><th>Category</th><th>Bytes</th></tr></thead><tbody>");
    let _ = writeln!(
        out,
        "<tr><td>Git Objects</td><td>{}</td></tr>",
        view.total_breakdown.objects_bytes
    );
    let _ = writeln!(
        out,
        "<tr><td>Canonical Forge Records</td><td>{}</td></tr>",
        view.total_breakdown.forge_records_bytes
    );
    let _ = writeln!(
        out,
        "<tr><td>Release Assets and Attachments</td><td>{}</td></tr>",
        view.total_breakdown.release_attachments_bytes
    );
    let _ = writeln!(
        out,
        "<tr><td>LFS Payloads</td><td>{}</td></tr>",
        view.total_breakdown.lfs_payloads_bytes
    );
    let _ = writeln!(
        out,
        "<tr><td>In-Flight Reserved Bytes ({} active)</td><td>{}</td></tr>",
        view.active_reservation_count, view.active_reserved_bytes
    );
    out.push_str("</tbody></table>");

    out.push_str("<h2>Repositories</h2>");
    out.push_str("<table><thead><tr><th>Repository</th><th>Total Bytes</th><th>Objects</th><th>Forge</th><th>Releases/Attachments</th><th>LFS</th><th>Reserved</th><th>Cap</th></tr></thead><tbody>");
    for repo in &view.repositories {
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            repo.repository_id,
            repo.breakdown.total(),
            repo.breakdown.objects_bytes,
            repo.breakdown.forge_records_bytes,
            repo.breakdown.release_attachments_bytes,
            repo.breakdown.lfs_payloads_bytes,
            repo.reserved_bytes,
            fmt_opt_html(repo.repo_stored_bytes_cap),
        );
    }
    out.push_str("</tbody></table>");

    out.push_str("<h2>Capacity Warnings</h2>");
    if view.warnings.is_empty() {
        out.push_str("<p>No threshold warnings recorded.</p>");
    } else {
        out.push_str("<table><thead><tr><th>Timestamp</th><th>Cap Kind</th><th>Threshold</th><th>Usage</th><th>Cap</th><th>Repository</th></tr></thead><tbody>");
        for warn in &view.warnings {
            let repo_cell = match warn.repository {
                Some(r) => format!("<code>{r}</code>"),
                None => "-".to_owned(),
            };
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td>{}%</td><td>{}</td><td>{}</td><td>{repo_cell}</td></tr>",
                warn.recorded_at,
                warn.cap_kind.as_str(),
                warn.threshold.percent(),
                warn.usage,
                warn.cap_value,
            );
        }
        out.push_str("</tbody></table>");
    }
    out.push_str("</body></html>\n");
    out
}

fn fmt_opt_json(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "null".to_owned(),
    }
}

fn fmt_opt_html(value: Option<u64>) -> String {
    match value {
        Some(v) => v.to_string(),
        None => "uncapped".to_owned(),
    }
}

fn fmt_pct_html(value: Option<u64>) -> String {
    match value {
        Some(v) => format!("{v}%"),
        None => "-".to_owned(),
    }
}

fn fmt_ratio_pct_html(usage: u64, cap: Option<u64>) -> String {
    match cap {
        Some(c) if c > 0 => {
            let pct = u128::from(usage)
                .saturating_mul(100)
                .checked_div(u128::from(c))
                .unwrap_or(0);
            format!("{pct}%")
        }
        _ => "-".to_owned(),
    }
}

fn write_response(
    writer: &mut impl Write,
    version: HttpVersion,
    status_line: &str,
    content_type: &str,
    security_headers: &str,
    body: &[u8],
) -> Result<(), Status> {
    let version_str = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let head = format!(
        "{version_str} {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{security_headers}\r\n",
        body.len(),
    );
    writer
        .write_all(head.as_bytes())
        .and_then(|()| writer.write_all(body))
        .and_then(|()| writer.flush())
        .map_err(|_| Status::Timeout)
}
