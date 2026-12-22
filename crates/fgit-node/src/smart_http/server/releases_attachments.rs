//! Independently authenticated HTTP endpoints for native release and attachment
//! records (`frankengit-epic-zy8q.32`).
//!
//! Routes under `<repository-route>`:
//! - Releases (`releases-read` / `releases-write`):
//!   - `GET  .../api/v1/releases` (`?include_deleted=1`)
//!   - `GET  .../api/v1/releases/export`
//!   - `GET  .../api/v1/releases/totals`
//!   - `GET  .../api/v1/releases/<n>`
//!   - `GET  .../api/v1/releases/<n>/assets/<name>`
//!   - `POST .../api/v1/releases` (form: `number`, `tag_name`, `name`, `body`, `draft`, `prerelease`)
//!   - `POST .../api/v1/releases/<n>/assets` (query/headers: `expected_version`, `name`, `media_type`, `sha256`, `byte_length`; raw binary body)
//!   - `POST .../api/v1/releases/<n>/delete` or `DELETE .../api/v1/releases/<n>` (`expected_version`)
//! - Attachments (`attachments-read` / `attachments-write`):
//!   - `GET  .../api/v1/attachments` (`?include_deleted=1`)
//!   - `GET  .../api/v1/attachments/export`
//!   - `GET  .../api/v1/attachments/totals`
//!   - `GET  .../api/v1/attachments/<n>`
//!   - `GET  .../api/v1/attachments/<n>/content`
//!   - `POST .../api/v1/attachments` (query/headers: `number`, `target`, `filename`, `media_type`, `sha256`, `byte_length`; raw binary body)
//!   - `POST .../api/v1/attachments/<n>/delete` or `DELETE .../api/v1/attachments/<n>` (`expected_version`)

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use fgit_admission::AdmissionLimits;
use fgit_authority::IdempotencyKey;
use fgit_forge::event::attachment::AttachmentTarget;
use fgit_forge::event::release::{
    MAX_RELEASE_BODY_BYTES, MAX_RELEASE_NAME_BYTES, ReleaseAssetMeta,
};
use fgit_forge::{AggregateVersion, AttachmentNumber, ExpectedVersion, ReleaseNumber};
use fgit_identity::agent::{ATTACHMENTS_READ, ATTACHMENTS_WRITE, RELEASES_READ, RELEASES_WRITE};
#[cfg(unix)]
use fgit_object_fabric::artifact::storage::ArtifactOperation;
use fgit_types::RefName;
use fgit_wire::smart_http::{BodyDecoder, BodyFraming, HttpLimits, HttpVersion, head::Envelope};

use super::super::drive_request_while;
use super::{AUTHENTICATION_CHALLENGES, Profile, Status, bearer_only, retry_key};
use crate::releases_attachments::custody::{
    CustodyDomain, ForgeCustodyStore, HARD_MAX_CUSTODY_BYTES,
};
use crate::releases_attachments::sidecar::{
    hex_16, hex_32, json_quote, parse_hex_32, render_attachment_json, render_release_json,
    render_sidecar_json, render_totals_json,
};
use crate::releases_attachments::{
    AttachReleaseAssetInput, CreateAttachmentInput, CreateReleaseInput, ReleaseAttachmentRefusal,
    compute_custody_totals,
};
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, OneNode};

const RELEASES_PREFIX: &[u8] = b"/api/v1/releases";
const ATTACHMENTS_PREFIX: &[u8] = b"/api/v1/attachments";
const MAX_FORM_BYTES: u64 = (MAX_RELEASE_BODY_BYTES + MAX_RELEASE_NAME_BYTES + 16 * 1024) as u64;
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;
const AUDIT_LOG_SCHEMA: &str = "frankengit.release-attachment-audit.v1";

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(sha) => sha,
    None => concat!("dev-", env!("CARGO_PKG_VERSION")),
};

/// Returns `true` if `target` addresses `/api/v1/releases...` or `/api/v1/attachments...`
/// under `repository_route`.
#[must_use]
pub(super) fn is_route(target: &str, repository_route: &[u8]) -> bool {
    let path = target.split('?').next().unwrap_or("");
    let Some(suffix) = path.as_bytes().strip_prefix(repository_route) else {
        return false;
    };
    suffix == RELEASES_PREFIX
        || suffix.starts_with(b"/api/v1/releases/")
        || suffix == ATTACHMENTS_PREFIX
        || suffix.starts_with(b"/api/v1/attachments/")
}

/// Classify a release/attachment HTTP route for sponsored agent-credential enforcement.
///
/// Uses the first `/api/v1/` boundary (so source paths containing `/api/v1/releases/`
/// deeper in a tree path are never misclassified) and parses the exact closed endpoint
/// grammar via [`parse_endpoint_suffix`].
pub(super) fn classify_agent_operation(
    envelope: &Envelope<'_>,
) -> Result<Option<(u32, bool, u64)>, Status> {
    let (path, query) = match envelope.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (envelope.target, ""),
    };
    let Some((_, after_api)) = path.split_once("/api/v1/") else {
        return Ok(None);
    };
    let is_release = after_api == "releases" || after_api.starts_with("releases/");
    let is_attachment = after_api == "attachments" || after_api.starts_with("attachments/");
    if !is_release && !is_attachment {
        return Ok(None);
    }
    let suffix = &path[path.len() - after_api.len() - "/api/v1/".len()..];
    let endpoint = match parse_endpoint_suffix(envelope.method, suffix, query) {
        Ok(ep) => ep,
        Err((Status::Method, _, _)) => return Err(Status::Method),
        Err(_) => return Err(Status::Forbidden),
    };
    let mutation = endpoint.is_mutation();
    let op = match (endpoint.record_kind(), mutation) {
        ("release", false) => RELEASES_READ,
        ("release", true) => RELEASES_WRITE,
        ("attachment", false) => ATTACHMENTS_READ,
        ("attachment", true) => ATTACHMENTS_WRITE,
        _ => return Err(Status::Forbidden),
    };
    // Sponsored agent requests retain the agent-credential ceiling (`MAX_REQUEST_BYTES`).
    let body_cap = if mutation {
        crate::agent_credentials::MAX_REQUEST_BYTES
    } else {
        0
    };
    Ok(Some((op, mutation, body_cap)))
}

#[derive(Clone, Debug)]
enum Endpoint {
    ListReleases { include_deleted: bool },
    ExportReleases,
    ReleaseTotals,
    ReadRelease { number: ReleaseNumber },
    DownloadReleaseAsset { number: ReleaseNumber, name: String },
    CreateRelease,
    UploadReleaseAsset { number: ReleaseNumber },
    DeleteRelease { number: ReleaseNumber },
    ListAttachments { include_deleted: bool },
    ExportAttachments,
    AttachmentTotals,
    ReadAttachment { number: AttachmentNumber },
    DownloadAttachment { number: AttachmentNumber },
    UploadAttachment,
    DeleteAttachment { number: AttachmentNumber },
}

impl Endpoint {
    const fn record_kind(&self) -> &'static str {
        match self {
            Self::ListReleases { .. }
            | Self::ExportReleases
            | Self::ReleaseTotals
            | Self::ReadRelease { .. }
            | Self::DownloadReleaseAsset { .. }
            | Self::CreateRelease
            | Self::UploadReleaseAsset { .. }
            | Self::DeleteRelease { .. } => "release",
            Self::ListAttachments { .. }
            | Self::ExportAttachments
            | Self::AttachmentTotals
            | Self::ReadAttachment { .. }
            | Self::DownloadAttachment { .. }
            | Self::UploadAttachment
            | Self::DeleteAttachment { .. } => "attachment",
        }
    }

    const fn is_mutation(&self) -> bool {
        matches!(
            self,
            Self::CreateRelease
                | Self::UploadReleaseAsset { .. }
                | Self::DeleteRelease { .. }
                | Self::UploadAttachment
                | Self::DeleteAttachment { .. }
        )
    }

    const fn grant_name(&self) -> &'static str {
        match self {
            Self::ListReleases { .. }
            | Self::ExportReleases
            | Self::ReleaseTotals
            | Self::ReadRelease { .. }
            | Self::DownloadReleaseAsset { .. } => "releases-read",
            Self::CreateRelease | Self::UploadReleaseAsset { .. } | Self::DeleteRelease { .. } => {
                "releases-write"
            }
            Self::ListAttachments { .. }
            | Self::ExportAttachments
            | Self::AttachmentTotals
            | Self::ReadAttachment { .. }
            | Self::DownloadAttachment { .. } => "attachments-read",
            Self::UploadAttachment | Self::DeleteAttachment { .. } => "attachments-write",
        }
    }

    fn record_id(&self) -> String {
        match self {
            Self::ListReleases { .. } | Self::ListAttachments { .. } => "list".to_owned(),
            Self::ExportReleases | Self::ExportAttachments => "export".to_owned(),
            Self::ReleaseTotals | Self::AttachmentTotals => "totals".to_owned(),
            Self::ReadRelease { number }
            | Self::UploadReleaseAsset { number }
            | Self::DeleteRelease { number } => number.get().to_string(),
            Self::DownloadReleaseAsset { number, name } => format!("{}/{name}", number.get()),
            Self::CreateRelease | Self::UploadAttachment => "create".to_owned(),
            Self::ReadAttachment { number }
            | Self::DownloadAttachment { number }
            | Self::DeleteAttachment { number } => number.get().to_string(),
        }
    }
}

struct AuditFields<'a> {
    repository: &'a str,
    record_kind: &'static str,
    record_id: String,
    asset_bytes: u64,
    asset_sha256: Option<String>,
    grant: &'static str,
}

fn emit_audit_log(
    fields: &AuditFields<'_>,
    http_status: u16,
    outcome: &'static str,
    refusal_cause: Option<&str>,
    started: Instant,
) {
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let sha_json = match &fields.asset_sha256 {
        Some(hex) => json_quote(hex),
        None => "null".to_owned(),
    };
    let cause_json = match refusal_cause {
        Some(cause) => json_quote(cause),
        None => "null".to_owned(),
    };
    eprintln!(
        concat!(
            "{{\"schema\":{},\"sha\":{},\"repository\":{},\"record_kind\":{},\"record_id\":{},",
            "\"asset_bytes\":{},\"asset_sha256\":{},\"grant\":{},\"http_status\":{},",
            "\"outcome\":{},\"refusal_cause\":{},\"elapsed_ms\":{}}}"
        ),
        json_quote(AUDIT_LOG_SCHEMA),
        json_quote(BUILD_SHA),
        json_quote(fields.repository),
        json_quote(fields.record_kind),
        json_quote(&fields.record_id),
        fields.asset_bytes,
        sha_json,
        json_quote(fields.grant),
        http_status,
        json_quote(outcome),
        cause_json,
        elapsed_ms,
    );
}

/// Serve one release or attachment HTTP request.
pub(super) struct ServeContext<'a> {
    pub profile: &'a Profile,
    pub envelope: &'a Envelope<'a>,
    pub raw_head: &'a [u8],
    pub read_ahead: &'a [u8],
    pub deadline: &'a GitDaemonSessionDeadline,
}

pub(super) fn serve(
    ctx: ServeContext<'_>,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> Result<(), Status> {
    let started = Instant::now();
    let repo_label = String::from_utf8_lossy(&ctx.profile.route).into_owned();
    let (path, query) = match ctx.envelope.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (ctx.envelope.target, ""),
    };
    let endpoint = match parse_endpoint(ctx.envelope.method, path, query, &ctx.profile.route) {
        Ok(ep) => ep,
        Err((status, cause, detail)) => {
            let kind = if path.contains("/api/v1/attachments") {
                "attachment"
            } else {
                "release"
            };
            let fields = AuditFields {
                repository: &repo_label,
                record_kind: kind,
                record_id: "invalid".to_owned(),
                asset_bytes: 0,
                asset_sha256: None,
                grant: "none",
            };
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                status,
                cause,
                &detail,
                started,
            );
        }
    };

    let mut fields = AuditFields {
        repository: &repo_label,
        record_kind: endpoint.record_kind(),
        record_id: endpoint.record_id(),
        asset_bytes: 0,
        asset_sha256: None,
        grant: endpoint.grant_name(),
    };

    // 1. Authenticate Bearer credential against this repository incarnation.
    let grant = match ctx
        .profile
        .credentials
        .authenticate_head(bearer_only(ctx.envelope.authorization()), ctx.raw_head)
    {
        Ok(grant) => grant,
        Err(err) => {
            let status = Status::from(err);
            let (cause, detail) = match status {
                Status::Unauthorized => ("unauthorized", "authentication required"),
                Status::UnauthorizedMalformedToken => (
                    "unauthorized",
                    "token has an unsupported format; accepted token formats are 64 lowercase hexadecimal characters, fg_pat_<64 lowercase hex>, or fgagent_<64 lowercase hex>",
                ),
                _ => ("credential_unavailable", "authentication required"),
            };
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                status,
                cause,
                detail,
                started,
            );
        }
    };

    // 2. Enforce strict independent grant (releases-read / releases-write / attachments-read / attachments-write).
    let permitted = match endpoint.record_kind() {
        "release" => grant.permits_releases(endpoint.is_mutation()),
        "attachment" => grant.permits_attachments(endpoint.is_mutation()),
        _ => false,
    };
    if !permitted {
        return finish_error(
            writer,
            ctx.envelope.version,
            &fields,
            Status::Forbidden,
            "forbidden",
            "credential lacks required independent release/attachment grant",
            started,
        );
    }

    // 3. Enforce Idempotency-Key on mutations, refuse it on reads.
    let key_header = match retry_key(ctx.raw_head) {
        Ok(k) => k,
        Err(_) => {
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                Status::BadRequest,
                "invalid_idempotency_key",
                "malformed Idempotency-Key header",
                started,
            );
        }
    };
    let idempotency_key = if endpoint.is_mutation() {
        let Some(raw) = key_header else {
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                Status::BadRequest,
                "idempotency_key_required",
                "Idempotency-Key header is required for mutations",
                started,
            );
        };
        match IdempotencyKey::new(raw.to_vec()) {
            Ok(k) => k,
            Err(_) => {
                return finish_error(
                    writer,
                    ctx.envelope.version,
                    &fields,
                    Status::BadRequest,
                    "invalid_idempotency_key",
                    "Idempotency-Key exceeds bounds",
                    started,
                );
            }
        }
    } else {
        if key_header.is_some() {
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                Status::BadRequest,
                "idempotency_key_not_allowed",
                "Idempotency-Key header is not allowed on read routes",
                started,
            );
        }
        IdempotencyKey::new(b"release-attachment-read-no-publication".to_vec()).expect("static key")
    };
    let permits_releases_read = grant.permits_releases(false);
    let permits_attachments_read = grant.permits_attachments(false);
    let session = grant.session(idempotency_key);

    // 4. Lease a pooled OneNode and execute under the request deadline.
    let node = match ctx
        .profile
        .nodes
        .lease_with_cancel(&|| !ctx.deadline.expired())
    {
        Ok(node) => node,
        Err(crate::node_lanes::NodeLaneRefusal::Cancelled) => {
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                Status::Timeout,
                "request_timeout",
                "request deadline expired before repository node lease",
                started,
            );
        }
        Err(_) => {
            return finish_error(
                writer,
                ctx.envelope.version,
                &fields,
                Status::Unavailable,
                "node_pool_exhausted",
                "repository node pool unavailable",
                started,
            );
        }
    };

    let mut restored_ok = true;
    let exec_result = execute_endpoint(
        &node,
        &ctx,
        query,
        &endpoint,
        &session,
        (permits_releases_read, permits_attachments_read),
        &mut fields,
        (reader, writer, started),
    );
    if exec_result.is_err() {
        restored_ok = false;
    }

    let cleanup = if restored_ok {
        ctx.profile.nodes.restore(node)
    } else {
        node.shutdown()
    };
    if let Err(err) = cleanup {
        super::log_cleanup(&err);
    }

    exec_result
}

fn execute_endpoint(
    node: &OneNode,
    ctx: &ServeContext<'_>,
    query: &str,
    endpoint: &Endpoint,
    session: &crate::LoopbackReceiveSession,
    (permits_releases_read, permits_attachments_read): (bool, bool),
    fields: &mut AuditFields<'_>,
    (reader, writer, started): (&mut impl Read, &mut impl Write, Instant),
) -> Result<(), Status> {
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let request_ctx = node.authenticated_session_request_context(&deadline, session);
    let mut live = || !deadline.expired() && !ctx.deadline.expired();
    let version = ctx.envelope.version;

    match endpoint {
        Endpoint::ListReleases { include_deleted } => {
            let releases = match drive_request_while(
                node,
                &request_ctx,
                node.list_releases_in(&request_ctx, *include_deleted),
                &mut live,
            ) {
                Ok(r) => r,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            // Strictly scope totals to visible releases (never leak hidden tags or attachments).
            let totals = compute_custody_totals(&releases, &[]);
            let items: Vec<String> = releases.iter().map(render_release_json).collect();
            let body = format!(
                "{{\"releases\":[{}],\"totals\":{}}}\n",
                items.join(","),
                render_totals_json(&totals),
            );
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::ExportReleases => {
            let releases = match drive_request_while(
                node,
                &request_ctx,
                node.list_releases_in(&request_ctx, false),
                &mut live,
            ) {
                Ok(r) => r,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let totals = compute_custody_totals(&releases, &[]);
            let body = render_sidecar_json(
                &hex_16(node.tenant_id.as_bytes()),
                &hex_16(node.repository_id.as_bytes()),
                &releases,
                &[],
                &totals,
            );
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::ReleaseTotals | Endpoint::AttachmentTotals => {
            // Respect both independent domain grants and hidden-ref visibility:
            // include visible releases only when `releases-read` is granted and
            // live attachments only when `attachments-read` is granted.
            let releases = if permits_releases_read {
                match drive_request_while(
                    node,
                    &request_ctx,
                    node.list_releases_in(&request_ctx, false),
                    &mut live,
                ) {
                    Ok(r) => r,
                    Err(refusal) => {
                        return finish_refusal(writer, version, fields, &refusal, started);
                    }
                }
            } else {
                Vec::new()
            };
            let attachments = if permits_attachments_read {
                match drive_request_while(
                    node,
                    &request_ctx,
                    node.list_attachments_in(&request_ctx, false),
                    &mut live,
                ) {
                    Ok(a) => a,
                    Err(refusal) => {
                        return finish_refusal(writer, version, fields, &refusal, started);
                    }
                }
            } else {
                Vec::new()
            };
            let totals = compute_custody_totals(&releases, &attachments);
            fields.asset_bytes = totals.total_bytes;
            let body = format!("{}\n", render_totals_json(&totals));
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::ReadRelease { number } => {
            let snap = match drive_request_while(
                node,
                &request_ctx,
                node.read_release_in(&request_ctx, *number),
                &mut live,
            ) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::RecordNotFound,
                        started,
                    );
                }
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            fields.asset_bytes = snap.live_asset_bytes();
            let body = format!("{}\n", render_release_json(&snap));
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::DownloadReleaseAsset { number, name } => {
            let snap = match drive_request_while(
                node,
                &request_ctx,
                node.read_release_in(&request_ctx, *number),
                &mut live,
            ) {
                Ok(Some(s)) if s.is_live() => s,
                Ok(_) => {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::RecordNotFound,
                        started,
                    );
                }
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let Some(asset) = snap.assets.iter().find(|a| a.name == *name).cloned() else {
                return finish_refusal(
                    writer,
                    version,
                    fields,
                    &ReleaseAttachmentRefusal::AssetNotFound,
                    started,
                );
            };
            fields.asset_bytes = asset.byte_length;
            fields.asset_sha256 = Some(hex_32(&asset.sha256));
            stream_custody_download(
                node,
                DownloadSpec {
                    domain: CustodyDomain::ReleaseAsset,
                    sha256: asset.sha256,
                    byte_length: asset.byte_length,
                    filename: &asset.name,
                    media_type: &asset.media_type,
                    max_response_bytes: ctx.profile.maximum_response_bytes,
                    version,
                    started,
                },
                writer,
                fields,
                &|| !deadline.expired() && !ctx.deadline.expired(),
            )
        }
        Endpoint::CreateRelease => {
            let form_bytes = match read_bounded_body(
                ctx.read_ahead,
                reader,
                ctx.envelope.body,
                ctx.profile.http,
                MAX_FORM_BYTES.min(ctx.profile.http.max_body_bytes),
                &|| !deadline.expired() && !ctx.deadline.expired(),
            ) {
                Ok(b) => b,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let form_text = match std::str::from_utf8(&form_bytes) {
                Ok(s) => s,
                Err(_) => {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::InvalidRequest(
                            "release form body must be UTF-8".to_owned(),
                        ),
                        started,
                    );
                }
            };
            let params = parse_kv_pairs(form_text);
            let input = match parse_create_release_params(&params) {
                Ok(i) => i,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            fields.record_id = input.number.get().to_string();
            let (tx, snap) = match drive_request_while(
                node,
                &request_ctx,
                node.create_release_in(&request_ctx, session, input, AdmissionLimits::default()),
                &mut live,
            ) {
                Ok(res) => res,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let body = format!(
                "{{\"tx_id\":{},\"release\":{}}}\n",
                json_quote(&tx.to_string()),
                render_release_json(&snap),
            );
            emit_audit_log(fields, 201, "accepted", None, started);
            write_json_response(writer, version, 201, "201 Created", &body)
        }
        Endpoint::UploadReleaseAsset { number } => {
            let params = parse_kv_pairs(query);
            // Enforce the tighter of node custody ceiling and attenuated profile body cap
            // (so sponsored agent requests cannot exceed their IntentRun budget).
            let ceiling = node
                .service_config
                .forge_custody_max_bytes()
                .min(ctx.profile.http.max_body_bytes);
            let (expected_version, asset) =
                match parse_upload_release_asset_params(&params, ctx.raw_head, ctx.envelope.body) {
                    Ok(v) => v,
                    Err(refusal) => {
                        return finish_refusal(writer, version, fields, &refusal, started);
                    }
                };
            fields.record_id = format!("{}/{}", number.get(), asset.name);
            fields.asset_bytes = asset.byte_length;
            fields.asset_sha256 = Some(hex_32(&asset.sha256));
            if asset.byte_length > ceiling {
                return finish_refusal(
                    writer,
                    version,
                    fields,
                    &ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                        observed: asset.byte_length,
                        ceiling,
                    },
                    started,
                );
            }
            if let BodyFraming::ContentLength(cl) = ctx.envelope.body {
                if cl > ceiling {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                            observed: cl,
                            ceiling,
                        },
                        started,
                    );
                }
                if cl != asset.byte_length {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::LengthMismatch {
                            declared: asset.byte_length,
                            observed: cl,
                        },
                        started,
                    );
                }
            }
            let live_flag = || !deadline.expired() && !ctx.deadline.expired();
            let mut framed = match FramedUploadReader::new(
                ctx.envelope.body,
                ctx.profile.http,
                ceiling,
                ctx.read_ahead,
                reader,
                &live_flag,
            ) {
                Ok(f) => f,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let input = AttachReleaseAssetInput {
                number: *number,
                expected_version,
                asset,
            };
            let (tx, snap) = match drive_request_while(
                node,
                &request_ctx,
                node.attach_release_asset_reader_in(
                    &request_ctx,
                    session,
                    input,
                    &mut framed,
                    AdmissionLimits::default(),
                ),
                &mut live,
            ) {
                Ok(res) => res,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let body = format!(
                "{{\"tx_id\":{},\"release\":{}}}\n",
                json_quote(&tx.to_string()),
                render_release_json(&snap),
            );
            emit_audit_log(fields, 201, "accepted", None, started);
            write_json_response(writer, version, 201, "201 Created", &body)
        }
        Endpoint::DeleteRelease { number } => {
            let expected_version = match extract_delete_expected_version(
                query,
                ctx.read_ahead,
                reader,
                ctx.envelope.body,
                ctx.profile.http,
                &|| !deadline.expired() && !ctx.deadline.expired(),
            ) {
                Ok(v) => v,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let (tx, snap) = match drive_request_while(
                node,
                &request_ctx,
                node.delete_release_in(
                    &request_ctx,
                    session,
                    *number,
                    expected_version,
                    AdmissionLimits::default(),
                ),
                &mut live,
            ) {
                Ok(res) => res,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let body = format!(
                "{{\"tx_id\":{},\"release\":{}}}\n",
                json_quote(&tx.to_string()),
                render_release_json(&snap),
            );
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::ListAttachments { include_deleted } => {
            let attachments = match drive_request_while(
                node,
                &request_ctx,
                node.list_attachments_in(&request_ctx, *include_deleted),
                &mut live,
            ) {
                Ok(a) => a,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            // Strictly scope totals to live attachments (never leak release counts/bytes).
            let totals = compute_custody_totals(&[], &attachments);
            let items: Vec<String> = attachments.iter().map(render_attachment_json).collect();
            let body = format!(
                "{{\"attachments\":[{}],\"totals\":{}}}\n",
                items.join(","),
                render_totals_json(&totals),
            );
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::ExportAttachments => {
            let attachments = match drive_request_while(
                node,
                &request_ctx,
                node.list_attachments_in(&request_ctx, false),
                &mut live,
            ) {
                Ok(a) => a,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let totals = compute_custody_totals(&[], &attachments);
            let body = render_sidecar_json(
                &hex_16(node.tenant_id.as_bytes()),
                &hex_16(node.repository_id.as_bytes()),
                &[],
                &attachments,
                &totals,
            );
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::ReadAttachment { number } => {
            let snap = match drive_request_while(
                node,
                &request_ctx,
                node.read_attachment_in(&request_ctx, *number),
                &mut live,
            ) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::RecordNotFound,
                        started,
                    );
                }
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            fields.asset_bytes = snap.live_bytes();
            fields.asset_sha256 = Some(hex_32(&snap.sha256));
            let body = format!("{}\n", render_attachment_json(&snap));
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
        Endpoint::DownloadAttachment { number } => {
            let snap = match drive_request_while(
                node,
                &request_ctx,
                node.read_attachment_in(&request_ctx, *number),
                &mut live,
            ) {
                Ok(Some(s)) if s.is_live() => s,
                Ok(_) => {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::RecordNotFound,
                        started,
                    );
                }
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            fields.asset_bytes = snap.byte_length;
            fields.asset_sha256 = Some(hex_32(&snap.sha256));
            stream_custody_download(
                node,
                DownloadSpec {
                    domain: CustodyDomain::Attachment,
                    sha256: snap.sha256,
                    byte_length: snap.byte_length,
                    filename: &snap.filename,
                    media_type: &snap.media_type,
                    max_response_bytes: ctx.profile.maximum_response_bytes,
                    version,
                    started,
                },
                writer,
                fields,
                &|| !deadline.expired() && !ctx.deadline.expired(),
            )
        }
        Endpoint::UploadAttachment => {
            let params = parse_kv_pairs(query);
            // Enforce the tighter of node custody ceiling and attenuated profile body cap.
            let ceiling = node
                .service_config
                .forge_custody_max_bytes()
                .min(ctx.profile.http.max_body_bytes);
            let input =
                match parse_upload_attachment_params(&params, ctx.raw_head, ctx.envelope.body) {
                    Ok(v) => v,
                    Err(refusal) => {
                        return finish_refusal(writer, version, fields, &refusal, started);
                    }
                };
            fields.record_id = input.number.get().to_string();
            fields.asset_bytes = input.byte_length;
            fields.asset_sha256 = Some(hex_32(&input.sha256));
            if input.byte_length > ceiling {
                return finish_refusal(
                    writer,
                    version,
                    fields,
                    &ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                        observed: input.byte_length,
                        ceiling,
                    },
                    started,
                );
            }
            if let BodyFraming::ContentLength(cl) = ctx.envelope.body {
                if cl > ceiling {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                            observed: cl,
                            ceiling,
                        },
                        started,
                    );
                }
                if cl != input.byte_length {
                    return finish_refusal(
                        writer,
                        version,
                        fields,
                        &ReleaseAttachmentRefusal::LengthMismatch {
                            declared: input.byte_length,
                            observed: cl,
                        },
                        started,
                    );
                }
            }
            let live_flag = || !deadline.expired() && !ctx.deadline.expired();
            let mut framed = match FramedUploadReader::new(
                ctx.envelope.body,
                ctx.profile.http,
                ceiling,
                ctx.read_ahead,
                reader,
                &live_flag,
            ) {
                Ok(f) => f,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let (tx, snap) = match drive_request_while(
                node,
                &request_ctx,
                node.create_attachment_reader_in(
                    &request_ctx,
                    session,
                    input,
                    &mut framed,
                    AdmissionLimits::default(),
                ),
                &mut live,
            ) {
                Ok(res) => res,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let body = format!(
                "{{\"tx_id\":{},\"attachment\":{}}}\n",
                json_quote(&tx.to_string()),
                render_attachment_json(&snap),
            );
            emit_audit_log(fields, 201, "accepted", None, started);
            write_json_response(writer, version, 201, "201 Created", &body)
        }
        Endpoint::DeleteAttachment { number } => {
            let expected_version = match extract_delete_expected_version(
                query,
                ctx.read_ahead,
                reader,
                ctx.envelope.body,
                ctx.profile.http,
                &|| !deadline.expired() && !ctx.deadline.expired(),
            ) {
                Ok(v) => v,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let (tx, snap) = match drive_request_while(
                node,
                &request_ctx,
                node.delete_attachment_in(
                    &request_ctx,
                    session,
                    *number,
                    expected_version,
                    AdmissionLimits::default(),
                ),
                &mut live,
            ) {
                Ok(res) => res,
                Err(refusal) => return finish_refusal(writer, version, fields, &refusal, started),
            };
            let body = format!(
                "{{\"tx_id\":{},\"attachment\":{}}}\n",
                json_quote(&tx.to_string()),
                render_attachment_json(&snap),
            );
            emit_audit_log(fields, 200, "accepted", None, started);
            write_json_response(writer, version, 200, "200 OK", &body)
        }
    }
}

struct DownloadSpec<'a> {
    domain: CustodyDomain,
    sha256: [u8; 32],
    byte_length: u64,
    filename: &'a str,
    media_type: &'a str,
    max_response_bytes: u64,
    version: HttpVersion,
    started: Instant,
}

fn sanitize_disposition_filename(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';' | '/') {
                c
            } else {
                '_'
            }
        })
        .take(255)
        .collect();
    if clean.is_empty() {
        "download".to_owned()
    } else {
        clean
    }
}

#[cfg(unix)]
fn stream_custody_download(
    node: &OneNode,
    spec: DownloadSpec<'_>,
    writer: &mut impl Write,
    fields: &AuditFields<'_>,
    live: &dyn Fn() -> bool,
) -> Result<(), Status> {
    if spec.byte_length > spec.max_response_bytes {
        return finish_refusal(
            writer,
            spec.version,
            fields,
            &ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: spec.byte_length,
                ceiling: spec.max_response_bytes,
            },
            spec.started,
        );
    }
    let store = match ForgeCustodyStore::open_if_present(
        node.storage_root(),
        node.tenant_id,
        node.repository_id,
        node.repository_incarnation_id,
        spec.domain,
        HARD_MAX_CUSTODY_BYTES,
    ) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return finish_refusal(
                writer,
                spec.version,
                fields,
                &ReleaseAttachmentRefusal::AssetNotFound,
                spec.started,
            );
        }
        Err(refusal) => {
            return finish_refusal(writer, spec.version, fields, &refusal, spec.started);
        }
    };
    let op = match ArtifactOperation::new(HARD_MAX_CUSTODY_BYTES, Duration::from_secs(300), live) {
        Ok(o) => o,
        Err(_) => {
            return finish_refusal(
                writer,
                spec.version,
                fields,
                &ReleaseAttachmentRefusal::CustodyUnavailable("invalid operation envelope"),
                spec.started,
            );
        }
    };
    let mut verified = match store.open_verified_reader(spec.sha256, spec.byte_length, &op) {
        Ok(r) => r,
        Err(refusal) => {
            return finish_refusal(writer, spec.version, fields, &refusal, spec.started);
        }
    };
    let ver_str = match spec.version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let sha_hex = hex_32(&spec.sha256);
    let safe_filename = sanitize_disposition_filename(spec.filename);
    emit_audit_log(fields, 200, "accepted", None, spec.started);
    write!(
        writer,
        "{ver_str} 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{safe_filename}\"\r\nX-FrankenGit-Sha256: {sha_hex}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        spec.media_type, spec.byte_length
    )
    .map_err(Status::from)?;
    let mut buf = vec![0_u8; DOWNLOAD_CHUNK_BYTES];
    loop {
        let n = verified.read(&mut buf).map_err(Status::from)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).map_err(Status::from)?;
    }
    writer.flush().map_err(Status::from)
}

#[cfg(not(unix))]
fn stream_custody_download(
    _node: &OneNode,
    spec: DownloadSpec<'_>,
    writer: &mut impl Write,
    fields: &AuditFields<'_>,
    _live: &dyn Fn() -> bool,
) -> Result<(), Status> {
    finish_refusal(
        writer,
        spec.version,
        fields,
        &ReleaseAttachmentRefusal::CustodyUnavailable("custody requires Unix"),
        spec.started,
    )
}

fn parse_endpoint(
    method: &str,
    path: &str,
    query: &str,
    repository_route: &[u8],
) -> Result<Endpoint, (Status, &'static str, String)> {
    let suffix_bytes = path
        .as_bytes()
        .strip_prefix(repository_route)
        .ok_or_else(|| {
            (
                Status::NotFound,
                "route_not_found",
                "unknown route".to_owned(),
            )
        })?;
    let suffix = std::str::from_utf8(suffix_bytes).map_err(|_| {
        (
            Status::BadRequest,
            "invalid_route",
            "non-UTF-8 route".to_owned(),
        )
    })?;
    parse_endpoint_suffix(method, suffix, query)
}

fn parse_endpoint_suffix(
    method: &str,
    suffix: &str,
    query: &str,
) -> Result<Endpoint, (Status, &'static str, String)> {
    let params = parse_kv_pairs(query);
    let include_deleted = matches!(get_param(&params, "include_deleted"), Some("1" | "true"));

    if let Some(rest) = suffix.strip_prefix("/api/v1/releases") {
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        let segs: Vec<&str> = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split('/').collect()
        };
        return match (method, segs.as_slice()) {
            ("GET", []) => Ok(Endpoint::ListReleases { include_deleted }),
            ("POST", []) => Ok(Endpoint::CreateRelease),
            ("GET", ["export"]) => Ok(Endpoint::ExportReleases),
            ("GET", ["totals"]) => Ok(Endpoint::ReleaseTotals),
            ("GET", [num]) => Ok(Endpoint::ReadRelease {
                number: parse_release_num(num)?,
            }),
            ("DELETE", [num]) => Ok(Endpoint::DeleteRelease {
                number: parse_release_num(num)?,
            }),
            ("POST", [num, "delete"]) => Ok(Endpoint::DeleteRelease {
                number: parse_release_num(num)?,
            }),
            ("POST", [num, "assets"]) => Ok(Endpoint::UploadReleaseAsset {
                number: parse_release_num(num)?,
            }),
            ("GET", [num, "assets", raw_name]) => {
                let name = percent_decode_path(raw_name).map_err(|()| {
                    (
                        Status::BadRequest,
                        "invalid_asset_name",
                        "malformed percent-encoded asset name".to_owned(),
                    )
                })?;
                Ok(Endpoint::DownloadReleaseAsset {
                    number: parse_release_num(num)?,
                    name,
                })
            }
            ("GET" | "POST" | "DELETE", _) => Err((
                Status::NotFound,
                "route_not_found",
                "unknown release route".to_owned(),
            )),
            _ => Err((
                Status::Method,
                "method_not_allowed",
                "method not allowed".to_owned(),
            )),
        };
    }

    if let Some(rest) = suffix.strip_prefix("/api/v1/attachments") {
        let rest = rest.strip_prefix('/').unwrap_or(rest);
        let segs: Vec<&str> = if rest.is_empty() {
            Vec::new()
        } else {
            rest.split('/').collect()
        };
        return match (method, segs.as_slice()) {
            ("GET", []) => Ok(Endpoint::ListAttachments { include_deleted }),
            ("POST", []) => Ok(Endpoint::UploadAttachment),
            ("GET", ["export"]) => Ok(Endpoint::ExportAttachments),
            ("GET", ["totals"]) => Ok(Endpoint::AttachmentTotals),
            ("GET", [num]) => Ok(Endpoint::ReadAttachment {
                number: parse_attachment_num(num)?,
            }),
            ("GET", [num, "content"]) => Ok(Endpoint::DownloadAttachment {
                number: parse_attachment_num(num)?,
            }),
            ("DELETE", [num]) => Ok(Endpoint::DeleteAttachment {
                number: parse_attachment_num(num)?,
            }),
            ("POST", [num, "delete"]) => Ok(Endpoint::DeleteAttachment {
                number: parse_attachment_num(num)?,
            }),
            ("GET" | "POST" | "DELETE", _) => Err((
                Status::NotFound,
                "route_not_found",
                "unknown attachment route".to_owned(),
            )),
            _ => Err((
                Status::Method,
                "method_not_allowed",
                "method not allowed".to_owned(),
            )),
        };
    }

    Err((
        Status::NotFound,
        "route_not_found",
        "unknown route".to_owned(),
    ))
}

fn parse_release_num(raw: &str) -> Result<ReleaseNumber, (Status, &'static str, String)> {
    let v = raw.parse::<u64>().ok().and_then(ReleaseNumber::try_new);
    v.ok_or_else(|| {
        (
            Status::BadRequest,
            "invalid_release_number",
            "release number must be a positive integer".to_owned(),
        )
    })
}

fn parse_attachment_num(raw: &str) -> Result<AttachmentNumber, (Status, &'static str, String)> {
    let v = raw.parse::<u64>().ok().and_then(AttachmentNumber::try_new);
    v.ok_or_else(|| {
        (
            Status::BadRequest,
            "invalid_attachment_number",
            "attachment number must be a positive integer".to_owned(),
        )
    })
}

fn parse_create_release_params(
    params: &[(String, String)],
) -> Result<CreateReleaseInput, ReleaseAttachmentRefusal> {
    let num_str = get_param(params, "number").ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("missing 'number' parameter".to_owned())
    })?;
    let number = num_str
        .parse::<u64>()
        .ok()
        .and_then(ReleaseNumber::try_new)
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid release number".to_owned())
        })?;
    let tag_str = get_param(params, "tag_name").ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("missing 'tag_name' parameter".to_owned())
    })?;
    let tag_name = RefName::try_new(tag_str.as_bytes()).map_err(|_| {
        ReleaseAttachmentRefusal::InvalidRequest(format!("invalid tag_name '{tag_str}'"))
    })?;
    let name = get_param(params, "name")
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("missing 'name' parameter".to_owned())
        })?
        .to_owned();
    let body = get_param(params, "body").unwrap_or("").to_owned();
    let draft = parse_bool_param(get_param(params, "draft"))?;
    let prerelease = parse_bool_param(get_param(params, "prerelease"))?;
    Ok(CreateReleaseInput {
        number,
        tag_name,
        name,
        body,
        draft,
        prerelease,
    })
}

fn parse_upload_release_asset_params(
    params: &[(String, String)],
    raw_head: &[u8],
    framing: BodyFraming,
) -> Result<(ExpectedVersion, ReleaseAssetMeta), ReleaseAttachmentRefusal> {
    let ev_str = get_param(params, "expected_version").ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("missing 'expected_version' parameter".to_owned())
    })?;
    let ev = parse_expected_version(ev_str)?;
    let name = get_param(params, "name")
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("missing 'name' parameter".to_owned())
        })?
        .to_owned();
    let media_type = get_param(params, "media_type")
        .unwrap_or("application/octet-stream")
        .to_owned();
    let sha_str = get_param(params, "sha256")
        .map(str::to_owned)
        .or_else(|| header_value(raw_head, "X-FrankenGit-Sha256"))
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest(
                "missing 'sha256' query param or X-FrankenGit-Sha256 header".to_owned(),
            )
        })?;
    let sha256 = parse_hex_32(&sha_str)?;
    let byte_length = parse_declared_byte_length(params, raw_head, framing)?;
    Ok((
        ev,
        ReleaseAssetMeta {
            name,
            media_type,
            byte_length,
            sha256,
        },
    ))
}

fn parse_upload_attachment_params(
    params: &[(String, String)],
    raw_head: &[u8],
    framing: BodyFraming,
) -> Result<CreateAttachmentInput, ReleaseAttachmentRefusal> {
    let num_str = get_param(params, "number").ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("missing 'number' parameter".to_owned())
    })?;
    let number = num_str
        .parse::<u64>()
        .ok()
        .and_then(AttachmentNumber::try_new)
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid attachment number".to_owned())
        })?;
    let target_str = get_param(params, "target").ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("missing 'target' parameter".to_owned())
    })?;
    let target = AttachmentTarget::parse_wire_label(target_str).ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest(format!(
            "invalid attachment target '{target_str}'"
        ))
    })?;
    let filename = get_param(params, "filename")
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest("missing 'filename' parameter".to_owned())
        })?
        .to_owned();
    let media_type = get_param(params, "media_type")
        .unwrap_or("application/octet-stream")
        .to_owned();
    let sha_str = get_param(params, "sha256")
        .map(str::to_owned)
        .or_else(|| header_value(raw_head, "X-FrankenGit-Sha256"))
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest(
                "missing 'sha256' query param or X-FrankenGit-Sha256 header".to_owned(),
            )
        })?;
    let sha256 = parse_hex_32(&sha_str)?;
    let byte_length = parse_declared_byte_length(params, raw_head, framing)?;
    Ok(CreateAttachmentInput {
        number,
        target,
        filename,
        media_type,
        byte_length,
        sha256,
    })
}

fn parse_declared_byte_length(
    params: &[(String, String)],
    raw_head: &[u8],
    framing: BodyFraming,
) -> Result<u64, ReleaseAttachmentRefusal> {
    let explicit = get_param(params, "byte_length")
        .map(str::to_owned)
        .or_else(|| header_value(raw_head, "X-FrankenGit-Byte-Length"));
    if let Some(raw) = explicit {
        return raw.parse::<u64>().map_err(|_| {
            ReleaseAttachmentRefusal::InvalidRequest("invalid 'byte_length' integer".to_owned())
        });
    }
    match framing {
        BodyFraming::ContentLength(n) => Ok(n),
        BodyFraming::Empty => Ok(0),
        BodyFraming::Chunked => Err(ReleaseAttachmentRefusal::InvalidRequest(
            "chunked upload requires explicit 'byte_length' param or X-FrankenGit-Byte-Length header"
                .to_owned(),
        )),
    }
}

fn extract_delete_expected_version(
    query: &str,
    read_ahead: &[u8],
    reader: &mut impl Read,
    framing: BodyFraming,
    http: HttpLimits,
    live: &dyn Fn() -> bool,
) -> Result<ExpectedVersion, ReleaseAttachmentRefusal> {
    let q_params = parse_kv_pairs(query);
    if let Some(ev) = get_param(&q_params, "expected_version") {
        return parse_expected_version(ev);
    }
    if matches!(framing, BodyFraming::Empty | BodyFraming::ContentLength(0)) {
        return Err(ReleaseAttachmentRefusal::InvalidRequest(
            "missing 'expected_version' parameter".to_owned(),
        ));
    }
    let body = read_bounded_body(read_ahead, reader, framing, http, 4096, live)?;
    let text = std::str::from_utf8(&body).map_err(|_| {
        ReleaseAttachmentRefusal::InvalidRequest("delete form body must be UTF-8".to_owned())
    })?;
    let f_params = parse_kv_pairs(text);
    let ev = get_param(&f_params, "expected_version").ok_or_else(|| {
        ReleaseAttachmentRefusal::InvalidRequest("missing 'expected_version' parameter".to_owned())
    })?;
    parse_expected_version(ev)
}

fn parse_expected_version(raw: &str) -> Result<ExpectedVersion, ReleaseAttachmentRefusal> {
    let v = raw
        .parse::<u64>()
        .ok()
        .and_then(AggregateVersion::try_new)
        .ok_or_else(|| {
            ReleaseAttachmentRefusal::InvalidRequest(
                "expected_version must be a positive integer".to_owned(),
            )
        })?;
    Ok(ExpectedVersion::Exactly(v))
}

fn parse_bool_param(val: Option<&str>) -> Result<bool, ReleaseAttachmentRefusal> {
    match val {
        None | Some("0" | "false" | "") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(other) => Err(ReleaseAttachmentRefusal::InvalidRequest(format!(
            "invalid boolean parameter '{other}'"
        ))),
    }
}

fn header_value(raw_head: &[u8], target_name: &str) -> Option<String> {
    let text = std::str::from_utf8(raw_head).ok()?;
    for line in text.split("\r\n").skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case(target_name) {
            return Some(val.trim().to_owned());
        }
    }
    None
}

fn parse_kv_pairs(input: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Ok(kd), Ok(vd)) = (percent_decode_form(k), percent_decode_form(v)) {
            out.push((kd, vd));
        }
    }
    out
}

fn get_param<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn percent_decode_path(input: &str) -> Result<String, ()> {
    percent_decode_inner(input, false)
}

fn percent_decode_form(input: &str) -> Result<String, ()> {
    percent_decode_inner(input, true)
}

fn percent_decode_inner(input: &str, plus_as_space: bool) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(());
                }
                let hi = from_hex_digit(bytes[i + 1]).ok_or(())?;
                let lo = from_hex_digit(bytes[i + 2]).ok_or(())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

const fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct FramedUploadReader<'a, R> {
    decoder: BodyDecoder,
    prefix: &'a [u8],
    reader: &'a mut R,
    raw: [u8; 16 * 1024],
    at: usize,
    end: usize,
    live: &'a dyn Fn() -> bool,
}

impl<'a, R: Read> FramedUploadReader<'a, R> {
    fn new(
        framing: BodyFraming,
        http: HttpLimits,
        ceiling: u64,
        prefix: &'a [u8],
        reader: &'a mut R,
        live: &'a dyn Fn() -> bool,
    ) -> Result<Self, ReleaseAttachmentRefusal> {
        let limits = HttpLimits {
            max_body_bytes: ceiling,
            max_body_wire_bytes: ceiling.saturating_add(4 * 1024 * 1024),
            ..http
        };
        let decoder = BodyDecoder::new(framing, limits).map_err(|err| match err {
            fgit_wire::smart_http::HttpError::BodyTooLarge => {
                ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                    observed: ceiling.saturating_add(1),
                    ceiling,
                }
            }
            other => ReleaseAttachmentRefusal::InvalidRequest(format!(
                "invalid upload framing: {other:?}"
            )),
        })?;
        Ok(Self {
            decoder,
            prefix,
            reader,
            raw: [0_u8; 16 * 1024],
            at: 0,
            end: 0,
            live,
        })
    }
}

impl<R: Read> Read for FramedUploadReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if !(self.live)() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "release/attachment upload deadline exceeded",
                ));
            }
            if self.decoder.is_complete() {
                if !self.prefix.is_empty() || self.at != self.end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "trailing bytes after complete HTTP body",
                    ));
                }
                self.decoder
                    .finish()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP body"))?;
                return Ok(0);
            }
            if self.at == self.end {
                self.at = 0;
                if self.prefix.is_empty() {
                    self.end = match self.reader.read(&mut self.raw) {
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        res => res?,
                    };
                    if self.end == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete HTTP upload body",
                        ));
                    }
                } else {
                    self.end = self.prefix.len().min(self.raw.len());
                    self.raw[..self.end].copy_from_slice(&self.prefix[..self.end]);
                    self.prefix = &self.prefix[self.end..];
                }
            }
            let limit = self.end.min(self.at.saturating_add(output.len()));
            let step = self
                .decoder
                .push(&self.raw[self.at..limit])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP framing"))?;
            if step.consumed == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zero-progress HTTP framing step",
                ));
            }
            self.at += step.consumed;
            if step.complete && (self.at != self.end || !self.prefix.is_empty()) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "trailing bytes after HTTP upload",
                ));
            }
            if !step.data.is_empty() {
                output[..step.data.len()].copy_from_slice(step.data);
                return Ok(step.data.len());
            }
        }
    }
}

fn read_bounded_body(
    read_ahead: &[u8],
    reader: &mut impl Read,
    framing: BodyFraming,
    http: HttpLimits,
    max_bytes: u64,
    live: &dyn Fn() -> bool,
) -> Result<Vec<u8>, ReleaseAttachmentRefusal> {
    if let BodyFraming::ContentLength(n) = framing
        && n > max_bytes
    {
        return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
            observed: n,
            ceiling: max_bytes,
        });
    }
    let mut framed = FramedUploadReader::new(framing, http, max_bytes, read_ahead, reader, live)?;
    let mut out = Vec::new();
    let mut buf = [0_u8; 8192];
    loop {
        let n = framed.read(&mut buf).map_err(|err| {
            if err.kind() == io::ErrorKind::TimedOut {
                ReleaseAttachmentRefusal::DeadlineExceeded
            } else {
                ReleaseAttachmentRefusal::InvalidRequest(err.to_string())
            }
        })?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > max_bytes {
            return Err(ReleaseAttachmentRefusal::PayloadCeilingExceeded {
                observed: (out.len() as u64).saturating_add(n as u64),
                ceiling: max_bytes,
            });
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

fn finish_refusal(
    writer: &mut impl Write,
    version: HttpVersion,
    fields: &AuditFields<'_>,
    refusal: &ReleaseAttachmentRefusal,
    started: Instant,
) -> Result<(), Status> {
    let (status_code, status_line) = match refusal.http_status_code() {
        400 => (400, "400 Bad Request"),
        401 => (401, "401 Unauthorized"),
        403 => (403, "403 Forbidden"),
        404 => (404, "404 Not Found"),
        408 => (408, "408 Request Timeout"),
        409 => (409, "409 Conflict"),
        413 => (413, "413 Payload Too Large"),
        429 => (429, "429 Too Many Requests"),
        _ => (503, "503 Service Unavailable"),
    };
    let cause = refusal.cause_code();
    let public_msg = match refusal {
        ReleaseAttachmentRefusal::CustodyIo { .. }
        | ReleaseAttachmentRefusal::Authority(_)
        | ReleaseAttachmentRefusal::UnsafeCustodyPath(_)
        | ReleaseAttachmentRefusal::CustodyUnavailable(_) => {
            "release/attachment service temporarily unavailable".to_owned()
        }
        other => other.to_string(),
    };
    let extra = match refusal {
        ReleaseAttachmentRefusal::PayloadCeilingExceeded { observed, ceiling } => {
            format!(",\"observed\":{observed},\"ceiling\":{ceiling}")
        }
        ReleaseAttachmentRefusal::LengthMismatch { declared, observed } => {
            format!(",\"declared\":{declared},\"observed\":{observed}")
        }
        ReleaseAttachmentRefusal::CapacityCapExceeded(refusal) => format!(
            ",\"cap_kind\":\"{}\",\"cap_value\":{},\"current_usage\":{},\"request_size\":{}",
            refusal.cap_kind.as_str(),
            refusal.cap_value,
            refusal.current_usage,
            refusal.request_size,
        ),
        _ => String::new(),
    };
    emit_audit_log(fields, status_code, "refused", Some(cause), started);
    let body = format!(
        "{{\"outcome\":\"refused\",\"refusal_cause\":{},\"error\":{}{}}}\n",
        json_quote(cause),
        json_quote(&public_msg),
        extra,
    );
    write_json_response(writer, version, status_code, status_line, &body)
}

fn finish_error(
    writer: &mut impl Write,
    version: HttpVersion,
    fields: &AuditFields<'_>,
    status: Status,
    cause: &'static str,
    detail: &str,
    started: Instant,
) -> Result<(), Status> {
    let (status_code, status_line) = match status {
        Status::BadRequest => (400, "400 Bad Request"),
        Status::Unauthorized | Status::UnauthorizedMalformedToken => (401, "401 Unauthorized"),
        Status::Forbidden => (403, "403 Forbidden"),
        Status::NotFound => (404, "404 Not Found"),
        Status::Method => (405, "405 Method Not Allowed"),
        Status::Timeout => (408, "408 Request Timeout"),
        Status::Conflict => (409, "409 Conflict"),
        Status::TooLarge => (413, "413 Payload Too Large"),
        _ => (503, "503 Service Unavailable"),
    };
    emit_audit_log(fields, status_code, "refused", Some(cause), started);
    let body = format!(
        "{{\"outcome\":\"refused\",\"refusal_cause\":{},\"error\":{}}}\n",
        json_quote(cause),
        json_quote(detail),
    );
    write_json_response(writer, version, status_code, status_line, &body)
}

fn write_json_response(
    writer: &mut impl Write,
    version: HttpVersion,
    status_code: u16,
    status_line: &str,
    body: &str,
) -> Result<(), Status> {
    let ver_str = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let extra = if status_code == 401 {
        AUTHENTICATION_CHALLENGES
    } else {
        ""
    };
    write!(
        writer,
        "{ver_str} {status_line}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    )
    .map_err(Status::from)?;
    writer.flush().map_err(Status::from)
}
