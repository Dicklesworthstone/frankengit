//! Authenticated Git LFS basic and resumable Tus transfers over the immutable
//! artifact fabric.
//! Uploading bytes grants custody only: this adapter never publishes a Git ref,
//! artifact alias, retention decision, or second repository authority. The
//! existing permanent-retention profile applies until pointer-aware GC exists.

mod body;
mod protocol;
mod range;
#[cfg(test)]
mod tests;
mod tus;

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use fgit_object_fabric::artifact::storage::lfs::{LfsObject, LfsStore, MAX_OBJECT_BYTES};
use fgit_object_fabric::artifact::storage::{
    ArtifactOperation, ArtifactPut, ArtifactStorageError, VerifiedArtifactReader,
};
use fgit_types::{PrincipalId, RepositoryId, RepositoryIncarnationId, TenantId};
use fgit_wire::smart_http::{BodyFraming, HttpError, HttpVersion, head::Envelope};

use super::credentials::Grant;
use super::issues::quote;
use super::{AUTHENTICATION_CHALLENGES, Profile, Status};
use crate::GitDaemonSessionDeadline;

const ROUTE: &str = "/info/lfs/";
const JSON_MEDIA: &str = "application/vnd.git-lfs+json";
const BINARY_MEDIA: &str = "application/octet-stream";
const MAX_BATCH_VERIFIED_BYTES: u64 = MAX_OBJECT_BYTES;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const DOWNLOAD_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone)]
pub(super) struct Service {
    store: LfsStore,
}

impl Service {
    pub(super) fn open(
        root: &Path,
        tenant: TenantId,
        repository: RepositoryId,
        incarnation: RepositoryIncarnationId,
    ) -> Result<Self, ArtifactStorageError> {
        Ok(Self {
            store: LfsStore::open(root, tenant, repository, incarnation)?,
        })
    }
}

pub(super) fn is_route(target: &str, repository_route: &[u8]) -> bool {
    target.split('?').next().is_some_and(|path| {
        path.as_bytes()
            .strip_prefix(repository_route)
            .is_some_and(|suffix| suffix == b"/info/lfs" || suffix.starts_with(ROUTE.as_bytes()))
    })
}

pub(super) fn overrides_read_method(envelope: &Envelope<'_>) -> bool {
    tus::overrides_read_method(envelope)
}

#[derive(Clone, Debug)]
struct Failure {
    status: Status,
    message: &'static str,
    json_body: Option<String>,
}

impl Failure {
    const fn new(status: Status, message: &'static str) -> Self {
        Self {
            status,
            message,
            json_body: None,
        }
    }
    fn capacity(refusal: &crate::capacity_quota::CapacityCapRefusal) -> Self {
        let status = match refusal.cap_kind {
            crate::capacity_quota::CapacityCapKind::WriteCeiling => Status::RateLimited,
            crate::capacity_quota::CapacityCapKind::AccountStoredBytes
            | crate::capacity_quota::CapacityCapKind::RepositorySize => Status::TooLarge,
            crate::capacity_quota::CapacityCapKind::ActiveAgentCredentials => Status::Forbidden,
        };
        let message = refusal.refusal_cause();
        let raw = refusal.to_json();
        let json_body = raw.strip_prefix('{').map_or_else(
            || raw.clone(),
            |rest| format!("{{\"message\":{},{}", quote(message), rest),
        );
        Self {
            status,
            message,
            json_body: Some(json_body),
        }
    }
    const fn bad(message: &'static str) -> Self {
        Self::new(Status::BadRequest, message)
    }
    const fn unavailable() -> Self {
        Self::new(Status::Unavailable, "lfs_storage_unavailable")
    }
    const fn not_found() -> Self {
        Self::new(Status::NotFound, "lfs_object_not_found")
    }
    fn http(error: HttpError) -> Self {
        Self::new(Status::from(error), "invalid_lfs_http_framing")
    }
    fn io(error: io::Error) -> Self {
        Self::new(Status::from(error), "incomplete_lfs_body")
    }
    fn storage(error: ArtifactStorageError) -> Self {
        match error {
            ArtifactStorageError::NotFound => Self::not_found(),
            ArtifactStorageError::PayloadLimit => {
                Self::new(Status::TooLarge, "lfs_object_size_limit")
            }
            ArtifactStorageError::Cancelled | ArtifactStorageError::Deadline => {
                Self::new(Status::Timeout, "lfs_request_expired")
            }
            ArtifactStorageError::PayloadMismatch => Self::bad("lfs_payload_mismatch"),
            ArtifactStorageError::PublicationUncertain { .. } => Self::new(
                Status::Unavailable,
                "lfs_upload_outcome_unknown_retry_identical_object",
            ),
            ArtifactStorageError::Io {
                kind: io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock,
                ..
            } => Self::new(Status::Timeout, "lfs_request_expired"),
            ArtifactStorageError::Io {
                kind: io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof,
                ..
            } => Self::bad("incomplete_lfs_body"),
            _ => Self::unavailable(),
        }
    }
    fn stored(error: ArtifactStorageError) -> Self {
        // A digest/length failure while reading custody is a server fault,
        // whereas the same failure while accepting a PUT rejects its input.
        match error {
            ArtifactStorageError::NotFound => Self::not_found(),
            ArtifactStorageError::Cancelled | ArtifactStorageError::Deadline => {
                Self::new(Status::Timeout, "lfs_request_expired")
            }
            ArtifactStorageError::Io {
                kind: io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock,
                ..
            } => Self::new(Status::Timeout, "lfs_request_expired"),
            _ => Self::unavailable(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Endpoint {
    Batch,
    Object(LfsObject),
    Verify(LfsObject),
    Tus(LfsObject),
}

struct Request<'a> {
    repository_route: &'a str,
    endpoint: Endpoint,
}

impl<'a> Request<'a> {
    fn parse(envelope: &Envelope<'a>) -> Result<Self, Failure> {
        if envelope.target.contains('?') || envelope.git_protocol.is_some() {
            return Err(Failure::bad("invalid_lfs_request"));
        }
        let (repository_route, suffix) = envelope
            .target
            .rsplit_once(ROUTE)
            .ok_or_else(Failure::not_found)?;
        if repository_route.is_empty() {
            return Err(Failure::not_found());
        }
        let endpoint = if suffix == "objects/batch" {
            Endpoint::Batch
        } else {
            let Some(path) = suffix.strip_prefix("objects/") else {
                return Err(Failure::not_found());
            };
            let mut parts = path.split('/');
            let oid = parts.next().ok_or_else(Failure::not_found)?;
            let size = parts.next().ok_or_else(Failure::not_found)?;
            let object = LfsObject::parse(oid, size).map_err(Failure::bad)?;
            let endpoint = match parts.next() {
                None => Endpoint::Object(object),
                Some("verify") => Endpoint::Verify(object),
                Some("tus") => Endpoint::Tus(object),
                _ => return Err(Failure::not_found()),
            };
            if parts.next().is_some() {
                return Err(Failure::not_found());
            }
            endpoint
        };
        if let Endpoint::Object(object) | Endpoint::Verify(object) | Endpoint::Tus(object) =
            endpoint
            && object.size > MAX_OBJECT_BYTES
        {
            return Err(Failure::new(Status::TooLarge, "lfs_object_size_limit"));
        }
        if let Endpoint::Tus(_) = endpoint {
            return Ok(Self {
                repository_route,
                endpoint,
            });
        }
        if !matches!(
            (endpoint, envelope.method),
            (Endpoint::Batch | Endpoint::Verify(_), "POST") | (Endpoint::Object(_), "GET" | "PUT")
        ) {
            return Err(Failure::new(Status::Method, "lfs_method_not_allowed"));
        }
        if envelope.method == "GET" {
            if !matches!(
                envelope.body,
                BodyFraming::Empty | BodyFraming::ContentLength(0)
            ) || envelope.expect_continue
            {
                return Err(Failure::bad("lfs_download_body_not_allowed"));
            }
        } else {
            let media = if envelope.method == "PUT" {
                BINARY_MEDIA
            } else {
                JSON_MEDIA
            };
            if !media_type(envelope.content_type, media) {
                return Err(Failure::new(
                    Status::MediaType,
                    "unsupported_lfs_media_type",
                ));
            }
            let maximum = match endpoint {
                Endpoint::Object(object) => {
                    if let BodyFraming::ContentLength(length) = envelope.body {
                        if length != object.size {
                            return Err(Failure::bad("lfs_upload_length_mismatch"));
                        }
                    } else if envelope.body == BodyFraming::Empty && object.size != 0 {
                        return Err(Failure::bad("lfs_upload_body_required"));
                    }
                    object.size
                }
                _ => protocol::MAX_JSON_BYTES as u64,
            };
            if matches!(envelope.body, BodyFraming::ContentLength(length) if length > maximum) {
                return Err(Failure::new(Status::TooLarge, "lfs_request_size_limit"));
            }
        }
        Ok(Self {
            repository_route,
            endpoint,
        })
    }
}

fn media_type(actual: Option<&str>, expected: &str) -> bool {
    let Some(actual) = actual else { return false };
    let mut parts = actual.split(';');
    if !parts
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case(expected))
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(parameter) if expected == JSON_MEDIA => {
            parameter.trim().eq_ignore_ascii_case("charset=utf-8") && parts.next().is_none()
        }
        Some(_) => false,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QuotaBucket {
    Read,
    Write,
}

#[cfg(test)]
fn authorize(
    profile: &Profile,
    envelope: &Envelope<'_>,
    request: &Request<'_>,
) -> Result<Grant, Failure> {
    authorize_head(profile, envelope, b"GET / HTTP/1.1\r\n\r\n", request).map(|(grant, _)| grant)
}

fn authorize_head(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    request: &Request<'_>,
) -> Result<(Grant, QuotaBucket), Failure> {
    let grant = profile
        .credentials
        .authenticate_head(envelope.authorization(), raw_head)
        .map_err(|error| Failure::new(Status::from(error), "lfs_authentication_required"))?;
    if request.repository_route.as_bytes() != profile.route {
        return Err(Failure::not_found());
    }
    if profile.lfs.is_none() {
        return Err(Failure::new(Status::Forbidden, "lfs_service_disabled"));
    }
    let (permitted, quota_bucket) = match request.endpoint {
        Endpoint::Batch => {
            let can_read = grant.permits_lfs(false);
            let can_write = grant.permits_lfs(true);
            // A write-only credential can only legally perform upload batches,
            // so charge the 120/min mutation quota before body intake / 100 Continue.
            let bucket = if can_write && !can_read {
                QuotaBucket::Write
            } else {
                QuotaBucket::Read
            };
            (can_read || can_write, bucket)
        }
        Endpoint::Object(_) => {
            let is_put = envelope.method == "PUT";
            (
                grant.permits_lfs(is_put),
                if is_put {
                    QuotaBucket::Write
                } else {
                    QuotaBucket::Read
                },
            )
        }
        Endpoint::Verify(_) | Endpoint::Tus(_) => (grant.permits_lfs(true), QuotaBucket::Write),
    };
    if !permitted {
        return Err(Failure::new(Status::Forbidden, "lfs_scope_not_granted"));
    }
    let quota = match quota_bucket {
        QuotaBucket::Read => &profile.source_quota,
        QuotaBucket::Write => &profile.quota,
    };
    quota
        .evaluate(&grant.principal)
        .map_err(|_| Failure::new(Status::RateLimited, "lfs_rate_limited"))?;
    Ok((grant, quota_bucket))
}

fn action_origin(profile: &Profile, local: Option<SocketAddr>) -> Result<String, Failure> {
    if let Some(origin) = profile.config.http_trusted_origin() {
        return Ok(origin.as_str().to_owned());
    }
    let local = local
        .filter(|local| local.ip().is_loopback())
        .ok_or_else(Failure::unavailable)?;
    Ok(format!("http://{local}"))
}

fn action(url: &str) -> String {
    // The client authenticates the action with its credential helper. Never
    // echo Authorization, sign a bearer URL, or construct an origin from Host.
    format!("{{\"href\":{}}}", quote(url))
}

fn object_error(object: LfsObject, code: u16, message: &'static str) -> String {
    format!(
        "{{\"oid\":{},\"size\":{},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        quote(&object.oid.to_string()),
        object.size,
        quote(message)
    )
}

fn lfs_container_file_bytes(object: LfsObject) -> u64 {
    // Matches `LocalArtifactStore::put_reader_inner` + `codec::encode` exactly:
    // MAGIC (8) + header_len (4) + header + payload_len:
    // header = tenant(16) + repo(16) + incarnation(16)
    //        + trust_len(2) + TRUST_DOMAIN(16)
    //        + payload_digest(32) + payload_len(8) + payload_kind(1)
    //        + media_len(2) + BINARY_MEDIA(24)
    //        + 3 absent Option<Digest> flags(3)
    //        + retention_len(2) + ReleasePermanent canonical bytes
    //        + artifact_id(32).
    let retention_len = u64::try_from(
        fgit_object_fabric::RetentionProfile::ReleasePermanent
            .encode_canonical()
            .len(),
    )
    .unwrap_or(u64::MAX);
    let header_len = 16_u64
        + 16
        + 16
        + 2
        + u64::try_from(fgit_object_fabric::artifact::storage::lfs::TRUST_DOMAIN.len())
            .unwrap_or(0)
        + 32
        + 8
        + 1
        + 2
        + u64::try_from(BINARY_MEDIA.len()).unwrap_or(0)
        + 3
        + 2
        + retention_len
        + 32;
    8_u64
        .saturating_add(4)
        .saturating_add(header_len)
        .saturating_add(object.size)
}

fn resolve_lfs_capacity_accounts(profile: &Profile, grant: &Grant) -> (PrincipalId, PrincipalId) {
    let write_account = grant
        .session(crate::IdempotencyKey::new(vec![0]).expect("single-byte key"))
        .authenticated_session()
        .map_or(grant.principal, |auth| match auth.authentication() {
            crate::AdmissionAuthentication::AgentCredential(ev) => ev.sponsor(),
            _ => auth.principal_id(),
        });
    let storage_account = grant
        .capacity_storage_account
        .or_else(|| profile.credentials.capacity_storage_account())
        .or_else(|| {
            profile
                .config
                .capacity_quota()
                .and_then(|cfg| cfg.fallback_account)
        })
        .unwrap_or(write_account);
    (storage_account, write_account)
}

fn open_lfs_capacity_store(
    profile: &Profile,
) -> Result<Option<crate::capacity_quota::CapacityQuotaStore>, Failure> {
    let Some(cfg) = profile.config.capacity_quota() else {
        return Ok(None);
    };
    crate::capacity_quota::CapacityQuotaStore::open(cfg.state_dir.clone())
        .map(Some)
        .map_err(|_| Failure::unavailable())
}

fn reserve_lfs_capacity(
    profile: &Profile,
    grant: &Grant,
    exact_delta_bytes: u64,
) -> Result<Option<crate::capacity_quota::CapacityReservationGuard>, Failure> {
    let Some(store) = open_lfs_capacity_store(profile)? else {
        return Ok(None);
    };
    let (storage_account, write_account) = resolve_lfs_capacity_accounts(profile, grant);
    store
        .reserve_exact_write_for(
            storage_account,
            write_account,
            profile.config.repository_id,
            exact_delta_bytes,
        )
        .map(Some)
        .map_err(|err| match err {
            crate::capacity_quota::CapacityQuotaError::Refused(refusal) => {
                Failure::capacity(&refusal)
            }
            crate::capacity_quota::CapacityQuotaError::Io(_) => Failure::unavailable(),
        })
}

fn record_lfs_capacity_recovery(profile: &Profile, grant: &Grant, exact_delta_bytes: u64) {
    if let Ok(Some(store)) = open_lfs_capacity_store(profile) {
        let (storage_account, _) = resolve_lfs_capacity_accounts(profile, grant);
        let _ = store.admit_exact_write(
            storage_account,
            profile.config.repository_id,
            crate::capacity_quota::StoredBytesBreakdown {
                lfs_payloads_bytes: exact_delta_bytes,
                ..Default::default()
            },
        );
    }
}

fn batch_reply(
    profile: &Profile,
    service: &Service,
    request: &protocol::Batch,
    base: &str,
    grant: &Grant,
    op: &ArtifactOperation<'_>,
    live: &dyn Fn() -> bool,
) -> Result<Vec<u8>, Failure> {
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(request.objects.len())
        .map_err(|_| Failure::unavailable())?;
    let mut inspected = 0_u64;
    for object in &request.objects {
        if !live() {
            return Err(Failure::new(Status::Timeout, "lfs_request_expired"));
        }
        if object.size > MAX_OBJECT_BYTES
            || object.size > MAX_BATCH_VERIFIED_BYTES.saturating_sub(inspected)
        {
            entries.push(object_error(*object, 413, "lfs_batch_verification_limit"));
            continue;
        }
        inspected += object.size;
        let mut present = match service.store.contains(*object, op) {
            Ok(present) => present,
            Err(ArtifactStorageError::Cancelled | ArtifactStorageError::Deadline) => {
                return Err(Failure::new(Status::Timeout, "lfs_request_expired"));
            }
            Err(_) => {
                entries.push(object_error(*object, 503, "lfs_storage_unavailable"));
                continue;
            }
        };
        if request.operation == protocol::Operation::Download && !present {
            entries.push(object_error(*object, 404, "lfs_object_not_found"));
            continue;
        }
        if request.operation == protocol::Operation::Upload
            && request.transfer == protocol::Transfer::Tus
            && !present
        {
            let exact_bytes = lfs_container_file_bytes(*object);
            let mut capacity_guard = match reserve_lfs_capacity(profile, grant, exact_bytes) {
                Ok(guard) => guard,
                Err(error) => {
                    let code = match error.status {
                        Status::BadRequest => 400,
                        Status::Forbidden => 403,
                        Status::NotFound => 404,
                        Status::Conflict => 409,
                        Status::TooLarge => 413,
                        Status::RateLimited => 429,
                        Status::Timeout => return Err(error),
                        _ => 503,
                    };
                    entries.push(object_error(*object, code, error.message));
                    continue;
                }
            };
            match service.store.begin_upload(*object, grant.principal, op) {
                Ok(state) => {
                    if state.complete {
                        if let Some(guard) = capacity_guard.take() {
                            let _ = guard.commit(crate::capacity_quota::StoredBytesBreakdown {
                                lfs_payloads_bytes: exact_bytes,
                                ..Default::default()
                            });
                        }
                    } else if let Some(guard) = capacity_guard.take() {
                        guard.release();
                    }
                    present = state.complete;
                }
                Err(error) => {
                    drop(capacity_guard);
                    let error = tus::custody_failure(error);
                    let code = match error.status {
                        Status::BadRequest => 400,
                        Status::Forbidden => 403,
                        Status::NotFound => 404,
                        Status::Conflict => 409,
                        Status::TooLarge => 413,
                        Status::RateLimited => 429,
                        Status::Timeout => return Err(error),
                        _ => 503,
                    };
                    entries.push(object_error(*object, code, error.message));
                    continue;
                }
            }
        }
        let actions = match request.operation {
            protocol::Operation::Upload if present => String::new(),
            protocol::Operation::Upload => {
                let path = format!("{base}/objects/{}/{}", object.oid, object.size);
                let upload = if request.transfer == protocol::Transfer::Tus {
                    format!("{path}/tus")
                } else {
                    path.clone()
                };
                format!(
                    ",\"actions\":{{\"upload\":{},\"verify\":{}}}",
                    action(&upload),
                    action(&format!("{path}/verify")),
                )
            }
            protocol::Operation::Download => format!(
                ",\"actions\":{{\"download\":{}}}",
                action(&format!("{base}/objects/{}/{}", object.oid, object.size)),
            ),
        };
        entries.push(format!(
            "{{\"oid\":{},\"size\":{}{actions}}}",
            quote(&object.oid.to_string()),
            object.size,
        ));
    }
    let body = format!(
        "{{\"transfer\":{},\"hash_algo\":\"sha256\",\"objects\":[{}]}}",
        quote(request.transfer.token()),
        entries.join(",")
    );
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(Failure::new(Status::TooLarge, "lfs_response_size_limit"));
    }
    Ok(body.into_bytes())
}

enum Response<'operation, 'live> {
    Bytes(&'static str, Vec<u8>),
    Tus(tus::Reply),
    Download {
        payload: VerifiedArtifactReader<'operation, 'live>,
        range: Option<(u64, u64)>,
        etag: String,
    },
    RangeUnsatisfiable {
        size: u64,
        etag: String,
    },
}

fn execute<'operation, 'live>(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    prefix: &[u8],
    reader: &mut impl Read,
    writer: &mut impl Write,
    op: &'operation ArtifactOperation<'live>,
    live: &dyn Fn() -> bool,
    local: Option<SocketAddr>,
) -> Result<Response<'operation, 'live>, Failure> {
    let request = Request::parse(envelope)?;
    let (grant, quota_bucket) = authorize_head(profile, envelope, raw_head, &request)?;
    let service = profile.lfs.as_ref().ok_or_else(Failure::unavailable)?;
    if envelope.method == "GET"
        && !matches!(request.endpoint, Endpoint::Tus(_))
        && !prefix.is_empty()
    {
        return Err(Failure::bad("lfs_download_body_not_allowed"));
    }
    // Authentication, endpoint scope, declared framing/size, and (for PUT)
    // capacity quota reservation are checked before an interim 100 Continue
    // permits the peer to send upload bytes.
    match request.endpoint {
        Endpoint::Batch => {
            if envelope.expect_continue {
                writer
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .and_then(|()| writer.flush())
                    .map_err(Failure::io)?;
            }
            let input = body::json(envelope.body, profile.http, prefix, reader, live)?;
            let batch = protocol::Batch::parse(&input).map_err(Failure::bad)?;
            if !grant.permits_lfs(batch.operation == protocol::Operation::Upload) {
                return Err(Failure::new(Status::Forbidden, "lfs_scope_not_granted"));
            }
            // Dual-scope credentials passed authorize_head on source_quota; enforce
            // the 120/min mutation quota for upload batches without throttling downloads.
            if batch.operation == protocol::Operation::Upload && quota_bucket != QuotaBucket::Write
            {
                profile
                    .quota
                    .evaluate(&grant.principal)
                    .map_err(|_| Failure::new(Status::RateLimited, "lfs_rate_limited"))?;
            }
            let origin = action_origin(profile, local)?;
            let base = format!("{origin}{}/info/lfs", request.repository_route);
            batch_reply(profile, service, &batch, &base, &grant, op, live)
                .map(|bytes| Response::Bytes(JSON_MEDIA, bytes))
        }
        Endpoint::Object(object) if envelope.method == "PUT" => {
            let already_present = service
                .store
                .contains(object, op)
                .map_err(Failure::stored)?;
            let exact_bytes = lfs_container_file_bytes(object);
            let mut capacity_guard = if already_present {
                None
            } else {
                reserve_lfs_capacity(profile, &grant, exact_bytes)?
            };
            if envelope.expect_continue {
                writer
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .and_then(|()| writer.flush())
                    .map_err(Failure::io)?;
            }
            let mut body = body::Framed::new(
                envelope.body,
                profile.http,
                object.size,
                prefix,
                reader,
                live,
            )?;
            let outcome = service
                .store
                .put(object, &mut body, op)
                .map_err(Failure::storage)?;
            if outcome == ArtifactPut::Created {
                if let Some(guard) = capacity_guard.take() {
                    let _ = guard.commit(crate::capacity_quota::StoredBytesBreakdown {
                        lfs_payloads_bytes: exact_bytes,
                        ..Default::default()
                    });
                }
            } else if let Some(guard) = capacity_guard.take() {
                guard.release();
            }
            Ok(Response::Bytes(JSON_MEDIA, Vec::new()))
        }
        Endpoint::Object(object) => {
            let selection = range::select(envelope, object)?;
            // Even an unsatisfiable range must observe authenticated, complete
            // verified custody. A missing/corrupt object is never a 206 or 416.
            let payload = service
                .store
                .open_verified(object, op)
                .map_err(Failure::stored)?;
            let etag = range::etag(object);
            let range = match selection {
                range::Selection::Full => None,
                range::Selection::Partial { start, end } => Some((start, end)),
                range::Selection::Unsatisfiable => {
                    return Ok(Response::RangeUnsatisfiable {
                        size: object.size,
                        etag,
                    });
                }
            };
            Ok(Response::Download {
                payload,
                range,
                etag,
            })
        }
        Endpoint::Verify(object) => {
            if envelope.expect_continue {
                writer
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .and_then(|()| writer.flush())
                    .map_err(Failure::io)?;
            }
            let input = body::json(envelope.body, profile.http, prefix, reader, live)?;
            if protocol::verify(&input).map_err(Failure::bad)? != object {
                return Err(Failure::bad("lfs_verify_object_mismatch"));
            }
            if !service
                .store
                .contains(object, op)
                .map_err(Failure::stored)?
            {
                return Err(Failure::not_found());
            }
            Ok(Response::Bytes(JSON_MEDIA, b"{}".to_vec()))
        }
        Endpoint::Tus(object) => tus::execute(
            profile, service, object, &grant, envelope, prefix, reader, writer, op, live,
        )
        .map(Response::Tus),
    }
}

/// Own the full LFS response. The outer ResponseWriter suppresses a second
/// response after either an error or interrupted download has started.
#[cfg(test)]
pub(super) fn serve(
    profile: &Profile,
    envelope: &Envelope<'_>,
    read_ahead: &[u8],
    reader: &mut impl Read,
    writer: &mut impl Write,
    deadline: &GitDaemonSessionDeadline,
    local: Option<SocketAddr>,
) -> Result<(), Status> {
    serve_head(
        profile,
        envelope,
        b"GET / HTTP/1.1\r\n\r\n",
        read_ahead,
        reader,
        writer,
        deadline,
        local,
    )
}

pub(super) fn serve_head(
    profile: &Profile,
    envelope: &Envelope<'_>,
    raw_head: &[u8],
    read_ahead: &[u8],
    reader: &mut impl Read,
    writer: &mut impl Write,
    deadline: &GitDaemonSessionDeadline,
    local: Option<SocketAddr>,
) -> Result<(), Status> {
    let live = || !deadline.expired();
    let op = deadline
        .remaining()
        .map_err(Failure::io)
        .and_then(|remaining| {
            ArtifactOperation::new(
                MAX_OBJECT_BYTES,
                remaining.min(Duration::from_secs(3600)),
                &live,
            )
            .map_err(Failure::storage)
        });
    let op = match op {
        Ok(op) => op,
        Err(error) => return refuse_request(writer, envelope, error),
    };
    match execute(
        profile, envelope, raw_head, read_ahead, reader, writer, &op, &live, local,
    ) {
        Ok(Response::Bytes(media, bytes)) => {
            send(writer, envelope.version, Status::Success, media, &bytes)
                .map_err(|_| Status::Unavailable)
        }
        Ok(Response::Tus(reply)) => {
            tus::send(writer, envelope.version, reply).map_err(Status::from)
        }
        // Complete verification already succeeded. Once headers start, any
        // read/write/flush failure terminates the response; no error document
        // may be appended to a partial binary payload.
        Ok(Response::Download {
            mut payload,
            range,
            etag,
        }) => send_download(writer, envelope.version, &mut payload, range, &etag, &live)
            .map_err(Status::from),
        Ok(Response::RangeUnsatisfiable { size, etag }) => {
            if !live() {
                return refuse(
                    writer,
                    envelope.version,
                    Failure::new(Status::Timeout, "lfs_request_expired"),
                );
            }
            send_unsatisfiable(writer, envelope.version, size, &etag).map_err(Status::from)?;
            Err(Status::RangeNotSatisfiable)
        }
        Err(error) => refuse_request(writer, envelope, error),
    }
}

fn refuse_request(
    writer: &mut impl Write,
    envelope: &Envelope<'_>,
    error: Failure,
) -> Result<(), Status> {
    if tus::is_route(envelope.target) {
        tus::refuse(writer, envelope, error)
    } else {
        refuse(writer, envelope.version, error)
    }
}

fn refuse(writer: &mut impl Write, version: HttpVersion, error: Failure) -> Result<(), Status> {
    let body = error
        .json_body
        .unwrap_or_else(|| format!("{{\"message\":{}}}", quote(error.message)));
    let _ = send(writer, version, error.status, JSON_MEDIA, body.as_bytes());
    Err(error.status)
}

fn send_download(
    writer: &mut impl Write,
    version: HttpVersion,
    payload: &mut VerifiedArtifactReader<'_, '_>,
    range: Option<(u64, u64)>,
    etag: &str,
    live: &dyn Fn() -> bool,
) -> io::Result<()> {
    let checkpoint = || {
        if live() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "lfs_request_expired",
            ))
        }
    };
    checkpoint()?;
    let size = payload.identity().payload_len();
    let (start, length, status, content_range) = match range {
        Some((start, end)) if start <= end && end < size => (
            start,
            end - start + 1,
            Status::PartialContent,
            format!("Content-Range: bytes {start}-{end}/{size}\r\n"),
        ),
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid verified LFS range",
            ));
        }
        None => (0, size, Status::Success, String::new()),
    };
    let mut chunk = vec![0_u8; DOWNLOAD_CHUNK_BYTES];
    // The verified reader deliberately exposes no writable descriptor or
    // unchecked seek. Skip under the original operation budget, in bounded
    // chunks, before sending success headers; resume saves network bytes.
    let mut skip = start;
    while skip != 0 {
        checkpoint()?;
        let count = payload.read(&mut chunk[..skip.min(DOWNLOAD_CHUNK_BYTES as u64) as usize])?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        skip -= count as u64;
    }
    checkpoint()?;
    send_head_extra(
        writer,
        version,
        status,
        BINARY_MEDIA,
        length,
        &format!("Accept-Ranges: bytes\r\nETag: {etag}\r\n{content_range}"),
    )?;
    let mut remaining = length;
    while remaining != 0 {
        checkpoint()?;
        let count =
            payload.read(&mut chunk[..remaining.min(DOWNLOAD_CHUNK_BYTES as u64) as usize])?;
        if count == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        checkpoint()?;
        writer.write_all(&chunk[..count])?;
        remaining -= count as u64;
        checkpoint()?;
    }
    if range.is_none() && payload.read(&mut chunk[..1])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "verified LFS payload has trailing bytes",
        ));
    }
    checkpoint()?;
    writer.flush()?;
    checkpoint()
}

fn send_unsatisfiable(
    writer: &mut impl Write,
    version: HttpVersion,
    size: u64,
    etag: &str,
) -> io::Result<()> {
    let body = b"{\"message\":\"lfs_range_not_satisfiable\"}";
    send_head_extra(
        writer,
        version,
        Status::RangeNotSatisfiable,
        JSON_MEDIA,
        body.len() as u64,
        &format!("Accept-Ranges: bytes\r\nETag: {etag}\r\nContent-Range: bytes */{size}\r\n"),
    )?;
    writer.write_all(body)?;
    writer.flush()
}

fn send(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    media: &str,
    bytes: &[u8],
) -> io::Result<()> {
    send_head(writer, version, status, media, bytes.len() as u64)?;
    writer.write_all(bytes)?;
    writer.flush()
}

fn send_head(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    media: &str,
    length: u64,
) -> io::Result<()> {
    send_head_extra(writer, version, status, media, length, "")
}

fn send_head_extra(
    writer: &mut impl Write,
    version: HttpVersion,
    status: Status,
    media: &str,
    length: u64,
    representation_headers: &str,
) -> io::Result<()> {
    let version = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    let extra = match status {
        Status::Unauthorized | Status::UnauthorizedMalformedToken => AUTHENTICATION_CHALLENGES,
        Status::RateLimited => "Retry-After: 60\r\n",
        Status::Method => "Allow: GET, POST, PUT\r\n",
        _ => "",
    };
    write!(
        writer,
        "{version} {}\r\nContent-Type: {media}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nVary: Authorization\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n{extra}{representation_headers}\r\n",
        status.line(),
        length,
    )
}
