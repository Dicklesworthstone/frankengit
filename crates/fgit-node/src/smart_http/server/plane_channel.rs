//! Dedicated loopback-only HTTP route for the signed web-plane channel
//! (`POST <repository-route>/api/v1/plane/intent`, `frankengit-epic-zy8q.25`).
//!
//! Inbound only: `fg` makes zero outbound network calls. Authentication is
//! exclusively Ed25519 signature verification over the canonical message bytes
//! against the operator-owned private key file (`--plane-keys-file`).

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::time::Instant;

use fgit_admission::AdmissionLimits;
use fgit_wire::smart_http::{
    BodyDecoder, BodyFraming, HttpError, HttpLimits, HttpVersion, head::Envelope,
};

use super::super::drive_request_while;
use super::{Profile, Status};
use crate::plane_channel::{
    MAX_SIGNED_FRAME_BYTES, PLANE_CHANNEL_RESPONSE_SCHEMA, PlaneAuditEnvelope, PlaneChannelRefusal,
    PlaneCredentialKey, PlaneKeyRing, VerifiedPlaneIntent, emit_plane_audit_log, hex_32,
    json_quote, now_epoch_seconds, verify_signed_frame, verify_signed_query_frame,
};
use crate::{GitDaemonSessionDeadline, GitDaemonSessionWorkScaling, OneNode};

const ROUTE_SUFFIX: &[u8] = b"/api/v1/plane/intent";
const QUERY_ROUTE_SUFFIX: &[u8] = b"/api/v1/plane/query";

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(sha) => sha,
    None => concat!("dev-", env!("CARGO_PKG_VERSION")),
};

/// Match either typed mutation or capability-gated read on the same channel.
#[must_use]
pub(super) fn is_route(target: &str, repository_route: &[u8]) -> bool {
    let path = target.split('?').next().unwrap_or("");
    path.as_bytes()
        .strip_prefix(repository_route)
        .is_some_and(|suffix| suffix == ROUTE_SUFFIX || suffix == QUERY_ROUTE_SUFFIX)
}

/// Handle one inbound signed plane channel HTTP request on the loopback listener.
///
/// When `hide_unauthenticated_as_unauthorized` is `true` (a canonically
/// `Private` repository), every refusal before Ed25519 signature verification
/// succeeds returns `Err(Status::Unauthorized)` without writing plane-specific
/// JSON so unauthenticated probes match an absent repository route byte-for-byte.
pub(super) fn serve(
    profile: &Profile,
    envelope: &Envelope<'_>,
    read_ahead: &[u8],
    reader: &mut impl Read,
    writer: &mut impl Write,
    local: Option<SocketAddr>,
    hide_unauthenticated_as_unauthorized: bool,
) -> Result<(), Status> {
    let started = Instant::now();

    if !local.is_some_and(|addr| addr.ip().is_loopback()) {
        let audit = PlaneAuditEnvelope::default();
        emit_plane_audit_log(
            BUILD_SHA,
            &audit,
            "refused",
            Some("non_loopback_listener"),
            started,
        );
        if hide_unauthenticated_as_unauthorized {
            return Err(Status::Unauthorized);
        }
        let body = format!(
            "{{\"schema\":{},\"outcome\":\"refused\",\"refusal_cause\":\"non_loopback_listener\",\"error\":\"plane channel requires a loopback listener\"}}",
            json_quote(PLANE_CHANNEL_RESPONSE_SCHEMA),
        );
        let _ = write_json_response(writer, envelope.version, 403, "403 Forbidden", &body);
        return Ok(());
    }

    let Some(plane_cfg) = profile.config.plane_channel() else {
        return Err(if hide_unauthenticated_as_unauthorized {
            Status::Unauthorized
        } else {
            Status::NotFound
        });
    };

    if envelope.method != "POST" {
        return Err(if hide_unauthenticated_as_unauthorized {
            Status::Unauthorized
        } else {
            Status::Method
        });
    }

    if envelope.target.contains('?') {
        let refusal = PlaneChannelRefusal::MalformedMessage {
            detail: "query string is not permitted on plane channel route".to_owned(),
        };
        if hide_unauthenticated_as_unauthorized {
            emit_plane_audit_log(
                BUILD_SHA,
                &PlaneAuditEnvelope::default(),
                "refused",
                Some(refusal.cause_code()),
                started,
            );
            return Err(Status::Unauthorized);
        }
        return finish_refusal(
            writer,
            envelope.version,
            &PlaneAuditEnvelope::default(),
            &refusal,
            started,
        );
    }

    // Check declared body length before reading a single additional byte.
    match envelope.body {
        BodyFraming::ContentLength(n) if n > MAX_SIGNED_FRAME_BYTES as u64 => {
            let refusal = PlaneChannelRefusal::OversizedBody {
                observed: usize::try_from(n).unwrap_or(usize::MAX),
                limit: MAX_SIGNED_FRAME_BYTES,
            };
            if hide_unauthenticated_as_unauthorized {
                emit_plane_audit_log(
                    BUILD_SHA,
                    &PlaneAuditEnvelope::default(),
                    "refused",
                    Some(refusal.cause_code()),
                    started,
                );
                return Err(Status::Unauthorized);
            }
            return finish_refusal(
                writer,
                envelope.version,
                &PlaneAuditEnvelope::default(),
                &refusal,
                started,
            );
        }
        BodyFraming::Empty | BodyFraming::ContentLength(0) => {
            let refusal = PlaneChannelRefusal::MalformedMessage {
                detail: "empty plane channel body".to_owned(),
            };
            if hide_unauthenticated_as_unauthorized {
                emit_plane_audit_log(
                    BUILD_SHA,
                    &PlaneAuditEnvelope::default(),
                    "refused",
                    Some(refusal.cause_code()),
                    started,
                );
                return Err(Status::Unauthorized);
            }
            return finish_refusal(
                writer,
                envelope.version,
                &PlaneAuditEnvelope::default(),
                &refusal,
                started,
            );
        }
        _ => {}
    }

    let raw_frame = match read_bounded_frame(read_ahead, reader, envelope.body, profile.http) {
        Ok(bytes) => bytes,
        Err(refusal) => {
            if hide_unauthenticated_as_unauthorized {
                emit_plane_audit_log(
                    BUILD_SHA,
                    &PlaneAuditEnvelope::default(),
                    "refused",
                    Some(refusal.cause_code()),
                    started,
                );
                return Err(Status::Unauthorized);
            }
            return finish_refusal(
                writer,
                envelope.version,
                &PlaneAuditEnvelope::default(),
                &refusal,
                started,
            );
        }
    };

    let audit = PlaneAuditEnvelope::from_raw_frame(&raw_frame);

    let keyring = match PlaneKeyRing::load_file(
        &plane_cfg.keys_file,
        profile.config.tenant_id,
        profile.config.repository_id,
    ) {
        Ok(ring) => ring,
        Err(detail) => {
            let refusal = PlaneChannelRefusal::Unavailable { detail };
            if hide_unauthenticated_as_unauthorized {
                eprintln!("plane channel unavailable on private repository");
                emit_plane_audit_log(
                    BUILD_SHA,
                    &audit,
                    "refused",
                    Some(refusal.cause_code()),
                    started,
                );
                return Err(Status::Unavailable);
            }
            return finish_refusal(writer, envelope.version, &audit, &refusal, started);
        }
    };

    let now = match now_epoch_seconds() {
        Ok(t) => t,
        Err(refusal) => {
            if hide_unauthenticated_as_unauthorized {
                emit_plane_audit_log(
                    BUILD_SHA,
                    &audit,
                    "refused",
                    Some(refusal.cause_code()),
                    started,
                );
                return Err(Status::Unavailable);
            }
            return finish_refusal(writer, envelope.version, &audit, &refusal, started);
        }
    };

    if envelope.target.as_bytes().ends_with(QUERY_ROUTE_SUFFIX) {
        return serve_query(
            profile, envelope, writer, &raw_frame, &keyring, now, started,
        );
    }

    // Authenticate Ed25519 signature, validity window, intent capability, staged file,
    // and body framing BEFORE booting `OneNode` so unauthenticated or invalid requests
    // never pay node startup or runtime allocation cost.
    let verified =
        match verify_signed_frame(&raw_frame, &keyring, plane_cfg.staging_root.as_deref(), now) {
            Ok(verified) => verified,
            Err(refusal) => {
                if hide_unauthenticated_as_unauthorized {
                    emit_plane_audit_log(
                        BUILD_SHA,
                        &audit,
                        "refused",
                        Some(refusal.cause_code()),
                        started,
                    );
                    return Err(Status::Unauthorized);
                }
                return finish_refusal(writer, envelope.version, &audit, &refusal, started);
            }
        };

    // Non-secret operations, especially logout and revocation, must not depend
    // on the minting key being present or readable. Load it only after the signed
    // sender has been authorized for a credential-creating intent.
    let credential_key = if matches!(
        &verified.intent,
        VerifiedPlaneIntent::StartAccountSession(_)
            | VerifiedPlaneIntent::CreateAccountToken(_)
            | VerifiedPlaneIntent::CreateAgentCredential(_)
    ) {
        let Some(path) = plane_cfg.credential_key_file.as_deref() else {
            return finish_refusal(
                writer,
                envelope.version,
                &audit,
                &PlaneChannelRefusal::CredentialKeyUnavailable,
                started,
            );
        };
        match PlaneCredentialKey::load(path) {
            Ok(key) => Some(key),
            Err(detail) => {
                return finish_refusal(
                    writer,
                    envelope.version,
                    &audit,
                    &PlaneChannelRefusal::Unavailable { detail },
                    started,
                );
            }
        }
    } else {
        None
    };

    let mut node = match OneNode::open_existing(profile.config.clone()) {
        Ok(node) => node,
        Err(err) => {
            let refusal = PlaneChannelRefusal::Unavailable {
                detail: err.to_string(),
            };
            return finish_refusal(writer, envelope.version, &audit, &refusal, started);
        }
    };
    if let Err(err) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        let refusal = PlaneChannelRefusal::Unavailable {
            detail: err.to_string(),
        };
        return finish_refusal(writer, envelope.version, &audit, &refusal, started);
    }

    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let request_ctx = node.session_request_context(&deadline);
    let result = drive_request_while(
        &node,
        &request_ctx,
        async {
            match credential_key.as_ref() {
                Some(key) => {
                    node.admit_verified_plane_message_with_credential_key_in(
                        &request_ctx,
                        verified,
                        AdmissionLimits::default(),
                        key,
                    )
                    .await
                }
                None => {
                    node.admit_verified_plane_message_in(
                        &request_ctx,
                        verified,
                        AdmissionLimits::default(),
                    )
                    .await
                }
            }
        },
        &mut || !deadline.expired(),
    );
    let cleanup = node.shutdown();

    match result {
        Ok(receipt) => {
            if let Err(err) = cleanup {
                let refusal = PlaneChannelRefusal::Unavailable {
                    detail: format!("node shutdown failed after plane admission: {err}"),
                };
                return finish_refusal(writer, envelope.version, &audit, &refusal, started);
            }
            let accepted_audit = PlaneAuditEnvelope {
                key_id: receipt.key_id.clone(),
                sequence: receipt.sequence,
                intent_kind: receipt.intent_kind.wire_name().to_owned(),
                message_sha256: receipt.message_sha256,
                staged_bytes: receipt.staged_bytes,
            };
            emit_plane_audit_log(BUILD_SHA, &accepted_audit, "accepted", None, started);
            let idemp_str = std::str::from_utf8(receipt.idempotency_key.as_bytes()).unwrap_or("");
            let credential_json = receipt
                .credential
                .as_ref()
                .map_or_else(String::new, |credential| {
                    format!(",\"credential\":{}", credential.response_json())
                });
            let body = format!(
                concat!(
                    "{{\"schema\":{},\"outcome\":\"accepted\",\"key_id\":{},\"sequence\":{},",
                    "\"intent_kind\":{},\"message_sha256\":{},\"staged_bytes\":{},",
                    "\"tx_id\":{},\"idempotency_key\":{}{}}}"
                ),
                json_quote(PLANE_CHANNEL_RESPONSE_SCHEMA),
                json_quote(&receipt.key_id),
                receipt.sequence,
                json_quote(receipt.intent_kind.wire_name()),
                json_quote(&hex_32(&receipt.message_sha256)),
                receipt.staged_bytes,
                json_quote(&receipt.tx_id.to_string()),
                json_quote(idemp_str),
                credential_json,
            );
            write_json_response(writer, envelope.version, 200, "200 OK", &body)
                .map_err(|_| Status::Unavailable)?;
            Ok(())
        }
        Err(refusal) => {
            if let Err(err) = cleanup {
                super::log_cleanup(&err);
            }
            finish_refusal(writer, envelope.version, &audit, &refusal, started)
        }
    }
}

/// Queries share listener, file, framing and cancellation bounds with intents,
/// while bypassing every staging, minting and canonical publication path.
fn serve_query(
    profile: &Profile,
    envelope: &Envelope<'_>,
    writer: &mut impl Write,
    raw_frame: &[u8],
    keyring: &PlaneKeyRing,
    now: u64,
    started: Instant,
) -> Result<(), Status> {
    let mut audit = PlaneAuditEnvelope::default();
    audit.message_sha256 = fgit_crypto::sha256_digest(raw_frame);
    let verified = match verify_signed_query_frame(raw_frame, keyring, now) {
        Ok(query) => query,
        Err(refusal) => return finish_refusal(writer, envelope.version, &audit, &refusal, started),
    };
    audit.key_id = verified.message().key_id.clone();
    audit.intent_kind = verified.kind().wire_name().to_owned();
    let mut node = match OneNode::open_existing(profile.config.clone()) {
        Ok(node) => node,
        Err(error) => {
            return finish_refusal(
                writer,
                envelope.version,
                &audit,
                &PlaneChannelRefusal::Unavailable {
                    detail: error.to_string(),
                },
                started,
            );
        }
    };
    if let Err(error) = node.bring_into_service_at_current_head() {
        let _ = node.shutdown();
        return finish_refusal(
            writer,
            envelope.version,
            &audit,
            &PlaneChannelRefusal::Unavailable {
                detail: error.to_string(),
            },
            started,
        );
    }
    let deadline = GitDaemonSessionDeadline::new(
        node.git_daemon_session_timeout,
        GitDaemonSessionWorkScaling::FLAT,
    );
    let request = node.session_request_context(&deadline);
    let result = drive_request_while(
        &node,
        &request,
        node.read_verified_plane_query_in(&request, &verified),
        &mut || !deadline.expired(),
    );
    let cleanup = node.shutdown();
    match result {
        Ok(receipt) => {
            if let Err(error) = cleanup {
                return finish_refusal(
                    writer,
                    envelope.version,
                    &audit,
                    &PlaneChannelRefusal::Unavailable {
                        detail: format!("node shutdown failed after query: {error}"),
                    },
                    started,
                );
            }
            emit_plane_audit_log(BUILD_SHA, &audit, "read", None, started);
            write_json_response(
                writer,
                envelope.version,
                200,
                "200 OK",
                receipt.response_json(),
            )
            .map_err(|_| Status::Unavailable)
        }
        Err(refusal) => {
            if let Err(error) = cleanup {
                super::log_cleanup(&error);
            }
            finish_refusal(writer, envelope.version, &audit, &refusal, started)
        }
    }
}

fn finish_refusal(
    writer: &mut impl Write,
    version: HttpVersion,
    audit: &PlaneAuditEnvelope,
    refusal: &PlaneChannelRefusal,
    started: Instant,
) -> Result<(), Status> {
    let cause = refusal.cause_code();
    let outcome = if matches!(refusal, PlaneChannelRefusal::TerminalIntentRefused { .. }) {
        "terminal_refused"
    } else {
        "refused"
    };
    emit_plane_audit_log(BUILD_SHA, audit, outcome, Some(cause), started);
    // Never disclose internal host filesystem paths or authority internals in HTTP JSON
    // responses for `Unavailable`; log details only to operator stderr.
    let public_error = match refusal {
        PlaneChannelRefusal::Unavailable { detail } => {
            eprintln!("plane channel unavailable: {detail}");
            "plane channel unavailable".to_owned()
        }
        other => other.to_string(),
    };
    let body = match refusal {
        PlaneChannelRefusal::TerminalIntentRefused { tx_id, code } => format!(
            concat!(
                "{{\"schema\":{},\"outcome\":\"terminal_refused\",\"refusal_cause\":{},",
                "\"refusal_code\":{},\"tx_id\":{},\"key_id\":{},\"sequence\":{},",
                "\"intent_kind\":{},\"message_sha256\":{},\"error\":{}}}"
            ),
            json_quote(PLANE_CHANNEL_RESPONSE_SCHEMA),
            json_quote(cause),
            json_quote(&format!("{code:?}")),
            json_quote(&tx_id.to_string()),
            json_quote(&audit.key_id),
            json_quote(&audit.sequence.to_string()),
            json_quote(&audit.intent_kind),
            json_quote(&hex_32(&audit.message_sha256)),
            json_quote(&public_error),
        ),
        _ => format!(
            "{{\"schema\":{},\"outcome\":\"refused\",\"refusal_cause\":{},\"error\":{}}}",
            json_quote(PLANE_CHANNEL_RESPONSE_SCHEMA),
            json_quote(cause),
            json_quote(&public_error),
        ),
    };
    let (code, line) = status_line_for(refusal.http_status_code());
    write_json_response(writer, version, code, line, &body).map_err(|_| Status::Unavailable)?;
    Ok(())
}

fn read_bounded_frame(
    read_ahead: &[u8],
    reader: &mut impl Read,
    framing: BodyFraming,
    http_limits: HttpLimits,
) -> Result<Vec<u8>, PlaneChannelRefusal> {
    let limits = HttpLimits {
        max_body_bytes: MAX_SIGNED_FRAME_BYTES as u64,
        max_body_wire_bytes: (MAX_SIGNED_FRAME_BYTES + 4096) as u64,
        max_chunks: http_limits.max_chunks.min(256),
        ..http_limits
    };
    let mut decoder = BodyDecoder::new(framing, limits).map_err(|e| match e {
        HttpError::BodyTooLarge | HttpError::WireBudgetExceeded | HttpError::TooManyChunks => {
            PlaneChannelRefusal::OversizedBody {
                observed: MAX_SIGNED_FRAME_BYTES + 1,
                limit: MAX_SIGNED_FRAME_BYTES,
            }
        }
        other => PlaneChannelRefusal::MalformedMessage {
            detail: other.to_string(),
        },
    })?;

    let mut out = Vec::new();
    if !read_ahead.is_empty() {
        feed_decoder(&mut decoder, &mut out, read_ahead)?;
    }

    let mut buf = [0_u8; 4096];
    while !decoder.is_complete() {
        let n = loop {
            match reader.read(&mut buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    return Err(PlaneChannelRefusal::MalformedMessage {
                        detail: format!("read plane HTTP body: {e}"),
                    });
                }
            }
        };
        if n == 0 {
            break;
        }
        feed_decoder(&mut decoder, &mut out, &buf[..n])?;
    }

    decoder.finish().map_err(|e| match e {
        HttpError::BodyTooLarge | HttpError::WireBudgetExceeded | HttpError::TooManyChunks => {
            PlaneChannelRefusal::OversizedBody {
                observed: out.len(),
                limit: MAX_SIGNED_FRAME_BYTES,
            }
        }
        other => PlaneChannelRefusal::MalformedMessage {
            detail: other.to_string(),
        },
    })?;

    Ok(out)
}

fn feed_decoder(
    decoder: &mut BodyDecoder,
    out: &mut Vec<u8>,
    chunk: &[u8],
) -> Result<(), PlaneChannelRefusal> {
    let mut cursor = 0;
    while cursor < chunk.len() && !decoder.is_complete() {
        let step = decoder.push(&chunk[cursor..]).map_err(|e| match e {
            HttpError::BodyTooLarge | HttpError::WireBudgetExceeded | HttpError::TooManyChunks => {
                PlaneChannelRefusal::OversizedBody {
                    observed: out.len().saturating_add(chunk.len()),
                    limit: MAX_SIGNED_FRAME_BYTES,
                }
            }
            other => PlaneChannelRefusal::MalformedMessage {
                detail: other.to_string(),
            },
        })?;
        if step.consumed == 0 {
            return Err(PlaneChannelRefusal::MalformedMessage {
                detail: "incomplete plane HTTP body".to_owned(),
            });
        }
        let next_len = out.len().saturating_add(step.data.len());
        if next_len > MAX_SIGNED_FRAME_BYTES {
            return Err(PlaneChannelRefusal::OversizedBody {
                observed: next_len,
                limit: MAX_SIGNED_FRAME_BYTES,
            });
        }
        out.extend_from_slice(step.data);
        cursor += step.consumed;
    }
    if cursor < chunk.len() {
        return Err(PlaneChannelRefusal::MalformedMessage {
            detail: "trailing bytes after declared plane HTTP body".to_owned(),
        });
    }
    Ok(())
}

const fn status_line_for(code: u16) -> (u16, &'static str) {
    match code {
        200 => (200, "200 OK"),
        400 => (400, "400 Bad Request"),
        401 => (401, "401 Unauthorized"),
        403 => (403, "403 Forbidden"),
        409 => (409, "409 Conflict"),
        413 => (413, "413 Content Too Large"),
        422 => (422, "422 Unprocessable Content"),
        _ => (503, "503 Service Unavailable"),
    }
}

fn write_json_response(
    writer: &mut impl Write,
    version: HttpVersion,
    _code: u16,
    status_line: &str,
    body: &str,
) -> io::Result<()> {
    let proto = match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    };
    write!(
        writer,
        "{proto} {status_line}\r\n\
         Content-Type: application/json\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n{}",
        body.len(),
        body
    )?;
    writer.flush()
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use fgit_types::{CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, RefusalCode, TxId};

    fn tx_id() -> TxId {
        TxId::from_digest(
            DigestAlgorithmId::try_new(1).unwrap(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[0x51; 32]).unwrap(),
        )
    }

    fn response(refusal: &PlaneChannelRefusal) -> String {
        let audit = PlaneAuditEnvelope {
            key_id: "hosted".to_owned(),
            sequence: 9_007_199_254_740_993,
            intent_kind: "start_account_session".to_owned(),
            message_sha256: [0x52; 32],
            staged_bytes: 0,
        };
        let mut output = Vec::new();
        finish_refusal(
            &mut output,
            HttpVersion::Http11,
            &audit,
            refusal,
            Instant::now(),
        )
        .unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn terminal_receipt_binds_the_exact_frame_and_preserves_large_sequence() {
        let output = response(&PlaneChannelRefusal::TerminalIntentRefused {
            tx_id: tx_id(),
            code: RefusalCode::EvidenceStale,
        });
        assert!(output.starts_with("HTTP/1.1 409 Conflict\r\n"));
        assert!(output.contains("Cache-Control: no-store\r\n"));
        let body = output.split_once("\r\n\r\n").unwrap().1;
        crate::account_export::format::parse_json(body.as_bytes()).unwrap();
        for field in [
            "\"outcome\":\"terminal_refused\"".to_owned(),
            "\"refusal_cause\":\"terminal_intent_refused\"".to_owned(),
            "\"refusal_code\":\"EvidenceStale\"".to_owned(),
            "\"key_id\":\"hosted\"".to_owned(),
            "\"sequence\":\"9007199254740993\"".to_owned(),
            "\"intent_kind\":\"start_account_session\"".to_owned(),
            format!("\"message_sha256\":{}", json_quote(&hex_32(&[0x52; 32]))),
            format!("\"tx_id\":{}", json_quote(&tx_id().to_string())),
        ] {
            assert!(body.contains(&field), "missing {field}");
        }
        assert!(!body.contains("\"credential\""));
    }

    #[test]
    fn preflight_replay_and_transport_refusals_never_claim_terminal_knowledge() {
        for refusal in [
            PlaneChannelRefusal::IntentRefused {
                code: RefusalCode::EvidenceStale,
            },
            PlaneChannelRefusal::Replayed {
                sequence: 1,
                high_water: 1,
            },
            PlaneChannelRefusal::Expired {
                now: 10,
                expires_at: 9,
            },
            PlaneChannelRefusal::Unavailable {
                detail: "/private/operator/path".to_owned(),
            },
        ] {
            let output = response(&refusal);
            let body = output.split_once("\r\n\r\n").unwrap().1;
            assert!(body.contains("\"outcome\":\"refused\""));
            assert!(!body.contains("terminal_refused"));
            assert!(!body.contains("\"tx_id\""));
            assert!(!body.contains("\"message_sha256\""));
            assert!(!body.contains("/private/operator/path"));
        }
    }
}
