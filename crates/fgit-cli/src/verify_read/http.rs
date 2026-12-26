//! A closed, deadline-bound client for the existing loopback HTTP service.
//! Credentials cannot leave the explicitly selected numeric loopback endpoint.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::{Duration, Instant};

use fgit_types::RepositoryAuthorityHeadId;
use fgit_verified_read::blob::MAX_VERIFIED_BLOB_FRAME_BYTES;

use super::options::{Options, Url};
use super::{Error, head_token, hex};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;
const MAX_HEAD_CHAIN_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEAD_CHAIN_BODIES: usize = fgit_node::MAX_VERIFIED_HEAD_CHAIN_HOPS;
const MAX_SINGLE_HEAD_BODY_BYTES: usize = 8 * 1024;
/// Dedicated JSON parser limits for `authority_head_chain` responses so full
/// 256-hop payloads (~300 KiB to 4 MiB) are accepted instead of failing at
/// `fgit_schema::json::REQUEST_LIMITS` (64 KiB).
const HEAD_CHAIN_JSON_LIMITS: fgit_schema::json::Limits = fgit_schema::json::Limits {
    input: MAX_HEAD_CHAIN_BODY_BYTES,
    depth: 8,
    nodes: 16 + MAX_HEAD_CHAIN_BODIES,
    items: MAX_HEAD_CHAIN_BODIES,
    string: MAX_SINGLE_HEAD_BODY_BYTES * 2,
};
// Match the bounded request profile in fgit_wire::smart_http::HttpLimits.
// Hex-encoded byte paths may reach this transport limit before their native
// 4,096-byte path limit; file verification retains the full native limit.
const MAX_TARGET_BYTES: usize = 4096;
const MEDIA_TYPE: &str = "application/vnd.frankengit.verified-blob";

/// Outcome of asking the HTTP server for the intermediate canonical
/// `RepositoryAuthorityHeadBody` chain `(from_head, to_head]`.
pub(super) enum HeadChainFetch {
    /// Ordered canonical body bytes from `from_head + 1` up to `to_head`.
    /// The client still verifies every body through `enforce_head_floor_with_profile`.
    Chain(Vec<Vec<u8>>),
    /// Server reported that `to_head` does not descend from `from_head`.
    Forked(String),
    /// Server could not supply the chain (unsupported endpoint, pruned gap, or offline mode).
    Unavailable(String),
}

fn remaining(deadline: Instant) -> Result<Duration, Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| {
            Error::new(
                "deadline_exceeded",
                "HTTP proof fetch exceeded the command deadline",
            )
        })
}

pub(super) fn fetch(
    url: &Url,
    token: &str,
    options: &Options,
    deadline: Instant,
) -> Result<Vec<u8>, Error> {
    let target = request_target(url, options)?;
    let mut stream = TcpStream::connect_timeout(&url.address, remaining(deadline)?)
        .map_err(|error| Error::new("http_connect", error.to_string()))?;
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nAccept: {MEDIA_TYPE}\r\nUser-Agent: FrankenGit/0.0.1\r\nConnection: close\r\n\r\n",
        url.address, token
    );
    stream
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(|error| Error::new("http_deadline", error.to_string()))?;
    let result = (|| {
        stream
            .write_all(request.as_bytes())
            .map_err(|error| Error::new("http_write", error.to_string()))?;
        read_response(&mut stream, deadline)
    })();
    // Closing the owned stream is the end of this read-only operation. It does
    // not imply anything about a mutation because no transaction was created.
    let _ = stream.shutdown(Shutdown::Both);
    result
}

pub(super) fn fetch_head_chain(
    url: &Url,
    token: &str,
    from_head: RepositoryAuthorityHeadId,
    to_head: RepositoryAuthorityHeadId,
    deadline: Instant,
) -> HeadChainFetch {
    let target = format!(
        "{}/api/v1/source/head-chain?from_head={}&to_head={}",
        url.route,
        head_token(from_head),
        head_token(to_head)
    );
    if target.len() > MAX_TARGET_BYTES {
        return HeadChainFetch::Unavailable(
            "head-chain HTTP target exceeded the 4,096-byte limit".to_owned(),
        );
    }
    let Ok(timeout) = remaining(deadline) else {
        return HeadChainFetch::Unavailable("command deadline expired".to_owned());
    };
    let Ok(mut stream) = TcpStream::connect_timeout(&url.address, timeout) else {
        return HeadChainFetch::Unavailable("could not connect to head-chain endpoint".to_owned());
    };
    let request = format!(
        "GET {target} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nAccept: application/json\r\nUser-Agent: FrankenGit/0.0.1\r\nConnection: close\r\n\r\n",
        url.address
    );
    let outcome = (|| {
        let write_timeout = remaining(deadline).ok()?;
        stream.set_write_timeout(Some(write_timeout)).ok()?;
        stream.write_all(request.as_bytes()).ok()?;
        read_head_chain_response(&mut stream, deadline)
    })();
    let _ = stream.shutdown(Shutdown::Both);
    outcome.unwrap_or_else(|| {
        HeadChainFetch::Unavailable("server did not supply a valid head-chain response".to_owned())
    })
}

fn read_head_chain_response(stream: &mut TcpStream, deadline: Instant) -> Option<HeadChainFetch> {
    let mut received = Vec::new();
    let header_end = loop {
        if let Some(position) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            if position + 4 > MAX_HEADER_BYTES {
                return None;
            }
            break position + 4;
        }
        if received.len() >= MAX_HEADER_BYTES {
            return None;
        }
        let mut chunk = [0_u8; 1024];
        let length = read(stream, &mut chunk, deadline).ok()?;
        if length == 0 {
            return None;
        }
        received.extend_from_slice(&chunk[..length]);
    };
    let text = std::str::from_utf8(&received[..header_end - 4]).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return None;
    }
    let status_code = parts.next()?;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = value.trim().parse::<usize>().ok();
        }
    }
    if status_code != "200" {
        let error_body = read_error_body(stream, &received[header_end..], content_length, deadline);
        let server_code = extract_server_error_code(&error_body);
        return match server_code.as_deref() {
            Some("head_chain_forked") => Some(HeadChainFetch::Forked(
                "server reported head_chain_forked (offered head does not descend from recorded floor)"
                    .to_owned(),
            )),
            Some(other) => Some(HeadChainFetch::Unavailable(format!(
                "server returned HTTP {status_code} ({other})"
            ))),
            None => Some(HeadChainFetch::Unavailable(format!(
                "server returned HTTP {status_code} from head-chain endpoint"
            ))),
        };
    }
    let expected_len = content_length?;
    if expected_len > MAX_HEAD_CHAIN_BODY_BYTES {
        return Some(HeadChainFetch::Unavailable(
            "head-chain response exceeded byte limit".to_owned(),
        ));
    }
    let suffix = &received[header_end..];
    if suffix.len() > expected_len {
        return None;
    }
    let mut body = Vec::new();
    body.try_reserve_exact(expected_len).ok()?;
    body.extend_from_slice(suffix);
    let mut chunk = vec![0_u8; 64 * 1024];
    while body.len() < expected_len {
        let wanted = (expected_len - body.len()).min(chunk.len());
        let n = read(stream, &mut chunk[..wanted], deadline).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    parse_head_chain_json(&body)
}

fn parse_head_chain_json(body: &[u8]) -> Option<HeadChainFetch> {
    let parsed = fgit_schema::json::parse_with(body, HEAD_CHAIN_JSON_LIMITS).ok()?;
    let fgit_schema::json::Value::Object(map) = parsed else {
        return None;
    };
    if !matches!(
        map.get("type"),
        Some(fgit_schema::json::Value::String(kind)) if kind == "authority_head_chain"
    ) {
        return None;
    }
    let Some(fgit_schema::json::Value::Array(items)) = map.get("bodies_hex") else {
        return None;
    };
    if items.len() > MAX_HEAD_CHAIN_BODIES {
        return Some(HeadChainFetch::Unavailable(
            "head-chain response exceeded hop limit".to_owned(),
        ));
    }
    let mut raw_bodies = Vec::with_capacity(items.len());
    for item in items {
        let fgit_schema::json::Value::String(encoded) = item else {
            return None;
        };
        let bytes = decode_lowercase_hex(encoded, MAX_SINGLE_HEAD_BODY_BYTES)?;
        raw_bodies.push(bytes);
    }
    Some(HeadChainFetch::Chain(raw_bodies))
}

fn decode_lowercase_hex(text: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if text.is_empty() || !text.len().is_multiple_of(2) || text.len() > max_bytes * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let hi = match pair[0] {
            b'0'..=b'9' => pair[0] - b'0',
            b'a'..=b'f' => pair[0] - b'a' + 10,
            _ => return None,
        };
        let lo = match pair[1] {
            b'0'..=b'9' => pair[1] - b'0',
            b'a'..=b'f' => pair[1] - b'a' + 10,
            _ => return None,
        };
        out.push((hi << 4) | lo);
    }
    Some(out)
}

pub(super) fn request_target(url: &Url, options: &Options) -> Result<String, Error> {
    let target = format!(
        "{}/api/v1/source/verified-blob?ref_hex={}&path_hex={}&expected_head={}",
        url.route,
        hex(options.reference.as_bytes()),
        hex(&options.path),
        head_token(options.head)
    );
    if target.len() > MAX_TARGET_BYTES {
        return Err(Error::new(
            "http_target_limit",
            "encoded proof request target exceeds the 4,096-byte HTTP profile; use a canonical proof file for larger native paths",
        ));
    }
    Ok(target)
}

fn read(stream: &mut TcpStream, bytes: &mut [u8], deadline: Instant) -> Result<usize, Error> {
    stream
        .set_read_timeout(Some(remaining(deadline)?))
        .map_err(|error| Error::new("http_deadline", error.to_string()))?;
    stream
        .read(bytes)
        .map_err(|error| Error::new("http_read", error.to_string()))
}

fn read_response(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, Error> {
    let mut received = Vec::new();
    let header_end = loop {
        if let Some(position) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            if position + 4 > MAX_HEADER_BYTES {
                return Err(Error::new(
                    "http_framing",
                    "response headers exceed the byte limit",
                ));
            }
            break position + 4;
        }
        if received.len() >= MAX_HEADER_BYTES {
            return Err(Error::new(
                "http_framing",
                "response headers exceed the byte limit",
            ));
        }
        let mut chunk = [0; 1024];
        let length = read(stream, &mut chunk, deadline)?;
        if length == 0 {
            return Err(Error::new("http_framing", "truncated response headers"));
        }
        received.extend_from_slice(&chunk[..length]);
    };
    let length = match parse_response_head(&received[..header_end])? {
        ResponseHead::Ok { length } => length,
        ResponseHead::ErrorStatus {
            code,
            content_length,
        } => {
            let error_body =
                read_error_body(stream, &received[header_end..], content_length, deadline);
            let server_code = extract_server_error_code(&error_body);
            let detail = describe_http_error(&code, server_code.as_deref(), &error_body);
            return Err(Error::with_server_code("http_status", server_code, detail));
        }
    };
    let suffix = &received[header_end..];
    if suffix.len() > length {
        return Err(Error::new(
            "http_framing",
            "bytes follow the declared proof envelope",
        ));
    }
    let mut body = Vec::new();
    body.try_reserve_exact(length)
        .map_err(|_| Error::new("resource_limit", "cannot reserve bounded proof frame"))?;
    body.extend_from_slice(suffix);
    let mut chunk = vec![0_u8; 64 * 1024];
    while body.len() < length {
        let wanted = (length - body.len()).min(chunk.len());
        let read = read(stream, &mut chunk[..wanted], deadline)?;
        if read == 0 {
            return Err(Error::new("http_framing", "truncated proof envelope"));
        }
        body.extend_from_slice(&chunk[..read]);
    }
    if read(stream, &mut chunk[..1], deadline)? != 0 {
        return Err(Error::new(
            "http_framing",
            "bytes follow the declared proof envelope",
        ));
    }
    Ok(body)
}

enum ResponseHead {
    Ok {
        length: usize,
    },
    ErrorStatus {
        code: String,
        content_length: Option<usize>,
    },
}

fn read_error_body(
    stream: &mut TcpStream,
    suffix: &[u8],
    content_length: Option<usize>,
    deadline: Instant,
) -> Vec<u8> {
    let limit = content_length
        .unwrap_or(MAX_ERROR_BODY_BYTES)
        .min(MAX_ERROR_BODY_BYTES);
    let mut body = Vec::new();
    let take = suffix.len().min(limit);
    body.extend_from_slice(&suffix[..take]);
    let mut chunk = [0_u8; 1024];
    while body.len() < limit {
        let wanted = (limit - body.len()).min(chunk.len());
        match read(stream, &mut chunk[..wanted], deadline) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body
}

fn safe_server_code(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        Some(raw.to_owned())
    } else {
        None
    }
}

fn extract_server_error_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?.trim();
    if !text.starts_with('{') {
        return None;
    }
    let parsed = fgit_schema::json::parse(text.as_bytes()).ok()?;
    let fgit_schema::json::Value::Object(map) = parsed else {
        return None;
    };
    let fgit_schema::json::Value::String(code) = map.get("code")? else {
        return None;
    };
    safe_server_code(code)
}

fn describe_http_error(http_code: &str, server_code: Option<&str>, body: &[u8]) -> String {
    match server_code {
        Some("verified_blob_layout_unavailable") => format!(
            "proof endpoint returned HTTP {http_code} (reason: verified_blob_layout_unavailable): repository --root-layout is legacy, which cannot publish verified-blob or ref-membership proofs; initialize a new repository with `fg init <storage-root> <tenant-id> <repository-id> --root-layout ref-merkle-v2` (or `--root-layout authority-object-merkle-v2`) and import or push your history; path absence is not proven in any layout yet; no proof or head pin was accepted"
        ),
        Some("snapshot_moved") => format!(
            "proof endpoint returned HTTP {http_code} (reason: snapshot_moved): field --trusted-head is a stale historical authority head superseded by a newer head on the server; obtain the current head independently (for example via `fg at <storage-root> <tenant-id> <repository-id> latest`) and retry; no proof or head pin was accepted"
        ),
        Some("unknown_trusted_head") => format!(
            "proof endpoint returned HTTP {http_code} (reason: unknown_trusted_head): field --trusted-head is unknown to this repository (never published here or belongs to another repository/incarnation); verify the repository URL and obtain a valid head commitment independently (for example via `fg at <storage-root> <tenant-id> <repository-id> latest`); no proof or head pin was accepted"
        ),
        Some("not_found") => format!(
            "proof endpoint returned HTTP {http_code} (reason: not_found): field --ref or --path was not found at the pinned head; verify the full reference name (for example `refs/heads/main`) and relative repository path; no proof or head pin was accepted"
        ),
        Some("invalid_verified_blob_query") => format!(
            "proof endpoint returned HTTP {http_code} (reason: invalid_verified_blob_query): one of --ref, --path, or --trusted-head failed query validation; check options with `fg verify-read --help`; no proof or head pin was accepted"
        ),
        Some("unauthorized") => {
            let malformed_hint = std::str::from_utf8(body)
                .ok()
                .is_some_and(|text| text.contains("unsupported format"));
            if malformed_hint {
                format!(
                    "proof endpoint returned HTTP {http_code} (reason: unauthorized): field --token-file supplied a token in an unsupported format; accepted token formats are 64 lowercase hexadecimal characters, fg_pat_<64 lowercase hex>, or fgagent_<64 lowercase hex>; no proof or head pin was accepted"
                )
            } else {
                format!(
                    "proof endpoint returned HTTP {http_code} (reason: unauthorized): field --token-file was not accepted by the server; verify the credential digest is present in the server's credentials file and has not expired or been revoked; no proof or head pin was accepted"
                )
            }
        }
        Some("forbidden") => format!(
            "proof endpoint returned HTTP {http_code} (reason: forbidden): the authenticated credential lacks verified-blob read permission; grant `read` (or `source-verified-read` for agent tokens) and start `fg serve-http` with `--allow-source`; no proof or head pin was accepted"
        ),
        Some(other) => format!(
            "proof endpoint returned HTTP {http_code} (reason: {other}); check `--url`, `--trusted-head`, `--ref`, `--path`, and `fg verify-read --help`; no proof or head pin was accepted"
        ),
        None if http_code == "401" => {
            let malformed_hint = std::str::from_utf8(body)
                .ok()
                .is_some_and(|text| text.contains("unsupported format"));
            if malformed_hint {
                "proof endpoint returned HTTP 401 (reason: unauthorized): field --token-file supplied a token in an unsupported format; accepted token formats are 64 lowercase hexadecimal characters, fg_pat_<64 lowercase hex>, or fgagent_<64 lowercase hex>; no proof or head pin was accepted".to_owned()
            } else {
                "proof endpoint returned HTTP 401 (reason: unauthorized): field --token-file was not accepted by the server; verify the credential digest is present in the server's credentials file; no proof or head pin was accepted".to_owned()
            }
        }
        None => format!(
            "proof endpoint returned HTTP {http_code}; verify `--url`, server route, and `--allow-source` on `fg serve-http`; no proof or head pin was accepted"
        ),
    }
}

#[cfg(test)]
fn response_length(bytes: &[u8]) -> Result<usize, Error> {
    match parse_response_head(bytes)? {
        ResponseHead::Ok { length } => Ok(length),
        ResponseHead::ErrorStatus { code, .. } => Err(Error::new(
            "http_status",
            describe_http_error(&code, None, b""),
        )),
    }
}

fn parse_response_head(bytes: &[u8]) -> Result<ResponseHead, Error> {
    let invalid = || {
        Error::new(
            "http_framing",
            "unsupported or ambiguous proof response framing",
        )
    };
    if bytes.len() > MAX_HEADER_BYTES
        || !bytes.ends_with(b"\r\n\r\n")
        || !bytes.iter().all(|byte| {
            matches!(byte, b'\r' | b'\n' | b'\t') || byte.is_ascii_graphic() || *byte == b' '
        })
    {
        return Err(invalid());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    let mut lines = text[..text.len() - 4].split("\r\n");
    let status = lines.next().ok_or_else(invalid)?;
    if status.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(invalid());
    }
    let mut parts = status.splitn(3, ' ');
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(invalid());
    }
    let code = parts.next().ok_or_else(invalid)?;
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    if code != "200" {
        let mut content_length = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                let trimmed = value.trim_matches([' ', '\t']);
                if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
                    content_length = trimmed.parse::<usize>().ok();
                }
            }
        }
        return Ok(ResponseHead::ErrorStatus {
            code: code.to_owned(),
            content_length,
        });
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if headers.len() == 64
            || line.len() > 4096
            || line.starts_with([' ', '\t'])
            || line
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(invalid());
        }
        let (name, value) = line.split_once(':').ok_or_else(invalid)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(invalid());
        }
        let name = name.to_ascii_lowercase();
        if headers
            .insert(name, value.trim_matches([' ', '\t']))
            .is_some()
        {
            return Err(invalid());
        }
    }
    if headers.contains_key("transfer-encoding")
        || headers.contains_key("content-encoding")
        || headers.get("content-type").copied() != Some(MEDIA_TYPE)
        || !headers
            .get("connection")
            .is_some_and(|value| value.eq_ignore_ascii_case("close"))
    {
        return Err(invalid());
    }
    let length = headers.get("content-length").ok_or_else(invalid)?;
    if length.is_empty()
        || !length.bytes().all(|byte| byte.is_ascii_digit())
        || length.starts_with('0')
    {
        return Err(invalid());
    }
    let length: usize = length.parse().map_err(|_| invalid())?;
    if length > MAX_VERIFIED_BLOB_FRAME_BYTES {
        return Err(Error::new(
            "resource_limit",
            "proof envelope exceeds the protocol limit",
        ));
    }
    Ok(ResponseHead::Ok { length })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(extra: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: {MEDIA_TYPE}\r\nContent-Length: 9\r\nConnection: close\r\n{extra}\r\n").into_bytes()
    }

    #[test]
    fn accepts_exact_framing_and_rejects_transformations_ambiguity_and_redirects() {
        assert_eq!(response_length(&head("")).unwrap(), 9);
        for extra in [
            "Content-Length: 9\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Content-Encoding: gzip\r\n",
            " Content-Length: 8\r\n",
            "Bad Header: x\r\n",
            "Ignored: one\ntwo\r\n",
            "Ignored: one\rtwo\r\n",
        ] {
            assert!(response_length(&head(extra)).is_err(), "{extra}");
        }
        assert_eq!(
            response_length(b"HTTP/1.1 302 Found\r\nLocation: http://other/\r\n\r\n")
                .unwrap_err()
                .kind,
            "http_status"
        );
        for length in ["0", "09", "-1", "18446744073709551616"] {
            let bytes = String::from_utf8(head(""))
                .unwrap()
                .replace("Content-Length: 9", &format!("Content-Length: {length}"));
            assert!(response_length(bytes.as_bytes()).is_err());
        }
    }

    #[test]
    fn non_200_error_bodies_report_typed_reason_field_and_remedy() {
        let layout_body = br#"{"type":"source_error","schema_version":1,"code":"verified_blob_layout_unavailable","outcome_unknown":false}"#;
        let layout_code = extract_server_error_code(layout_body);
        assert_eq!(
            layout_code.as_deref(),
            Some("verified_blob_layout_unavailable")
        );
        let msg = describe_http_error("409", layout_code.as_deref(), layout_body);
        assert!(msg.contains("verified_blob_layout_unavailable"), "{msg}");
        assert!(msg.contains("--root-layout"), "{msg}");
        assert!(msg.contains("ref-merkle-v2"), "{msg}");

        let stale_body = br#"{"type":"source_error","schema_version":1,"code":"snapshot_moved","outcome_unknown":false}"#;
        let stale_code = extract_server_error_code(stale_body);
        assert_eq!(stale_code.as_deref(), Some("snapshot_moved"));
        let stale_msg = describe_http_error("409", stale_code.as_deref(), stale_body);
        assert!(stale_msg.contains("snapshot_moved"), "{stale_msg}");
        assert!(stale_msg.contains("stale"), "{stale_msg}");
        assert!(stale_msg.contains("--trusted-head"), "{stale_msg}");
        assert!(stale_msg.contains("fg at"), "{stale_msg}");

        let unknown_body = br#"{"type":"source_error","schema_version":1,"code":"unknown_trusted_head","outcome_unknown":false}"#;
        let unknown_code = extract_server_error_code(unknown_body);
        assert_eq!(unknown_code.as_deref(), Some("unknown_trusted_head"));
        let unknown_msg = describe_http_error("409", unknown_code.as_deref(), unknown_body);
        assert!(
            unknown_msg.contains("unknown_trusted_head"),
            "{unknown_msg}"
        );
        assert!(
            unknown_msg.contains("unknown to this repository"),
            "{unknown_msg}"
        );
        assert_ne!(msg, stale_msg);
        assert_ne!(msg, unknown_msg);
        assert_ne!(stale_msg, unknown_msg);

        let not_found_body =
            br#"{"type":"source_error","schema_version":1,"code":"not_found","outcome_unknown":false}"#;
        let nf_msg = describe_http_error(
            "404",
            extract_server_error_code(not_found_body).as_deref(),
            not_found_body,
        );
        assert!(nf_msg.contains("not_found"), "{nf_msg}");
        assert!(nf_msg.contains("--ref"), "{nf_msg}");
        assert!(nf_msg.contains("--path"), "{nf_msg}");

        // Malformed or oversized server JSON never panics or leaks raw untrusted bytes.
        assert_eq!(extract_server_error_code(b"not-json"), None);
        assert_eq!(
            extract_server_error_code(br#"{"code":"BAD UPPERCASE SECRET"}"#),
            None
        );
    }

    #[test]
    fn head_chain_json_parser_accepts_full_256_hop_payload_over_64kib_and_refuses_257() {
        let one_body_hex = "ab".repeat(567);
        let mut full_256 = String::from(
            "{\"type\":\"authority_head_chain\",\"schema_version\":1,\"complete\":true,\"bodies_hex\":[",
        );
        for idx in 0..MAX_HEAD_CHAIN_BODIES {
            if idx > 0 {
                full_256.push(',');
            }
            full_256.push('"');
            full_256.push_str(&one_body_hex);
            full_256.push('"');
        }
        full_256.push_str("]}\n");
        assert!(
            full_256.len() > 250_000,
            "256-hop JSON must exceed the 64 KiB REQUEST_LIMITS cap: {} bytes",
            full_256.len()
        );
        match parse_head_chain_json(full_256.as_bytes()) {
            Some(HeadChainFetch::Chain(bodies)) => {
                assert_eq!(bodies.len(), MAX_HEAD_CHAIN_BODIES);
                assert!(bodies.iter().all(|b| b.len() == 567));
            }
            other => panic!(
                "expected full 256-hop chain to parse cleanly, got {:?}",
                other.as_ref().map(std::mem::discriminant)
            ),
        }

        // 257 bodies exceeds MAX_HEAD_CHAIN_BODIES (256) and must be refused.
        let mut over_257 = String::from(
            "{\"type\":\"authority_head_chain\",\"schema_version\":1,\"complete\":false,\"bodies_hex\":[",
        );
        for idx in 0..=MAX_HEAD_CHAIN_BODIES {
            if idx > 0 {
                over_257.push(',');
            }
            over_257.push_str("\"aa\"");
        }
        over_257.push_str("]}\n");
        assert!(
            parse_head_chain_json(over_257.as_bytes()).is_none(),
            "257-element bodies_hex array must fail HEAD_CHAIN_JSON_LIMITS"
        );
    }
}
