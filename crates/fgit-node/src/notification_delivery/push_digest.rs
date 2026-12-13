//! Pure-Rust HMAC-SHA256 authenticated HTTP push-digest delivery transport.
//!
//! Enforces plain `http://` only (`https://` fails closed with `TlsTransportNotAdmitted`),
//! SSRF-validated socket address resolution, monotonic attempt deadline with
//! cooperative `checkpoint()` polling, and post-write `AmbiguousTimeout`.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use fgit_crypto::{lowercase_hex, sha256_digest};
use fgit_forge::notification_delivery::{
    AuthorizedNotificationBundle, PushDigestConfig, RenderedPushDigest,
};
use fgit_forge::webhook::SsrfPolicy;
use fgit_resource::settlement::DeliveryVerdict;
use fgit_types::RefusalCode;

const IO_QUANTUM: Duration = Duration::from_millis(100);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_RESOLVED_ADDRESSES: usize = 16;

/// Delivers one pre-redacted, HMAC-signed JSON push digest over HTTP/1.1.
pub(super) fn deliver_push_digest(
    config: &PushDigestConfig,
    bundle: &AuthorizedNotificationBundle,
    rendered: &RenderedPushDigest,
    attempt: u32,
    ssrf_policy: SsrfPolicy,
    timeout: Duration,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
    checkpoint()?;
    if config.url().scheme() != "http" {
        return Ok((
            DeliveryVerdict::PermanentRejection,
            b"frankengit/push-digest-observation/v1:tls_not_admitted".to_vec(),
        ));
    }
    if timeout.is_zero() {
        return Err(RefusalCode::ResourceBudgetExceeded);
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(RefusalCode::ResourceBudgetExceeded)?;

    let addrs = match resolve_safe_addrs(config, ssrf_policy) {
        Ok(addrs) => addrs,
        Err(ResolveErr::Refused(reason)) => {
            return Ok((
                DeliveryVerdict::PermanentRejection,
                observation_evidence("ssrf_refused", reason.as_bytes()),
            ));
        }
        Err(ResolveErr::Transient(reason)) => {
            return Ok((
                DeliveryVerdict::TransientFailure,
                observation_evidence("dns_transient", reason.as_bytes()),
            ));
        }
    };

    let mut stream = match connect_first(&addrs, deadline, checkpoint)? {
        Ok(s) => s,
        Err(err) => {
            return Ok((
                DeliveryVerdict::TransientFailure,
                observation_evidence("connect_failed", err.to_string().as_bytes()),
            ));
        }
    };

    let host_header = if matches!(config.url().ip_literal(), Some(IpAddr::V6(_))) {
        format!("[{}]:{}", config.url().host(), config.url().port())
    } else {
        format!("{}:{}", config.url().host(), config.url().port())
    };
    let head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         User-Agent: FrankenGit-Notification/1.0\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         X-FrankenGit-Delivery: {}\r\n\
         X-FrankenGit-Idempotency-Key: {}\r\n\
         X-FrankenGit-Notification-Timestamp: {}\r\n\
         X-FrankenGit-Notification-Signature-256: {}\r\n\
         X-FrankenGit-Delivery-Attempt: {attempt}\r\n\
         \r\n",
        config.url().path_and_query(),
        rendered.body_json.len(),
        bundle.delivery_key().as_str(),
        bundle.idempotency_key(),
        rendered.timestamp_unix_secs,
        rendered.signature_header,
    );

    let mut wire = Vec::with_capacity(head.len() + rendered.body_json.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(rendered.body_json.as_bytes());

    let mut wrote_any = false;
    let mut cursor = wire.as_slice();
    while !cursor.is_empty() {
        let rem = match remaining(deadline, checkpoint) {
            Ok(r) => r,
            Err(code) => {
                if wrote_any {
                    return Ok((
                        DeliveryVerdict::AmbiguousTimeout,
                        observation_evidence(
                            "write_stopped_ambiguous",
                            format!("{code:?}").as_bytes(),
                        ),
                    ));
                }
                return Err(code);
            }
        };
        let _ = stream.set_write_timeout(Some(rem.min(IO_QUANTUM)));
        match stream.write(cursor) {
            Ok(0) => {
                return Ok((
                    if wrote_any {
                        DeliveryVerdict::AmbiguousTimeout
                    } else {
                        DeliveryVerdict::TransientFailure
                    },
                    observation_evidence("write_eof", b"eof"),
                ));
            }
            Ok(n) => {
                wrote_any = true;
                cursor = &cursor[n..];
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                return Ok((
                    if wrote_any {
                        DeliveryVerdict::AmbiguousTimeout
                    } else {
                        DeliveryVerdict::TransientFailure
                    },
                    observation_evidence("write_io", e.to_string().as_bytes()),
                ));
            }
        }
    }

    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let rem = match remaining(deadline, checkpoint) {
            Ok(r) => r,
            Err(code) => {
                return Ok((
                    DeliveryVerdict::AmbiguousTimeout,
                    observation_evidence("read_stopped_ambiguous", format!("{code:?}").as_bytes()),
                ));
            }
        };
        let _ = stream.set_read_timeout(Some(rem.min(IO_QUANTUM)));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_RESPONSE_BYTES.saturating_sub(resp.len()));
                resp.extend_from_slice(&chunk[..take]);
                if resp.len() >= MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                return Ok((
                    DeliveryVerdict::AmbiguousTimeout,
                    observation_evidence("read_io", e.to_string().as_bytes()),
                ));
            }
        }
    }
    drop(stream);

    let Some(status) = parse_http_status(&resp) else {
        return Ok((
            DeliveryVerdict::AmbiguousTimeout,
            observation_evidence("malformed_http", &resp),
        ));
    };
    let verdict = match status {
        208 | 409 => DeliveryVerdict::DuplicateSuppressed,
        200..=299 => {
            if has_duplicate_header(&resp) {
                DeliveryVerdict::DuplicateSuppressed
            } else {
                DeliveryVerdict::Accepted
            }
        }
        408 | 425 | 429 | 500..=599 => DeliveryVerdict::TransientFailure,
        400..=499 => DeliveryVerdict::PermanentRejection,
        _ => DeliveryVerdict::TransientFailure,
    };
    Ok((verdict, observation_evidence(&status.to_string(), &resp)))
}

enum ResolveErr {
    Refused(String),
    Transient(String),
}

fn resolve_safe_addrs(
    config: &PushDigestConfig,
    ssrf_policy: SsrfPolicy,
) -> Result<Vec<SocketAddr>, ResolveErr> {
    let url = config.url();
    if let Some(ip) = url.ip_literal() {
        if !ssrf_policy.is_safe_ip(ip) {
            return Err(ResolveErr::Refused(
                "IP literal blocked by SSRF policy".into(),
            ));
        }
        return Ok(vec![SocketAddr::new(ip, url.port())]);
    }
    let iter = (url.host(), url.port())
        .to_socket_addrs()
        .map_err(|e| ResolveErr::Transient(format!("DNS failure: {e}")))?;
    let mut selected = Vec::new();
    let mut observed = 0usize;
    for addr in iter {
        observed += 1;
        if observed > MAX_RESOLVED_ADDRESSES {
            return Err(ResolveErr::Refused(
                "DNS answer exceeded resolved-address ceiling".into(),
            ));
        }
        if !ssrf_policy.is_safe_ip(addr.ip()) {
            return Err(ResolveErr::Refused(
                "DNS answer included an address blocked by SSRF policy".into(),
            ));
        }
        if !selected.contains(&addr) {
            selected.push(addr);
        }
    }
    if selected.is_empty() {
        return Err(ResolveErr::Transient("DNS returned no addresses".into()));
    }
    selected.sort_unstable();
    Ok(selected)
}

fn connect_first(
    addrs: &[SocketAddr],
    deadline: Instant,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<Result<TcpStream, io::Error>, RefusalCode> {
    let mut last_err = None;
    for &addr in addrs {
        let rem = remaining(deadline, checkpoint)?;
        match TcpStream::connect_timeout(&addr, rem.min(Duration::from_secs(5))) {
            Ok(s) => return Ok(Ok(s)),
            Err(e) => last_err = Some(e),
        }
    }
    Ok(Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            "no push-digest receiver reachable",
        )
    })))
}

fn remaining(
    deadline: Instant,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<Duration, RefusalCode> {
    checkpoint()?;
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(RefusalCode::ResourceBudgetExceeded)
}

fn parse_http_status(resp: &[u8]) -> Option<u16> {
    let end = resp.iter().position(|&b| b == b'\n')?;
    let line = std::str::from_utf8(&resp[..end]).ok()?.trim();
    let mut parts = line.split_ascii_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn has_duplicate_header(resp: &[u8]) -> bool {
    let head_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resp.len());
    let text = String::from_utf8_lossy(&resp[..head_end]);
    text.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("X-FrankenGit-Duplicate")
                && v.trim().eq_ignore_ascii_case("true")
        } else {
            false
        }
    })
}

fn observation_evidence(tag: &str, raw: &[u8]) -> Vec<u8> {
    format!(
        "frankengit/push-digest-observation/v1:{tag}:{}",
        lowercase_hex(&sha256_digest(raw))
    )
    .into_bytes()
}
