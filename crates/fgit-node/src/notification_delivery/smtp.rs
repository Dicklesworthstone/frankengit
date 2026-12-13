//! Pure-Rust authenticated SMTP (`AUTH PLAIN`, RFC 4954 / RFC 5321) transport.
//!
//! Enforces:
//! - Plain `smtp://` only (`smtps://` and `require_starttls` fail closed before
//!   any DNS or socket operation; cleartext fallback is forbidden);
//! - SSRF validation over every resolved socket address (fail closed on mixed sets);
//! - Monotonic attempt deadline with cooperative `checkpoint()` polling;
//! - Mandatory `AUTH PLAIN` advertisement and `235` authentication acceptance
//!   before `MAIL FROM` / `DATA` (never falls back to unauthenticated relay);
//! - Post-`DATA`-submission disconnect/timeout returns `AmbiguousTimeout`.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use fgit_crypto::{lowercase_hex, sha256_digest};
use fgit_forge::notification_delivery::{RenderedSmtpMessage, SmtpRelayConfig};
use fgit_forge::webhook::SsrfPolicy;
use fgit_resource::settlement::DeliveryVerdict;
use fgit_types::RefusalCode;

const IO_QUANTUM: Duration = Duration::from_millis(100);
const MAX_SMTP_REPLY_BYTES: usize = 16 * 1024;
const MAX_RESOLVED_ADDRESSES: usize = 16;

/// Delivers one pre-redacted, rendered RFC-5322 email via authenticated SMTP.
pub(super) fn deliver_smtp_authenticated(
    config: &SmtpRelayConfig,
    message: &RenderedSmtpMessage,
    ssrf_policy: SsrfPolicy,
    timeout: Duration,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
    checkpoint()?;
    if config.scheme() != "smtp" || config.require_starttls() {
        return Ok((
            DeliveryVerdict::PermanentRejection,
            b"frankengit/smtp-observation/v1:tls_not_admitted".to_vec(),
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

    let result = run_smtp_session(&mut stream, config, message, deadline, checkpoint);
    let _ = stream.write_all(b"QUIT\r\n");
    drop(stream);
    result
}

enum ResolveErr {
    Refused(String),
    Transient(String),
}

fn resolve_safe_addrs(
    config: &SmtpRelayConfig,
    ssrf_policy: SsrfPolicy,
) -> Result<Vec<SocketAddr>, ResolveErr> {
    if let Some(ip) = config.ip_literal() {
        if !ssrf_policy.is_safe_ip(ip) {
            return Err(ResolveErr::Refused(
                "IP literal blocked by SSRF policy".into(),
            ));
        }
        return Ok(vec![SocketAddr::new(ip, config.port())]);
    }
    if !ssrf_policy.allows_loopback()
        && (config.host() == "localhost"
            || config.host().ends_with(".localhost")
            || config.host().ends_with(".local")
            || config.host().ends_with(".internal"))
    {
        return Err(ResolveErr::Refused(
            "local hostname blocked by SSRF policy".into(),
        ));
    }
    let iter = (config.host(), config.port())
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
        let connect_budget = rem.min(Duration::from_secs(5));
        match TcpStream::connect_timeout(&addr, connect_budget) {
            Ok(stream) => return Ok(Ok(stream)),
            Err(err) => last_err = Some(err),
        }
    }
    Ok(Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotConnected, "no SMTP relay reachable")
    })))
}

fn run_smtp_session(
    stream: &mut TcpStream,
    config: &SmtpRelayConfig,
    message: &RenderedSmtpMessage,
    deadline: Instant,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
    // 1. Greeting (220).
    let greeting = match read_reply(stream, deadline, checkpoint, false)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if greeting.code != 220 {
        return Ok(classify_code(greeting.code, "greeting", &greeting.raw));
    }

    // 2. EHLO and require AUTH PLAIN capability advertisement.
    let ehlo = format!("EHLO {}\r\n", config.ehlo_domain());
    if let Err(v) = write_all_bounded(stream, ehlo.as_bytes(), deadline, checkpoint, false)? {
        return Ok(v);
    }
    let caps = match read_reply(stream, deadline, checkpoint, false)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if caps.code != 250 {
        return Ok(classify_code(caps.code, "ehlo", &caps.raw));
    }
    if !advertises_auth_plain(&caps.raw) {
        return Ok((
            DeliveryVerdict::PermanentRejection,
            observation_evidence("auth_plain_unsupported", &caps.raw),
        ));
    }

    // 3. AUTH PLAIN (mandatory authentication — never transmit unauthenticated).
    let auth_cmd = format!(
        "AUTH PLAIN {}\r\n",
        config.auth().encode_auth_plain_base64()
    );
    if let Err(v) = write_all_bounded(stream, auth_cmd.as_bytes(), deadline, checkpoint, false)? {
        return Ok(v);
    }
    let auth_reply = match read_reply(stream, deadline, checkpoint, false)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if auth_reply.code != 235 {
        return Ok(classify_code(auth_reply.code, "auth", &auth_reply.raw));
    }

    // 4. MAIL FROM.
    let mail_from = format!("MAIL FROM:<{}>\r\n", config.from_address().as_str());
    if let Err(v) = write_all_bounded(stream, mail_from.as_bytes(), deadline, checkpoint, false)? {
        return Ok(v);
    }
    let mail_reply = match read_reply(stream, deadline, checkpoint, false)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if mail_reply.code != 250 {
        return Ok(classify_code(mail_reply.code, "mail_from", &mail_reply.raw));
    }

    // 5. RCPT TO.
    let rcpt_to = format!("RCPT TO:<{}>\r\n", config.recipient_address().as_str());
    if let Err(v) = write_all_bounded(stream, rcpt_to.as_bytes(), deadline, checkpoint, false)? {
        return Ok(v);
    }
    let rcpt_reply = match read_reply(stream, deadline, checkpoint, false)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if rcpt_reply.code != 250 && rcpt_reply.code != 251 {
        return Ok(classify_code(rcpt_reply.code, "rcpt_to", &rcpt_reply.raw));
    }

    // 6. DATA.
    if let Err(v) = write_all_bounded(stream, b"DATA\r\n", deadline, checkpoint, false)? {
        return Ok(v);
    }
    let data_reply = match read_reply(stream, deadline, checkpoint, false)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if data_reply.code != 354 {
        return Ok(classify_code(data_reply.code, "data", &data_reply.raw));
    }

    // 7. Stream dot-stuffed RFC-5322 message ending with \r\n.\r\n.
    // Once DATA bytes begin transmitting, any timeout/EOF/stop is AmbiguousTimeout
    // because the relay may have accepted the message.
    if let Err(v) = write_all_bounded(
        stream,
        &message.dot_stuffed_data,
        deadline,
        checkpoint,
        true,
    )? {
        return Ok(v);
    }
    let final_reply = match read_reply(stream, deadline, checkpoint, true)? {
        Ok(r) => r,
        Err(v) => return Ok(v),
    };
    if final_reply.code == 250 {
        Ok((
            DeliveryVerdict::Accepted,
            observation_evidence("250", &final_reply.raw),
        ))
    } else {
        Ok(classify_code(final_reply.code, "final", &final_reply.raw))
    }
}

fn advertises_auth_plain(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    for line in text.lines() {
        let trimmed = line.trim();
        let rest = if let Some(r) = trimmed.strip_prefix("250-") {
            r
        } else if let Some(r) = trimmed.strip_prefix("250 ") {
            r
        } else {
            continue;
        };
        let upper = rest.to_ascii_uppercase();
        if let Some(mechs) = upper
            .strip_prefix("AUTH ")
            .or_else(|| upper.strip_prefix("AUTH="))
        {
            if mechs
                .split(|c: char| c.is_ascii_whitespace() || c == '=')
                .any(|tok| tok == "PLAIN")
            {
                return true;
            }
        }
    }
    false
}

fn classify_code(code: u16, stage: &str, raw: &[u8]) -> (DeliveryVerdict, Vec<u8>) {
    let label = format!("{stage}_{code}");
    let verdict = match code {
        400..=499 => DeliveryVerdict::TransientFailure,
        500..=599 => DeliveryVerdict::PermanentRejection,
        _ => DeliveryVerdict::TransientFailure,
    };
    (verdict, observation_evidence(&label, raw))
}

fn observation_evidence(tag: &str, raw: &[u8]) -> Vec<u8> {
    format!(
        "frankengit/smtp-observation/v1:{tag}:{}",
        lowercase_hex(&sha256_digest(raw))
    )
    .into_bytes()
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

fn write_all_bounded(
    stream: &mut TcpStream,
    mut data: &[u8],
    deadline: Instant,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
    data_submitted: bool,
) -> Result<Result<(), (DeliveryVerdict, Vec<u8>)>, RefusalCode> {
    while !data.is_empty() {
        let rem = match remaining(deadline, checkpoint) {
            Ok(r) => r,
            Err(code) => {
                if data_submitted {
                    return Ok(Err((
                        DeliveryVerdict::AmbiguousTimeout,
                        observation_evidence(
                            "write_stopped_ambiguous",
                            format!("{code:?}").as_bytes(),
                        ),
                    )));
                }
                return Err(code);
            }
        };
        let _ = stream.set_write_timeout(Some(rem.min(IO_QUANTUM)));
        match stream.write(data) {
            Ok(0) => {
                let verdict = if data_submitted {
                    DeliveryVerdict::AmbiguousTimeout
                } else {
                    DeliveryVerdict::TransientFailure
                };
                return Ok(Err((verdict, observation_evidence("write_eof", b"eof"))));
            }
            Ok(n) => data = &data[n..],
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
                let verdict = if data_submitted {
                    DeliveryVerdict::AmbiguousTimeout
                } else {
                    DeliveryVerdict::TransientFailure
                };
                return Ok(Err((
                    verdict,
                    observation_evidence("write_io", e.to_string().as_bytes()),
                )));
            }
        }
    }
    Ok(Ok(()))
}

struct SmtpReply {
    code: u16,
    raw: Vec<u8>,
}

fn read_reply(
    stream: &mut TcpStream,
    deadline: Instant,
    checkpoint: &(dyn Fn() -> Result<(), RefusalCode> + Sync),
    data_submitted: bool,
) -> Result<Result<SmtpReply, (DeliveryVerdict, Vec<u8>)>, RefusalCode> {
    let mut raw = Vec::new();
    let mut line_buf = Vec::new();
    let mut byte = [0u8; 1];

    loop {
        line_buf.clear();
        loop {
            let rem = match remaining(deadline, checkpoint) {
                Ok(r) => r,
                Err(code) => {
                    if data_submitted {
                        return Ok(Err((
                            DeliveryVerdict::AmbiguousTimeout,
                            observation_evidence(
                                "read_stopped_ambiguous",
                                format!("{code:?}").as_bytes(),
                            ),
                        )));
                    }
                    return Err(code);
                }
            };
            let _ = stream.set_read_timeout(Some(rem.min(IO_QUANTUM)));
            match stream.read(&mut byte) {
                Ok(0) => {
                    let verdict = if data_submitted {
                        DeliveryVerdict::AmbiguousTimeout
                    } else {
                        DeliveryVerdict::TransientFailure
                    };
                    return Ok(Err((verdict, observation_evidence("read_eof", &raw))));
                }
                Ok(_) => {
                    if raw.len() >= MAX_SMTP_REPLY_BYTES {
                        return Ok(Err((
                            DeliveryVerdict::PermanentRejection,
                            observation_evidence("reply_too_large", b"limit"),
                        )));
                    }
                    raw.push(byte[0]);
                    line_buf.push(byte[0]);
                    if byte[0] == b'\n' {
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
                    let verdict = if data_submitted {
                        DeliveryVerdict::AmbiguousTimeout
                    } else {
                        DeliveryVerdict::TransientFailure
                    };
                    return Ok(Err((
                        verdict,
                        observation_evidence("read_io", e.to_string().as_bytes()),
                    )));
                }
            }
        }
        if line_buf.len() < 4 || !line_buf[..3].iter().all(u8::is_ascii_digit) {
            return Ok(Err((
                DeliveryVerdict::TransientFailure,
                observation_evidence("malformed_reply", &raw),
            )));
        }
        let code = std::str::from_utf8(&line_buf[..3])
            .ok()
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let sep = line_buf[3];
        if sep == b' ' || sep == b'\r' || sep == b'\n' {
            return Ok(Ok(SmtpReply { code, raw }));
        }
        if sep != b'-' {
            return Ok(Err((
                DeliveryVerdict::TransientFailure,
                observation_evidence("malformed_continuation", &raw),
            )));
        }
    }
}
