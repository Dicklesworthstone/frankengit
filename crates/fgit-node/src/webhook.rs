//! Webhook delivery engine, OutboxDestination implementation, and dead-letter queue.

#[cfg(test)]
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use fgit_admission::merge::native::dispatch::replay::ReplayIntent;
pub use fgit_admission::merge::native::dispatch::{
    CanonicalDispatchProgress, DispatchResult, DispatchRoute, DispatchTransport,
};
pub use fgit_admission::merge::native::settlement::DeliveryRequest as CanonicalDeliveryRequest;
use fgit_admission::merge::native::settlement::{DeliveryRequest, OutboxDestination};
use fgit_forge::webhook::{
    DeadLetterEntry, SsrfPolicy, ValidatedWebhookUrl, WebhookRefusal, WebhookRegistration,
};
use fgit_resource::settlement::DownstreamIdempotency;
pub use fgit_resource::settlement::{DeliveryVerdict, ProbeVerdict};
pub use fgit_resource::{ObligationState, ReconcileState};
use fgit_types::{AsciiSlug, RefusalCode};
use fsqlite_types::cx::Cx;

mod acknowledgements;
mod request_io;
mod transport;

mod payload;
mod persistence;

mod store;
pub use store::{DeadLetterQueue, WebhookStore};

/// Trusted-local projection compaction diagnostics. No event, destination,
/// delivery ID or endpoint secret is disclosed by the registration fence.
#[derive(Debug)]
pub enum ProjectionCompactionRefusal {
    Node(crate::NodeReceiveTransportRefusal),
    RegistryUnavailable,
    Outstanding { webhook_id: u64, retained: usize },
}

impl From<crate::NodeReceiveTransportRefusal> for ProjectionCompactionRefusal {
    fn from(error: crate::NodeReceiveTransportRefusal) -> Self {
        Self::Node(error)
    }
}

impl std::fmt::Display for ProjectionCompactionRefusal {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Node(error) => std::fmt::Display::fmt(error, out),
            Self::RegistryUnavailable => out.write_str(
                "cannot lock and verify webhook registrations for projection settlement",
            ),
            Self::Outstanding {
                webhook_id,
                retained,
            } => write!(
                out,
                "ObligationsOutstanding: active webhook {webhook_id} prevents projection settlement (retained={retained} forge entries). Legacy observations cannot settle delivery. See fg webhook dispatch --help for canonical fanout."
            ),
        }
    }
}

impl std::error::Error for ProjectionCompactionRefusal {}

/// Bind a non-secret HTTP route scope to the network policy for its entire
/// canonical delivery. Local registration and journal identities stay stable.
#[must_use]
pub fn canonical_http_route_binding(scope: &[u8; 32], policy: SsrfPolicy) -> [u8; 32] {
    bind_route_policy(b"frankengit/canonical-http-route/v1\0", scope, policy)
}

pub(crate) fn canonical_smtp_route_binding(scope: &[u8; 32], policy: SsrfPolicy) -> [u8; 32] {
    bind_route_policy(b"frankengit/canonical-smtp-route/v1\0", scope, policy)
}

fn bind_route_policy(tag: &[u8], scope: &[u8; 32], policy: SsrfPolicy) -> [u8; 32] {
    use fgit_crypto::{DigestHasher, Sha256Hasher};

    let mut hash = Sha256Hasher::new();
    hash.update(tag);
    hash.update(scope);
    hash.update(&[u8::from(policy.allows_loopback())]);
    hash.finish()
}

#[derive(Debug)]
enum ResolutionFailure {
    Transient(String),
    Refused(String),
}

impl crate::OneNode {
    /// Opens the persistent webhook store for this node.
    pub fn webhook_store(&self) -> Result<WebhookStore, String> {
        WebhookStore::open(self.storage_root().join("webhooks"))
    }
}

/// An outbound HTTP transport adapter for webhook delivery implementing `OutboxDestination`.
pub struct WebhookDeliveryDestination {
    pub destination_slug: AsciiSlug,
    pub registration: WebhookRegistration,
    pub ssrf_policy: SsrfPolicy,
    /// One attempt deadline, not a renewed per-read/write idle timeout.
    pub timeout: Duration,
    pub dead_letters: DeadLetterQueue,
    /// Bounded best-effort diagnostics, not evidence used by `probe`.
    /// Mutating this legacy view cannot fabricate a delivery acknowledgement.
    pub acknowledged: Arc<Mutex<Vec<(AsciiSlug, u32)>>>,
    receipts: Mutex<acknowledgements::Acknowledgements>,
}

impl WebhookDeliveryDestination {
    #[must_use]
    pub fn new(
        destination_slug: AsciiSlug,
        registration: WebhookRegistration,
        ssrf_policy: SsrfPolicy,
        dead_letters: DeadLetterQueue,
    ) -> Self {
        Self {
            destination_slug,
            registration,
            ssrf_policy,
            timeout: Duration::from_secs(5),
            dead_letters,
            acknowledged: Arc::new(Mutex::new(Vec::new())),
            receipts: Mutex::new(acknowledgements::Acknowledgements::default()),
        }
    }

    /// Legacy entry point without canonical payload evidence.
    ///
    /// A key and retry ordinal cannot reconstruct a committed event. Callers
    /// must select a verified outbox request and use `deliver_request`; this
    /// compatibility entry point refuses instead of transmitting a fake root.
    pub fn deliver_simple(
        &self,
        _key: AsciiSlug,
        _attempt: u32,
    ) -> Result<(&'static str, Vec<u8>), String> {
        Err(
            "EvidenceMissing: webhook delivery requires an authority-selected DeliveryRequest"
                .into(),
        )
    }

    /// Deliver the exact payload selected and verified by the canonical outbox
    /// reader. This direct adapter call does not itself settle an obligation.
    pub fn deliver_request(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
    ) -> Result<(&'static str, Vec<u8>), String> {
        self.deliver_request_with_checkpoint(request, attempt, &|| Ok(()))
    }

    /// Perform one bounded manual send with caller-owned cancellation checks.
    /// A stop after a write was attempted returns `AmbiguousTimeout`, not a
    /// definitive refusal. This does not settle a canonical obligation.
    /// Blocking OS DNS and local diagnostic persistence are not preemptible.
    pub fn deliver_request_with_checkpoint<C: Fn() -> Result<(), RefusalCode> + ?Sized>(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
        checkpoint: &C,
    ) -> Result<(&'static str, Vec<u8>), String> {
        let (verdict, body) = self
            .dispatch_http_with_checkpoint(request, attempt, checkpoint)
            .map_err(|code| format!("{code:?}"))?;
        let verdict_str = match verdict {
            DeliveryVerdict::Accepted => "Accepted",
            DeliveryVerdict::DuplicateSuppressed => "DuplicateSuppressed",
            DeliveryVerdict::TransientFailure => "TransientFailure",
            DeliveryVerdict::PermanentRejection => "PermanentRejection",
            DeliveryVerdict::AmbiguousTimeout => "AmbiguousTimeout",
        };
        Ok((verdict_str, body))
    }

    #[cfg(test)]
    fn dispatch_http(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
    ) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
        self.dispatch_http_with_checkpoint(request, attempt, &|| Ok(()))
    }

    /// Transmit one HTTP POST under the same deadline and cancellation scope.
    fn dispatch_http_with_checkpoint<C: Fn() -> Result<(), RefusalCode> + ?Sized>(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
        checkpoint: &C,
    ) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
        self.dispatch_http_with_lookup(request, attempt, checkpoint, |host, port| {
            (host, port).to_socket_addrs()
        })
    }

    // Inject only the raw resolver: every caller still validates the complete
    // answer set before signing or opening a socket.
    fn dispatch_http_with_lookup<C, A>(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
        checkpoint: &C,
        lookup: impl FnOnce(&str, u16) -> std::io::Result<A>,
    ) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode>
    where
        C: Fn() -> Result<(), RefusalCode> + ?Sized,
        A: IntoIterator<Item = SocketAddr>,
    {
        if !self.registration.active || request.destination != self.destination_slug {
            return Err(RefusalCode::PublicationPolicyRefused);
        }
        if attempt == 0
            || attempt > self.registration.retry_schedule.max_attempts
            || self.timeout.is_zero()
        {
            return Err(RefusalCode::ResourceBudgetExceeded);
        }
        let budget = request_io::Attempt::new(self.timeout, checkpoint)?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_secs();

        // 1. SSRF pre-check on registered URL
        let validated = match self.ssrf_policy.validate_url(self.registration.url.raw()) {
            Ok(v) => v,
            Err(WebhookRefusal::SsrfBlocked { reason, .. }) => {
                self.record_terminal_failure(request, attempt, reason, now_secs)?;
                return Ok((
                    DeliveryVerdict::PermanentRejection,
                    reason.as_bytes().to_vec(),
                ));
            }
            Err(e) => {
                let err_msg = e.to_string();
                self.record_terminal_failure(request, attempt, &err_msg, now_secs)?;
                return Ok((DeliveryVerdict::PermanentRejection, err_msg.into_bytes()));
            }
        };

        // URL validation admits HTTPS, but this adapter only owns a plain
        // TCP stream. Refuse before DNS, signing or I/O; never silently
        // downgrade an operator's HTTPS destination to cleartext HTTP.
        if let Err(reason) = transport::require_plain_http(&validated) {
            self.record_terminal_failure(request, attempt, reason, now_secs)?;
            return Ok((
                DeliveryVerdict::PermanentRejection,
                reason.as_bytes().to_vec(),
            ));
        }

        // Serialize full, ordered canonical events. Retry metadata remains in
        // HTTP headers, so one delivery key always signs the same payload bytes.
        let payload = payload::encode(request)?;
        let payload_bytes = payload.as_bytes();

        // 2. Resolve the complete bounded policy-approved answer set. A mixed
        // safe/unsafe DNS response refuses as a unit; no address is contacted.
        budget.check()?;
        let resolved = self.resolve_safe_socket_addrs(&validated, lookup);
        // The blocking resolver cannot be interrupted here. Its elapsed time
        // is nevertheless charged; an expired attempt never opens a socket.
        budget.check()?;
        let target_addrs = match resolved {
            Ok(addrs) => addrs,
            Err(ResolutionFailure::Transient(reason)) => {
                return self.handle_network_failure(request, attempt, reason, now_secs);
            }
            Err(ResolutionFailure::Refused(reason)) => {
                self.record_terminal_failure(request, attempt, &reason, now_secs)?;
                return Ok((DeliveryVerdict::PermanentRejection, reason.into_bytes()));
            }
        };

        // 4. Compute HMAC signature using active secret, and also sign with
        // the expiring previous secret while inside a rotation grace window so
        // receivers validating the old secret can transition without downtime
        // (`frankengit-fg046b-webhook-ssrf-rdro`).
        let sig_tag = self.registration.secrets.sign_active(payload_bytes);
        let sig_hex = format!("sha256={}", hex_encode(sig_tag));
        let prev_sig_header = self
            .registration
            .secrets
            .sign_expiring(payload_bytes, now_secs)
            .map(|prev_tag| {
                format!(
                    "X-FrankenGit-Signature-256-Previous: sha256={}\r\n",
                    hex_encode(prev_tag)
                )
            })
            .unwrap_or_default();

        // 5. Try alternate policy-approved addresses only while no HTTP byte
        // has been written. Once a connection is selected, request_io owns the
        // single POST and any write-side ambiguity; we never fail over after a
        // possible receiver-visible effect.
        let mut stream = None;
        let mut failures = Vec::new();
        for target_addr in target_addrs {
            let connected = TcpStream::connect_timeout(&target_addr, budget.check()?);
            budget.check()?;
            match connected {
                Ok(connected) => {
                    stream = Some(connected);
                    break;
                }
                Err(error) => {
                    if failures.len() < 4 {
                        failures.push(format!("{target_addr}: {error}"));
                    }
                }
            }
        }
        let mut stream = match stream {
            Some(stream) => stream,
            None => {
                let detail = if failures.is_empty() {
                    "TCP connection failed for all resolved webhook addresses".to_owned()
                } else {
                    format!(
                        "TCP connection failed for all resolved webhook addresses: {}",
                        failures.join("; ")
                    )
                };
                return self.handle_network_failure(request, attempt, detail, now_secs);
            }
        };

        let http_header = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: FrankenGit-Webhook/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-FrankenGit-Delivery: {}\r\nX-FrankenGit-Signature-256: {}\r\n{}X-FrankenGit-Timestamp: {}\r\nX-FrankenGit-Attempt: {}\r\nConnection: close\r\n\r\n",
            validated.path_and_query(),
            http_authority(&validated),
            payload_bytes.len(),
            request.key.as_str(),
            sig_hex,
            prev_sig_header,
            now_secs,
            attempt,
        );

        let exchanged = budget.exchange(&mut stream, http_header.as_bytes(), payload_bytes);
        // Close before any local persistence, including failure reporting.
        drop(stream);
        let response = match exchanged {
            Ok(response) => response,
            Err(request_io::Failure::Refused(code)) => return Err(code),
            Err(request_io::Failure::Unsent(error)) => {
                return self.handle_network_failure(
                    request,
                    attempt,
                    format!("HTTP setup failed before transmission: {error}"),
                    now_secs,
                );
            }
            Err(request_io::Failure::Ambiguous(reason)) => {
                return Ok((DeliveryVerdict::AmbiguousTimeout, reason.into_bytes()));
            }
        };

        // 7. Parse HTTP response status
        let status_code = match parse_http_status(&response) {
            Some(code) => code,
            None => {
                return Ok((
                    DeliveryVerdict::AmbiguousTimeout,
                    b"invalid, incomplete, or empty HTTP response".to_vec(),
                ));
            }
        };

        match status_code {
            200..=299 => {
                self.remember_acknowledgement(request, attempt);
                // A retry ordinal is not evidence of receiver-side deduplication.
                Ok((DeliveryVerdict::Accepted, response))
            }
            301 | 302 | 307 | 308 => {
                // Check Location header for redirect SSRF validation
                if let Some(location) = extract_header(&response, "location") {
                    match self.ssrf_policy.validate_redirect(&validated, &location) {
                        Ok(_) => {
                            // This adapter does not follow redirects. Even a
                            // policy-approved Location cannot extend its retry
                            // budget indefinitely by redirecting every attempt.
                            if attempt < self.registration.retry_schedule.max_attempts {
                                Ok((DeliveryVerdict::TransientFailure, response))
                            } else {
                                let reason = format!(
                                    "receiver returned HTTP {status_code}; redirect retry budget exhausted"
                                );
                                self.record_terminal_failure(request, attempt, &reason, now_secs)?;
                                Ok((DeliveryVerdict::PermanentRejection, response))
                            }
                        }
                        Err(WebhookRefusal::SsrfBlocked { reason, .. }) => {
                            self.record_terminal_failure(request, attempt, reason, now_secs)?;
                            Ok((
                                DeliveryVerdict::PermanentRejection,
                                reason.as_bytes().to_vec(),
                            ))
                        }
                        Err(e) => {
                            let reason = e.to_string();
                            self.record_terminal_failure(request, attempt, &reason, now_secs)?;
                            Ok((DeliveryVerdict::PermanentRejection, reason.into_bytes()))
                        }
                    }
                } else {
                    let reason = "missing or ambiguous Location header on redirect";
                    self.record_terminal_failure(request, attempt, reason, now_secs)?;
                    Ok((
                        DeliveryVerdict::PermanentRejection,
                        reason.as_bytes().to_vec(),
                    ))
                }
            }
            300..=399 => {
                let reason = format!("unsupported webhook redirect response HTTP {status_code}");
                self.record_terminal_failure(request, attempt, &reason, now_secs)?;
                Ok((DeliveryVerdict::PermanentRejection, response))
            }
            400..=499 if !matches!(status_code, 408 | 429) => {
                let reason = format!("receiver returned HTTP {status_code}");
                self.record_terminal_failure(request, attempt, &reason, now_secs)?;
                Ok((DeliveryVerdict::PermanentRejection, response))
            }
            _ => {
                // An explicit 408 means the request was not received in full
                // (RFC 9110 section 15.5.9). Like 429 and 5xx, retry it only
                // within the configured budget. This is not a local timeout:
                // a lost/incomplete response above must remain ambiguous.
                let reason = format!("receiver returned HTTP {status_code}");
                if attempt < self.registration.retry_schedule.max_attempts {
                    Ok((DeliveryVerdict::TransientFailure, response))
                } else {
                    self.record_terminal_failure(request, attempt, &reason, now_secs)?;
                    Ok((DeliveryVerdict::PermanentRejection, response))
                }
            }
        }
    }

    fn remember_acknowledgement(&self, request: &DeliveryRequest<'_>, attempt: u32) {
        // These caches are optional. Poisoning or allocation failure cannot
        // negate a final ACK that has already arrived from the receiver.
        if let Ok(mut receipts) = self.receipts.lock() {
            receipts.remember(request, &self.registration);
        }
        if let Ok(mut diagnostics) = self.acknowledged.lock() {
            diagnostics.retain(|(key, _)| *key != request.key);
            let remove = diagnostics
                .len()
                .saturating_sub(acknowledgements::MAX_ACKNOWLEDGEMENTS - 1);
            drop(diagnostics.drain(..remove));
            if diagnostics.try_reserve(1).is_ok() {
                diagnostics.push((request.key, attempt));
            }
        }
    }

    fn probe_acknowledgement(
        &self,
        request: &DeliveryRequest<'_>,
    ) -> Result<ProbeVerdict, RefusalCode> {
        if request.destination != self.destination_slug {
            return Err(RefusalCode::PublicationPolicyRefused);
        }
        let known = self
            .receipts
            .lock()
            .is_ok_and(|receipts| receipts.contains(request, &self.registration));
        Ok(if known {
            ProbeVerdict::Delivered
        } else {
            // Losing local evidence is not evidence of remote non-delivery.
            ProbeVerdict::Unknown
        })
    }

    fn resolve_safe_socket_addrs<A: IntoIterator<Item = SocketAddr>>(
        &self,
        url: &ValidatedWebhookUrl,
        lookup: impl FnOnce(&str, u16) -> std::io::Result<A>,
    ) -> Result<Vec<SocketAddr>, ResolutionFailure> {
        const MAX_RESOLVED_ADDRESSES: usize = 16;
        if let Some(ip) = url.ip_literal() {
            self.ssrf_policy
                .validate_resolved_ip(url, ip)
                .map_err(|refusal| ResolutionFailure::Refused(refusal.to_string()))?;
            return Ok(vec![SocketAddr::new(ip, url.port())]);
        }

        let mut addrs = lookup(url.host(), url.port())
            .map_err(|error| {
                ResolutionFailure::Transient(format!(
                    "DNS resolution error for {}: {error}",
                    url.host()
                ))
            })?
            .into_iter()
            .peekable();
        // Temporary resolver outages and empty answers have no receiver-visible
        // effect. They consume this attempt's retry budget, but do not turn an
        // otherwise valid registration into a permanent policy rejection.
        if addrs.peek().is_none() {
            return Err(ResolutionFailure::Transient(
                "DNS resolution returned no addresses".into(),
            ));
        }
        self.validate_resolved_socket_addrs(addrs, MAX_RESOLVED_ADDRESSES)
            .map_err(ResolutionFailure::Refused)
    }

    fn validate_resolved_socket_addrs(
        &self,
        addrs: impl IntoIterator<Item = SocketAddr>,
        maximum: usize,
    ) -> Result<Vec<SocketAddr>, String> {
        if maximum == 0 {
            return Err("resolved-address budget must be non-zero".into());
        }
        let mut selected = Vec::new();
        let mut observed = 0usize;
        for addr in addrs {
            observed = observed
                .checked_add(1)
                .ok_or_else(|| "resolved-address count overflow".to_owned())?;
            if observed > maximum {
                return Err(format!(
                    "DNS resolution exceeded the {maximum}-address webhook bound"
                ));
            }
            // Fail closed on a mixed or rebound answer set through the shared
            // typed SSRF policy check before any socket connection is opened.
            if let Err(refusal) = self
                .ssrf_policy
                .validate_resolved_ip(&self.registration.url, addr.ip())
            {
                return Err(refusal.to_string());
            }
            if !selected.contains(&addr) {
                selected
                    .try_reserve(1)
                    .map_err(|_| "cannot allocate bounded resolved-address set".to_owned())?;
                selected.push(addr);
            }
        }
        if selected.is_empty() {
            return Err("DNS resolution returned no addresses".into());
        }
        // DNS answer ordering is not authority. Stable ordering makes failover
        // deterministic for a given answer set and avoids preference changes
        // caused only by resolver iteration order.
        selected.sort_unstable();
        Ok(selected)
    }

    fn handle_network_failure(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
        err_msg: String,
        now_secs: u64,
    ) -> Result<(DeliveryVerdict, Vec<u8>), RefusalCode> {
        if attempt < self.registration.retry_schedule.max_attempts {
            Ok((DeliveryVerdict::TransientFailure, err_msg.into_bytes()))
        } else {
            self.record_terminal_failure(request, attempt, &err_msg, now_secs)?;
            Ok((DeliveryVerdict::PermanentRejection, err_msg.into_bytes()))
        }
    }

    fn record_terminal_failure(
        &self,
        request: &DeliveryRequest<'_>,
        attempt: u32,
        reason: &str,
        now_secs: u64,
    ) -> Result<(), RefusalCode> {
        self.dead_letters
            .try_push(DeadLetterEntry {
                delivery_id: request.key,
                webhook_id: self.registration.id,
                target_url: self.registration.url.raw().to_string(),
                payload_root: request.payload_root,
                event_name: "forge_event".into(),
                attempts: attempt,
                terminal_reason: reason.to_string(),
                failed_at_unix_secs: now_secs,
            })
            .map_err(|_| RefusalCode::EvidenceMissing)
    }
}

fn http_authority(url: &ValidatedWebhookUrl) -> String {
    // URL validation stores bare IPv6 text for resolution. HTTP Host uses URI
    // authority syntax, whose IPv6 literals require brackets (RFC 9110 §7.2,
    // RFC 3986 §3.2.2). Preserve the registered host, not a resolved DNS address.
    if matches!(url.ip_literal(), Some(IpAddr::V6(_))) {
        format!("[{}]:{}", url.host(), url.port())
    } else {
        format!("{}:{}", url.host(), url.port())
    }
}

impl OutboxDestination<Cx> for WebhookDeliveryDestination {
    fn destination(&self) -> AsciiSlug {
        self.destination_slug
    }

    fn idempotency(&self) -> DownstreamIdempotency {
        // Generic HTTP receivers provide no durable, queryable deduplication
        // contract. A volatile local ACK cache cannot establish Strong.
        DownstreamIdempotency::Weak
    }

    fn probe<'a>(
        &'a mut self,
        cx: &'a Cx,
        request: &'a DeliveryRequest<'_>,
    ) -> impl std::future::Future<Output = Result<(ProbeVerdict, Vec<u8>), RefusalCode>> + Send + 'a
    {
        let mut work = Some(move || {
            request_checkpoint(cx)?;
            Ok((self.probe_acknowledgement(request)?, Vec::new()))
        });
        std::future::poll_fn(move |_| {
            let work = work
                .take()
                .expect("completed webhook probe cannot be repolled");
            std::task::Poll::Ready(work())
        })
    }

    fn deliver<'a>(
        &'a mut self,
        cx: &'a Cx,
        request: &'a DeliveryRequest<'_>,
        attempt: u32,
    ) -> impl std::future::Future<Output = Result<(DeliveryVerdict, Vec<u8>), RefusalCode>> + Send + 'a
    {
        let mut work = Some(move || {
            self.dispatch_http_with_checkpoint(request, attempt, &|| request_checkpoint(cx))
        });
        std::future::poll_fn(move |_| {
            let work = work
                .take()
                .expect("completed webhook delivery cannot be repolled");
            std::task::Poll::Ready(work())
        })
    }
}

fn request_checkpoint(cx: &Cx) -> Result<(), RefusalCode> {
    match crate::checkpoint_pack_context(cx) {
        crate::PackContextCheckpoint::Live => Ok(()),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: Some(_),
        } => Err(RefusalCode::ResourceBudgetExceeded),
        crate::PackContextCheckpoint::Stopped {
            budget_exhaustion: None,
        } => Err(RefusalCode::CancellationInProgress),
    }
}

/// Select a complete final HTTP/1 response head, skipping at most eight
/// informational responses. Response bodies are arbitrary bytes, not UTF-8.
fn final_response_head(mut response: &[u8]) -> Option<(u16, &[u8])> {
    for _ in 0..=8 {
        let end = response.windows(4).position(|bytes| bytes == b"\r\n\r\n")?;
        let head = &response[..end + 2];
        let mut lines = head.split_inclusive(|byte| *byte == b'\n');
        let status = lines.next()?.strip_suffix(b"\r\n")?;
        if !matches!(status.get(..9)?, b"HTTP/1.0 " | b"HTTP/1.1 ")
            || status.get(12) != Some(&b' ')
            || !status.get(9..12)?.iter().all(u8::is_ascii_digit)
            || status
                .get(13..)?
                .iter()
                .any(|byte| byte.is_ascii_control() && *byte != b'\t')
        {
            return None;
        }
        let code = u16::from(status[9] - b'0') * 100
            + u16::from(status[10] - b'0') * 10
            + u16::from(status[11] - b'0');
        if !(100..=599).contains(&code) || code == 101 {
            return None;
        }
        for line in lines {
            let line = line.strip_suffix(b"\r\n")?;
            let colon = line.iter().position(|byte| *byte == b':')?;
            if colon == 0
                || !line[..colon]
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(byte))
                || line[colon + 1..]
                    .iter()
                    .any(|byte| byte.is_ascii_control() && *byte != b'\t')
            {
                return None;
            }
        }
        if code >= 200 {
            return Some((code, head));
        }
        response = &response[end + 4..];
    }
    None
}

fn parse_http_status(response: &[u8]) -> Option<u16> {
    final_response_head(response).map(|(code, _)| code)
}

fn extract_header(response: &[u8], header_name: &str) -> Option<String> {
    let (_, head) = final_response_head(response)?;
    let mut found = None;
    for line in head.split_inclusive(|byte| *byte == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r\n")?;
        let colon = line.iter().position(|byte| *byte == b':')?;
        if line[..colon].eq_ignore_ascii_case(header_name.as_bytes()) {
            // Conflicting/duplicate routing metadata is not a redirect target.
            if found.is_some() {
                return None;
            }
            found = Some(
                std::str::from_utf8(&line[colon + 1..])
                    .ok()?
                    .trim()
                    .to_owned(),
            );
        }
    }
    found
}

fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    let b = bytes.as_ref();
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        use core::fmt::Write;
        let _ = write!(s, "{:02x}", byte);
    }
    s
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod retry_tests;
