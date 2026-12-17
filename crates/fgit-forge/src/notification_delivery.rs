//! Plan §24.4 outbound notification delivery domain model, current hidden-ref
//! redaction, recipient preference evaluation, and deterministic SMTP/push-digest
//! payload rendering (`frankengit-fg045-issues-notifications-n70.1`, NB-09).
//!
//! Security boundary:
//! - Outbound payloads (authenticated SMTP RFC-5322 messages and HMAC-signed
//!   push-digest JSON) may ONLY be rendered from an [`AuthorizedNotificationBundle`].
//! - [`AuthorizedNotificationBundle`] has private fields and is constructed solely
//!   by [`evaluate_outbound_notification`], which enforces:
//!   1. CURRENT canonical hidden-ref redaction across direct event refs,
//!      PR `disclosure_refs`, and typed cross-referenced PRs (fail-closed);
//!   2. CURRENT recipient notification preference evaluation (`Muted`,
//!      `Subscribed`, `Participating`, `read_through`, and self-authored
//!      suppression).
//! - TLS schemes (`smtps://`, `https://`, or `require_starttls = true`) fail
//!   closed with [`NotificationDeliveryRefusal::TlsTransportNotAdmitted`] until
//!   a pure-Rust TLS client is admitted (`AGENTS.md` §3.1); plaintext fallback
//!   is forbidden.

#[cfg(test)]
mod tests;

use core::fmt::{self, Write as _};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use fgit_crypto::{DigestHasher, Sha256Hasher, hmac_sha256, lowercase_hex};
use fgit_types::{
    AsciiSlug, Digest, PrincipalId, RefName, RepositoryAuthorityHeadId, RepositoryId,
};

use crate::event::discussion::DiscussionAction;
use crate::event::issue::IssueAction;
use crate::event::issue::cross_reference::CrossReferenceTarget;
use crate::event::notification::{NotificationMode, NotificationTarget};
use crate::event::pull_request::PullRequestAction;
use crate::event::queue::QueueAction;
use crate::webhook::{SsrfPolicy, ValidatedWebhookUrl, WebhookRetrySchedule, WebhookSecret};
use crate::{
    AggregateId, AggregateVersion, ForgeEvent, ForgeEventBatch, ForgeEventPayload,
    PullRequestNumber,
};

/// Maximum rendered outbound payload bytes (SMTP body or push-digest JSON).
pub const MAX_OUTBOUND_NOTIFICATION_BYTES: usize = 256 * 1024;
/// Maximum number of notification items included in a single outbound bundle.
pub const MAX_OUTBOUND_NOTIFICATION_ITEMS: usize = 64;
/// Maximum retry attempts allowed on a canonical dispatch route (`DispatchRoute` ceiling).
pub const MAX_NOTIFICATION_RETRY_ATTEMPTS: u32 = 16;
/// Maximum backoff ceiling (`DispatchRoute` ceiling: 24 hours).
pub const MAX_NOTIFICATION_DELAY_MILLIS: u64 = 86_400_000;

/// Unique identifier for a configured outbound notification route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NotificationRouteId(pub u64);

impl fmt::Display for NotificationRouteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Typed refusals for outbound notification configuration, redaction, and rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationDeliveryRefusal {
    /// Transport requires TLS (`smtps`, `https`, or `STARTTLS`), which is not
    /// admitted in pure Rust (`AGENTS.md` §3.1); cleartext fallback is forbidden.
    TlsTransportNotAdmitted { scheme: String },
    /// Endpoint failed SSRF validation (loopback/private/link-local/metadata IP).
    SsrfBlocked {
        endpoint: String,
        reason: &'static str,
    },
    /// Endpoint syntax or port is invalid.
    InvalidEndpoint(String),
    /// Email address failed strict RFC-5321/5322 single-line validation.
    InvalidEmailAddress(&'static str),
    /// Authenticated SMTP credentials are missing or contain control bytes.
    InvalidAuthCredentials(&'static str),
    /// EHLO domain failed strict ASCII hostname validation.
    InvalidEhloDomain(&'static str),
    /// Retry schedule violates canonical `DispatchRoute` bounds.
    InvalidRetrySchedule(&'static str),
    /// Route registration violates invariants.
    InvalidRoute(String),
    /// Rendered payload exceeds [`MAX_OUTBOUND_NOTIFICATION_BYTES`].
    PayloadTooLarge,
    /// Route identifier does not exist in the local route store.
    NotFound(NotificationRouteId),
}

impl fmt::Display for NotificationDeliveryRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlsTransportNotAdmitted { scheme } => write!(
                f,
                "TLS transport '{scheme}' is not admitted in pure Rust; cleartext fallback is forbidden"
            ),
            Self::SsrfBlocked { endpoint, reason } => {
                write!(
                    f,
                    "SSRF blocked for notification endpoint {endpoint}: {reason}"
                )
            }
            Self::InvalidEndpoint(msg) => write!(f, "invalid notification endpoint: {msg}"),
            Self::InvalidEmailAddress(msg) => write!(f, "invalid email address: {msg}"),
            Self::InvalidAuthCredentials(msg) => write!(f, "invalid SMTP auth credentials: {msg}"),
            Self::InvalidEhloDomain(msg) => write!(f, "invalid EHLO domain: {msg}"),
            Self::InvalidRetrySchedule(msg) => write!(f, "invalid retry schedule: {msg}"),
            Self::InvalidRoute(msg) => write!(f, "invalid notification route: {msg}"),
            Self::PayloadTooLarge => write!(
                f,
                "rendered notification payload exceeds {MAX_OUTBOUND_NOTIFICATION_BYTES} bytes"
            ),
            Self::NotFound(id) => write!(f, "notification route {id} not found"),
        }
    }
}

impl std::error::Error for NotificationDeliveryRefusal {}

/// Strictly validated ASCII email address forbidding CRLF/NUL/SMTP injection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatedEmailAddress(String);

impl ValidatedEmailAddress {
    /// Parses and validates a single-line RFC-5321/5322 email address.
    pub fn parse(raw: &str) -> Result<Self, NotificationDeliveryRefusal> {
        if raw.is_empty() || raw.len() > 254 {
            return Err(NotificationDeliveryRefusal::InvalidEmailAddress(
                "email address must be 1..=254 ASCII bytes",
            ));
        }
        if !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(NotificationDeliveryRefusal::InvalidEmailAddress(
                "email address must contain only printable non-whitespace ASCII",
            ));
        }
        if raw
            .bytes()
            .any(|b| matches!(b, b'<' | b'>' | b',' | b';' | b':' | b'"' | b'\\'))
        {
            return Err(NotificationDeliveryRefusal::InvalidEmailAddress(
                "email address contains forbidden delimiter characters",
            ));
        }
        let Some((local, domain)) = raw.split_once('@') else {
            return Err(NotificationDeliveryRefusal::InvalidEmailAddress(
                "email address must contain '@'",
            ));
        };
        if domain.contains('@') || local.is_empty() || local.len() > 64 || domain.is_empty() {
            return Err(NotificationDeliveryRefusal::InvalidEmailAddress(
                "email address local or domain part is invalid",
            ));
        }
        if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
            return Err(NotificationDeliveryRefusal::InvalidEmailAddress(
                "email local part has invalid dot placement",
            ));
        }
        validate_hostname_ascii(domain).map_err(|_| {
            NotificationDeliveryRefusal::InvalidEmailAddress("email domain is not a valid hostname")
        })?;
        Ok(Self(raw.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ValidatedEmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Authenticated SMTP `AUTH PLAIN` (RFC 4616) credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpAuthCredentials {
    username: String,
    secret: Vec<u8>,
}

impl SmtpAuthCredentials {
    /// Constructs validated SMTP `AUTH PLAIN` credentials.
    ///
    /// Forbids empty fields, NUL bytes (the RFC 4616 separator), and CR/LF
    /// control bytes (SMTP command smuggling).
    pub fn new(
        username: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Result<Self, NotificationDeliveryRefusal> {
        let username = username.into();
        let secret = secret.into();
        if username.is_empty() || username.len() > 256 {
            return Err(NotificationDeliveryRefusal::InvalidAuthCredentials(
                "SMTP username must be 1..=256 bytes",
            ));
        }
        if !username.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(NotificationDeliveryRefusal::InvalidAuthCredentials(
                "SMTP username must contain only printable ASCII",
            ));
        }
        if secret.is_empty() || secret.len() > 512 {
            return Err(NotificationDeliveryRefusal::InvalidAuthCredentials(
                "SMTP auth secret must be 1..=512 bytes",
            ));
        }
        if secret.iter().any(|&b| b == 0 || b == b'\r' || b == b'\n') {
            return Err(NotificationDeliveryRefusal::InvalidAuthCredentials(
                "SMTP auth secret must not contain NUL, CR, or LF",
            ));
        }
        Ok(Self { username, secret })
    }

    #[must_use]
    pub fn username(&self) -> &str {
        &self.username
    }

    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }

    /// Encodes `\0<username>\0<secret>` in RFC 4648 standard Base64 for
    /// `AUTH PLAIN <initial-response>` (RFC 4616).
    #[must_use]
    pub fn encode_auth_plain_base64(&self) -> String {
        let mut raw = Vec::with_capacity(2 + self.username.len() + self.secret.len());
        raw.push(0);
        raw.extend_from_slice(self.username.as_bytes());
        raw.push(0);
        raw.extend_from_slice(&self.secret);
        base64_encode(&raw)
    }
}

impl fmt::Debug for SmtpAuthCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpAuthCredentials")
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Validated authenticated SMTP relay endpoint and envelope settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpRelayConfig {
    raw_url: String,
    scheme: String,
    host: String,
    port: u16,
    ip_literal: Option<IpAddr>,
    ehlo_domain: String,
    from_address: ValidatedEmailAddress,
    recipient_address: ValidatedEmailAddress,
    auth: SmtpAuthCredentials,
    require_starttls: bool,
}

/// Parameters for constructing a validated [`SmtpRelayConfig`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtpRelayParams<'a> {
    pub relay_url: &'a str,
    pub ssrf_policy: SsrfPolicy,
    pub ehlo_domain: String,
    pub from_address: ValidatedEmailAddress,
    pub recipient_address: ValidatedEmailAddress,
    pub auth: SmtpAuthCredentials,
    pub require_starttls: bool,
}

impl SmtpRelayConfig {
    /// Parses and validates an authenticated SMTP relay endpoint (`smtp://host:port`)
    /// against `ssrf_policy`. Refuses `smtps://` and `require_starttls = true`
    /// with `TlsTransportNotAdmitted` rather than downgrading to plaintext.
    pub fn new(params: SmtpRelayParams<'_>) -> Result<Self, NotificationDeliveryRefusal> {
        let SmtpRelayParams {
            relay_url,
            ssrf_policy,
            ehlo_domain,
            from_address,
            recipient_address,
            auth,
            require_starttls,
        } = params;
        // Reject controls before trimming can erase a leading tab or CRLF.
        if relay_url.bytes().any(|byte| byte.is_ascii_control()) {
            return Err(NotificationDeliveryRefusal::InvalidEndpoint(
                "control characters are not permitted in SMTP relay URLs".into(),
            ));
        }
        let trimmed = relay_url.trim();
        let Some((scheme_raw, rest)) = trimmed.split_once("://") else {
            return Err(NotificationDeliveryRefusal::InvalidEndpoint(
                "SMTP relay must use smtp://host[:port] syntax".into(),
            ));
        };
        let scheme = scheme_raw.to_ascii_lowercase();
        if scheme == "smtps" {
            return Err(NotificationDeliveryRefusal::TlsTransportNotAdmitted { scheme });
        }
        if scheme != "smtp" {
            return Err(NotificationDeliveryRefusal::InvalidEndpoint(format!(
                "unsupported SMTP scheme '{scheme}'; only smtp is admitted"
            )));
        }
        if require_starttls {
            return Err(NotificationDeliveryRefusal::TlsTransportNotAdmitted {
                scheme: "smtp+starttls".into(),
            });
        }
        if rest.is_empty()
            || rest.contains('/')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains('@')
            || rest.contains(' ')
        {
            return Err(NotificationDeliveryRefusal::InvalidEndpoint(
                "SMTP relay authority must contain only host[:port] without path, userinfo, or control bytes".into(),
            ));
        }
        let (host, port, ip_literal) = parse_host_port(rest, 587)?;
        if let Some(ip) = ip_literal {
            if !ssrf_policy.is_safe_ip(ip) {
                return Err(NotificationDeliveryRefusal::SsrfBlocked {
                    endpoint: trimmed.to_owned(),
                    reason: "IP literal blocked by SSRF policy",
                });
            }
        } else {
            SsrfPolicy::reject_ambiguous_ipv4(&host).map_err(|reason| {
                NotificationDeliveryRefusal::SsrfBlocked {
                    endpoint: trimmed.to_owned(),
                    reason,
                }
            })?;
            if !ssrf_policy.allows_loopback() && is_local_hostname(&host) {
                return Err(NotificationDeliveryRefusal::SsrfBlocked {
                    endpoint: trimmed.to_owned(),
                    reason: "localhost/local hostname blocked by SSRF policy",
                });
            }
        }
        validate_hostname_ascii(&ehlo_domain)
            .map_err(NotificationDeliveryRefusal::InvalidEhloDomain)?;
        let raw_url = if matches!(ip_literal, Some(IpAddr::V6(_))) {
            format!("smtp://[{host}]:{port}")
        } else {
            format!("smtp://{host}:{port}")
        };
        Ok(Self {
            raw_url,
            scheme,
            host,
            port,
            ip_literal,
            ehlo_domain,
            from_address,
            recipient_address,
            auth,
            require_starttls,
        })
    }

    #[must_use]
    pub fn raw_url(&self) -> &str {
        &self.raw_url
    }

    #[must_use]
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub const fn ip_literal(&self) -> Option<IpAddr> {
        self.ip_literal
    }

    #[must_use]
    pub fn ehlo_domain(&self) -> &str {
        &self.ehlo_domain
    }

    #[must_use]
    pub const fn from_address(&self) -> &ValidatedEmailAddress {
        &self.from_address
    }

    #[must_use]
    pub const fn recipient_address(&self) -> &ValidatedEmailAddress {
        &self.recipient_address
    }

    #[must_use]
    pub const fn auth(&self) -> &SmtpAuthCredentials {
        &self.auth
    }

    #[must_use]
    pub const fn require_starttls(&self) -> bool {
        self.require_starttls
    }

    /// Secret-free diagnostic description of the relay and recipient.
    #[must_use]
    pub fn redacted_target(&self) -> String {
        format!("{} -> {}", self.raw_url, self.recipient_address)
    }
}

/// Validated signed HTTP push-digest endpoint configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushDigestConfig {
    url: ValidatedWebhookUrl,
    signing_secret: WebhookSecret,
}

impl PushDigestConfig {
    /// Constructs a validated push-digest HTTP endpoint. Refuses `https://`
    /// with `TlsTransportNotAdmitted` until a pure-Rust TLS client is admitted.
    pub fn new(
        raw_url: &str,
        ssrf_policy: SsrfPolicy,
        signing_secret: WebhookSecret,
    ) -> Result<Self, NotificationDeliveryRefusal> {
        let url = ssrf_policy.validate_url(raw_url).map_err(|err| match err {
            crate::webhook::WebhookRefusal::SsrfBlocked { url, reason } => {
                NotificationDeliveryRefusal::SsrfBlocked {
                    endpoint: url,
                    reason,
                }
            }
            crate::webhook::WebhookRefusal::UnsupportedScheme(scheme) => {
                NotificationDeliveryRefusal::InvalidEndpoint(format!(
                    "unsupported push-digest scheme '{scheme}'"
                ))
            }
            other => NotificationDeliveryRefusal::InvalidEndpoint(other.to_string()),
        })?;
        if url.scheme() == "https" {
            return Err(NotificationDeliveryRefusal::TlsTransportNotAdmitted {
                scheme: "https".into(),
            });
        }
        Ok(Self {
            url,
            signing_secret,
        })
    }

    #[must_use]
    pub const fn url(&self) -> &ValidatedWebhookUrl {
        &self.url
    }

    #[must_use]
    pub const fn signing_secret(&self) -> &WebhookSecret {
        &self.signing_secret
    }
}

/// Configured outbound notification transport channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotificationChannel {
    /// Authenticated SMTP/email delivery (`AUTH PLAIN`).
    SmtpEmail(SmtpRelayConfig),
    /// Authenticated HMAC-SHA256 HTTP push-digest delivery.
    PushDigestHttp(PushDigestConfig),
}

impl NotificationChannel {
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::SmtpEmail(_) => "smtp_email",
            Self::PushDigestHttp(_) => "push_digest_http",
        }
    }

    /// Secret-free diagnostic target string suitable for dead letters and listings.
    #[must_use]
    pub fn redacted_target(&self) -> String {
        match self {
            Self::SmtpEmail(cfg) => cfg.redacted_target(),
            Self::PushDigestHttp(cfg) => cfg.url().raw().to_owned(),
        }
    }
}

/// Immediate vs digest rendering mode for outbound notification obligations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationDeliveryMode {
    Immediate,
    PushDigest,
}

impl NotificationDeliveryMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Immediate => "immediate",
            Self::PushDigest => "push_digest",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, NotificationDeliveryRefusal> {
        match raw {
            "immediate" => Ok(Self::Immediate),
            "digest" | "push_digest" => Ok(Self::PushDigest),
            other => Err(NotificationDeliveryRefusal::InvalidRoute(format!(
                "unknown delivery mode '{other}'; expected immediate or digest"
            ))),
        }
    }
}

/// Operator-configured outbound notification route bound to one recipient principal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationRouteRegistration {
    pub id: NotificationRouteId,
    pub recipient: PrincipalId,
    pub channel: NotificationChannel,
    pub mode: NotificationDeliveryMode,
    pub active: bool,
    pub retry_schedule: WebhookRetrySchedule,
}

impl NotificationRouteRegistration {
    /// Validates route parameters against canonical `DispatchRoute` bounds.
    pub fn validate(&self) -> Result<(), NotificationDeliveryRefusal> {
        if !(1..=MAX_NOTIFICATION_RETRY_ATTEMPTS).contains(&self.retry_schedule.max_attempts) {
            return Err(NotificationDeliveryRefusal::InvalidRetrySchedule(
                "max_attempts must be in 1..=16",
            ));
        }
        let schedule = self.retry_schedule;
        if schedule.initial_delay > schedule.max_delay
            || schedule.max_delay > Duration::from_millis(MAX_NOTIFICATION_DELAY_MILLIS)
        {
            return Err(NotificationDeliveryRefusal::InvalidRetrySchedule(
                "retry delays must satisfy initial_delay <= max_delay <= 86400s",
            ));
        }
        Ok(())
    }

    /// Initial and maximum delays for persistence, identity and dispatch.
    /// Validate the exact durations first. A fractional millisecond must
    /// never shorten a retry delay, including after a store reopen.
    #[must_use]
    pub fn retry_delays_millis(&self) -> (u64, u64) {
        // Saturation is reachable only for invalid, unvalidated inputs.
        let ceil_ms = |delay: Duration| {
            u64::try_from(delay.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
        };
        (
            ceil_ms(self.retry_schedule.initial_delay),
            ceil_ms(self.retry_schedule.max_delay),
        )
    }

    /// Computes a deterministic non-secret commitment binding this route's
    /// immutable delivery parameters to a canonical `DispatchRoute`.
    #[must_use]
    pub fn non_secret_binding(&self, incarnation_bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256Hasher::new();
        h.update(b"frankengit/notification-route-binding/v1\0");
        h.update(incarnation_bytes);
        h.update(&self.id.0.to_be_bytes());
        h.update(self.recipient.as_bytes());
        h.update(self.channel.kind_name().as_bytes());
        h.update(b"\0");
        h.update(self.channel.redacted_target().as_bytes());
        h.update(b"\0");
        h.update(self.mode.as_str().as_bytes());
        h.update(&self.retry_schedule.max_attempts.to_be_bytes());
        let (initial_ms, max_ms) = self.retry_delays_millis();
        h.update(&initial_ms.to_be_bytes());
        h.update(&max_ms.to_be_bytes());
        h.finish()
    }
}

/// Diagnostic dead-letter record for an exhausted or permanently rejected
/// outbound notification delivery (never contains raw credentials or redacted secrets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotificationDeadLetterEntry {
    pub delivery_id: AsciiSlug,
    pub route_id: NotificationRouteId,
    pub recipient: PrincipalId,
    pub channel_kind: String,
    pub target_redacted: String,
    pub payload_root: Digest,
    pub attempts: u32,
    pub terminal_reason: String,
    pub failed_at_unix_secs: u64,
}

/// Current canonical recipient preference and disclosure-ref snapshot for one thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientThreadPreference {
    pub target: NotificationTarget,
    pub mode: NotificationMode,
    pub read_through: Option<AggregateVersion>,
    /// Current canonical thread version (`issue.version`, `discussion.version`,
    /// or `pull_request.activity_version`). Used to compare against `read_through`
    /// for multi-stream pull request notifications.
    pub latest_version: Option<AggregateVersion>,
    pub is_author: bool,
    pub is_participant: bool,
    pub is_assignee: bool,
    pub title: String,
    /// Complete set of current and historical branch refs bound to this subject
    /// (for PRs, covers source/target across retargets).
    pub disclosure_refs: Vec<RefName>,
}

/// Authority-sourced inputs for pre-render hidden-ref redaction and preference checks.
pub struct NotificationRedactionContext<'a> {
    pub repository_id: RepositoryId,
    pub source_head: RepositoryAuthorityHeadId,
    pub recipient: PrincipalId,
    pub route_id: NotificationRouteId,
    /// Per-thread canonical preference snapshots for `recipient` at `source_head`.
    pub threads: &'a BTreeMap<NotificationTarget, RecipientThreadPreference>,
    /// Disclosure refs for pull requests referenced directly or via issue cross-references.
    pub pull_request_disclosure_refs: &'a BTreeMap<PullRequestNumber, Vec<RefName>>,
}

/// Exact reason an outbound notification obligation was suppressed before rendering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationSuppressionReason {
    /// Current canonical `HiddenRefPolicy` hides one or more refs associated
    /// with this event batch or subject.
    HiddenRefRedacted,
    /// Recipient explicitly muted the target thread.
    RecipientMuted,
    /// Recipient's canonical `read_through` watermark already covers this event version.
    AlreadyRead,
    /// Event was authored by the recipient themselves.
    SelfAuthored,
    /// Recipient is neither subscribed, author, participant, nor assignee.
    NotSubscribedOrParticipating,
    /// Outbox event batch contains no user-notifiable forge events.
    NoNotifiableEvents,
}

impl NotificationSuppressionReason {
    /// Bounded, secret-free canonical receipt evidence tag.
    #[must_use]
    pub const fn evidence_tag(self) -> &'static str {
        match self {
            Self::HiddenRefRedacted => "frankengit/notification-suppressed/v1:hidden_ref_redacted",
            Self::RecipientMuted => "frankengit/notification-suppressed/v1:recipient_muted",
            Self::AlreadyRead => "frankengit/notification-suppressed/v1:already_read",
            Self::SelfAuthored => "frankengit/notification-suppressed/v1:self_authored",
            Self::NotSubscribedOrParticipating => {
                "frankengit/notification-suppressed/v1:not_relevant"
            }
            Self::NoNotifiableEvents => {
                "frankengit/notification-suppressed/v1:no_notifiable_events"
            }
        }
    }
}

/// One authorized, post-redaction notification item ready for rendering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedNotificationItem {
    pub target: NotificationTarget,
    pub event_kind: &'static str,
    pub event_version: u64,
    pub actor: Option<PrincipalId>,
    pub title: String,
    pub summary: String,
    pub reason: &'static str,
}

/// Sealed post-redaction, post-preference-evaluation notification bundle.
///
/// Private fields guarantee that neither [`render_smtp_rfc5322_message`] nor
/// [`render_push_digest_payload`] can be called without passing through
/// [`evaluate_outbound_notification`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedNotificationBundle {
    delivery_key: AsciiSlug,
    destination: AsciiSlug,
    payload_root: Digest,
    source_head: RepositoryAuthorityHeadId,
    recipient: PrincipalId,
    route_id: NotificationRouteId,
    idempotency_key: String,
    items: Vec<RenderedNotificationItem>,
}

impl AuthorizedNotificationBundle {
    #[must_use]
    pub const fn delivery_key(&self) -> AsciiSlug {
        self.delivery_key
    }

    #[must_use]
    pub const fn destination(&self) -> AsciiSlug {
        self.destination
    }

    #[must_use]
    pub const fn payload_root(&self) -> Digest {
        self.payload_root
    }

    #[must_use]
    pub const fn source_head(&self) -> RepositoryAuthorityHeadId {
        self.source_head
    }

    #[must_use]
    pub const fn recipient(&self) -> PrincipalId {
        self.recipient
    }

    #[must_use]
    pub const fn route_id(&self) -> NotificationRouteId {
        self.route_id
    }

    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    #[must_use]
    pub fn items(&self) -> &[RenderedNotificationItem] {
        &self.items
    }
}

/// Result of pre-render hidden-ref redaction and recipient preference evaluation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutboundEvaluation {
    Deliver(AuthorizedNotificationBundle),
    Suppressed {
        reason: NotificationSuppressionReason,
        evidence_tag: &'static str,
    },
}

/// Derives the deterministic idempotency key for one `(repo, delivery_key, route,
/// recipient, payload_root)` tuple so retries carry identical deduplication keys.
#[must_use]
pub fn derive_notification_idempotency_key(
    repository_id: RepositoryId,
    delivery_key: AsciiSlug,
    route_id: NotificationRouteId,
    recipient: PrincipalId,
    payload_root: Digest,
) -> String {
    let mut h = Sha256Hasher::new();
    h.update(b"frankengit/notification-idempotency-key/v1\0");
    h.update(repository_id.as_bytes());
    h.update(delivery_key.as_bytes());
    h.update(b"\0");
    h.update(&route_id.0.to_be_bytes());
    h.update(recipient.as_bytes());
    h.update(payload_root.bytes().as_bytes());
    lowercase_hex(&h.finish())
}

/// Evaluates current hidden-ref redaction FIRST and recipient preferences SECOND
/// over an authority-verified outbox event batch before any payload rendering.
pub fn evaluate_outbound_notification(
    ctx: &NotificationRedactionContext<'_>,
    delivery_key: AsciiSlug,
    destination: AsciiSlug,
    payload_root: Digest,
    batch: &ForgeEventBatch,
    is_hidden_ref: impl Fn(&[u8]) -> bool,
) -> OutboundEvaluation {
    // Pass 1: Current hidden-ref redaction across the entire batch before reading
    // any display text or building any notification item.
    for event in &batch.events {
        if event_touches_hidden_ref(event, ctx, &is_hidden_ref) {
            let reason = NotificationSuppressionReason::HiddenRefRedacted;
            return OutboundEvaluation::Suppressed {
                reason,
                evidence_tag: reason.evidence_tag(),
            };
        }
    }

    // Pass 2: Recipient preference evaluation and item projection.
    let mut items = Vec::new();
    let mut best_suppression: Option<NotificationSuppressionReason> = None;

    for event in &batch.events {
        if items.len() >= MAX_OUTBOUND_NOTIFICATION_ITEMS {
            break;
        }
        match evaluate_single_event(event, ctx) {
            EventEval::Deliver(item) => items.push(item),
            EventEval::Suppressed(reason) => {
                best_suppression = Some(pick_higher_priority_suppression(best_suppression, reason));
            }
        }
    }

    if items.is_empty() {
        let reason = best_suppression.unwrap_or(NotificationSuppressionReason::NoNotifiableEvents);
        return OutboundEvaluation::Suppressed {
            reason,
            evidence_tag: reason.evidence_tag(),
        };
    }

    let idempotency_key = derive_notification_idempotency_key(
        ctx.repository_id,
        delivery_key,
        ctx.route_id,
        ctx.recipient,
        payload_root,
    );
    OutboundEvaluation::Deliver(AuthorizedNotificationBundle {
        delivery_key,
        destination,
        payload_root,
        source_head: ctx.source_head,
        recipient: ctx.recipient,
        route_id: ctx.route_id,
        idempotency_key,
        items,
    })
}

fn event_touches_hidden_ref(
    event: &ForgeEvent,
    ctx: &NotificationRedactionContext<'_>,
    is_hidden_ref: &impl Fn(&[u8]) -> bool,
) -> bool {
    // 1. Direct ref fields embedded in the event payload.
    let direct_hidden = match &event.payload {
        ForgeEventPayload::PullRequestOpened {
            source_ref,
            target_ref,
            ..
        } => is_hidden_ref(source_ref) || is_hidden_ref(target_ref),
        ForgeEventPayload::MergeCommitted { target_ref, .. } => is_hidden_ref(target_ref),
        ForgeEventPayload::MergeCommittedNative(merge) => {
            is_hidden_ref(merge.source_ref.as_bytes()) || is_hidden_ref(merge.target_ref.as_bytes())
        }
        ForgeEventPayload::PullRequestChangedNative(pr) => {
            is_hidden_ref(pr.data.source_ref.as_bytes())
                || is_hidden_ref(pr.data.target_ref.as_bytes())
        }
        ForgeEventPayload::PullRequestReviewedNative(review) => {
            is_hidden_ref(review.subject.source_ref.as_bytes())
                || is_hidden_ref(review.subject.target_ref.as_bytes())
        }
        ForgeEventPayload::MergeQueueChangedNative(queue) => {
            is_hidden_ref(queue.target_ref.as_bytes())
                || matches!(
                    &queue.action,
                    QueueAction::Enqueue { source_ref, .. }
                        if is_hidden_ref(source_ref.as_bytes())
                )
        }
        ForgeEventPayload::WorkflowCheckObservedNative(check) => {
            is_hidden_ref(check.record.source_ref.as_bytes())
        }
        ForgeEventPayload::CandidateWorkflowCheckObservedNative(check) => {
            is_hidden_ref(check.record.subject.source_ref.as_bytes())
                || is_hidden_ref(check.record.subject.target_ref.as_bytes())
                || is_hidden_ref(check.record.check.source_ref.as_bytes())
        }
        ForgeEventPayload::IssueChangedNative(issue) => match &issue.action {
            IssueAction::AddCrossReference {
                target: CrossReferenceTarget::PullRequest(pr_num),
                ..
            }
            | IssueAction::RemoveCrossReference {
                target: CrossReferenceTarget::PullRequest(pr_num),
            } => pr_disclosure_is_hidden_or_missing(*pr_num, ctx, is_hidden_ref),
            _ => false,
        },
        _ => false,
    };
    if direct_hidden {
        return true;
    }

    // 2. Any aggregate belonging to a pull request must also verify ALL
    // current and historical `disclosure_refs` of that PR (fail closed when
    // absent, because comments/labels/close events do not repeat branch names).
    if let Some(pr_num) = pull_request_number_for_aggregate(event.aggregate)
        && pr_disclosure_is_hidden_or_missing(pr_num, ctx, is_hidden_ref)
    {
        return true;
    }

    // 3. Any thread snapshot loaded for this event's target also gets checked.
    if let Some(target) = target_for_aggregate(event.aggregate)
        && let Some(pref) = ctx.threads.get(&target)
        && pref
            .disclosure_refs
            .iter()
            .any(|r| is_hidden_ref(r.as_bytes()))
    {
        return true;
    }

    false
}

fn pr_disclosure_is_hidden_or_missing(
    pr_num: PullRequestNumber,
    ctx: &NotificationRedactionContext<'_>,
    is_hidden_ref: &impl Fn(&[u8]) -> bool,
) -> bool {
    let target = NotificationTarget::PullRequest(pr_num);
    if let Some(refs) = ctx.pull_request_disclosure_refs.get(&pr_num) {
        if refs.is_empty() || refs.iter().any(|r| is_hidden_ref(r.as_bytes())) {
            return true;
        }
        return false;
    }
    if let Some(pref) = ctx.threads.get(&target) {
        if pref.disclosure_refs.is_empty()
            || pref
                .disclosure_refs
                .iter()
                .any(|r| is_hidden_ref(r.as_bytes()))
        {
            return true;
        }
        return false;
    }
    // Fail closed: if a PR event or cross-referenced PR has no verified
    // disclosure_refs in the current authority snapshot, never render it.
    true
}

const fn pull_request_number_for_aggregate(aggregate: AggregateId) -> Option<PullRequestNumber> {
    match aggregate {
        AggregateId::PullRequest(n)
        | AggregateId::PullRequestConversation(n)
        | AggregateId::PullRequestLabels(n)
        | AggregateId::PullRequestReview {
            pull_request: n, ..
        } => Some(n),
        _ => None,
    }
}

const fn target_for_aggregate(aggregate: AggregateId) -> Option<NotificationTarget> {
    match aggregate {
        AggregateId::Issue(n) => Some(NotificationTarget::Issue(n)),
        AggregateId::Discussion(n) => Some(NotificationTarget::Discussion(n)),
        AggregateId::PullRequest(n)
        | AggregateId::PullRequestConversation(n)
        | AggregateId::PullRequestLabels(n)
        | AggregateId::PullRequestReview {
            pull_request: n, ..
        } => Some(NotificationTarget::PullRequest(n)),
        _ => None,
    }
}

enum EventEval {
    Deliver(RenderedNotificationItem),
    Suppressed(NotificationSuppressionReason),
}

fn evaluate_single_event(event: &ForgeEvent, ctx: &NotificationRedactionContext<'_>) -> EventEval {
    let Some(target) = target_for_aggregate(event.aggregate) else {
        return EventEval::Suppressed(NotificationSuppressionReason::NoNotifiableEvents);
    };
    let (event_kind, actor, summary, newly_assigned_recipient) = match &event.payload {
        ForgeEventPayload::IssueChangedNative(issue) => {
            let (kind, desc, newly_assigned) = match &issue.action {
                IssueAction::Open { title, .. } => (
                    "issue.opened",
                    format!("opened issue: {}", sanitize_single_line(title, 160)),
                    false,
                ),
                IssueAction::Edit(_) => ("issue.edited", "edited issue".to_owned(), false),
                IssueAction::Close => ("issue.closed", "closed issue".to_owned(), false),
                IssueAction::Reopen => ("issue.reopened", "reopened issue".to_owned(), false),
                IssueAction::Comment { body } => (
                    "issue.commented",
                    format!("commented: {}", sanitize_single_line(body, 200)),
                    false,
                ),
                IssueAction::CommentAnchored { body, .. } => (
                    "issue.commented",
                    format!("commented (anchored): {}", sanitize_single_line(body, 200)),
                    false,
                ),
                IssueAction::Assign { assignees } => (
                    "issue.assigned",
                    format!("updated assignees ({} added)", assignees.len()),
                    assignees.contains(&ctx.recipient),
                ),
                IssueAction::Unassign { assignees } => (
                    "issue.unassigned",
                    format!("removed assignees ({})", assignees.len()),
                    false,
                ),
                IssueAction::Lock => ("issue.locked", "locked issue".to_owned(), false),
                IssueAction::Unlock => ("issue.unlocked", "unlocked issue".to_owned(), false),
                IssueAction::SetMilestone { milestone, .. } => (
                    "issue.milestone_set",
                    format!("assigned milestone #{}", milestone.get()),
                    false,
                ),
                IssueAction::ClearMilestone => (
                    "issue.milestone_cleared",
                    "cleared milestone".to_owned(),
                    false,
                ),
                IssueAction::AddLabels { labels } => (
                    "issue.labeled",
                    format!("added {} label(s)", labels.len()),
                    false,
                ),
                IssueAction::AddCrossReference { target: xref, .. } => (
                    "issue.cross_referenced",
                    format!("added cross-reference ({})", xref.kind_name()),
                    false,
                ),
                IssueAction::RemoveCrossReference { target: xref } => (
                    "issue.cross_reference_removed",
                    format!("removed cross-reference ({})", xref.kind_name()),
                    false,
                ),
            };
            (kind, Some(issue.actor), desc, newly_assigned)
        }
        ForgeEventPayload::DiscussionChangedNative(disc) => {
            let (kind, desc) = match &disc.action {
                DiscussionAction::Open { title, .. } => (
                    "discussion.opened",
                    format!("opened discussion: {}", sanitize_single_line(title, 160)),
                ),
                DiscussionAction::Edit(_) => ("discussion.edited", "edited discussion".to_owned()),
                DiscussionAction::Comment { body } => (
                    "discussion.commented",
                    format!("commented: {}", sanitize_single_line(body, 200)),
                ),
                DiscussionAction::Close => ("discussion.closed", "closed discussion".to_owned()),
                DiscussionAction::Reopen => {
                    ("discussion.reopened", "reopened discussion".to_owned())
                }
                DiscussionAction::Lock => ("discussion.locked", "locked discussion".to_owned()),
                DiscussionAction::Unlock => {
                    ("discussion.unlocked", "unlocked discussion".to_owned())
                }
            };
            (kind, Some(disc.actor), desc, false)
        }
        ForgeEventPayload::PullRequestChangedNative(pr) => {
            let kind = match pr.action {
                PullRequestAction::Open => "pull_request.opened",
                PullRequestAction::Update => "pull_request.updated",
                PullRequestAction::Close => "pull_request.closed",
                PullRequestAction::Reopen => "pull_request.reopened",
                PullRequestAction::Retarget => "pull_request.retargeted",
            };
            let desc = format!("{kind}: {}", sanitize_single_line(&pr.data.title, 160));
            (kind, Some(pr.actor), desc, false)
        }
        ForgeEventPayload::PullRequestCommentedNative(comment) => (
            "pull_request.commented",
            Some(comment.actor),
            format!(
                "commented on pull request: {}",
                sanitize_single_line(&comment.body, 200)
            ),
            false,
        ),
        ForgeEventPayload::PullRequestReviewedNative(review) => (
            "pull_request.reviewed",
            Some(review.reviewer),
            format!(
                "submitted review ({:?}): {}",
                review.decision,
                sanitize_single_line(&review.reason, 160)
            ),
            false,
        ),
        ForgeEventPayload::PullRequestLabelsChangedNative(_)
        | ForgeEventPayload::PullRequestLabelsAddedNative(_) => (
            "pull_request.labeled",
            None,
            "updated pull request labels".to_owned(),
            false,
        ),
        ForgeEventPayload::MergeCommittedNative(_) => (
            "pull_request.merged",
            None,
            "merged pull request".to_owned(),
            false,
        ),
        _ => return EventEval::Suppressed(NotificationSuppressionReason::NoNotifiableEvents),
    };

    if actor == Some(ctx.recipient) {
        return EventEval::Suppressed(NotificationSuppressionReason::SelfAuthored);
    }

    let pref = ctx.threads.get(&target);
    let mode = pref.map_or(NotificationMode::Participating, |p| p.mode);
    if mode == NotificationMode::Muted {
        return EventEval::Suppressed(NotificationSuppressionReason::RecipientMuted);
    }
    if let Some(p) = pref
        && let Some(read_through) = p.read_through
    {
        let effective_version = match target {
            NotificationTarget::PullRequest(_) => p.latest_version.unwrap_or(event.version),
            NotificationTarget::Issue(_) | NotificationTarget::Discussion(_) => event.version,
        };
        if read_through.get() >= effective_version.get() {
            return EventEval::Suppressed(NotificationSuppressionReason::AlreadyRead);
        }
    }

    let reason = if mode == NotificationMode::Subscribed {
        "subscribed"
    } else if newly_assigned_recipient || pref.is_some_and(|p| p.is_assignee) {
        "assignee"
    } else if pref.is_some_and(|p| p.is_author) {
        "author"
    } else if pref.is_some_and(|p| p.is_participant) {
        "participant"
    } else {
        return EventEval::Suppressed(NotificationSuppressionReason::NotSubscribedOrParticipating);
    };

    let title = pref
        .map(|p| sanitize_single_line(&p.title, 160))
        .unwrap_or_else(|| format!("{} #{}", target.kind().name(), target.number()));

    EventEval::Deliver(RenderedNotificationItem {
        target,
        event_kind,
        event_version: event.version.get(),
        actor,
        title,
        summary,
        reason,
    })
}

const fn suppression_rank(reason: NotificationSuppressionReason) -> u8 {
    match reason {
        NotificationSuppressionReason::HiddenRefRedacted => 6,
        NotificationSuppressionReason::RecipientMuted => 5,
        NotificationSuppressionReason::AlreadyRead => 4,
        NotificationSuppressionReason::SelfAuthored => 3,
        NotificationSuppressionReason::NotSubscribedOrParticipating => 2,
        NotificationSuppressionReason::NoNotifiableEvents => 1,
    }
}

const fn pick_higher_priority_suppression(
    current: Option<NotificationSuppressionReason>,
    candidate: NotificationSuppressionReason,
) -> NotificationSuppressionReason {
    match current {
        Some(existing) if suppression_rank(existing) >= suppression_rank(candidate) => existing,
        _ => candidate,
    }
}

/// Rendered authenticated SMTP message ready for wire transmission (`DATA`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedSmtpMessage {
    pub message_id: String,
    pub subject: String,
    /// RFC-5322 headers + CRLF body with RFC-5321 §4.5.2 dot-stuffing applied
    /// and terminated with `\r\n.\r\n`.
    pub dot_stuffed_data: Vec<u8>,
}

/// Renders an authenticated SMTP RFC-5322 message strictly from a pre-redacted,
/// preference-authorized [`AuthorizedNotificationBundle`].
pub fn render_smtp_rfc5322_message(
    bundle: &AuthorizedNotificationBundle,
    config: &SmtpRelayConfig,
    mode: NotificationDeliveryMode,
) -> Result<RenderedSmtpMessage, NotificationDeliveryRefusal> {
    let message_id = format!(
        "<{}-r{}@{}>",
        bundle.delivery_key().as_str(),
        bundle.route_id().0,
        config.ehlo_domain()
    );
    let subject = match (mode, bundle.items()) {
        (NotificationDeliveryMode::Immediate, [single]) => sanitize_single_line(
            &format!(
                "[FrankenGit] {} #{}: {}",
                single.target.kind().name(),
                single.target.number(),
                single.title
            ),
            180,
        ),
        (_, items) => sanitize_single_line(
            &format!(
                "[FrankenGit Digest] {} notification update(s) (delivery {})",
                items.len(),
                bundle.delivery_key().as_str()
            ),
            180,
        ),
    };

    let mut plain = String::new();
    plain.push_str("From: <");
    plain.push_str(config.from_address().as_str());
    plain.push_str(">\r\n");
    plain.push_str("To: <");
    plain.push_str(config.recipient_address().as_str());
    plain.push_str(">\r\n");
    plain.push_str("Subject: ");
    plain.push_str(&subject);
    plain.push_str("\r\n");
    plain.push_str("Message-ID: ");
    plain.push_str(&message_id);
    plain.push_str("\r\n");
    plain.push_str("X-FrankenGit-Delivery: ");
    plain.push_str(bundle.delivery_key().as_str());
    plain.push_str("\r\n");
    plain.push_str("X-FrankenGit-Payload-Root: ");
    plain.push_str(&bundle.payload_root().to_string());
    plain.push_str("\r\n");
    plain.push_str("X-FrankenGit-Idempotency-Key: ");
    plain.push_str(bundle.idempotency_key());
    plain.push_str("\r\n");
    plain.push_str("X-FrankenGit-Source-Head: ");
    plain.push_str(&bundle.source_head().to_string());
    plain.push_str("\r\n");
    plain.push_str("MIME-Version: 1.0\r\n");
    plain.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    plain.push_str("\r\n");

    for (idx, item) in bundle.items().iter().enumerate() {
        if idx > 0 {
            plain.push_str("\r\n");
        }
        plain.push_str("- [");
        plain.push_str(item.event_kind);
        plain.push_str("] ");
        plain.push_str(item.target.kind().name());
        plain.push_str(" #");
        plain.push_str(&item.target.number().to_string());
        plain.push_str(" (v");
        plain.push_str(&item.event_version.to_string());
        plain.push_str(", reason=");
        plain.push_str(item.reason);
        plain.push_str("): ");
        plain.push_str(&item.title);
        plain.push_str("\r\n  ");
        plain.push_str(&item.summary);
        plain.push_str("\r\n");
    }

    if plain.len() > MAX_OUTBOUND_NOTIFICATION_BYTES {
        return Err(NotificationDeliveryRefusal::PayloadTooLarge);
    }

    let mut stuffed = Vec::with_capacity(plain.len() + 64);
    let body_trimmed = plain.strip_suffix("\r\n").unwrap_or(&plain);
    for line in body_trimmed.split("\r\n") {
        if line.starts_with('.') {
            stuffed.push(b'.');
        }
        stuffed.extend_from_slice(line.as_bytes());
        stuffed.extend_from_slice(b"\r\n");
    }
    stuffed.extend_from_slice(b".\r\n");

    if stuffed.len() > MAX_OUTBOUND_NOTIFICATION_BYTES + 1024 {
        return Err(NotificationDeliveryRefusal::PayloadTooLarge);
    }
    Ok(RenderedSmtpMessage {
        message_id,
        subject,
        dot_stuffed_data: stuffed,
    })
}

/// Rendered HMAC-SHA256 authenticated push-digest payload ready for HTTP POST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedPushDigest {
    pub body_json: String,
    pub timestamp_unix_secs: u64,
    pub signature_header: String,
}

/// Renders a deterministic signed JSON push-digest payload strictly from a
/// pre-redacted, preference-authorized [`AuthorizedNotificationBundle`].
pub fn render_push_digest_payload(
    bundle: &AuthorizedNotificationBundle,
    config: &PushDigestConfig,
    timestamp_unix_secs: u64,
) -> Result<RenderedPushDigest, NotificationDeliveryRefusal> {
    let mut json = String::new();
    json.push_str("{\"schema\":\"frankengit.notification_digest.v1\",\"delivery_id\":");
    push_json_str(&mut json, bundle.delivery_key().as_str());
    json.push_str(",\"destination\":");
    push_json_str(&mut json, bundle.destination().as_str());
    json.push_str(",\"payload_root\":");
    push_json_str(&mut json, &bundle.payload_root().to_string());
    json.push_str(",\"source_head\":");
    push_json_str(&mut json, &bundle.source_head().to_string());
    json.push_str(",\"recipient\":");
    push_json_str(&mut json, &bundle.recipient().to_string());
    json.push_str(",\"route_id\":");
    json.push_str(&bundle.route_id().0.to_string());
    json.push_str(",\"idempotency_key\":");
    push_json_str(&mut json, bundle.idempotency_key());
    json.push_str(",\"items\":[");
    for (idx, item) in bundle.items().iter().enumerate() {
        if idx > 0 {
            json.push(',');
        }
        json.push_str("{\"target_kind\":");
        push_json_str(&mut json, item.target.kind().name());
        json.push_str(",\"target_number\":");
        json.push_str(&item.target.number().to_string());
        json.push_str(",\"event_kind\":");
        push_json_str(&mut json, item.event_kind);
        json.push_str(",\"event_version\":");
        json.push_str(&item.event_version.to_string());
        json.push_str(",\"reason\":");
        push_json_str(&mut json, item.reason);
        json.push_str(",\"title\":");
        push_json_str(&mut json, &item.title);
        json.push_str(",\"summary\":");
        push_json_str(&mut json, &item.summary);
        json.push('}');
        if json.len() > MAX_OUTBOUND_NOTIFICATION_BYTES {
            return Err(NotificationDeliveryRefusal::PayloadTooLarge);
        }
    }
    json.push_str("]}");
    if json.len() > MAX_OUTBOUND_NOTIFICATION_BYTES {
        return Err(NotificationDeliveryRefusal::PayloadTooLarge);
    }

    let mut signing_input = Vec::with_capacity(24 + json.len());
    signing_input.extend_from_slice(timestamp_unix_secs.to_string().as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(json.as_bytes());
    let mac = hmac_sha256(config.signing_secret().as_bytes(), &signing_input);
    let signature_header = format!("sha256={}", lowercase_hex(&mac));

    Ok(RenderedPushDigest {
        body_json: json,
        timestamp_unix_secs,
        signature_header,
    })
}

fn sanitize_single_line(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.chars() {
        if out.chars().count() >= max_chars {
            break;
        }
        if ch == '\r' || ch == '\n' || ch == '\t' || ch.is_control() || ch == ' ' {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

fn push_json_str(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let _ = write!(out, "\\u{code:04x}");
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn validate_hostname_ascii(host: &str) -> Result<(), &'static str> {
    if host.is_empty() || host.len() > 253 {
        return Err("hostname must be 1..=253 ASCII bytes");
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return Err("hostname has invalid dot placement");
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("hostname label must be 1..=63 bytes");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("hostname label must not start or end with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("hostname label contains invalid ASCII characters");
        }
    }
    Ok(())
}

fn parse_host_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, u16, Option<IpAddr>), NotificationDeliveryRefusal> {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_str, tail)) = rest.split_once(']') else {
            return Err(NotificationDeliveryRefusal::InvalidEndpoint(
                "unclosed IPv6 bracket in SMTP relay".into(),
            ));
        };
        let ip: IpAddr = ip_str.parse().map_err(|_| {
            NotificationDeliveryRefusal::InvalidEndpoint(
                "invalid IPv6 literal in SMTP relay".into(),
            )
        })?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err(NotificationDeliveryRefusal::InvalidEndpoint(
                "unexpected characters after IPv6 bracket".into(),
            ));
        };
        return Ok((ip.to_string(), port, Some(ip)));
    }
    let (host_str, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h, parse_port(p)?)
    } else {
        (authority, default_port)
    };
    if host_str.is_empty() {
        return Err(NotificationDeliveryRefusal::InvalidEndpoint(
            "SMTP relay host cannot be empty".into(),
        ));
    }
    if let Ok(ip) = host_str.parse::<IpAddr>() {
        return Ok((ip.to_string(), port, Some(ip)));
    }
    let lowered = host_str.to_ascii_lowercase();
    validate_hostname_ascii(&lowered)
        .map_err(|e| NotificationDeliveryRefusal::InvalidEndpoint(e.into()))?;
    Ok((lowered, port, None))
}

fn parse_port(raw: &str) -> Result<u16, NotificationDeliveryRefusal> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NotificationDeliveryRefusal::InvalidEndpoint(
            "invalid numeric port".into(),
        ));
    }
    raw.parse::<u16>().ok().filter(|&p| p != 0).ok_or_else(|| {
        NotificationDeliveryRefusal::InvalidEndpoint("port must be 1..=65535".into())
    })
}

fn is_local_hostname(host: &str) -> bool {
    host == "localhost"
        || host
            .rsplit_once('.')
            .is_some_and(|(_, tld)| matches!(tld, "localhost" | "local" | "internal"))
}

/// Pure-Rust RFC 4648 standard Base64 encoder (zero external dependencies).
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(n & 0x3f) as usize]));
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(char::from(TABLE[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(TABLE[((n >> 6) & 0x3f) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}
