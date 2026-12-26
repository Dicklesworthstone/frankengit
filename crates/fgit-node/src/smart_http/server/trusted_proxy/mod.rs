//! Owner-ratified trusted-proxy serving profile for non-loopback `fg serve-http`
//! listeners (`frankengit-epic-zy8q.58`, `frankengit-epic-zy8q.3`).
//!
//! Security boundary:
//! - Loopback listeners without a trusted-proxy profile keep their exact
//!   existing behavior.
//! - Non-loopback private numeric listeners are admitted ONLY with an explicit
//!   operator-owned private profile file (`0600`, regular file, single link,
//!   no final symlink, bounded size) matching the exact bind address.
//! - Enforcement runs in strict order:
//!   1. Source CIDR check at `accept`, before reading a single request byte.
//!   2. Constant-time SHA-256 verification of the proxy credential header
//!      (re-reading the private secret file per request, failing closed on any
//!      missing/unsafe/corrupt replacement with no fallback), BEFORE routing,
//!      cross-site checks, or repository authentication.
//! - Only the two owner-ratified modes (`authenticated_proxy` and
//!   `isolation_only`) can start. Any other mode refuses startup fail-closed.
//! - Forwarded headers (`X-Forwarded-Proto` and RFC 7239 `Forwarded`
//!   `proto`/`host`) are honored ONLY after both checks pass and ONLY for
//!   browser origin checks and operator logs. Identity headers never
//!   authenticate.

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use fgit_crypto::{sha256_digest, verify_mac};

const PROFILE_HEADER: &str = "frankengit-trusted-proxy-profile-v1";
const MAX_PROFILE_BYTES: usize = 16 * 1024;
const MAX_SECRET_FILE_BYTES: usize = 1024;
const MAX_CIDR_ENTRIES: usize = 64;
const MAX_HEADER_NAME_BYTES: usize = 64;
const MAX_FORWARDED_HEADER_BYTES: usize = 1024;

const BUILD_SHA: &str = match option_env!("RCH_BUILD_SOURCE") {
    Some(value) => value,
    None => concat!("fgit-node/", env!("CARGO_PKG_VERSION")),
};

/// Closed set of forbidden proxy credential header names so the proxy boundary
/// cannot alias standard HTTP framing, browser, forwarded, or auth headers.
const FORBIDDEN_PROXY_HEADERS: [&str; 22] = [
    "authorization",
    "host",
    "content-length",
    "transfer-encoding",
    "content-type",
    "content-encoding",
    "connection",
    "expect",
    "trailer",
    "origin",
    "sec-fetch-site",
    "git-protocol",
    "cookie",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-user",
    "x-forwarded-email",
    "remote-user",
    "x-http-method-override",
    "x-frankengit-mfa-proof",
];

/// Typed error for trusted-proxy profile loading and startup validation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TrustedProxyConfigError {
    UnsafeFile(&'static str),
    Unavailable(&'static str),
    InvalidSyntax(String),
    UnratifiedMode(String),
    UnadmittedBindAddress(String),
    BindAddressMismatch {
        requested: SocketAddr,
        profile: SocketAddr,
    },
}

impl fmt::Display for TrustedProxyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeFile(detail) => write!(f, "unsafe trusted-proxy file: {detail}"),
            Self::Unavailable(detail) => write!(f, "unavailable trusted-proxy file: {detail}"),
            Self::InvalidSyntax(detail) => write!(f, "invalid trusted-proxy profile: {detail}"),
            Self::UnratifiedMode(mode) => write!(
                f,
                "trusted-proxy mode `{mode}` is not ratified by the owner serving-profile ruling (only `authenticated_proxy` and `isolation_only` are admitted)"
            ),
            Self::UnadmittedBindAddress(detail) => {
                write!(f, "trusted-proxy bind address refused: {detail}")
            }
            Self::BindAddressMismatch { requested, profile } => write!(
                f,
                "serve-http listen address {requested} does not match trusted-proxy profile bind {profile}"
            ),
        }
    }
}

impl std::error::Error for TrustedProxyConfigError {}

/// Owner-ratified trusted-proxy modes (`frankengit-epic-zy8q.3`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustedProxyMode {
    /// Source CIDR allowlist + per-request constant-time proxy credential check.
    AuthenticatedProxy,
    /// Source CIDR allowlist + mandatory startup warning + network isolation
    /// boundary (only for cloud load balancers unable to inject headers).
    IsolationOnly,
}

impl TrustedProxyMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticatedProxy => "authenticated_proxy",
            Self::IsolationOnly => "isolation_only",
        }
    }
}

/// Forwarded-header handling policy after proxy verification passes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardedHeaderPolicy {
    /// Ignore `Forwarded` and `X-Forwarded-Proto`.
    Ignore,
    /// Honor `X-Forwarded-Proto` and `Forwarded` `proto`/`host` for browser
    /// origin checks and operator logs only. Identity headers never authenticate.
    ProtoAndHost,
}

impl ForwardedHeaderPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::ProtoAndHost => "proto_and_host",
        }
    }
}

/// Normalized IPv4 or IPv6 CIDR range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CidrRange {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl CidrRange {
    /// Parse a strict CIDR range (`<ip>/<prefix>`), normalizing IPv4-mapped
    /// IPv6 prefixes (`::ffff:a.b.c.d/96..=128`) into IPv4 CIDRs and refusing
    /// `/0` wildcards or non-zero host bits.
    pub fn parse(raw: &str) -> Result<Self, TrustedProxyConfigError> {
        let Some((ip_str, prefix_str)) = raw.split_once('/') else {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "CIDR `{raw}` missing `/<prefix>`"
            )));
        };
        if prefix_str.is_empty()
            || !prefix_str.bytes().all(|b| b.is_ascii_digit())
            || (prefix_str.len() > 1 && prefix_str.starts_with('0'))
        {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "CIDR `{raw}` has invalid prefix length"
            )));
        }
        let prefix_len: u8 = prefix_str.parse().map_err(|_| {
            TrustedProxyConfigError::InvalidSyntax(format!("CIDR `{raw}` prefix length overflow"))
        })?;
        let ip: IpAddr = ip_str.parse().map_err(|_| {
            TrustedProxyConfigError::InvalidSyntax(format!("CIDR `{raw}` has invalid IP address"))
        })?;
        match ip {
            IpAddr::V4(v4) => Self::new_v4(v4, prefix_len, raw),
            IpAddr::V6(v6) => {
                if prefix_len == 0 || prefix_len > 128 {
                    return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                        "IPv6 CIDR `{raw}` prefix length must be in 1..=128"
                    )));
                }
                if let Some(v4) = v6.to_ipv4_mapped()
                    && prefix_len >= 96
                {
                    let mapped_prefix = prefix_len - 96;
                    return Self::new_v4(v4, mapped_prefix, raw);
                }
                let bits = u128::from(v6);
                let mask = ipv6_mask(prefix_len);
                if bits & !mask != 0 {
                    return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                        "CIDR `{raw}` has host bits set outside /{prefix_len}"
                    )));
                }
                Ok(Self::V6 {
                    network: bits & mask,
                    prefix_len,
                })
            }
        }
    }

    fn new_v4(v4: Ipv4Addr, prefix_len: u8, raw: &str) -> Result<Self, TrustedProxyConfigError> {
        if prefix_len == 0 || prefix_len > 32 {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "IPv4 CIDR `{raw}` prefix length must be in 1..=32"
            )));
        }
        let bits = u32::from(v4);
        let mask = ipv4_mask(prefix_len);
        if bits & !mask != 0 {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "CIDR `{raw}` has host bits set outside /{prefix_len}"
            )));
        }
        Ok(Self::V4 {
            network: bits & mask,
            prefix_len,
        })
    }

    /// Test whether `peer` (after IPv4-mapped IPv6 normalization) falls in this CIDR.
    #[must_use]
    pub fn contains(&self, peer: IpAddr) -> bool {
        match (*self, normalize_ip(peer)) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(prefix_len)) == network,
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(prefix_len)) == network,
            _ => false,
        }
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
#[must_use]
pub const fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Whether `ip` is a private, link-local, RFC 6598 shared, ULA, or loopback
/// numeric address admitted for a trusted-proxy bind. Public internet IPs,
/// unspecified (`0.0.0.0`, `::`), multicast, and broadcast are refused.
#[must_use]
pub const fn is_admitted_private_bind_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                return false;
            }
            let octets = v4.octets();
            let is_rfc6598_shared = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || is_rfc6598_shared
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_ula || is_link_local
        }
    }
}

#[derive(Clone)]
enum SecretSource {
    /// Separate private file storing `sha256:<64-lowercase-hex>`, re-read per
    /// request for atomic secret rotation with zero fallback.
    SecretFile(PathBuf),
    /// Inline `proxy_secret_sha256` inside the profile file itself; re-reads
    /// the profile file per request so atomic profile replacement rotates it.
    ProfileInline(PathBuf),
}

/// Validated trusted-proxy serving profile loaded from a private file.
///
/// Deliberately omits raw secret material from `Debug`.
#[derive(Clone)]
pub struct HttpTrustedProxyProfile {
    profile_path: PathBuf,
    mode: TrustedProxyMode,
    bind: SocketAddr,
    allowed_cidrs: Vec<CidrRange>,
    proxy_header: Option<String>,
    secret_source: Option<SecretSource>,
    forwarded_headers: ForwardedHeaderPolicy,
}

impl fmt::Debug for HttpTrustedProxyProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTrustedProxyProfile")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("allowed_cidrs", &self.allowed_cidrs.len())
            .field("proxy_header", &self.proxy_header)
            .field("forwarded_headers", &self.forwarded_headers)
            .finish_non_exhaustive()
    }
}

/// Verified forwarded scheme and host from a trusted proxy (for browser origin
/// checks and structured logs ONLY — never for authentication).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForwardedOrigin {
    pub proto: &'static str,
    pub host: Option<String>,
}

impl ForwardedOrigin {
    /// Return whether a browser `Origin` matches this forwarded `(proto, host)`
    /// pair (falling back to the HTTP `Host` header when `Forwarded` omitted
    /// `host`).
    #[must_use]
    pub fn matches_browser_origin(&self, origin: &str, request_host: Option<&str>) -> bool {
        let Some(authority) = self.host.as_deref().or(request_host) else {
            return false;
        };
        let Some((scheme, origin_host)) = origin.split_once("://") else {
            return false;
        };
        scheme.eq_ignore_ascii_case(self.proto) && origin_host.eq_ignore_ascii_case(authority)
    }
}

/// Result of per-request Stage 2 proxy credential verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProxyAuthOutcome {
    Passed {
        credential_check: &'static str,
        forwarded: Option<ForwardedOrigin>,
    },
    Refused {
        credential_check: &'static str,
        refusal_cause: &'static str,
    },
}

impl HttpTrustedProxyProfile {
    /// Load and validate a trusted-proxy profile from an operator-owned private
    /// file (`0600`, regular file, single link, no final symlink, bounded size).
    pub fn load(path: &Path) -> Result<Self, TrustedProxyConfigError> {
        let bytes = read_private_file(path, MAX_PROFILE_BYTES)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            TrustedProxyConfigError::InvalidSyntax("profile file is not valid UTF-8".into())
        })?;
        let parsed = parse_profile_text(path, text)?;
        // Validate the secret file eagerly at startup so a broken secret path
        // fails fast before binding/accepting traffic.
        if let Some(source) = &parsed.secret_source {
            let _ = load_expected_digest(source).map_err(|cause| {
                TrustedProxyConfigError::InvalidSyntax(format!(
                    "proxy secret could not be loaded at startup: {cause}"
                ))
            })?;
        }
        Ok(parsed)
    }

    /// The private file with the secret that the proxy presents, when the profile names one.
    /// A backup of the installation needs it as much as the profile itself.
    #[must_use]
    pub fn secret_file(&self) -> Option<&Path> {
        match &self.secret_source {
            Some(SecretSource::SecretFile(path)) => Some(path),
            Some(_) | None => None,
        }
    }

    #[must_use]
    pub const fn mode(&self) -> TrustedProxyMode {
        self.mode
    }

    #[must_use]
    pub const fn bind(&self) -> SocketAddr {
        self.bind
    }

    #[must_use]
    pub fn allowed_cidrs(&self) -> &[CidrRange] {
        &self.allowed_cidrs
    }

    #[must_use]
    pub fn proxy_header(&self) -> Option<&str> {
        self.proxy_header.as_deref()
    }

    #[must_use]
    pub const fn forwarded_headers(&self) -> ForwardedHeaderPolicy {
        self.forwarded_headers
    }

    /// Verify that a CLI-requested numeric bind address matches the profile's
    /// exact `bind=` declaration.
    pub fn check_requested_bind(
        &self,
        requested: SocketAddr,
    ) -> Result<(), TrustedProxyConfigError> {
        if normalize_ip(requested.ip()) != normalize_ip(self.bind.ip())
            || requested.port() != self.bind.port()
        {
            return Err(TrustedProxyConfigError::BindAddressMismatch {
                requested,
                profile: self.bind,
            });
        }
        Ok(())
    }

    /// Verify that an already-bound `TcpListener::local_addr()` matches the
    /// profile (allowing profile port `0` to match the OS-assigned ephemeral port).
    pub fn check_bound_address(&self, bound: SocketAddr) -> Result<(), TrustedProxyConfigError> {
        if normalize_ip(bound.ip()) != normalize_ip(self.bind.ip())
            || (self.bind.port() != 0 && bound.port() != self.bind.port())
        {
            return Err(TrustedProxyConfigError::BindAddressMismatch {
                requested: bound,
                profile: self.bind,
            });
        }
        Ok(())
    }

    /// Stage 1 check at `accept`, BEFORE any request byte is read.
    #[must_use]
    pub fn allows_peer(&self, peer_ip: IpAddr) -> bool {
        self.allowed_cidrs.iter().any(|cidr| cidr.contains(peer_ip))
    }

    /// Stage 2 check on the validated HTTP head bytes, BEFORE routing,
    /// cross-site checks, or repository authentication.
    #[must_use]
    pub fn verify_request_head(&self, head_bytes: &[u8]) -> ProxyAuthOutcome {
        match self.mode {
            TrustedProxyMode::IsolationOnly => {
                let forwarded = match self.forwarded_headers {
                    ForwardedHeaderPolicy::Ignore => None,
                    ForwardedHeaderPolicy::ProtoAndHost => extract_forwarded_origin(head_bytes),
                };
                ProxyAuthOutcome::Passed {
                    credential_check: "isolation_only",
                    forwarded,
                }
            }
            TrustedProxyMode::AuthenticatedProxy => {
                let Some(header_name) = self.proxy_header.as_deref() else {
                    return ProxyAuthOutcome::Refused {
                        credential_check: "secret_error",
                        refusal_cause: "proxy_secret_unavailable",
                    };
                };
                let Some(source) = &self.secret_source else {
                    return ProxyAuthOutcome::Refused {
                        credential_check: "secret_error",
                        refusal_cause: "proxy_secret_unavailable",
                    };
                };
                // Re-read the private secret file on every request so atomic
                // replacement rotates immediately and broken replacements fail
                // closed with zero fallback to any previous secret.
                let Ok(expected_digest) = load_expected_digest(source) else {
                    return ProxyAuthOutcome::Refused {
                        credential_check: "secret_error",
                        refusal_cause: "proxy_secret_unavailable",
                    };
                };
                match extract_unique_header(head_bytes, header_name) {
                    HeaderLookup::Missing => ProxyAuthOutcome::Refused {
                        credential_check: "missing",
                        refusal_cause: "missing_proxy_credential",
                    },
                    HeaderLookup::Duplicate => ProxyAuthOutcome::Refused {
                        credential_check: "duplicate",
                        refusal_cause: "duplicate_proxy_credential_header",
                    },
                    HeaderLookup::Present(value) => {
                        if value.is_empty() {
                            return ProxyAuthOutcome::Refused {
                                credential_check: "missing",
                                refusal_cause: "missing_proxy_credential",
                            };
                        }
                        let candidate = sha256_digest(value.as_bytes());
                        if !verify_mac(&expected_digest, &candidate) {
                            return ProxyAuthOutcome::Refused {
                                credential_check: "failed",
                                refusal_cause: "invalid_proxy_credential",
                            };
                        }
                        let forwarded = match self.forwarded_headers {
                            ForwardedHeaderPolicy::Ignore => None,
                            ForwardedHeaderPolicy::ProtoAndHost => {
                                extract_forwarded_origin(head_bytes)
                            }
                        };
                        ProxyAuthOutcome::Passed {
                            credential_check: "passed",
                            forwarded,
                        }
                    }
                }
            }
        }
    }

    /// Emit the mandatory startup event (at `warn` level for `isolation_only`).
    pub fn emit_startup_log(&self, bound: SocketAddr) {
        match self.mode {
            TrustedProxyMode::AuthenticatedProxy => {
                eprintln!(
                    "{{\"type\":\"smart_http_trusted_proxy_started\",\"schema_version\":1,\"level\":\"info\",\"sha\":\"{}\",\"mode\":\"authenticated_proxy\",\"listener\":\"{}\",\"cidr_count\":{},\"forwarded_headers\":\"{}\"}}",
                    json_escape(BUILD_SHA),
                    bound,
                    self.allowed_cidrs.len(),
                    self.forwarded_headers.as_str(),
                );
            }
            TrustedProxyMode::IsolationOnly => {
                eprintln!(
                    "{{\"type\":\"smart_http_trusted_proxy_warning\",\"schema_version\":1,\"level\":\"warn\",\"sha\":\"{}\",\"mode\":\"isolation_only\",\"listener\":\"{}\",\"cidr_count\":{},\"forwarded_headers\":\"{}\",\"message\":\"proxy hop is unauthenticated; boundary is network isolation only (SECURITY_THREAT_MODEL.md 7.5); forwarded headers never authenticate\"}}",
                    json_escape(BUILD_SHA),
                    bound,
                    self.allowed_cidrs.len(),
                    self.forwarded_headers.as_str(),
                );
            }
        }
    }

    #[must_use]
    pub fn profile_path(&self) -> &Path {
        &self.profile_path
    }
}

/// Structured event fields emitted for every trusted-proxy enforcement decision.
pub(super) struct DecisionLog<'a> {
    pub listener: Option<SocketAddr>,
    pub peer_class: &'static str,
    pub stage: &'static str,
    pub credential_check: &'static str,
    pub outcome: &'static str,
    pub refusal_cause: Option<&'a str>,
    pub forwarded: Option<&'a ForwardedOrigin>,
    pub elapsed_ms: u128,
}

/// Emit a structured JSON event covering all required trusted-proxy log fields
/// without ever disclosing secret values, tokens, or repository paths.
pub(super) fn emit_decision_log(entry: &DecisionLog<'_>) {
    let listener_text = entry
        .listener
        .map_or_else(|| "unknown".to_owned(), |addr| addr.to_string());
    let refusal_json = match entry.refusal_cause {
        Some(cause) => format!("\"{}\"", json_escape(cause)),
        None => "null".to_owned(),
    };
    let proto_json = match entry.forwarded {
        Some(f) => format!("\"{}\"", json_escape(f.proto)),
        None => "null".to_owned(),
    };
    let host_json = match entry.forwarded.and_then(|f| f.host.as_deref()) {
        Some(host) => format!("\"{}\"", json_escape(host)),
        None => "null".to_owned(),
    };
    eprintln!(
        "{{\"type\":\"smart_http_trusted_proxy\",\"schema_version\":1,\"sha\":\"{}\",\"listener\":\"{}\",\"peer_class\":\"{}\",\"stage\":\"{}\",\"credential_check\":\"{}\",\"outcome\":\"{}\",\"refusal_cause\":{},\"forwarded_proto\":{},\"forwarded_host\":{},\"elapsed_ms\":{}}}",
        json_escape(BUILD_SHA),
        json_escape(&listener_text),
        entry.peer_class,
        entry.stage,
        entry.credential_check,
        entry.outcome,
        refusal_json,
        proto_json,
        host_json,
        entry.elapsed_ms,
    );
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

fn safe_private_metadata(
    metadata: &Metadata,
    max_bytes: usize,
) -> Result<(), TrustedProxyConfigError> {
    if !metadata.is_file() {
        return Err(TrustedProxyConfigError::UnsafeFile(
            "must be a regular file",
        ));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(TrustedProxyConfigError::UnsafeFile(
            "exceeds maximum file size bound",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(TrustedProxyConfigError::UnsafeFile(
                "must be owner-only (mode 0600 or 0400)",
            ));
        }
        if metadata.nlink() != 1 {
            return Err(TrustedProxyConfigError::UnsafeFile(
                "must have exactly one hard link",
            ));
        }
    }
    Ok(())
}

fn read_private_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, TrustedProxyConfigError> {
    let before = fs::symlink_metadata(path)
        .map_err(|_| TrustedProxyConfigError::Unavailable("cannot stat private file"))?;
    if before.file_type().is_symlink() {
        return Err(TrustedProxyConfigError::UnsafeFile(
            "final path component must not be a symlink",
        ));
    }
    safe_private_metadata(&before, max_bytes)?;
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags};
        let descriptor = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| TrustedProxyConfigError::Unavailable("cannot open private file"))?;
        File::from(descriptor)
    };
    #[cfg(not(unix))]
    let mut file = File::open(path)
        .map_err(|_| TrustedProxyConfigError::Unavailable("cannot open private file"))?;
    let opened = file
        .metadata()
        .map_err(|_| TrustedProxyConfigError::Unavailable("cannot fstat private file"))?;
    safe_private_metadata(&opened, max_bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.dev() != opened.dev() || before.ino() != opened.ino() {
            return Err(TrustedProxyConfigError::UnsafeFile(
                "file identity changed during open",
            ));
        }
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(max_bytes + 1)
        .map_err(|_| TrustedProxyConfigError::Unavailable("buffer allocation refused"))?;
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| TrustedProxyConfigError::Unavailable("failed reading private file"))?;
    if bytes.len() > max_bytes {
        return Err(TrustedProxyConfigError::UnsafeFile(
            "file exceeded maximum size while reading",
        ));
    }
    Ok(bytes)
}

fn parse_profile_text(
    profile_path: &Path,
    text: &str,
) -> Result<HttpTrustedProxyProfile, TrustedProxyConfigError> {
    let mut header_seen = false;
    let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
    let mut allowed_cidrs: Vec<CidrRange> = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !header_seen {
            if line != PROFILE_HEADER {
                return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                    "line {line_no}: expected header `{PROFILE_HEADER}`"
                )));
            }
            header_seen = true;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "line {line_no}: expected `key=value`"
            )));
        };
        let key = key.trim();
        let value = value.trim();
        if value.is_empty() {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "line {line_no}: empty value for `{key}`"
            )));
        }
        if key == "allow_cidr" {
            if allowed_cidrs.len() >= MAX_CIDR_ENTRIES {
                return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                    "at most {MAX_CIDR_ENTRIES} allow_cidr entries are supported"
                )));
            }
            allowed_cidrs.push(CidrRange::parse(value)?);
            continue;
        }
        if !matches!(
            key,
            "mode"
                | "bind"
                | "proxy_header"
                | "proxy_secret_file"
                | "proxy_secret_sha256"
                | "forwarded_headers"
        ) {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "line {line_no}: unknown key `{key}`"
            )));
        }
        if fields.insert(key, value).is_some() {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "line {line_no}: duplicate key `{key}`"
            )));
        }
    }
    if !header_seen {
        return Err(TrustedProxyConfigError::InvalidSyntax(format!(
            "missing header `{PROFILE_HEADER}`"
        )));
    }
    let mode_raw = fields
        .get("mode")
        .copied()
        .ok_or_else(|| TrustedProxyConfigError::InvalidSyntax("missing required `mode`".into()))?;
    let mode = match mode_raw {
        "authenticated_proxy" => TrustedProxyMode::AuthenticatedProxy,
        "isolation_only" => TrustedProxyMode::IsolationOnly,
        other => return Err(TrustedProxyConfigError::UnratifiedMode(other.to_owned())),
    };
    let bind_raw = fields
        .get("bind")
        .copied()
        .ok_or_else(|| TrustedProxyConfigError::InvalidSyntax("missing required `bind`".into()))?;
    let bind: SocketAddr = bind_raw.parse().map_err(|_| {
        TrustedProxyConfigError::InvalidSyntax(format!(
            "`bind` must be a numeric socket address, got `{bind_raw}`"
        ))
    })?;
    if !is_admitted_private_bind_ip(bind.ip()) {
        return Err(TrustedProxyConfigError::UnadmittedBindAddress(format!(
            "`{}` is not an admitted private, link-local, RFC 6598, ULA, or loopback address",
            bind.ip()
        )));
    }
    if allowed_cidrs.is_empty() {
        return Err(TrustedProxyConfigError::InvalidSyntax(
            "at least one `allow_cidr` entry is required".into(),
        ));
    }
    let forwarded_headers = match fields.get("forwarded_headers").copied() {
        Some("ignore") => ForwardedHeaderPolicy::Ignore,
        Some("proto_and_host") => ForwardedHeaderPolicy::ProtoAndHost,
        Some(other) => {
            return Err(TrustedProxyConfigError::InvalidSyntax(format!(
                "unknown `forwarded_headers` policy `{other}` (expected `ignore` or `proto_and_host`)"
            )));
        }
        None => {
            return Err(TrustedProxyConfigError::InvalidSyntax(
                "missing required `forwarded_headers` (`ignore` or `proto_and_host`)".into(),
            ));
        }
    };
    let (proxy_header, secret_source) = match mode {
        TrustedProxyMode::AuthenticatedProxy => {
            let header = fields.get("proxy_header").copied().ok_or_else(|| {
                TrustedProxyConfigError::InvalidSyntax(
                    "`authenticated_proxy` requires `proxy_header`".into(),
                )
            })?;
            validate_proxy_header_name(header)?;
            let source = match (
                fields.get("proxy_secret_file").copied(),
                fields.get("proxy_secret_sha256").copied(),
            ) {
                (Some(secret_path), None) => {
                    let path = PathBuf::from(secret_path);
                    if !path.is_absolute() {
                        return Err(TrustedProxyConfigError::InvalidSyntax(
                            "`proxy_secret_file` must be an absolute path".into(),
                        ));
                    }
                    SecretSource::SecretFile(path)
                }
                (None, Some(hex_digest)) => {
                    let _ = parse_sha256_hex(hex_digest)?;
                    SecretSource::ProfileInline(profile_path.to_path_buf())
                }
                (Some(_), Some(_)) => {
                    return Err(TrustedProxyConfigError::InvalidSyntax(
                        "specify either `proxy_secret_file` or `proxy_secret_sha256`, not both"
                            .into(),
                    ));
                }
                (None, None) => {
                    return Err(TrustedProxyConfigError::InvalidSyntax(
                        "`authenticated_proxy` requires `proxy_secret_file` or `proxy_secret_sha256`"
                            .into(),
                    ));
                }
            };
            (Some(header.to_owned()), Some(source))
        }
        TrustedProxyMode::IsolationOnly => {
            if fields.contains_key("proxy_header")
                || fields.contains_key("proxy_secret_file")
                || fields.contains_key("proxy_secret_sha256")
            {
                return Err(TrustedProxyConfigError::InvalidSyntax(
                    "`isolation_only` must not set `proxy_header`, `proxy_secret_file`, or `proxy_secret_sha256`"
                        .into(),
                ));
            }
            (None, None)
        }
    };
    Ok(HttpTrustedProxyProfile {
        profile_path: profile_path.to_path_buf(),
        mode,
        bind,
        allowed_cidrs,
        proxy_header,
        secret_source,
        forwarded_headers,
    })
}

fn validate_proxy_header_name(name: &str) -> Result<(), TrustedProxyConfigError> {
    if name.is_empty()
        || name.len() > MAX_HEADER_NAME_BYTES
        || !name.bytes().all(is_http_token_byte)
    {
        return Err(TrustedProxyConfigError::InvalidSyntax(format!(
            "invalid HTTP header name `{name}`"
        )));
    }
    if FORBIDDEN_PROXY_HEADERS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return Err(TrustedProxyConfigError::InvalidSyntax(format!(
            "`proxy_header` must not alias reserved header `{name}`"
        )));
    }
    Ok(())
}

const fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_sha256_hex(raw: &str) -> Result<[u8; 32], TrustedProxyConfigError> {
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw);
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(TrustedProxyConfigError::InvalidSyntax(
            "expected 64 lowercase hexadecimal characters for SHA-256 digest".into(),
        ));
    }
    let mut out = [0_u8; 32];
    for (idx, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])
            .ok_or_else(|| TrustedProxyConfigError::InvalidSyntax("invalid hex digit".into()))?;
        let lo = hex_nibble(chunk[1])
            .ok_or_else(|| TrustedProxyConfigError::InvalidSyntax("invalid hex digit".into()))?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn load_expected_digest(source: &SecretSource) -> Result<[u8; 32], &'static str> {
    match source {
        SecretSource::SecretFile(path) => {
            let bytes = read_private_file(path, MAX_SECRET_FILE_BYTES)
                .map_err(|_| "proxy secret file missing or unsafe")?;
            let text =
                std::str::from_utf8(&bytes).map_err(|_| "proxy secret file is not valid UTF-8")?;
            let mut found: Option<&str> = None;
            for raw_line in text.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if found.replace(line).is_some() {
                    return Err("proxy secret file must contain exactly one digest line");
                }
            }
            let line = found.ok_or("proxy secret file is empty")?;
            let Some(hex) = line.strip_prefix("sha256:") else {
                return Err("proxy secret file must start with `sha256:`");
            };
            parse_sha256_hex(hex).map_err(|_| "proxy secret file digest is malformed")
        }
        SecretSource::ProfileInline(profile_path) => {
            let bytes = read_private_file(profile_path, MAX_PROFILE_BYTES)
                .map_err(|_| "trusted-proxy profile missing or unsafe")?;
            let text =
                std::str::from_utf8(&bytes).map_err(|_| "trusted-proxy profile invalid UTF-8")?;
            let parsed = parse_profile_text(profile_path, text)
                .map_err(|_| "trusted-proxy profile is malformed")?;
            if parsed.mode != TrustedProxyMode::AuthenticatedProxy {
                return Err("trusted-proxy profile mode changed from authenticated_proxy");
            }
            let mut inline_hex: Option<&str> = None;
            for raw_line in text.lines() {
                let line = raw_line.trim();
                if let Some(rest) = line.strip_prefix("proxy_secret_sha256=")
                    && inline_hex.replace(rest.trim()).is_some()
                {
                    return Err("duplicate proxy_secret_sha256");
                }
            }
            let hex = inline_hex.ok_or("missing proxy_secret_sha256")?;
            parse_sha256_hex(hex).map_err(|_| "malformed proxy_secret_sha256")
        }
    }
}

enum HeaderLookup<'a> {
    Missing,
    Present(&'a str),
    Duplicate,
}

/// Extract a single header value from already-validated HTTP head bytes
/// (`bytes[..envelope.consumed]`), rejecting duplicates fail-closed.
fn extract_unique_header<'a>(head_bytes: &'a [u8], target_name: &str) -> HeaderLookup<'a> {
    let Ok(text) = std::str::from_utf8(head_bytes) else {
        return HeaderLookup::Missing;
    };
    let head = text.split("\r\n\r\n").next().unwrap_or(text);
    let mut found: Option<&'a str> = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case(target_name) {
            let trimmed = value.trim_matches([' ', '\t']);
            if found.replace(trimmed).is_some() {
                return HeaderLookup::Duplicate;
            }
        }
    }
    match found {
        Some(value) => HeaderLookup::Present(value),
        None => HeaderLookup::Missing,
    }
}

/// Parse RFC 7239 `Forwarded` (`proto` + `host`) and `X-Forwarded-Proto` from
/// validated HTTP head bytes. Only called AFTER proxy checks succeed.
pub(crate) fn extract_forwarded_origin(head_bytes: &[u8]) -> Option<ForwardedOrigin> {
    let text = std::str::from_utf8(head_bytes).ok()?;
    let head = text.split("\r\n\r\n").next().unwrap_or(text);
    let mut forwarded_raw: Option<&str> = None;
    let mut x_forwarded_proto_raw: Option<&str> = None;
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let trimmed = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("forwarded") {
            if trimmed.len() <= MAX_FORWARDED_HEADER_BYTES {
                forwarded_raw = Some(trimmed);
            } else {
                forwarded_raw = None;
            }
        } else if name.eq_ignore_ascii_case("x-forwarded-proto") {
            if trimmed.len() <= MAX_FORWARDED_HEADER_BYTES {
                x_forwarded_proto_raw = Some(trimmed);
            } else {
                x_forwarded_proto_raw = None;
            }
        }
    }
    let mut proto: Option<&'static str> = None;
    let mut host: Option<String> = None;
    if let Some(forwarded) = forwarded_raw {
        // Rightmost comma-separated hop is appended by our direct trusted proxy.
        if let Some(last_hop) = forwarded.rsplit(',').next() {
            for part in last_hop.split(';') {
                let part = part.trim();
                let Some((k, v)) = part.split_once('=') else {
                    continue;
                };
                let k = k.trim();
                let v = unquote_forwarded_value(v.trim());
                if k.eq_ignore_ascii_case("proto") {
                    proto = normalize_proto(v);
                } else if k.eq_ignore_ascii_case("host") && is_valid_host(v) {
                    host = Some(v.to_owned());
                }
            }
        }
    }
    if proto.is_none()
        && let Some(xfp) = x_forwarded_proto_raw
        && let Some(last) = xfp.rsplit(',').next()
    {
        proto = normalize_proto(last.trim());
    }
    proto.map(|proto| ForwardedOrigin { proto, host })
}

fn unquote_forwarded_value(raw: &str) -> &str {
    raw.strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(raw)
}

const fn normalize_proto(raw: &str) -> Option<&'static str> {
    if raw.eq_ignore_ascii_case("https") {
        Some("https")
    } else if raw.eq_ignore_ascii_case("http") {
        Some("http")
    } else {
        None
    }
}

fn is_valid_host(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && !value
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b"/?#@\\,".contains(&b))
}
