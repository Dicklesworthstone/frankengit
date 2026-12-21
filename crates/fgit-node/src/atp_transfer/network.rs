//! Authenticated, framed Asupersync TCP client/server transport for ATP-Git
//! (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! Pure Rust, zero unsafe, zero floats, Asupersync-only async I/O. Every frame
//! carries a bounded length ceiling, a domain-separated SHA-256 bearer auth
//! digest verified in constant time before touching repository state, and a
//! trailing 32-byte SHA-256 integrity checksum.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::future::Future;
use std::net::{Shutdown, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::sync::{Notified, Notify};
use asupersync::time::{timeout, wall_now};
use fgit_atp_git::secure_channel::{
    AtpTransportSecurityPolicy, FRAME_FLAG_FINAL, FRAME_FLAG_MORE, FRAME_FLAG_REKEY,
    HandshakeReplayCache, MAX_TRANSPORT_FRAME_WIRE_BYTES, NoiseError, NoiseInitiatorHandshake,
    NoiseSessionBinding, NoiseTransportSession, respond_noise_ik,
};
use fgit_atp_git::symbol_auth::{
    AuthenticatedSymbolFrame, DEFAULT_ATP_SYMBOL_SIZE, MAX_FOUNTAIN_BLOCK_BYTES,
    MerkleGuardedRaptorDecoder, SignedSymbolManifest, SymbolAuthError, SymbolPollutionRejected,
    encode_authenticated_fountain_block,
};
use fgit_atp_git::{PathId, PeerIdentity, TransferLimits};
use fgit_crypto::{
    DigestHasher, DsseEd25519SigningKey, Sha256Hasher, VerifyingKey, X25519PublicKey,
    X25519SecretKey, derive_key, sha256_digest,
};
use fgit_statistics::{FallbackTrigger, PolicyGate};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, GitOid, GitOidSha1, GitOidSha256, InternalObjectId,
    RefName, RepositoryAuthorityHeadId, RepositoryId,
};
use fgit_wire::visibility::RefVisibility;

use super::wire::{AtpWireError, MAX_ATP_REF_NAME_BYTES, MAX_ATP_REFS, MAX_ATP_WIRE_BYTES};
use super::{
    AtpAdaptiveInput, AtpExportQuery, AtpTransferRefusal, OneNode, default_atp_transfer_limits,
};

const NET_FRAME_MAGIC: &[u8; 8] = b"FGATPN01";
const NET_ENCRYPTED_MAGIC: &[u8; 8] = b"FGATPE01";
const FOUNTAIN_PACKAGE_MAGIC: &[u8; 8] = b"FGATPF01";
const NET_FRAME_HEADER_LEN: usize = 8 + 1 + 32 + 4; // magic + kind + auth_digest + payload_len
const NET_FRAME_CHECKSUM_LEN: usize = 32;
const MAX_HANDSHAKE_WIRE_BYTES: usize = 8192;
const MAX_FOUNTAIN_BLOCKS_PER_TRANSFER: usize = 128;

const REQ_PROBE: u8 = 1;
const REQ_EXPORT: u8 = 2;
const REQ_REPAIR: u8 = 3;
const REQ_PACK_FALLBACK: u8 = 4;
const REQ_EXPORT_FOUNTAIN: u8 = 5;

const RESP_OK: u8 = 128;
const RESP_UNAUTHORIZED: u8 = 129;
const RESP_REF_UNAVAILABLE: u8 = 130;
const RESP_INVALID_REQUEST: u8 = 131;
const RESP_INTERNAL_REFUSAL: u8 = 132;

const FORMAT_SHA1: u8 = 1;
const FORMAT_SHA256: u8 = 2;

const SERVER_STATIC_KEY_SALT: &[u8] = b"frankengit/atp-noise-server-static/v1";
const CLIENT_STATIC_KEY_SALT: &[u8] = b"frankengit/atp-noise-client-static/v1";
const MANIFEST_SIGNING_KEY_SALT: &[u8] = b"frankengit/atp-symbol-manifest-ed25519/v1";

/// Bearer token used to authenticate read-only ATP-Git TCP RPCs.
#[derive(Clone, PartialEq, Eq)]
pub struct AtpBearerToken(String);

impl AtpBearerToken {
    /// Creates a non-empty bearer token.
    pub fn new(raw: impl Into<String>) -> Result<Self, AtpNetError> {
        let s = raw.into();
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.len() > 4096 {
            return Err(AtpNetError::InvalidToken);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Loads a bearer token from a UTF-8 file (stripping surrounding whitespace).
    pub fn from_file(path: &Path) -> Result<Self, AtpNetError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| AtpNetError::Io(format!("read token file {}: {e}", path.display())))?;
        Self::new(raw)
    }

    /// Domain-separated SHA-256 digest verified in constant time on the server.
    #[must_use]
    pub fn auth_digest(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(24 + self.0.len());
        preimage.extend_from_slice(b"fgit.atp.net.auth.v1\0");
        preimage.extend_from_slice(self.0.as_bytes());
        sha256_digest(&preimage)
    }

    /// Derive deterministic default `Noise_IK` server static X25519 secret key
    /// bound to this token and `repository_id` when no explicit `--static-key-file`
    /// is supplied.
    #[must_use]
    pub fn derive_server_static_key(&self, repository_id: RepositoryId) -> X25519SecretKey {
        X25519SecretKey::from_bytes(derive_key(
            SERVER_STATIC_KEY_SALT,
            self.0.as_bytes(),
            repository_id.as_bytes(),
        ))
    }

    /// Derive deterministic default `Noise_IK` client static X25519 secret key
    /// bound to this token and `repository_id` when no explicit
    /// `--client-static-key-file` is supplied.
    #[must_use]
    pub fn derive_client_static_key(&self, repository_id: RepositoryId) -> X25519SecretKey {
        X25519SecretKey::from_bytes(derive_key(
            CLIENT_STATIC_KEY_SALT,
            self.0.as_bytes(),
            repository_id.as_bytes(),
        ))
    }

    /// Derive deterministic default Ed25519 fountain-manifest signing key bound
    /// to this token and `repository_id` when no explicit
    /// `--manifest-signing-key-file` is supplied.
    #[must_use]
    pub fn derive_manifest_signing_key(
        &self,
        repository_id: RepositoryId,
    ) -> DsseEd25519SigningKey {
        DsseEd25519SigningKey::from_seed(derive_key(
            MANIFEST_SIGNING_KEY_SALT,
            self.0.as_bytes(),
            repository_id.as_bytes(),
        ))
    }

    /// Raw UTF-8 token value for Authorization headers (e.g., Smart HTTP fallback).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for AtpBearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AtpBearerToken([REDACTED])")
    }
}

/// Client-side security parameters governing `Noise_IK` encryption and
/// Ed25519-signed Merkle fountain verification.
#[derive(Clone, Debug)]
pub struct AtpClientSecurityConfig {
    pub policy: AtpTransportSecurityPolicy,
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub client_static_key: Option<[u8; 32]>,
    pub expected_server_static_pub: Option<X25519PublicKey>,
    pub manifest_verifying_key: Option<VerifyingKey>,
}

impl AtpClientSecurityConfig {
    /// Default encrypted `Noise_IK` + `XChaCha20-Poly1305` client posture.
    #[must_use]
    pub const fn encrypted(repository_id: RepositoryId, object_format: GitHashAlgorithm) -> Self {
        Self {
            policy: AtpTransportSecurityPolicy::Encrypted,
            repository_id,
            object_format,
            client_static_key: None,
            expected_server_static_pub: None,
            manifest_verifying_key: None,
        }
    }

    /// Explicit loopback-only legacy plaintext posture (`--insecure-loopback-only`).
    #[must_use]
    pub const fn insecure_loopback_only(
        repository_id: RepositoryId,
        object_format: GitHashAlgorithm,
    ) -> Self {
        Self {
            policy: AtpTransportSecurityPolicy::InsecureLoopbackOnly,
            repository_id,
            object_format,
            client_static_key: None,
            expected_server_static_pub: None,
            manifest_verifying_key: None,
        }
    }

    fn resolve_client_static(&self, token: &AtpBearerToken) -> X25519SecretKey {
        match self.client_static_key {
            Some(raw) => X25519SecretKey::from_bytes(raw),
            None => token.derive_client_static_key(self.repository_id),
        }
    }

    fn resolve_expected_server_pub(&self, token: &AtpBearerToken) -> X25519PublicKey {
        match self.expected_server_static_pub {
            Some(pk) => pk,
            None => token
                .derive_server_static_key(self.repository_id)
                .public_key(),
        }
    }

    /// Resolve the trusted Ed25519 verifying key for fountain block manifests.
    #[must_use]
    pub fn resolve_manifest_verifying_key(&self, token: &AtpBearerToken) -> VerifyingKey {
        match self.manifest_verifying_key {
            Some(vk) => vk,
            None => token
                .derive_manifest_signing_key(self.repository_id)
                .verifying_key(),
        }
    }
}

/// Typed refusal for networked ATP-Git TCP transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtpNetError {
    InvalidToken,
    ConnectFailed(String),
    TimedOut,
    Cancelled,
    Unauthorized,
    RefUnavailable(String),
    ServerRefused(String),
    InvalidFrame(&'static str),
    Noise(NoiseError),
    SymbolAuth(SymbolAuthError),
    SymbolPollution(Vec<SymbolPollutionRejected>),
    AllAtpPathsFailed {
        demoted_paths: usize,
        polluted_symbols: u64,
        last_error: String,
    },
    Wire(AtpWireError),
    Io(String),
}

impl std::fmt::Display for AtpNetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidToken => write!(f, "ATP bearer token must be 1..=4096 bytes"),
            Self::ConnectFailed(detail) => write!(f, "ATP TCP connect failed: {detail}"),
            Self::TimedOut => write!(f, "ATP TCP RPC timed out"),
            Self::Cancelled => write!(f, "ATP TCP RPC cancelled cleanly"),
            Self::Unauthorized => write!(f, "ATP TCP endpoint rejected credentials"),
            Self::RefUnavailable(detail) => write!(f, "ATP remote ref unavailable: {detail}"),
            Self::ServerRefused(detail) => write!(f, "ATP remote server refused request: {detail}"),
            Self::InvalidFrame(what) => write!(f, "invalid ATP TCP frame: {what}"),
            Self::Noise(err) => write!(f, "ATP Noise_IK AEAD refusal: {err}"),
            Self::SymbolAuth(err) => write!(f, "ATP Merkle symbol authentication refusal: {err}"),
            Self::SymbolPollution(events) => write!(
                f,
                "ATP fountain symbol pollution rejected ({} poisoned symbol(s) dropped before decode)",
                events.len()
            ),
            Self::AllAtpPathsFailed {
                demoted_paths,
                polluted_symbols,
                last_error,
            } => write!(
                f,
                "all ATP paths failed ({demoted_paths} demoted, {polluted_symbols} polluted symbols): {last_error}"
            ),
            Self::Wire(err) => write!(f, "ATP wire error: {err}"),
            Self::Io(detail) => write!(f, "ATP TCP I/O error: {detail}"),
        }
    }
}

impl std::error::Error for AtpNetError {}

impl From<AtpWireError> for AtpNetError {
    fn from(err: AtpWireError) -> Self {
        Self::Wire(err)
    }
}

impl From<NoiseError> for AtpNetError {
    fn from(err: NoiseError) -> Self {
        Self::Noise(err)
    }
}

impl From<SymbolAuthError> for AtpNetError {
    fn from(err: SymbolAuthError) -> Self {
        Self::SymbolAuth(err)
    }
}

/// Response returned by the `Probe` RPC on a live ATP-Git endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpProbeResponse {
    pub peer_identity: PeerIdentity,
    pub repository_id: RepositoryId,
    pub object_format: GitHashAlgorithm,
    pub source_head: RepositoryAuthorityHeadId,
    pub visible_ref_count: u32,
    pub visible_object_count: u32,
    pub supports_compact_v2: bool,
}

/// Request payload for `Export` and `PackFallback` RPCs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpNetExportRequest {
    pub references: Vec<RefName>,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    pub prefer_compact_v2: bool,
    pub allow_compression: bool,
    pub fallback_trigger: Option<FallbackTrigger>,
    pub receiver_inventory: Option<Vec<u8>>,
}

/// Request payload for exact `Repair` RPCs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpNetRepairRequest {
    pub missing_oids: Vec<GitOid>,
    pub expected_head: Option<RepositoryAuthorityHeadId>,
}

/// Measured client-side metrics from one live TCP RPC exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtpRpcMetrics {
    pub rtt_micros: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Configuration for `OneNode::serve_atp_tcp_in`.
#[derive(Clone, Debug)]
pub struct AtpTcpServerConfig {
    pub listen_addr: SocketAddr,
    pub bearer_token: AtpBearerToken,
    pub security_policy: AtpTransportSecurityPolicy,
    pub server_static_key: Option<[u8; 32]>,
    pub allowed_client_static_keys: Option<BTreeSet<X25519PublicKey>>,
    pub manifest_signing_key: Option<[u8; 32]>,
    pub visibility: RefVisibility,
    pub max_sessions: Option<usize>,
    pub ready_file: Option<PathBuf>,
    pub session_timeout: Duration,
    pub limits: TransferLimits,
}

impl AtpTcpServerConfig {
    #[must_use]
    pub fn new(listen_addr: SocketAddr, bearer_token: AtpBearerToken) -> Self {
        Self {
            listen_addr,
            bearer_token,
            security_policy: AtpTransportSecurityPolicy::Encrypted,
            server_static_key: None,
            allowed_client_static_keys: None,
            manifest_signing_key: None,
            visibility: RefVisibility::default(),
            max_sessions: None,
            ready_file: None,
            session_timeout: Duration::from_secs(30),
            limits: default_atp_transfer_limits(),
        }
    }

    fn resolve_server_static_key(&self, repository_id: RepositoryId) -> X25519SecretKey {
        match self.server_static_key {
            Some(raw) => X25519SecretKey::from_bytes(raw),
            None => self.bearer_token.derive_server_static_key(repository_id),
        }
    }

    fn resolve_manifest_signing_key(&self, repository_id: RepositoryId) -> DsseEd25519SigningKey {
        match self.manifest_signing_key {
            Some(raw) => DsseEd25519SigningKey::from_seed(raw),
            None => self.bearer_token.derive_manifest_signing_key(repository_id),
        }
    }
}

/// Summary counters returned when an ATP-Git TCP server shuts down cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpTcpServerStats {
    pub local_addr: SocketAddr,
    pub security_policy: AtpTransportSecurityPolicy,
    pub server_static_pubkey: X25519PublicKey,
    pub manifest_verifying_key: VerifyingKey,
    pub accepted_connections: u64,
    pub encrypted_sessions: u64,
    pub noise_auth_failures: u64,
    pub probe_requests: u64,
    pub export_requests: u64,
    pub fountain_export_requests: u64,
    pub repair_requests: u64,
    pub fallback_requests: u64,
    pub unauthorized_rejections: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Cancel-aware future racing an Asupersync future against cooperative cancellation
/// and a wall-clock timeout so losing tasks wake immediately without polling lag.
struct CancelableFuture<'a, 'b, F> {
    fut: Pin<&'a mut F>,
    cancel: &'b AtomicBool,
    notified: Pin<&'a mut Notified<'b>>,
}

impl<F: Future> Future for CancelableFuture<'_, '_, F> {
    type Output = Result<F::Output, AtpNetError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.cancel.load(Ordering::SeqCst) {
            return Poll::Ready(Err(AtpNetError::Cancelled));
        }
        if let Poll::Ready(val) = this.fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if this.notified.as_mut().poll(cx).is_ready() || this.cancel.load(Ordering::SeqCst) {
            return Poll::Ready(Err(AtpNetError::Cancelled));
        }
        Poll::Pending
    }
}

/// Runs `fut` with both cooperative cancellation (`cancel` + `cancel_notify`) and
/// a bounded wall-clock timeout via `asupersync::time::timeout`.
pub async fn run_cancelable<T, F: Future<Output = T>>(
    fut: F,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
    budget: Duration,
) -> Result<T, AtpNetError> {
    if cancel.load(Ordering::SeqCst) {
        return Err(AtpNetError::Cancelled);
    }
    let mut timed = std::pin::pin!(timeout(wall_now(), budget, fut));
    let mut notified = std::pin::pin!(cancel_notify.notified());
    match (CancelableFuture {
        fut: timed.as_mut(),
        cancel,
        notified: notified.as_mut(),
    })
    .await
    {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(_elapsed)) => Err(AtpNetError::TimedOut),
        Err(err) => Err(err),
    }
}

/// Performs a live authenticated `Probe` RPC over an Asupersync `TcpStream`
/// using legacy loopback-only framing (prefer [`atp_rpc_probe_secure`]).
pub async fn atp_rpc_probe(
    addr: SocketAddr,
    token: &AtpBearerToken,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(AtpProbeResponse, AtpRpcMetrics), AtpNetError> {
    AtpTransportSecurityPolicy::InsecureLoopbackOnly.validate_endpoint_ip(addr.ip())?;
    let (payload, metrics) = rpc_round_trip_plaintext(
        addr,
        REQ_PROBE,
        token,
        &[],
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await?;
    let probe = decode_probe_response(&payload)?;
    Ok((probe, metrics))
}

/// Performs a live authenticated `Probe` RPC over an Asupersync `TcpStream`,
/// enforcing `security.policy` (`Noise_IK` + `XChaCha20-Poly1305` by default).
pub async fn atp_rpc_probe_secure(
    addr: SocketAddr,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(AtpProbeResponse, AtpRpcMetrics), AtpNetError> {
    let (payload, metrics) = rpc_round_trip(
        addr,
        REQ_PROBE,
        token,
        security,
        &[],
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await?;
    let probe = decode_probe_response(&payload)?;
    Ok((probe, metrics))
}

/// Performs a live authenticated `Export` RPC over an Asupersync `TcpStream`,
/// returning the raw `FGATPP01`/`FGATPP02` package bytes and measured wire metrics.
pub async fn atp_rpc_export(
    addr: SocketAddr,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    request: &AtpNetExportRequest,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    let body = encode_export_request(request)?;
    rpc_round_trip(
        addr,
        REQ_EXPORT,
        token,
        security,
        &body,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await
}

/// Performs a live Merkle-authenticated RFC 6330 fountain `Export` RPC over an
/// Asupersync `TcpStream`, verifying every symbol's `O(log N)` SHA-256 Merkle
/// proof against the Ed25519-signed manifest BEFORE admitting any byte into the
/// RaptorQ decoder.
pub async fn atp_rpc_export_fountain(
    addr: SocketAddr,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    peer_id: PeerIdentity,
    path_id: PathId,
    request: &AtpNetExportRequest,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics, Vec<SymbolPollutionRejected>), AtpNetError> {
    let body = encode_export_request(request)?;
    let (fountain_wire, metrics) = rpc_round_trip(
        addr,
        REQ_EXPORT_FOUNTAIN,
        token,
        security,
        &body,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await?;
    let verifying_key = security.resolve_manifest_verifying_key(token);
    let (package_bytes, rejected) =
        decode_and_verify_fountain_package(&fountain_wire, &verifying_key, peer_id, path_id)?;
    Ok((package_bytes, metrics, rejected))
}

/// Performs a live authenticated `Repair` RPC over an Asupersync `TcpStream`,
/// returning raw `FGATPR01` bytes and measured wire metrics.
pub async fn atp_rpc_repair(
    addr: SocketAddr,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    request: &AtpNetRepairRequest,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    let body = encode_repair_request(request)?;
    rpc_round_trip(
        addr,
        REQ_REPAIR,
        token,
        security,
        &body,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await
}

/// Performs a live authenticated `PackFallback` RPC (deterministic full-closure
/// uncompressed fallback selected by `fgit-statistics`).
pub async fn atp_rpc_pack_fallback(
    addr: SocketAddr,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    request: &AtpNetExportRequest,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    let body = encode_export_request(request)?;
    rpc_round_trip(
        addr,
        REQ_PACK_FALLBACK,
        token,
        security,
        &body,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await
}

fn random_bytes_32() -> [u8; 32] {
    let mut out = [0_u8; 32];
    out[..16].copy_from_slice(&std::random::random::<u128>(..).to_be_bytes());
    out[16..32].copy_from_slice(&std::random::random::<u128>(..).to_be_bytes());
    out
}

fn random_bytes_16() -> [u8; 16] {
    std::random::random::<u128>(..).to_be_bytes()
}

async fn write_noise_message(
    stream: &mut TcpStream,
    session: &mut NoiseTransportSession,
    message: &[u8],
) -> Result<u64, AtpNetError> {
    let frames = session.seal_message(message)?;
    let mut total_bytes = 0_u64;
    for frame in frames {
        let len_u32 = u32::try_from(frame.len())
            .map_err(|_| AtpNetError::InvalidFrame("noise frame length"))?;
        stream
            .write_all(&len_u32.to_be_bytes())
            .await
            .map_err(|e| AtpNetError::Io(e.to_string()))?;
        stream
            .write_all(&frame)
            .await
            .map_err(|e| AtpNetError::Io(e.to_string()))?;
        total_bytes = total_bytes
            .saturating_add(4)
            .saturating_add(u64::try_from(frame.len()).unwrap_or(u64::MAX));
    }
    stream
        .flush()
        .await
        .map_err(|e| AtpNetError::Io(e.to_string()))?;
    Ok(total_bytes)
}

async fn read_noise_message(
    stream: &mut TcpStream,
    session: &mut NoiseTransportSession,
) -> Result<(Vec<u8>, u64), AtpNetError> {
    let mut assembled = Vec::new();
    let mut total_bytes = 0_u64;
    loop {
        let mut len_buf = [0_u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| AtpNetError::Io(e.to_string()))?;
        let frame_len = usize::try_from(u32::from_be_bytes(len_buf))
            .map_err(|_| AtpNetError::InvalidFrame("noise frame len overflow"))?;
        if frame_len == 0 || frame_len > MAX_TRANSPORT_FRAME_WIRE_BYTES {
            return Err(AtpNetError::Noise(NoiseError::FrameTooLarge {
                offered: frame_len,
                maximum: MAX_TRANSPORT_FRAME_WIRE_BYTES,
            }));
        }
        let mut frame = Vec::new();
        frame
            .try_reserve_exact(frame_len)
            .map_err(|_| AtpNetError::InvalidFrame("noise frame allocation"))?;
        frame.resize(frame_len, 0);
        stream
            .read_exact(&mut frame)
            .await
            .map_err(|e| AtpNetError::Io(e.to_string()))?;
        total_bytes = total_bytes
            .saturating_add(4)
            .saturating_add(u64::try_from(frame_len).unwrap_or(u64::MAX));

        let (flags, chunk) = session.decrypt_frame(&frame)?;
        if flags == FRAME_FLAG_REKEY {
            continue;
        }
        let next_len = assembled.len().saturating_add(chunk.len());
        if next_len > MAX_ATP_WIRE_BYTES {
            return Err(AtpNetError::Wire(AtpWireError::TooLarge {
                offered: next_len,
                maximum: MAX_ATP_WIRE_BYTES,
            }));
        }
        assembled.extend_from_slice(&chunk);
        if flags == FRAME_FLAG_FINAL {
            return Ok((assembled, total_bytes));
        }
        if flags != FRAME_FLAG_MORE {
            return Err(AtpNetError::Noise(NoiseError::MalformedFrame));
        }
    }
}

async fn rpc_round_trip(
    addr: SocketAddr,
    req_kind: u8,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    payload: &[u8],
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    security.policy.validate_endpoint_ip(addr.ip())?;
    match security.policy {
        AtpTransportSecurityPolicy::Encrypted => {
            rpc_round_trip_encrypted(
                addr,
                req_kind,
                token,
                security,
                payload,
                timeout_budget,
                cancel,
                cancel_notify,
            )
            .await
        }
        AtpTransportSecurityPolicy::InsecureLoopbackOnly => {
            rpc_round_trip_plaintext(
                addr,
                req_kind,
                token,
                payload,
                timeout_budget,
                cancel,
                cancel_notify,
            )
            .await
        }
    }
}

async fn rpc_round_trip_encrypted(
    addr: SocketAddr,
    req_kind: u8,
    token: &AtpBearerToken,
    security: &AtpClientSecurityConfig,
    payload: &[u8],
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    let started = Instant::now();
    let remaining = |budget: Duration| -> Result<Duration, AtpNetError> {
        let elapsed = started.elapsed();
        if elapsed >= budget {
            Err(AtpNetError::TimedOut)
        } else {
            Ok(budget.checked_sub(elapsed).unwrap_or(Duration::ZERO))
        }
    };

    let connect_budget = remaining(timeout_budget)?;
    let mut stream = run_cancelable(
        TcpStream::connect_timeout(addr, connect_budget),
        cancel,
        cancel_notify,
        connect_budget,
    )
    .await?
    .map_err(|e| AtpNetError::ConnectFailed(e.to_string()))?;
    let _ = stream.set_nodelay(true);

    let session_id = random_bytes_16();
    let binding =
        NoiseSessionBinding::new(security.repository_id, security.object_format, session_id);
    let client_static = security.resolve_client_static(token);
    let ephemeral = X25519SecretKey::from_bytes(random_bytes_32());
    let server_pub = security.resolve_expected_server_pub(token);
    let auth_digest = token.auth_digest();

    let (handshake, msg1_wire) = NoiseInitiatorHandshake::initiate(
        &binding,
        client_static,
        ephemeral,
        server_pub,
        &auth_digest,
    )?;
    let msg1_len = u32::try_from(msg1_wire.len())
        .map_err(|_| AtpNetError::InvalidFrame("msg1 len overflow"))?;

    let mut init_buf = Vec::with_capacity(8 + 16 + 4 + msg1_wire.len());
    init_buf.extend_from_slice(NET_ENCRYPTED_MAGIC);
    init_buf.extend_from_slice(&session_id);
    init_buf.extend_from_slice(&msg1_len.to_be_bytes());
    init_buf.extend_from_slice(&msg1_wire);
    let mut bytes_sent = u64::try_from(init_buf.len()).unwrap_or(u64::MAX);

    let send_msg1 = run_cancelable(
        async {
            stream.write_all(&init_buf).await?;
            stream.flush().await
        },
        cancel,
        cancel_notify,
        remaining(timeout_budget)?,
    )
    .await;
    match send_msg1 {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            drop(handshake);
            let _ = stream.shutdown(Shutdown::Both);
            return Err(AtpNetError::Io(e.to_string()));
        }
        Err(err) => {
            drop(handshake);
            let _ = stream.shutdown(Shutdown::Both);
            return Err(err);
        }
    }

    let read_msg2 = run_cancelable(
        async {
            let mut len_buf = [0_u8; 4];
            stream.read_exact(&mut len_buf).await?;
            let msg2_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
            if msg2_len == 0 || msg2_len > MAX_HANDSHAKE_WIRE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid Noise_IK msg2 length",
                ));
            }
            let mut msg2 = vec![0_u8; msg2_len];
            stream.read_exact(&mut msg2).await?;
            Ok(msg2)
        },
        cancel,
        cancel_notify,
        remaining(timeout_budget)?,
    )
    .await;

    let msg2_wire = match read_msg2 {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            drop(handshake);
            let _ = stream.shutdown(Shutdown::Both);
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) {
                return Err(AtpNetError::Unauthorized);
            }
            return Err(AtpNetError::Io(e.to_string()));
        }
        Err(err) => {
            drop(handshake);
            let _ = stream.shutdown(Shutdown::Both);
            return Err(err);
        }
    };
    let mut bytes_received =
        4_u64.saturating_add(u64::try_from(msg2_wire.len()).unwrap_or(u64::MAX));

    let (_server_payload, mut session) = match handshake.finish(&msg2_wire) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(AtpNetError::Noise(err));
        }
    };

    let mut plain_req = Vec::with_capacity(1 + payload.len());
    plain_req.push(req_kind);
    plain_req.extend_from_slice(payload);

    let write_req = run_cancelable(
        write_noise_message(&mut stream, &mut session, &plain_req),
        cancel,
        cancel_notify,
        remaining(timeout_budget)?,
    )
    .await;
    match write_req {
        Ok(Ok(n)) => bytes_sent = bytes_sent.saturating_add(n),
        Ok(Err(err)) | Err(err) => {
            session.close();
            let _ = stream.shutdown(Shutdown::Both);
            return Err(err);
        }
    }

    let read_resp = run_cancelable(
        read_noise_message(&mut stream, &mut session),
        cancel,
        cancel_notify,
        remaining(timeout_budget)?,
    )
    .await;
    session.close();
    let _ = stream.shutdown(Shutdown::Both);

    let (resp_plain, n_in) = match read_resp {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) | Err(err) => return Err(err),
    };
    bytes_received = bytes_received.saturating_add(n_in);

    if resp_plain.is_empty() {
        return Err(AtpNetError::InvalidFrame("empty encrypted response"));
    }
    let resp_kind = resp_plain[0];
    let resp_payload = resp_plain[1..].to_vec();

    let rtt_micros = u64::try_from(started.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1);
    let metrics = AtpRpcMetrics {
        rtt_micros,
        bytes_sent,
        bytes_received,
    };

    map_rpc_response(resp_kind, resp_payload, metrics)
}

async fn rpc_round_trip_plaintext(
    addr: SocketAddr,
    req_kind: u8,
    token: &AtpBearerToken,
    payload: &[u8],
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    let started = Instant::now();
    let remaining = |budget: Duration| -> Result<Duration, AtpNetError> {
        let elapsed = started.elapsed();
        if elapsed >= budget {
            Err(AtpNetError::TimedOut)
        } else {
            Ok(budget.checked_sub(elapsed).unwrap_or(Duration::ZERO))
        }
    };

    let connect_budget = remaining(timeout_budget)?;
    let mut stream = run_cancelable(
        TcpStream::connect_timeout(addr, connect_budget),
        cancel,
        cancel_notify,
        connect_budget,
    )
    .await?
    .map_err(|e| AtpNetError::ConnectFailed(e.to_string()))?;
    let _ = stream.set_nodelay(true);

    let frame = encode_net_frame(req_kind, token.auth_digest(), payload)?;
    let bytes_sent = frame.len() as u64;

    let write_res = run_cancelable(
        async {
            stream.write_all(&frame).await?;
            stream.flush().await
        },
        cancel,
        cancel_notify,
        remaining(timeout_budget)?,
    )
    .await;
    match write_res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(AtpNetError::Io(e.to_string()));
        }
        Err(err) => {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(err);
        }
    }

    let read_res = run_cancelable(
        read_net_frame(&mut stream, None),
        cancel,
        cancel_notify,
        remaining(timeout_budget)?,
    )
    .await;
    let _ = stream.shutdown(Shutdown::Both);

    let (resp_kind, _auth, resp_payload, bytes_received) = match read_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) | Err(err) => return Err(err),
    };

    let rtt_micros = u64::try_from(started.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1);
    let metrics = AtpRpcMetrics {
        rtt_micros,
        bytes_sent,
        bytes_received,
    };

    map_rpc_response(resp_kind, resp_payload, metrics)
}

fn map_rpc_response(
    resp_kind: u8,
    resp_payload: Vec<u8>,
    metrics: AtpRpcMetrics,
) -> Result<(Vec<u8>, AtpRpcMetrics), AtpNetError> {
    match resp_kind {
        RESP_OK => Ok((resp_payload, metrics)),
        RESP_UNAUTHORIZED => Err(AtpNetError::Unauthorized),
        RESP_REF_UNAVAILABLE => Err(AtpNetError::RefUnavailable(
            String::from_utf8_lossy(&resp_payload).into_owned(),
        )),
        RESP_INVALID_REQUEST | RESP_INTERNAL_REFUSAL => Err(AtpNetError::ServerRefused(
            String::from_utf8_lossy(&resp_payload).into_owned(),
        )),
        _ => Err(AtpNetError::InvalidFrame("unknown response kind")),
    }
}

/// Encodes a transfer package (`FGATPP01`/`FGATPP02`) into an Ed25519-signed
/// SHA-256 Merkle-authenticated RFC 6330 RaptorQ fountain stream (`FGATPF01`).
pub fn encode_fountain_package(
    package_bytes: &[u8],
    object_format: GitHashAlgorithm,
    source_head: RepositoryAuthorityHeadId,
    sender_peer: PeerIdentity,
    signing_key: &DsseEd25519SigningKey,
) -> Result<Vec<u8>, AtpNetError> {
    if package_bytes.is_empty() || package_bytes.len() > MAX_ATP_WIRE_BYTES {
        return Err(AtpNetError::InvalidFrame("fountain package bounds"));
    }
    let chunks: Vec<&[u8]> = package_bytes.chunks(MAX_FOUNTAIN_BLOCK_BYTES).collect();
    if chunks.len() > MAX_FOUNTAIN_BLOCKS_PER_TRANSFER {
        return Err(AtpNetError::InvalidFrame("too many fountain blocks"));
    }
    let mut out = Vec::new();
    out.extend_from_slice(FOUNTAIN_PACKAGE_MAGIC);
    out.extend_from_slice(
        &u32::try_from(chunks.len())
            .map_err(|_| AtpNetError::InvalidFrame("block count"))?
            .to_be_bytes(),
    );
    for (idx, chunk) in chunks.iter().enumerate() {
        let block_id = u32::try_from(idx).map_err(|_| AtpNetError::InvalidFrame("block id"))?;
        let block = encode_authenticated_fountain_block(
            block_id,
            object_format,
            source_head,
            sender_peer,
            signing_key,
            chunk,
            DEFAULT_ATP_SYMBOL_SIZE,
            8,
        )?;
        let manifest_wire = block.manifest.to_wire_bytes();
        out.extend_from_slice(
            &u32::try_from(manifest_wire.len())
                .map_err(|_| AtpNetError::InvalidFrame("manifest len"))?
                .to_be_bytes(),
        );
        out.extend_from_slice(&manifest_wire);
        out.extend_from_slice(
            &u32::try_from(block.frames.len())
                .map_err(|_| AtpNetError::InvalidFrame("frame count"))?
                .to_be_bytes(),
        );
        for frame in &block.frames {
            let frame_wire = frame.to_wire_bytes()?;
            out.extend_from_slice(
                &u32::try_from(frame_wire.len())
                    .map_err(|_| AtpNetError::InvalidFrame("frame len"))?
                    .to_be_bytes(),
            );
            out.extend_from_slice(&frame_wire);
        }
    }
    Ok(out)
}

/// Verifies every symbol's `O(log N)` SHA-256 Merkle proof against the
/// Ed25519-signed manifest BEFORE admitting any symbol into the RaptorQ
/// decoder, returning the reconstructed package bytes and any rejected
/// `SymbolPollutionRejected` events.
pub fn decode_and_verify_fountain_package(
    raw: &[u8],
    trusted_key: &VerifyingKey,
    peer_id: PeerIdentity,
    path_id: PathId,
) -> Result<(Vec<u8>, Vec<SymbolPollutionRejected>), AtpNetError> {
    if raw.len() < 12 || &raw[..8] != FOUNTAIN_PACKAGE_MAGIC {
        return Err(AtpNetError::InvalidFrame("bad fountain package magic"));
    }
    let mut pos = 8_usize;
    let block_count = usize::try_from(u32::from_be_bytes(read_arr::<4>(raw, &mut pos)?))
        .map_err(|_| AtpNetError::InvalidFrame("block_count"))?;
    if block_count == 0 || block_count > MAX_FOUNTAIN_BLOCKS_PER_TRANSFER {
        return Err(AtpNetError::InvalidFrame("block_count bounds"));
    }
    let mut reassembled = Vec::new();
    let mut all_rejected = Vec::new();
    for expected_block_id in 0..block_count {
        let manifest_len = usize::try_from(u32::from_be_bytes(read_arr::<4>(raw, &mut pos)?))
            .map_err(|_| AtpNetError::InvalidFrame("manifest_len"))?;
        if manifest_len == 0 || manifest_len > 4096 || pos.saturating_add(manifest_len) > raw.len()
        {
            return Err(AtpNetError::InvalidFrame("manifest slice"));
        }
        let manifest = SignedSymbolManifest::from_wire_bytes(&raw[pos..pos + manifest_len])?;
        pos += manifest_len;
        if usize::try_from(manifest.body.block_id).ok() != Some(expected_block_id) {
            return Err(AtpNetError::InvalidFrame(
                "fountain block sequence mismatch",
            ));
        }
        let mut decoder = MerkleGuardedRaptorDecoder::new(&manifest, trusted_key)?;

        let frame_count = usize::try_from(u32::from_be_bytes(read_arr::<4>(raw, &mut pos)?))
            .map_err(|_| AtpNetError::InvalidFrame("frame_count"))?;
        if frame_count == 0 || frame_count > 8192 {
            return Err(AtpNetError::InvalidFrame("frame_count bounds"));
        }
        for _ in 0..frame_count {
            let frame_len = usize::try_from(u32::from_be_bytes(read_arr::<4>(raw, &mut pos)?))
                .map_err(|_| AtpNetError::InvalidFrame("frame_len"))?;
            if frame_len == 0 || frame_len > 32 * 1024 || pos.saturating_add(frame_len) > raw.len()
            {
                return Err(AtpNetError::InvalidFrame("frame slice"));
            }
            let frame = AuthenticatedSymbolFrame::from_wire_bytes(&raw[pos..pos + frame_len])?;
            pos += frame_len;
            if let Err(rejected) = decoder.admit_symbol(peer_id, Some(path_id), &frame) {
                all_rejected.push(rejected);
            }
        }
        match decoder.finish_decode() {
            Ok(block_bytes) => {
                let next_len = reassembled.len().saturating_add(block_bytes.len());
                if next_len > MAX_ATP_WIRE_BYTES {
                    return Err(AtpNetError::Wire(AtpWireError::TooLarge {
                        offered: next_len,
                        maximum: MAX_ATP_WIRE_BYTES,
                    }));
                }
                reassembled.extend_from_slice(&block_bytes);
            }
            Err(_) if !all_rejected.is_empty() => {
                return Err(AtpNetError::SymbolPollution(all_rejected));
            }
            Err(err) => return Err(AtpNetError::SymbolAuth(err)),
        }
    }
    if pos != raw.len() {
        return Err(AtpNetError::InvalidFrame("trailing fountain package bytes"));
    }
    Ok((reassembled, all_rejected))
}

impl OneNode {
    /// Serves authenticated read-only ATP-Git TCP RPCs (`Probe`, `Export`,
    /// `Repair`, `PackFallback`) over an Asupersync `TcpListener` until
    /// `shutdown` is signalled or `config.max_sessions` is reached.
    ///
    /// Optionally sends the bound `SocketAddr` on `bound_tx` and/or writes it
    /// atomically to `config.ready_file` for multi-process orchestration.
    pub async fn serve_atp_tcp_in(
        &self,
        config: AtpTcpServerConfig,
        shutdown: Arc<AtomicBool>,
        shutdown_notify: Arc<Notify>,
        bound_tx: Option<std::sync::mpsc::Sender<SocketAddr>>,
    ) -> Result<AtpTcpServerStats, AtpTransferRefusal> {
        config
            .security_policy
            .validate_endpoint_ip(config.listen_addr.ip())
            .map_err(|err| AtpTransferRefusal::Network(AtpNetError::Noise(err)))?;
        let listener = TcpListener::bind(config.listen_addr)
            .await
            .map_err(|e| AtpTransferRefusal::Network(AtpNetError::Io(e.to_string())))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| AtpTransferRefusal::Network(AtpNetError::Io(e.to_string())))?;

        if let Some(ref ready_path) = config.ready_file {
            write_ready_file_atomic(ready_path, local_addr)
                .map_err(|e| AtpTransferRefusal::Network(AtpNetError::Io(e)))?;
        }
        if let Some(tx) = bound_tx {
            let _ = tx.send(local_addr);
        }

        let expected_auth = config.bearer_token.auth_digest();
        let server_static = config.resolve_server_static_key(self.repository_id);
        let server_static_pubkey = server_static.public_key();
        let manifest_signing_key = config.resolve_manifest_signing_key(self.repository_id);
        let manifest_verifying_key = manifest_signing_key.verifying_key();
        let replay_cache = Mutex::new(HandshakeReplayCache::default());

        let mut stats = AtpTcpServerStats {
            local_addr,
            security_policy: config.security_policy,
            server_static_pubkey,
            manifest_verifying_key,
            accepted_connections: 0,
            encrypted_sessions: 0,
            noise_auth_failures: 0,
            probe_requests: 0,
            export_requests: 0,
            fountain_export_requests: 0,
            repair_requests: 0,
            fallback_requests: 0,
            unauthorized_rejections: 0,
            bytes_sent: 0,
            bytes_received: 0,
        };

        while !shutdown.load(Ordering::SeqCst) {
            if let Some(max) = config.max_sessions
                && stats.accepted_connections >= max as u64
            {
                break;
            }
            let accept_res = run_cancelable(
                listener.accept(),
                &shutdown,
                &shutdown_notify,
                Duration::from_secs(3600),
            )
            .await;
            let mut stream = match accept_res {
                Ok(Ok((stream, _peer))) => stream,
                Ok(Err(_io_err)) => continue,
                Err(AtpNetError::Cancelled) => break,
                Err(AtpNetError::TimedOut) => continue,
                Err(_) => continue,
            };
            let _ = stream.set_nodelay(true);
            stats.accepted_connections = stats.accepted_connections.saturating_add(1);

            match config.security_policy {
                AtpTransportSecurityPolicy::Encrypted => {
                    self.handle_encrypted_atp_connection(
                        &mut stream,
                        &config,
                        &server_static,
                        &manifest_signing_key,
                        &expected_auth,
                        &replay_cache,
                        &shutdown,
                        &shutdown_notify,
                        &mut stats,
                    )
                    .await;
                }
                AtpTransportSecurityPolicy::InsecureLoopbackOnly => {
                    let read_res = run_cancelable(
                        read_net_frame(&mut stream, Some(&expected_auth)),
                        &shutdown,
                        &shutdown_notify,
                        config.session_timeout,
                    )
                    .await;
                    let (resp_kind, resp_body, was_unauth) = match read_res {
                        Ok(Ok((req_kind, _auth_digest, payload, bytes_in))) => {
                            stats.bytes_received = stats.bytes_received.saturating_add(bytes_in);
                            let (kind, body) = self
                                .dispatch_atp_rpc(
                                    req_kind,
                                    &payload,
                                    &config,
                                    &manifest_signing_key,
                                    &mut stats,
                                )
                                .await;
                            (kind, body, false)
                        }
                        Ok(Err(AtpNetError::Unauthorized)) => {
                            stats.bytes_received = stats
                                .bytes_received
                                .saturating_add(NET_FRAME_HEADER_LEN as u64);
                            stats.unauthorized_rejections =
                                stats.unauthorized_rejections.saturating_add(1);
                            (RESP_UNAUTHORIZED, b"unauthorized".to_vec(), true)
                        }
                        _ => {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                    };

                    if let Ok(resp_frame) = encode_net_frame(resp_kind, [0_u8; 32], &resp_body) {
                        let bytes_out = resp_frame.len() as u64;
                        let _ = run_cancelable(
                            async {
                                stream.write_all(&resp_frame).await?;
                                stream.flush().await
                            },
                            &shutdown,
                            &shutdown_notify,
                            config.session_timeout,
                        )
                        .await;
                        stats.bytes_sent = stats.bytes_sent.saturating_add(bytes_out);
                    }
                    if was_unauth {
                        let _ = stream.shutdown(Shutdown::Write);
                        let _ = run_cancelable(
                            drain_unread_briefly(&mut stream),
                            &shutdown,
                            &shutdown_notify,
                            Duration::from_millis(20),
                        )
                        .await;
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
        }

        Ok(stats)
    }

    async fn handle_encrypted_atp_connection(
        &self,
        stream: &mut TcpStream,
        config: &AtpTcpServerConfig,
        server_static: &X25519SecretKey,
        manifest_signing_key: &DsseEd25519SigningKey,
        expected_auth: &[u8; 32],
        replay_cache: &Mutex<HandshakeReplayCache>,
        shutdown: &AtomicBool,
        shutdown_notify: &Notify,
        stats: &mut AtpTcpServerStats,
    ) {
        let hs_read = run_cancelable(
            async {
                let mut preamble = [0_u8; 8];
                stream.read_exact(&mut preamble).await?;
                if &preamble != NET_ENCRYPTED_MAGIC {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "plaintext refused on encrypted ATP endpoint",
                    ));
                }
                let mut session_id = [0_u8; 16];
                stream.read_exact(&mut session_id).await?;
                let mut len_buf = [0_u8; 4];
                stream.read_exact(&mut len_buf).await?;
                let msg1_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(usize::MAX);
                if msg1_len == 0 || msg1_len > MAX_HANDSHAKE_WIRE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "invalid Noise_IK msg1 length",
                    ));
                }
                let mut msg1 = vec![0_u8; msg1_len];
                stream.read_exact(&mut msg1).await?;
                Ok((session_id, msg1))
            },
            shutdown,
            shutdown_notify,
            config.session_timeout,
        )
        .await;

        let (session_id, msg1_wire) = match hs_read {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    stats.bytes_received = stats.bytes_received.saturating_add(8);
                    stats.unauthorized_rejections = stats.unauthorized_rejections.saturating_add(1);
                    stats.noise_auth_failures = stats.noise_auth_failures.saturating_add(1);
                }
                let _ = TcpStream::shutdown(stream, Shutdown::Both);
                return;
            }
            Err(_) => {
                let _ = TcpStream::shutdown(stream, Shutdown::Both);
                return;
            }
        };
        stats.bytes_received = stats
            .bytes_received
            .saturating_add(28)
            .saturating_add(u64::try_from(msg1_wire.len()).unwrap_or(u64::MAX));

        let binding = NoiseSessionBinding::new(self.repository_id, self.object_format, session_id);
        let responder_ephemeral = X25519SecretKey::from_bytes(random_bytes_32());
        let accepted = {
            let Ok(mut guard) = replay_cache.lock() else {
                let _ = TcpStream::shutdown(stream, Shutdown::Both);
                return;
            };
            respond_noise_ik(
                &binding,
                server_static,
                responder_ephemeral,
                &msg1_wire,
                self.atp_peer_identity().as_bytes(),
                config.allowed_client_static_keys.as_ref(),
                &mut guard,
            )
        };
        let mut accepted = match accepted {
            Ok(acc) => acc,
            Err(_) => {
                stats.unauthorized_rejections = stats.unauthorized_rejections.saturating_add(1);
                stats.noise_auth_failures = stats.noise_auth_failures.saturating_add(1);
                let _ = TcpStream::shutdown(stream, Shutdown::Both);
                return;
            }
        };

        let auth_ok = accepted.initiator_payload.len() == 32
            && accepted
                .initiator_payload
                .as_slice()
                .try_into()
                .ok()
                .is_some_and(|arr: [u8; 32]| constant_time_eq_32(expected_auth, &arr));
        if !auth_ok {
            accepted.session.close();
            stats.unauthorized_rejections = stats.unauthorized_rejections.saturating_add(1);
            let _ = TcpStream::shutdown(stream, Shutdown::Both);
            return;
        }

        let msg2_len = match u32::try_from(accepted.msg2_wire.len()) {
            Ok(n) => n,
            Err(_) => {
                accepted.session.close();
                let _ = TcpStream::shutdown(stream, Shutdown::Both);
                return;
            }
        };
        let send_msg2 = run_cancelable(
            async {
                stream.write_all(&msg2_len.to_be_bytes()).await?;
                stream.write_all(&accepted.msg2_wire).await?;
                stream.flush().await
            },
            shutdown,
            shutdown_notify,
            config.session_timeout,
        )
        .await;
        if !matches!(send_msg2, Ok(Ok(()))) {
            accepted.session.close();
            let _ = TcpStream::shutdown(stream, Shutdown::Both);
            return;
        }
        stats.bytes_sent = stats
            .bytes_sent
            .saturating_add(4)
            .saturating_add(u64::try_from(accepted.msg2_wire.len()).unwrap_or(u64::MAX));
        stats.encrypted_sessions = stats.encrypted_sessions.saturating_add(1);

        let req_read = run_cancelable(
            read_noise_message(stream, &mut accepted.session),
            shutdown,
            shutdown_notify,
            config.session_timeout,
        )
        .await;
        let (req_plain, bytes_in) = match req_read {
            Ok(Ok(pair)) => pair,
            _ => {
                accepted.session.close();
                let _ = TcpStream::shutdown(stream, Shutdown::Both);
                return;
            }
        };
        stats.bytes_received = stats.bytes_received.saturating_add(bytes_in);

        let (resp_kind, resp_body) = if req_plain.is_empty() {
            (RESP_INVALID_REQUEST, b"empty encrypted request".to_vec())
        } else {
            self.dispatch_atp_rpc(
                req_plain[0],
                &req_plain[1..],
                config,
                manifest_signing_key,
                stats,
            )
            .await
        };

        let mut plain_resp = Vec::with_capacity(1 + resp_body.len());
        plain_resp.push(resp_kind);
        plain_resp.extend_from_slice(&resp_body);
        if let Ok(Ok(bytes_out)) = run_cancelable(
            write_noise_message(stream, &mut accepted.session, &plain_resp),
            shutdown,
            shutdown_notify,
            config.session_timeout,
        )
        .await
        {
            stats.bytes_sent = stats.bytes_sent.saturating_add(bytes_out);
        }
        accepted.session.close();
        let _ = TcpStream::shutdown(stream, Shutdown::Both);
    }

    async fn dispatch_atp_rpc(
        &self,
        req_kind: u8,
        payload: &[u8],
        config: &AtpTcpServerConfig,
        manifest_signing_key: &DsseEd25519SigningKey,
        stats: &mut AtpTcpServerStats,
    ) -> (u8, Vec<u8>) {
        let request = self.request_context();
        match req_kind {
            REQ_PROBE => {
                stats.probe_requests = stats.probe_requests.saturating_add(1);
                match self
                    .build_atp_probe_response(&request, &config.visibility)
                    .await
                {
                    Ok(resp) => (RESP_OK, encode_probe_response(&resp)),
                    Err(AtpTransferRefusal::RefUnavailable) => {
                        (RESP_REF_UNAVAILABLE, b"ref unavailable".to_vec())
                    }
                    Err(err) => (RESP_INTERNAL_REFUSAL, err.to_string().into_bytes()),
                }
            }
            REQ_EXPORT => {
                stats.export_requests = stats.export_requests.saturating_add(1);
                let decoded = match decode_export_request(payload, self.object_format) {
                    Ok(req) => req,
                    Err(err) => return (RESP_INVALID_REQUEST, err.to_string().into_bytes()),
                };
                let mut gate = PolicyGate::all_clear();
                if let Some(trigger) = decoded.fallback_trigger {
                    gate.set(trigger);
                }
                let query = AtpExportQuery {
                    references: decoded.references,
                    receiver_inventory: decoded.receiver_inventory,
                    expected_head: decoded.expected_head,
                    adaptive: AtpAdaptiveInput {
                        gate,
                        regime_samples_ppm: Vec::new(),
                        enable_compression: decoded.allow_compression,
                    },
                    prefer_compact_v2: decoded.prefer_compact_v2,
                    telemetry_samples: Vec::new(),
                    limits: config.limits,
                    timeout: config.session_timeout,
                };
                match self
                    .export_atp_transfer_in(&request, &config.visibility, query)
                    .await
                {
                    Ok(output) => (RESP_OK, output.package_bytes),
                    Err(AtpTransferRefusal::RefUnavailable) => {
                        (RESP_REF_UNAVAILABLE, b"ref unavailable".to_vec())
                    }
                    Err(err) => (RESP_INTERNAL_REFUSAL, err.to_string().into_bytes()),
                }
            }
            REQ_EXPORT_FOUNTAIN => {
                stats.export_requests = stats.export_requests.saturating_add(1);
                stats.fountain_export_requests = stats.fountain_export_requests.saturating_add(1);
                let decoded = match decode_export_request(payload, self.object_format) {
                    Ok(req) => req,
                    Err(err) => return (RESP_INVALID_REQUEST, err.to_string().into_bytes()),
                };
                let mut gate = PolicyGate::all_clear();
                if let Some(trigger) = decoded.fallback_trigger {
                    gate.set(trigger);
                }
                let query = AtpExportQuery {
                    references: decoded.references,
                    receiver_inventory: decoded.receiver_inventory,
                    expected_head: decoded.expected_head,
                    adaptive: AtpAdaptiveInput {
                        gate,
                        regime_samples_ppm: Vec::new(),
                        enable_compression: decoded.allow_compression,
                    },
                    prefer_compact_v2: decoded.prefer_compact_v2,
                    telemetry_samples: Vec::new(),
                    limits: config.limits,
                    timeout: config.session_timeout,
                };
                match self
                    .export_atp_transfer_in(&request, &config.visibility, query)
                    .await
                {
                    Ok(output) => match encode_fountain_package(
                        &output.package_bytes,
                        self.object_format,
                        output.receipt.source_head,
                        self.atp_peer_identity(),
                        manifest_signing_key,
                    ) {
                        Ok(fountain_wire) => (RESP_OK, fountain_wire),
                        Err(err) => (RESP_INTERNAL_REFUSAL, err.to_string().into_bytes()),
                    },
                    Err(AtpTransferRefusal::RefUnavailable) => {
                        (RESP_REF_UNAVAILABLE, b"ref unavailable".to_vec())
                    }
                    Err(err) => (RESP_INTERNAL_REFUSAL, err.to_string().into_bytes()),
                }
            }
            REQ_PACK_FALLBACK => {
                stats.fallback_requests = stats.fallback_requests.saturating_add(1);
                let decoded = match decode_export_request(payload, self.object_format) {
                    Ok(req) => req,
                    Err(err) => return (RESP_INVALID_REQUEST, err.to_string().into_bytes()),
                };
                // Deterministic non-adaptive full-closure fallback: disables adaptive
                // delta/compression and receiver inventory hints while preserving exact
                // native Git identity and canonical ref visibility.
                let mut gate = PolicyGate::all_clear();
                gate.set(
                    decoded
                        .fallback_trigger
                        .unwrap_or(FallbackTrigger::RegimeAlarm),
                );
                let query = AtpExportQuery {
                    references: decoded.references,
                    receiver_inventory: None,
                    expected_head: decoded.expected_head,
                    adaptive: AtpAdaptiveInput {
                        gate,
                        regime_samples_ppm: Vec::new(),
                        enable_compression: false,
                    },
                    prefer_compact_v2: false,
                    telemetry_samples: Vec::new(),
                    limits: config.limits,
                    timeout: config.session_timeout,
                };
                match self
                    .export_atp_transfer_in(&request, &config.visibility, query)
                    .await
                {
                    Ok(output) => (RESP_OK, output.package_bytes),
                    Err(AtpTransferRefusal::RefUnavailable) => {
                        (RESP_REF_UNAVAILABLE, b"ref unavailable".to_vec())
                    }
                    Err(err) => (RESP_INTERNAL_REFUSAL, err.to_string().into_bytes()),
                }
            }
            REQ_REPAIR => {
                stats.repair_requests = stats.repair_requests.saturating_add(1);
                let decoded = match decode_repair_request(payload, self.object_format) {
                    Ok(req) => req,
                    Err(err) => return (RESP_INVALID_REQUEST, err.to_string().into_bytes()),
                };
                match self
                    .export_atp_repair_in(
                        &request,
                        &config.visibility,
                        &decoded.missing_oids,
                        decoded.expected_head,
                    )
                    .await
                {
                    Ok(output) => (RESP_OK, output.wire_bytes),
                    Err(AtpTransferRefusal::RefUnavailable) => {
                        (RESP_REF_UNAVAILABLE, b"ref unavailable".to_vec())
                    }
                    Err(err) => (RESP_INTERNAL_REFUSAL, err.to_string().into_bytes()),
                }
            }
            _ => (RESP_INVALID_REQUEST, b"unknown ATP RPC kind".to_vec()),
        }
    }

    async fn build_atp_probe_response(
        &self,
        request: &crate::NodeRequestContext,
        visibility: &RefVisibility,
    ) -> Result<AtpProbeResponse, AtpTransferRefusal> {
        admits_read(self.cell_state(), ReadMode::Current).map_err(AtpTransferRefusal::Cell)?;
        let selected = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| AtpTransferRefusal::Authority(Box::new(e)))?;
        let visible_tips: Vec<GitOid> = selected
            .snapshot()
            .refs
            .iter()
            .filter(|(name, _)| {
                !visibility.hides(name.as_bytes())
                    && !selected.snapshot().hidden_refs.hides(name.as_bytes())
            })
            .map(|(_, id)| *id)
            .collect();
        let pack_limits = self.effective_atp_pack_limits();
        let exhaustion = Cell::new(None);
        let source = self.atp_fabric_source(request, &pack_limits, &exhaustion);
        let visible = crate::upload_visibility::bundle_visible_closure(
            &source,
            selected.selected_closure().closure(),
            visible_tips.iter().copied(),
            &pack_limits,
        )
        .map_err(|e| AtpTransferRefusal::BundleGraph(Box::new(e)))?;
        Ok(AtpProbeResponse {
            peer_identity: self.atp_peer_identity(),
            repository_id: self.repository_id,
            object_format: self.object_format,
            source_head: selected.basis().id(),
            visible_ref_count: u32::try_from(visible_tips.len()).unwrap_or(u32::MAX),
            visible_object_count: u32::try_from(visible.objects().len()).unwrap_or(u32::MAX),
            supports_compact_v2: true,
        })
    }
}

fn encode_net_frame(
    kind: u8,
    auth_digest: [u8; 32],
    payload: &[u8],
) -> Result<Vec<u8>, AtpNetError> {
    if payload.len() > MAX_ATP_WIRE_BYTES {
        return Err(AtpNetError::Wire(AtpWireError::TooLarge {
            offered: payload.len(),
            maximum: MAX_ATP_WIRE_BYTES,
        }));
    }
    let total = NET_FRAME_HEADER_LEN + payload.len() + NET_FRAME_CHECKSUM_LEN;
    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| AtpNetError::InvalidFrame("allocation budget"))?;
    out.extend_from_slice(NET_FRAME_MAGIC);
    out.push(kind);
    out.extend_from_slice(&auth_digest);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    let checksum = sha256_digest(&out);
    out.extend_from_slice(&checksum);
    Ok(out)
}

async fn drain_unread_briefly(stream: &mut TcpStream) {
    let mut buf = [0_u8; 1024];
    let mut drained = 0usize;
    while drained < 4096 {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => drained = drained.saturating_add(n),
        }
    }
}

async fn read_net_frame(
    stream: &mut TcpStream,
    expected_auth: Option<&[u8; 32]>,
) -> Result<(u8, [u8; 32], Vec<u8>, u64), AtpNetError> {
    let mut header = [0_u8; NET_FRAME_HEADER_LEN];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| AtpNetError::Io(e.to_string()))?;
    if &header[..8] != NET_FRAME_MAGIC {
        return Err(AtpNetError::InvalidFrame("bad magic"));
    }
    let kind = header[8];
    let mut auth_digest = [0_u8; 32];
    auth_digest.copy_from_slice(&header[9..41]);
    // Authenticate server-bound requests strictly before trusting payload_len,
    // allocating payload memory, or waiting on unread body bytes.
    if let Some(expected) = expected_auth
        && !constant_time_eq_32(expected, &auth_digest)
    {
        return Err(AtpNetError::Unauthorized);
    }
    let payload_len = usize::try_from(u32::from_be_bytes([
        header[41], header[42], header[43], header[44],
    ]))
    .map_err(|_| AtpNetError::InvalidFrame("payload length overflow"))?;
    if payload_len > MAX_ATP_WIRE_BYTES {
        return Err(AtpNetError::Wire(AtpWireError::TooLarge {
            offered: payload_len,
            maximum: MAX_ATP_WIRE_BYTES,
        }));
    }
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(payload_len)
        .map_err(|_| AtpNetError::InvalidFrame("allocation budget"))?;
    payload.resize(payload_len, 0);
    if payload_len > 0 {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|e| AtpNetError::Io(e.to_string()))?;
    }
    let mut trailing = [0_u8; NET_FRAME_CHECKSUM_LEN];
    stream
        .read_exact(&mut trailing)
        .await
        .map_err(|e| AtpNetError::Io(e.to_string()))?;

    let mut hasher = Sha256Hasher::new();
    DigestHasher::update(&mut hasher, &header);
    DigestHasher::update(&mut hasher, &payload);
    let computed = DigestHasher::finish(hasher);
    if !constant_time_eq_32(&computed, &trailing) {
        return Err(AtpNetError::Wire(AtpWireError::ChecksumMismatch));
    }
    let total_bytes = (NET_FRAME_HEADER_LEN + payload_len + NET_FRAME_CHECKSUM_LEN) as u64;
    Ok((kind, auth_digest, payload, total_bytes))
}

fn encode_probe_response(resp: &AtpProbeResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(resp.peer_identity.as_bytes());
    out.extend_from_slice(resp.repository_id.as_bytes());
    out.push(encode_format(resp.object_format));
    write_head_id(&mut out, resp.source_head);
    out.extend_from_slice(&resp.visible_ref_count.to_be_bytes());
    out.extend_from_slice(&resp.visible_object_count.to_be_bytes());
    out.push(u8::from(resp.supports_compact_v2));
    out
}

fn decode_probe_response(bytes: &[u8]) -> Result<AtpProbeResponse, AtpNetError> {
    if bytes.len() != 32 + 16 + 1 + 34 + 4 + 4 + 1 {
        return Err(AtpNetError::InvalidFrame("probe response length"));
    }
    let mut pos = 0usize;
    let peer_identity = PeerIdentity::from_bytes(read_arr::<32>(bytes, &mut pos)?);
    let repository_id = RepositoryId::from_bytes(read_arr::<16>(bytes, &mut pos)?);
    let object_format = decode_format(bytes[pos])?;
    pos += 1;
    let source_head = read_head_id(bytes, &mut pos)?;
    let visible_ref_count = u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?);
    let visible_object_count = u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?);
    let supports_compact_v2 = match bytes[pos] {
        0 => false,
        1 => true,
        _ => return Err(AtpNetError::InvalidFrame("compact_v2 flag")),
    };
    Ok(AtpProbeResponse {
        peer_identity,
        repository_id,
        object_format,
        source_head,
        visible_ref_count,
        visible_object_count,
        supports_compact_v2,
    })
}

fn encode_export_request(req: &AtpNetExportRequest) -> Result<Vec<u8>, AtpNetError> {
    if req.references.len() > MAX_ATP_REFS {
        return Err(AtpNetError::InvalidFrame("too many requested refs"));
    }
    let mut out = Vec::new();
    let flags = u8::from(req.prefer_compact_v2) | (u8::from(req.allow_compression) << 1);
    out.push(flags);
    out.push(encode_fallback_trigger(req.fallback_trigger));
    match req.expected_head {
        None => out.push(0),
        Some(head) => {
            out.push(1);
            write_head_id(&mut out, head);
        }
    }
    out.extend_from_slice(&(req.references.len() as u32).to_be_bytes());
    for name in &req.references {
        let raw = name.as_bytes();
        out.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        out.extend_from_slice(raw);
    }
    match &req.receiver_inventory {
        None => out.push(0),
        Some(inv) => {
            if inv.len() > MAX_ATP_WIRE_BYTES {
                return Err(AtpNetError::InvalidFrame("inventory too large"));
            }
            out.push(1);
            out.extend_from_slice(&(inv.len() as u32).to_be_bytes());
            out.extend_from_slice(inv);
        }
    }
    Ok(out)
}

fn decode_export_request(
    bytes: &[u8],
    _format: GitHashAlgorithm,
) -> Result<AtpNetExportRequest, AtpNetError> {
    let mut pos = 0usize;
    let flags = read_u8(bytes, &mut pos)?;
    let prefer_compact_v2 = (flags & 1) != 0;
    let allow_compression = (flags & 2) != 0;
    let fallback_trigger = decode_fallback_trigger(read_u8(bytes, &mut pos)?)?;
    let expected_head = match read_u8(bytes, &mut pos)? {
        0 => None,
        1 => Some(read_head_id(bytes, &mut pos)?),
        _ => return Err(AtpNetError::InvalidFrame("expected_head tag")),
    };
    let ref_count = usize::try_from(u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?))
        .map_err(|_| AtpNetError::InvalidFrame("ref_count"))?;
    if ref_count > MAX_ATP_REFS {
        return Err(AtpNetError::InvalidFrame("ref_count bound"));
    }
    if ref_count.saturating_mul(5) > bytes.len().saturating_sub(pos) {
        return Err(AtpNetError::InvalidFrame("truncated ref list"));
    }
    let mut references = Vec::new();
    references
        .try_reserve_exact(ref_count)
        .map_err(|_| AtpNetError::InvalidFrame("ref list allocation"))?;
    for _ in 0..ref_count {
        let len = usize::try_from(u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?))
            .map_err(|_| AtpNetError::InvalidFrame("ref len"))?;
        if len == 0 || len > MAX_ATP_REF_NAME_BYTES || pos.saturating_add(len) > bytes.len() {
            return Err(AtpNetError::InvalidFrame("ref name"));
        }
        let name = RefName::try_new(&bytes[pos..pos + len])
            .map_err(|_| AtpNetError::InvalidFrame("ref name syntax"))?;
        pos += len;
        references.push(name);
    }
    let receiver_inventory = match read_u8(bytes, &mut pos)? {
        0 => None,
        1 => {
            let len = usize::try_from(u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?))
                .map_err(|_| AtpNetError::InvalidFrame("inv len"))?;
            if len > MAX_ATP_WIRE_BYTES || pos.saturating_add(len) > bytes.len() {
                return Err(AtpNetError::InvalidFrame("inv slice"));
            }
            let data = bytes[pos..pos + len].to_vec();
            pos += len;
            Some(data)
        }
        _ => return Err(AtpNetError::InvalidFrame("inv tag")),
    };
    if pos != bytes.len() {
        return Err(AtpNetError::InvalidFrame("trailing export bytes"));
    }
    Ok(AtpNetExportRequest {
        references,
        expected_head,
        prefer_compact_v2,
        allow_compression,
        fallback_trigger,
        receiver_inventory,
    })
}

fn encode_repair_request(req: &AtpNetRepairRequest) -> Result<Vec<u8>, AtpNetError> {
    if req.missing_oids.is_empty() || req.missing_oids.len() > 65_536 {
        return Err(AtpNetError::InvalidFrame("repair oid count"));
    }
    let format = req.missing_oids[0].algorithm();
    let mut out = Vec::new();
    out.push(encode_format(format));
    match req.expected_head {
        None => out.push(0),
        Some(head) => {
            out.push(1);
            write_head_id(&mut out, head);
        }
    }
    out.extend_from_slice(&(req.missing_oids.len() as u32).to_be_bytes());
    for oid in &req.missing_oids {
        if oid.algorithm() != format {
            return Err(AtpNetError::InvalidFrame("mixed repair oid format"));
        }
        out.extend_from_slice(oid.as_bytes());
    }
    Ok(out)
}

fn decode_repair_request(
    bytes: &[u8],
    expected_format: GitHashAlgorithm,
) -> Result<AtpNetRepairRequest, AtpNetError> {
    let mut pos = 0usize;
    let format = decode_format(read_u8(bytes, &mut pos)?)?;
    if format != expected_format {
        return Err(AtpNetError::InvalidFrame("repair object format mismatch"));
    }
    let expected_head = match read_u8(bytes, &mut pos)? {
        0 => None,
        1 => Some(read_head_id(bytes, &mut pos)?),
        _ => return Err(AtpNetError::InvalidFrame("repair expected_head tag")),
    };
    let count = usize::try_from(u32::from_be_bytes(read_arr::<4>(bytes, &mut pos)?))
        .map_err(|_| AtpNetError::InvalidFrame("repair oid count"))?;
    if count == 0 || count > 65_536 {
        return Err(AtpNetError::InvalidFrame("repair oid count bound"));
    }
    let oid_len = format.digest_len();
    if pos.saturating_add(count.saturating_mul(oid_len)) != bytes.len() {
        return Err(AtpNetError::InvalidFrame("repair oid payload length"));
    }
    let mut missing_oids = Vec::with_capacity(count);
    for _ in 0..count {
        let oid = match format {
            GitHashAlgorithm::Sha1 => {
                GitOid::Sha1(GitOidSha1::from_bytes(read_arr::<20>(bytes, &mut pos)?))
            }
            GitHashAlgorithm::Sha256 => {
                GitOid::Sha256(GitOidSha256::from_bytes(read_arr::<32>(bytes, &mut pos)?))
            }
        };
        missing_oids.push(oid);
    }
    Ok(AtpNetRepairRequest {
        missing_oids,
        expected_head,
    })
}

fn write_ready_file_atomic(path: &Path, addr: SocketAddr) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create ready file dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    let content = format!("{addr}\n");
    std::fs::write(&tmp, content.as_bytes())
        .map_err(|e| format!("write ready file {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("rename ready file {}: {e}", path.display()))
}

fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Result<u8, AtpNetError> {
    let b = *bytes
        .get(*pos)
        .ok_or(AtpNetError::InvalidFrame("truncated u8"))?;
    *pos += 1;
    Ok(b)
}

fn read_arr<const N: usize>(bytes: &[u8], pos: &mut usize) -> Result<[u8; N], AtpNetError> {
    if pos.saturating_add(N) > bytes.len() {
        return Err(AtpNetError::InvalidFrame("truncated array"));
    }
    let mut out = [0_u8; N];
    out.copy_from_slice(&bytes[*pos..*pos + N]);
    *pos += N;
    Ok(out)
}

fn write_head_id(out: &mut Vec<u8>, head: RepositoryAuthorityHeadId) {
    let inner = head.as_internal_object_id();
    out.extend_from_slice(&inner.algorithm().code_point().to_be_bytes());
    out.extend_from_slice(inner.digest().as_bytes());
}

fn read_head_id(bytes: &[u8], pos: &mut usize) -> Result<RepositoryAuthorityHeadId, AtpNetError> {
    let alg_raw = u16::from_be_bytes(read_arr::<2>(bytes, pos)?);
    let alg = DigestAlgorithmId::try_new(alg_raw)
        .map_err(|_| AtpNetError::InvalidFrame("authority head alg"))?;
    let digest_raw = read_arr::<32>(bytes, pos)?;
    let digest = DigestBytes::try_new(&digest_raw)
        .map_err(|_| AtpNetError::InvalidFrame("authority head digest"))?;
    let internal = InternalObjectId::new(
        alg,
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        digest,
    );
    RepositoryAuthorityHeadId::from_internal_object_id(internal)
        .map_err(|_| AtpNetError::InvalidFrame("authority head id"))
}

const fn encode_format(format: GitHashAlgorithm) -> u8 {
    match format {
        GitHashAlgorithm::Sha1 => FORMAT_SHA1,
        GitHashAlgorithm::Sha256 => FORMAT_SHA256,
    }
}

const fn decode_format(tag: u8) -> Result<GitHashAlgorithm, AtpNetError> {
    match tag {
        FORMAT_SHA1 => Ok(GitHashAlgorithm::Sha1),
        FORMAT_SHA256 => Ok(GitHashAlgorithm::Sha256),
        _ => Err(AtpNetError::InvalidFrame("object format tag")),
    }
}

const fn encode_fallback_trigger(trigger: Option<FallbackTrigger>) -> u8 {
    match trigger {
        None => 0,
        Some(FallbackTrigger::EvidenceGap) => 1,
        Some(FallbackTrigger::SupportFailure) => 2,
        Some(FallbackTrigger::RegimeAlarm) => 3,
        Some(FallbackTrigger::NumericBoundViolation) => 4,
        Some(FallbackTrigger::StaleWindow) => 5,
    }
}

const fn decode_fallback_trigger(tag: u8) -> Result<Option<FallbackTrigger>, AtpNetError> {
    match tag {
        0 => Ok(None),
        1 => Ok(Some(FallbackTrigger::EvidenceGap)),
        2 => Ok(Some(FallbackTrigger::SupportFailure)),
        3 => Ok(Some(FallbackTrigger::RegimeAlarm)),
        4 => Ok(Some(FallbackTrigger::NumericBoundViolation)),
        5 => Ok(Some(FallbackTrigger::StaleWindow)),
        _ => Err(AtpNetError::InvalidFrame("fallback trigger tag")),
    }
}

/// Pure-Rust Asupersync Git Smart HTTP v2 `git-upload-pack` fallback client
/// invoked only when every ATP-Git path fails or is demoted (`frankengit-h12z`).
///
/// Never shells out to external `git`. Returns `(advertised_refs, raw_packfile_bytes)`.
pub async fn fetch_git_smart_http_pack_in(
    http_url: &str,
    bearer_token: Option<&str>,
    expected_format: GitHashAlgorithm,
    requested_refs: &[RefName],
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(Vec<(RefName, GitOid)>, Vec<u8>), AtpNetError> {
    let (addr, host_header, base_path) = parse_http_fallback_url(http_url)?;

    // Step 1: Protocol v2 `ls-refs` via POST `<base>/git-upload-pack`
    let mut ls_req = Vec::new();
    write_pkt_line(&mut ls_req, b"command=ls-refs\n");
    ls_req.extend_from_slice(b"0001");
    ls_req.extend_from_slice(b"0000");

    let ls_resp = http_post_upload_pack(
        addr,
        &host_header,
        &base_path,
        bearer_token,
        &ls_req,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await?;

    let mut advertised = Vec::new();
    for line in parse_pkt_lines(&ls_resp)? {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let Some(space_pos) = trimmed.iter().position(|&b| b == b' ') else {
            continue;
        };
        let oid_str = std::str::from_utf8(&trimmed[..space_pos])
            .map_err(|_| AtpNetError::InvalidFrame("http ls-refs oid utf8"))?;
        let rest = &trimmed[space_pos + 1..];
        let name_end = rest.iter().position(|&b| b == b' ').unwrap_or(rest.len());
        let name_bytes = &rest[..name_end];
        if !name_bytes.starts_with(b"refs/") {
            continue;
        }
        let oid = parse_git_oid_str(expected_format, oid_str)?;
        let ref_name = RefName::try_new(name_bytes)
            .map_err(|_| AtpNetError::InvalidFrame("http ls-refs ref name"))?;
        if requested_refs.is_empty() || requested_refs.contains(&ref_name) {
            advertised.push((ref_name, oid));
        }
    }
    if advertised.is_empty() {
        return Err(AtpNetError::RefUnavailable(
            "Smart HTTP fallback returned no matching refs".to_owned(),
        ));
    }

    // Step 2: Protocol v2 `fetch` for all wanted OIDs
    let mut fetch_req = Vec::new();
    write_pkt_line(&mut fetch_req, b"command=fetch\n");
    fetch_req.extend_from_slice(b"0001");
    let mut seen_oids = BTreeSet::new();
    for (_, oid) in &advertised {
        if seen_oids.insert(*oid) {
            let line = format!("want {oid}\n");
            write_pkt_line(&mut fetch_req, line.as_bytes());
        }
    }
    write_pkt_line(&mut fetch_req, b"done\n");
    fetch_req.extend_from_slice(b"0000");

    let fetch_resp = http_post_upload_pack(
        addr,
        &host_header,
        &base_path,
        bearer_token,
        &fetch_req,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await?;

    let mut pack_bytes = Vec::new();
    let mut in_packfile = false;
    for line in parse_pkt_lines(&fetch_resp)? {
        if !in_packfile {
            if line == b"packfile\n" || line == b"packfile" {
                in_packfile = true;
            }
            continue;
        }
        if let Some((&band, data)) = line.split_first() {
            if band == 1 {
                let next_len = pack_bytes.len().saturating_add(data.len());
                if next_len > MAX_ATP_WIRE_BYTES {
                    return Err(AtpNetError::Wire(AtpWireError::TooLarge {
                        offered: next_len,
                        maximum: MAX_ATP_WIRE_BYTES,
                    }));
                }
                pack_bytes.extend_from_slice(data);
            } else if band == 3 {
                return Err(AtpNetError::ServerRefused(
                    String::from_utf8_lossy(data).into_owned(),
                ));
            }
        }
    }
    if pack_bytes.len() < 12 || &pack_bytes[..4] != b"PACK" {
        return Err(AtpNetError::InvalidFrame(
            "Smart HTTP fallback missing PACK payload",
        ));
    }
    Ok((advertised, pack_bytes))
}

fn parse_http_fallback_url(url: &str) -> Result<(SocketAddr, String, String), AtpNetError> {
    let rest = url
        .strip_prefix("http://")
        .ok_or(AtpNetError::InvalidFrame(
            "Smart HTTP fallback URL must start with http://",
        ))?;
    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let addr: SocketAddr = authority
        .parse()
        .map_err(|_| AtpNetError::InvalidFrame("Smart HTTP fallback host:port must be ip:port"))?;
    let base_path = path_raw.trim_end_matches('/').to_owned();
    Ok((addr, authority.to_owned(), base_path))
}

fn write_pkt_line(out: &mut Vec<u8>, payload: &[u8]) {
    let len = payload.len().saturating_add(4);
    let header = format!("{len:04x}");
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
}

fn parse_pkt_lines(raw: &[u8]) -> Result<Vec<&[u8]>, AtpNetError> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos + 4 <= raw.len() {
        let len_hex = std::str::from_utf8(&raw[pos..pos + 4])
            .map_err(|_| AtpNetError::InvalidFrame("pkt-line len utf8"))?;
        let pkt_len = usize::from_str_radix(len_hex, 16)
            .map_err(|_| AtpNetError::InvalidFrame("pkt-line len hex"))?;
        pos += 4;
        if pkt_len <= 2 {
            continue;
        }
        if pkt_len < 4 || pos.saturating_add(pkt_len - 4) > raw.len() {
            return Err(AtpNetError::InvalidFrame("pkt-line truncated"));
        }
        let body_len = pkt_len - 4;
        out.push(&raw[pos..pos + body_len]);
        pos += body_len;
    }
    Ok(out)
}

fn parse_git_oid_str(format: GitHashAlgorithm, hex: &str) -> Result<GitOid, AtpNetError> {
    let raw = hex.as_bytes();
    let expected = format.digest_len() * 2;
    if raw.len() != expected {
        return Err(AtpNetError::InvalidFrame("git oid hex length"));
    }
    let nibble = |b: u8| -> Result<u8, AtpNetError> {
        match b {
            b'0'..=b'9' => Ok(b - b'0'),
            b'a'..=b'f' => Ok(b - b'a' + 10),
            b'A'..=b'F' => Ok(b - b'A' + 10),
            _ => Err(AtpNetError::InvalidFrame("git oid hex digit")),
        }
    };
    let mut bytes = Vec::with_capacity(format.digest_len());
    for pair in raw.as_chunks::<2>().0 {
        bytes.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    match format {
        GitHashAlgorithm::Sha1 => {
            let arr: [u8; 20] = bytes
                .try_into()
                .map_err(|_| AtpNetError::InvalidFrame("sha1 oid"))?;
            Ok(GitOid::Sha1(GitOidSha1::from_bytes(arr)))
        }
        GitHashAlgorithm::Sha256 => {
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| AtpNetError::InvalidFrame("sha256 oid"))?;
            Ok(GitOid::Sha256(GitOidSha256::from_bytes(arr)))
        }
    }
}

async fn http_post_upload_pack(
    addr: SocketAddr,
    host: &str,
    base_path: &str,
    bearer_token: Option<&str>,
    body: &[u8],
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<Vec<u8>, AtpNetError> {
    let mut stream = run_cancelable(
        TcpStream::connect_timeout(addr, timeout_budget),
        cancel,
        cancel_notify,
        timeout_budget,
    )
    .await?
    .map_err(|e| AtpNetError::ConnectFailed(e.to_string()))?;
    let _ = stream.set_nodelay(true);

    let auth_header = bearer_token
        .map(|tok| format!("Authorization: Bearer {tok}\r\n"))
        .unwrap_or_default();
    let req_head = format!(
        "POST {base_path}/git-upload-pack HTTP/1.1\r\nHost: {host}\r\n{auth_header}Git-Protocol: version=2\r\nContent-Type: application/x-git-upload-pack-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    run_cancelable(
        async {
            stream.write_all(req_head.as_bytes()).await?;
            stream.write_all(body).await?;
            stream.flush().await
        },
        cancel,
        cancel_notify,
        timeout_budget,
    )
    .await?
    .map_err(|e| AtpNetError::Io(e.to_string()))?;

    let raw_resp = run_cancelable(
        async {
            let mut out = Vec::new();
            let mut buf = [0_u8; 16_384];
            loop {
                let n = stream.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if out.len().saturating_add(n) > MAX_ATP_WIRE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Smart HTTP response exceeded MAX_ATP_WIRE_BYTES",
                    ));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Ok(out)
        },
        cancel,
        cancel_notify,
        timeout_budget,
    )
    .await?
    .map_err(|e| AtpNetError::Io(e.to_string()))?;
    let _ = stream.shutdown(Shutdown::Both);

    let sep =
        raw_resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(AtpNetError::InvalidFrame(
                "Smart HTTP response missing headers",
            ))?;
    let headers_str = std::str::from_utf8(&raw_resp[..sep])
        .map_err(|_| AtpNetError::InvalidFrame("Smart HTTP response headers utf8"))?;
    let status_line = headers_str
        .lines()
        .next()
        .ok_or(AtpNetError::InvalidFrame("Smart HTTP missing status line"))?;
    if !status_line.contains(" 200 ") {
        return Err(AtpNetError::ServerRefused(format!(
            "Smart HTTP fallback returned {status_line}"
        )));
    }
    let body_raw = &raw_resp[sep + 4..];
    let is_chunked = headers_str.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    if is_chunked {
        decode_http_chunked(body_raw)
    } else {
        Ok(body_raw.to_vec())
    }
}

fn decode_http_chunked(raw: &[u8]) -> Result<Vec<u8>, AtpNetError> {
    let mut out = Vec::new();
    let mut pos = 0_usize;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(AtpNetError::InvalidFrame("chunked HTTP missing CRLF"));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + crlf])
            .map_err(|_| AtpNetError::InvalidFrame("chunked size utf8"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| AtpNetError::InvalidFrame("chunked size hex"))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        if pos.saturating_add(chunk_len + 2) > raw.len() {
            return Err(AtpNetError::InvalidFrame("chunked body truncated"));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}
