//! Authenticated, framed Asupersync TCP client/server transport for ATP-Git
//! (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! Pure Rust, zero unsafe, zero floats, Asupersync-only async I/O. Every frame
//! carries a bounded length ceiling, a domain-separated SHA-256 bearer auth
//! digest verified in constant time before touching repository state, and a
//! trailing 32-byte SHA-256 integrity checksum.

use std::cell::Cell;
use std::future::Future;
use std::net::{Shutdown, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use asupersync::io::{AsyncReadExt, AsyncWriteExt};
use asupersync::net::{TcpListener, TcpStream};
use asupersync::sync::{Notified, Notify};
use asupersync::time::{timeout, wall_now};
use fgit_atp_git::{PeerIdentity, TransferLimits};
use fgit_crypto::{DigestHasher, Sha256Hasher, sha256_digest};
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
const NET_FRAME_HEADER_LEN: usize = 8 + 1 + 32 + 4; // magic + kind + auth_digest + payload_len
const NET_FRAME_CHECKSUM_LEN: usize = 32;

const REQ_PROBE: u8 = 1;
const REQ_EXPORT: u8 = 2;
const REQ_REPAIR: u8 = 3;
const REQ_PACK_FALLBACK: u8 = 4;

const RESP_OK: u8 = 128;
const RESP_UNAUTHORIZED: u8 = 129;
const RESP_REF_UNAVAILABLE: u8 = 130;
const RESP_INVALID_REQUEST: u8 = 131;
const RESP_INTERNAL_REFUSAL: u8 = 132;

const FORMAT_SHA1: u8 = 1;
const FORMAT_SHA256: u8 = 2;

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
}

impl std::fmt::Debug for AtpBearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AtpBearerToken([REDACTED])")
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
            Self::Unauthorized => write!(f, "ATP TCP endpoint rejected bearer credentials"),
            Self::RefUnavailable(detail) => write!(f, "ATP remote ref unavailable: {detail}"),
            Self::ServerRefused(detail) => write!(f, "ATP remote server refused request: {detail}"),
            Self::InvalidFrame(what) => write!(f, "invalid ATP TCP frame: {what}"),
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
            visibility: RefVisibility::default(),
            max_sessions: None,
            ready_file: None,
            session_timeout: Duration::from_secs(30),
            limits: default_atp_transfer_limits(),
        }
    }
}

/// Summary counters returned when an ATP-Git TCP server shuts down cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtpTcpServerStats {
    pub local_addr: SocketAddr,
    pub accepted_connections: u64,
    pub probe_requests: u64,
    pub export_requests: u64,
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

/// Performs a live authenticated `Probe` RPC over an Asupersync `TcpStream`.
pub async fn atp_rpc_probe(
    addr: SocketAddr,
    token: &AtpBearerToken,
    timeout_budget: Duration,
    cancel: &AtomicBool,
    cancel_notify: &Notify,
) -> Result<(AtpProbeResponse, AtpRpcMetrics), AtpNetError> {
    let (payload, metrics) = rpc_round_trip(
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

/// Performs a live authenticated `Export` RPC over an Asupersync `TcpStream`,
/// returning the raw `FGATPP01`/`FGATPP02` package bytes and measured wire metrics.
pub async fn atp_rpc_export(
    addr: SocketAddr,
    token: &AtpBearerToken,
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
        &body,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await
}

/// Performs a live authenticated `Repair` RPC over an Asupersync `TcpStream`,
/// returning raw `FGATPR01` bytes and measured wire metrics.
pub async fn atp_rpc_repair(
    addr: SocketAddr,
    token: &AtpBearerToken,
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
        &body,
        timeout_budget,
        cancel,
        cancel_notify,
    )
    .await
}

async fn rpc_round_trip(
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
            Ok(budget.checked_sub(elapsed).unwrap())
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
        Ok(Err(err)) => return Err(err),
        Err(err) => return Err(err),
    };

    let rtt_micros = u64::try_from(started.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1);
    let metrics = AtpRpcMetrics {
        rtt_micros,
        bytes_sent,
        bytes_received,
    };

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
        let mut stats = AtpTcpServerStats {
            local_addr,
            accepted_connections: 0,
            probe_requests: 0,
            export_requests: 0,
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
                        .dispatch_atp_rpc(req_kind, &payload, &config, &mut stats)
                        .await;
                    (kind, body, false)
                }
                Ok(Err(AtpNetError::Unauthorized)) => {
                    stats.bytes_received = stats
                        .bytes_received
                        .saturating_add(NET_FRAME_HEADER_LEN as u64);
                    stats.unauthorized_rejections = stats.unauthorized_rejections.saturating_add(1);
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
                // Close our write half cleanly and drain at most 4 KiB briefly so honest
                // wrong-token clients receive RESP_UNAUTHORIZED without a racing TCP RST,
                // while stalled adversarial headers terminate within 20ms and 0 allocation.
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

        Ok(stats)
    }

    async fn dispatch_atp_rpc(
        &self,
        req_kind: u8,
        payload: &[u8],
        config: &AtpTcpServerConfig,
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
