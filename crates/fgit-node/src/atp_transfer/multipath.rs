//! Real concurrent multi-endpoint ATP-Git path racing over Asupersync tasks
//! (`frankengit-root-doctrine-x2mv.4.88`).
//!
//! Enforces `PathAdmission` before opening any socket, probes admitted endpoints
//! concurrently via `RuntimeHandle::try_spawn`, immediately cancels all losing
//! probes when the first usable endpoint responds, drains every losing task and
//! socket to quiescence, records real measured RTT/drain/byte metrics into
//! `fgit-atp-git::PathRacer` and `PersistentTransferEffectBroker`, and emits
//! live `AtpTelemetrySample`s for `fgit-statistics`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::runtime::{JoinHandle, RuntimeHandle};
use asupersync::sync::Notify;
use fgit_atp_git::secure_channel::AtpTransportSecurityPolicy;
use fgit_atp_git::{
    AtpRefusal, PathAdmission, PathAttributes, PathCandidate, PathId, PathProbeObservation,
    PathRaceLimits, PathRaceReceipt, PathRacer, PathTransport, PeerIdentity, TransferAbortReason,
    TransferActor, TransferCapability, TransferEffectBroker, TransferEffectIntent,
    TransferEffectKey, TransferEffectKind, TransferEffectReceipt, TransferInputRoot,
};
use fgit_crypto::{VerifyingKey, X25519PublicKey, sha256_digest};
use fgit_types::{GitHashAlgorithm, RepositoryId};

use super::network::{
    AtpBearerToken, AtpClientSecurityConfig, AtpNetError, AtpProbeResponse, AtpRpcMetrics,
    atp_rpc_probe_secure, run_cancelable,
};
use super::telemetry::AtpTelemetrySample;

const MAX_CONCURRENT_ENDPOINTS: usize = 16;

/// One configured remote ATP-Git endpoint eligible for real multipath racing.
#[derive(Clone, Debug)]
pub struct AtpRemoteEndpoint {
    pub path_id: PathId,
    pub addr: SocketAddr,
    pub transport: PathTransport,
    pub admission: PathAdmission,
    pub policy_rank: u16,
    pub cost_microunits: u64,
    pub bearer_token: AtpBearerToken,
    pub security_policy: AtpTransportSecurityPolicy,
    pub client_static_key: Option<[u8; 32]>,
    pub expected_server_static_pub: Option<X25519PublicKey>,
    pub manifest_verifying_key: Option<VerifyingKey>,
    pub label: String,
}

impl AtpRemoteEndpoint {
    /// Creates a permitted direct TCP endpoint with encrypted `Noise_IK` +
    /// `XChaCha20-Poly1305` defaults.
    #[must_use]
    pub fn direct_tcp(
        path_id: PathId,
        addr: SocketAddr,
        bearer_token: AtpBearerToken,
        policy_rank: u16,
        label: impl Into<String>,
    ) -> Self {
        Self {
            path_id,
            addr,
            transport: PathTransport::SwarmPeer,
            admission: PathAdmission::Permitted,
            policy_rank,
            cost_microunits: 10,
            bearer_token,
            security_policy: AtpTransportSecurityPolicy::Encrypted,
            client_static_key: None,
            expected_server_static_pub: None,
            manifest_verifying_key: None,
            label: label.into(),
        }
    }

    /// Build the concrete client security configuration for this endpoint.
    #[must_use]
    pub const fn security_config(
        &self,
        repository_id: RepositoryId,
        object_format: GitHashAlgorithm,
    ) -> AtpClientSecurityConfig {
        AtpClientSecurityConfig {
            policy: self.security_policy,
            repository_id,
            object_format,
            client_static_key: self.client_static_key,
            expected_server_static_pub: self.expected_server_static_pub,
            manifest_verifying_key: self.manifest_verifying_key,
        }
    }
}

/// Complete real-world report from a live multi-endpoint Asupersync path race.
#[derive(Clone, Debug)]
pub struct AtpLiveRaceReport {
    pub receipt: PathRaceReceipt,
    pub winner_endpoint: Option<AtpRemoteEndpoint>,
    pub winner_probe: Option<AtpProbeResponse>,
    pub winning_rtt_micros: u64,
    pub loser_drain_micros: u64,
    pub losers_quiescent: bool,
    pub joined_paths: Vec<PathId>,
    pub measured_rtts_micros: BTreeMap<u32, u64>,
    pub bytes_exchanged: u64,
    pub telemetry_samples: Vec<AtpTelemetrySample>,
    pub first_error: Option<AtpNetError>,
}

struct ProbeArrival {
    path_id: PathId,
    outcome: Result<(AtpProbeResponse, AtpRpcMetrics), AtpNetError>,
    elapsed_micros: u64,
}

struct ArrivalQueue {
    items: Mutex<VecDeque<ProbeArrival>>,
    notify: Notify,
}

impl ArrivalQueue {
    fn new() -> Self {
        Self {
            items: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
        }
    }

    fn push(&self, arrival: ProbeArrival) {
        if let Ok(mut guard) = self.items.lock() {
            guard.push_back(arrival);
        }
        self.notify.notify_one();
    }

    fn pop(&self) -> Option<ProbeArrival> {
        self.items.lock().ok().and_then(|mut g| g.pop_front())
    }
}

struct ActiveProbeGuard(Arc<AtomicUsize>);

impl Drop for ActiveProbeGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

struct SpawnedProbe {
    path_id: PathId,
    cancel: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    handle: JoinHandle<PathId>,
}

struct ProbeRaceParams<'a> {
    endpoints: &'a [AtpRemoteEndpoint],
    expected_format: GitHashAlgorithm,
    regime_epoch: u64,
    probe_timeout: Duration,
    input_root_bytes: [u8; 32],
    external_cancel: Option<(&'a AtomicBool, &'a Notify)>,
}

/// Races `endpoints` concurrently using real Asupersync TCP `Probe` RPCs.
///
/// - Policy-denied endpoints (`!admission.is_permitted()`) never open a socket.
/// - Every admitted started endpoint reserves a `TransferEffectKind::PathAttempt`
///   in `broker`.
/// - On the first usable probe, every losing probe task is cancelled immediately
///   and drained to full `JoinHandle` quiescence before committing the winner.
pub async fn race_network_endpoints_in(
    runtime_handle: &RuntimeHandle,
    endpoints: &[AtpRemoteEndpoint],
    repository_id: RepositoryId,
    expected_format: GitHashAlgorithm,
    regime_epoch: u64,
    probe_timeout: Duration,
    input_root_bytes: [u8; 32],
    actor: &mut TransferActor,
    broker: &mut impl TransferEffectBroker,
) -> Result<AtpLiveRaceReport, AtpRefusal> {
    race_network_endpoints_cancelable_in(
        runtime_handle,
        endpoints,
        repository_id,
        expected_format,
        regime_epoch,
        probe_timeout,
        input_root_bytes,
        None,
        actor,
        broker,
    )
    .await
}

/// Cancelable variant of [`race_network_endpoints_in`] that wakes immediately
/// when `external_cancel` fires, cancels every spawned probe task, drains all
/// `JoinHandle`s to full quiescence, and settles every reserved `PathAttempt`.
pub async fn race_network_endpoints_cancelable_in(
    runtime_handle: &RuntimeHandle,
    endpoints: &[AtpRemoteEndpoint],
    repository_id: RepositoryId,
    expected_format: GitHashAlgorithm,
    regime_epoch: u64,
    probe_timeout: Duration,
    input_root_bytes: [u8; 32],
    external_cancel: Option<(&AtomicBool, &Notify)>,
    actor: &mut TransferActor,
    broker: &mut impl TransferEffectBroker,
) -> Result<AtpLiveRaceReport, AtpRefusal> {
    race_network_endpoints_with_probe_in(
        runtime_handle,
        ProbeRaceParams {
            endpoints,
            expected_format,
            regime_epoch,
            probe_timeout,
            input_root_bytes,
            external_cancel,
        },
        actor,
        broker,
        |ep, timeout_budget, cancel, cancel_notify| async move {
            let security = ep.security_config(repository_id, expected_format);
            atp_rpc_probe_secure(
                ep.addr,
                &ep.bearer_token,
                &security,
                timeout_budget,
                &cancel,
                &cancel_notify,
            )
            .await
        },
    )
    .await
}

async fn race_network_endpoints_with_probe_in<F, Fut>(
    runtime_handle: &RuntimeHandle,
    params: ProbeRaceParams<'_>,
    actor: &mut TransferActor,
    broker: &mut impl TransferEffectBroker,
    mut probe_runner: F,
) -> Result<AtpLiveRaceReport, AtpRefusal>
where
    F: FnMut(AtpRemoteEndpoint, Duration, Arc<AtomicBool>, Arc<Notify>) -> Fut,
    Fut: Future<Output = Result<(AtpProbeResponse, AtpRpcMetrics), AtpNetError>> + Send + 'static,
{
    let ProbeRaceParams {
        endpoints,
        expected_format,
        regime_epoch,
        probe_timeout,
        input_root_bytes,
        external_cancel,
    } = params;
    let input_root = TransferInputRoot::from_bytes(input_root_bytes);
    if endpoints.is_empty() || endpoints.len() > MAX_CONCURRENT_ENDPOINTS {
        return Err(AtpRefusal::TooManyPathCandidates {
            offered: endpoints.len(),
            maximum: MAX_CONCURRENT_ENDPOINTS,
        });
    }

    let mut seen_ids = BTreeSet::new();
    for ep in endpoints {
        if !seen_ids.insert(ep.path_id) {
            return Err(AtpRefusal::DuplicatePathCandidate { path: ep.path_id });
        }
    }

    // Partition admitted vs policy-denied BEFORE touching any network socket.
    let mut admitted_indices: Vec<usize> = endpoints
        .iter()
        .enumerate()
        .filter(|(_, ep)| ep.admission.is_permitted())
        .map(|(i, _)| i)
        .collect();
    admitted_indices.sort_by_key(|&i| (endpoints[i].policy_rank, endpoints[i].path_id));

    if admitted_indices.is_empty() {
        // Every endpoint was policy-rejected; let PathRacer emit NoEligiblePath
        // without opening a single TCP socket.
        let candidates = endpoints
            .iter()
            .map(|ep| {
                PathCandidate::new(
                    ep.path_id,
                    synthetic_endpoint_peer(&ep.addr, &ep.label),
                    ep.transport,
                    ep.admission,
                    PathAttributes {
                        policy_rank: ep.policy_rank,
                        estimated_rtt_micros: 1,
                        estimated_goodput_bytes_per_second: 1,
                        estimated_cost_microunits: ep.cost_microunits,
                        regime_epoch,
                    },
                )
            })
            .collect();
        let limits = PathRaceLimits::new(endpoints.len(), 1)?;
        let _ = PathRacer::new(limits).race(candidates, &[])?;
        return Err(AtpRefusal::NoEligiblePath);
    }

    // Reserve durable PathAttempt obligations for every admitted endpoint.
    let mut started_path_ids = Vec::with_capacity(admitted_indices.len());
    for &idx in &admitted_indices {
        let ep = &endpoints[idx];
        let key = live_path_effect_key(ep.path_id, input_root_bytes);
        if let Err(err) = actor.reserve_effect(
            broker,
            TransferEffectIntent::new(
                key,
                TransferEffectKind::PathAttempt,
                TransferCapability::Path(ep.path_id),
                input_root,
                0,
                ep.path_id.get().to_be_bytes().to_vec(),
            ),
        ) {
            abort_started_paths(actor, broker, &started_path_ids, input_root_bytes);
            return Err(err);
        }
        started_path_ids.push(ep.path_id);
    }

    // Spawn concurrent Asupersync probe tasks for every admitted endpoint.
    let queue = Arc::new(ArrivalQueue::new());
    let active_probes = Arc::new(AtomicUsize::new(0));
    let mut spawned_path_ids = BTreeSet::new();
    let mut tasks: Vec<SpawnedProbe> = Vec::with_capacity(admitted_indices.len());
    for &idx in &admitted_indices {
        let ep = endpoints[idx].clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let task_queue = Arc::clone(&queue);
        let probe_fut = probe_runner(
            ep.clone(),
            probe_timeout,
            Arc::clone(&cancel),
            Arc::clone(&cancel_notify),
        );
        active_probes.fetch_add(1, Ordering::SeqCst);
        let active_guard = ActiveProbeGuard(Arc::clone(&active_probes));
        let path_id = ep.path_id;
        let Ok(handle) = runtime_handle.try_spawn(async move {
            let _active_guard = active_guard;
            let started = Instant::now();
            let outcome = probe_fut.await;
            let elapsed_micros = u64::try_from(started.elapsed().as_micros())
                .unwrap_or(u64::MAX)
                .max(1);
            task_queue.push(ProbeArrival {
                path_id,
                outcome,
                elapsed_micros,
            });
            path_id
        }) else {
            for spawned in tasks {
                spawned.cancel.store(true, Ordering::SeqCst);
                spawned.cancel_notify.notify_waiters();
                let _ = spawned.handle.await;
            }
            abort_started_paths(actor, broker, &started_path_ids, input_root_bytes);
            return Err(AtpRefusal::InvalidLimits);
        };
        spawned_path_ids.insert(path_id);
        tasks.push(SpawnedProbe {
            path_id,
            cancel,
            cancel_notify,
            handle,
        });
    }

    // Collect arrivals until the first usable probe wins or all probes finish.
    let total_started = tasks.len();
    let mut arrived_count = 0usize;
    let mut turn_counter = 0u64;
    let mut observations: Vec<PathProbeObservation> = Vec::with_capacity(total_started);
    let mut measured_rtts_micros: BTreeMap<u32, u64> = BTreeMap::new();
    let mut measured_goodput: BTreeMap<u32, u64> = BTreeMap::new();
    let mut resolved_peers: BTreeMap<u32, PeerIdentity> = BTreeMap::new();
    let mut telemetry_samples: Vec<AtpTelemetrySample> = Vec::new();
    let mut bytes_exchanged = 0u64;
    let mut first_error: Option<AtpNetError> = None;
    let mut winner_path_id: Option<PathId> = None;
    let mut winner_probe: Option<AtpProbeResponse> = None;
    let mut winning_rtt_micros = 0u64;
    let mut drain_started: Option<Instant> = None;

    'collect: while arrived_count < total_started && winner_path_id.is_none() {
        let arrival = loop {
            if let Some(item) = queue.pop() {
                break item;
            }
            if let Some((ext_flag, ext_notify)) = external_cancel {
                if ext_flag.load(Ordering::SeqCst) {
                    first_error = Some(AtpNetError::Cancelled);
                    break 'collect;
                }
                match run_cancelable(
                    queue.notify.notified(),
                    ext_flag,
                    ext_notify,
                    probe_timeout.saturating_add(Duration::from_secs(5)),
                )
                .await
                {
                    Ok(()) => {}
                    Err(_) => {
                        first_error = Some(AtpNetError::Cancelled);
                        break 'collect;
                    }
                }
            } else {
                queue.notify.notified().await;
            }
        };
        arrived_count = arrived_count.saturating_add(1);
        turn_counter = turn_counter.saturating_add(1);
        let pid_u32 = arrival.path_id.get();

        match arrival.outcome {
            Ok((probe, metrics)) => {
                bytes_exchanged = bytes_exchanged
                    .saturating_add(metrics.bytes_sent)
                    .saturating_add(metrics.bytes_received);
                measured_rtts_micros.insert(pid_u32, metrics.rtt_micros);
                let total_bytes = metrics.bytes_sent.saturating_add(metrics.bytes_received);
                let goodput = total_bytes
                    .saturating_mul(1_000_000)
                    .checked_div(metrics.rtt_micros.max(1))
                    .unwrap_or(1)
                    .max(1);
                measured_goodput.insert(pid_u32, goodput);
                resolved_peers.insert(pid_u32, probe.peer_identity);

                let usable = probe.object_format == expected_format && probe.visible_ref_count > 0;
                observations.push(PathProbeObservation {
                    path: arrival.path_id,
                    arrival_turn: turn_counter,
                    usable,
                });
                telemetry_samples.push(AtpTelemetrySample {
                    sequence: turn_counter,
                    overhead_ppm: if usable {
                        probe_latency_overhead_ppm(metrics.rtt_micros)
                    } else {
                        900_000
                    },
                    fault_observed: !usable,
                });
                if usable {
                    winner_path_id = Some(arrival.path_id);
                    winner_probe = Some(probe);
                    winning_rtt_micros = metrics.rtt_micros;
                    drain_started = Some(Instant::now());
                    // Cancel EVERY losing task immediately!
                    for task in &tasks {
                        if task.path_id != arrival.path_id {
                            task.cancel.store(true, Ordering::SeqCst);
                            task.cancel_notify.notify_waiters();
                        }
                    }
                } else if first_error.is_none() {
                    first_error = Some(AtpNetError::ServerRefused(
                        "remote endpoint format mismatch or no visible refs".into(),
                    ));
                }
            }
            Err(err) => {
                measured_rtts_micros.insert(pid_u32, arrival.elapsed_micros);
                observations.push(PathProbeObservation {
                    path: arrival.path_id,
                    arrival_turn: turn_counter,
                    usable: false,
                });
                telemetry_samples.push(AtpTelemetrySample {
                    sequence: turn_counter,
                    overhead_ppm: 950_000,
                    fault_observed: true,
                });
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    // Drain EVERY spawned probe task to full completion (quiescence), deriving
    // quiescence strictly from joined task outputs and active-task drop guards.
    let mut joined_path_ids = BTreeSet::new();
    for task in tasks {
        task.cancel.store(true, Ordering::SeqCst);
        task.cancel_notify.notify_waiters();
        let joined_id = task.handle.await;
        joined_path_ids.insert(joined_id);
    }
    // Drain any final cancellation arrivals out of the queue for RTT bookkeeping.
    while let Some(item) = queue.pop() {
        measured_rtts_micros
            .entry(item.path_id.get())
            .or_insert(item.elapsed_micros);
    }

    let loser_drain_micros = drain_started.map_or(0, |s| {
        u64::try_from(s.elapsed().as_micros()).unwrap_or(u64::MAX)
    });
    let active_after_drain = active_probes.load(Ordering::SeqCst);
    let joined_paths: Vec<PathId> = joined_path_ids.iter().copied().collect();
    let losers_quiescent = joined_path_ids == spawned_path_ids && active_after_drain == 0;
    if !losers_quiescent {
        abort_started_paths(actor, broker, &started_path_ids, input_root_bytes);
        let outstanding = spawned_path_ids
            .len()
            .saturating_sub(joined_path_ids.len())
            .max(active_after_drain)
            .max(1);
        return Err(AtpRefusal::ActorNotQuiescent { outstanding });
    }

    // Build deterministic PathCandidates from real measured metrics and invoke PathRacer.
    let candidates: Vec<PathCandidate> = endpoints
        .iter()
        .map(|ep| {
            let pid = ep.path_id.get();
            let peer = resolved_peers
                .get(&pid)
                .copied()
                .unwrap_or_else(|| synthetic_endpoint_peer(&ep.addr, &ep.label));
            let rtt = measured_rtts_micros.get(&pid).copied().unwrap_or(1).max(1);
            let goodput = measured_goodput.get(&pid).copied().unwrap_or(1).max(1);
            PathCandidate::new(
                ep.path_id,
                peer,
                ep.transport,
                ep.admission,
                PathAttributes {
                    policy_rank: ep.policy_rank,
                    estimated_rtt_micros: rtt,
                    estimated_goodput_bytes_per_second: goodput,
                    estimated_cost_microunits: ep.cost_microunits,
                    regime_epoch,
                },
            )
        })
        .collect();

    let limits = match PathRaceLimits::new(endpoints.len(), admitted_indices.len()) {
        Ok(limits) => limits,
        Err(err) => {
            abort_started_paths(actor, broker, &started_path_ids, input_root_bytes);
            return Err(err);
        }
    };
    let receipt = match PathRacer::new(limits).race(candidates, &observations) {
        Ok(receipt) => receipt,
        Err(err) => {
            abort_started_paths(actor, broker, &started_path_ids, input_root_bytes);
            return Err(err);
        }
    };

    // Settle durable PathAttempt obligations in broker: abort every loser, commit winner.
    for &loser in receipt.drained_losers() {
        actor.abort_effect(
            broker,
            live_path_effect_key(loser, input_root_bytes),
            TransferAbortReason::RaceLoser,
        )?;
    }
    if let Some(winner) = receipt.winner() {
        let key = live_path_effect_key(winner, input_root_bytes);
        let commit_receipt = TransferEffectReceipt::from_bytes(sha256_digest(
            &[
                winner.get().to_be_bytes().as_slice(),
                input_root_bytes.as_slice(),
            ]
            .concat(),
        ));
        actor.commit_effect(broker, key, commit_receipt)?;
        actor.acknowledge_effect(broker, key, commit_receipt)?;
    } else {
        // Belt-and-suspenders: if no winner, ensure any started path not in drained_losers is aborted.
        for &started in &started_path_ids {
            if !receipt.drained_losers().contains(&started) {
                actor.abort_effect(
                    broker,
                    live_path_effect_key(started, input_root_bytes),
                    TransferAbortReason::Cancelled,
                )?;
            }
        }
    }

    let winner_endpoint = receipt
        .winner()
        .and_then(|win_id| endpoints.iter().find(|ep| ep.path_id == win_id).cloned());

    Ok(AtpLiveRaceReport {
        receipt,
        winner_endpoint,
        winner_probe,
        winning_rtt_micros,
        loser_drain_micros,
        losers_quiescent,
        joined_paths,
        measured_rtts_micros,
        bytes_exchanged,
        telemetry_samples,
        first_error,
    })
}

/// Reconstructs the exact `PathRaceReceipt` recorded in a persisted receipt
/// without fabricating dummy 100us / PathId(1) placeholders.
pub(crate) fn rebuild_persisted_path_race(
    started_paths: &[u32],
    policy_rejected_paths: &[u32],
    winning_path: Option<u32>,
    winning_rtt_micros: u64,
    source_peer: PeerIdentity,
    regime_epoch: u64,
) -> Result<PathRaceReceipt, AtpRefusal> {
    if started_paths.is_empty() {
        return Err(AtpRefusal::NoEligiblePath);
    }
    let mut candidates = Vec::with_capacity(started_paths.len() + policy_rejected_paths.len());
    for (rank, &pid) in started_paths.iter().enumerate() {
        let rtt = if Some(pid) == winning_path {
            winning_rtt_micros.max(1)
        } else {
            winning_rtt_micros.saturating_add(1).max(2)
        };
        candidates.push(PathCandidate::new(
            PathId::new(pid),
            source_peer,
            PathTransport::SwarmPeer,
            PathAdmission::Permitted,
            PathAttributes {
                policy_rank: u16::try_from(rank + 1).unwrap_or(u16::MAX),
                estimated_rtt_micros: rtt,
                estimated_goodput_bytes_per_second: 1_000_000,
                estimated_cost_microunits: 10,
                regime_epoch,
            },
        ));
    }
    for (rank, &pid) in policy_rejected_paths.iter().enumerate() {
        candidates.push(PathCandidate::new(
            PathId::new(pid),
            source_peer,
            PathTransport::SwarmPeer,
            PathAdmission::TrustScopeDenied,
            PathAttributes {
                policy_rank: u16::try_from(started_paths.len() + rank + 1).unwrap_or(u16::MAX),
                estimated_rtt_micros: 1,
                estimated_goodput_bytes_per_second: 1,
                estimated_cost_microunits: 10,
                regime_epoch,
            },
        ));
    }
    let observations = match winning_path {
        Some(win) => vec![PathProbeObservation {
            path: PathId::new(win),
            arrival_turn: 1,
            usable: true,
        }],
        None => Vec::new(),
    };
    let limits = PathRaceLimits::new(candidates.len(), started_paths.len())?;
    PathRacer::new(limits).race(candidates, &observations)
}

fn abort_started_paths(
    actor: &mut TransferActor,
    broker: &mut impl TransferEffectBroker,
    started_path_ids: &[PathId],
    input_root_bytes: [u8; 32],
) {
    for &path_id in started_path_ids {
        let _ = actor.abort_effect(
            broker,
            live_path_effect_key(path_id, input_root_bytes),
            TransferAbortReason::Cancelled,
        );
    }
}

pub(crate) fn live_path_effect_key(path: PathId, input_root_bytes: [u8; 32]) -> TransferEffectKey {
    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(b"fgit.atp.live.path.v2\0");
    preimage.extend_from_slice(&path.get().to_be_bytes());
    preimage.extend_from_slice(&input_root_bytes);
    TransferEffectKey::from_bytes(sha256_digest(&preimage))
}

fn synthetic_endpoint_peer(addr: &SocketAddr, label: &str) -> PeerIdentity {
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"fgit.atp.endpoint.peer.v1\0");
    preimage.extend_from_slice(addr.to_string().as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(label.as_bytes());
    PeerIdentity::from_bytes(sha256_digest(&preimage))
}

/// Maps a measured probe RTT in microseconds into an integer overhead ppm sample
/// centered at `500_000` ppm (nominal healthy RTT <= 250 ms -> `<= 550_000` ppm;
/// severe multi-second delay drifts upward toward `950_000` ppm).
const fn probe_latency_overhead_ppm(rtt_micros: u64) -> i64 {
    if rtt_micros <= 50_000 {
        500_000
    } else if rtt_micros <= 250_000 {
        525_000
    } else if rtt_micros <= 1_000_000 {
        650_000
    } else {
        900_000
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::time::{timeout, wall_now};
    use fgit_atp_git::TransferActorLimits;
    use fgit_runtime::RuntimeProfile;
    use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
    use fgit_types::{CANONICAL_CODEC_VERSION, RepositoryAuthorityHeadId, RepositoryId};

    struct CommitOrderingBroker {
        loser_finalized: Arc<AtomicBool>,
        reserved: BTreeSet<TransferEffectKey>,
        aborted: Vec<TransferEffectKey>,
        committed: Vec<TransferEffectKey>,
        acknowledged: Vec<TransferEffectKey>,
        loser_finalized_at_commit: Option<bool>,
    }

    impl CommitOrderingBroker {
        fn new(loser_finalized: Arc<AtomicBool>) -> Self {
            Self {
                loser_finalized,
                reserved: BTreeSet::new(),
                aborted: Vec::new(),
                committed: Vec::new(),
                acknowledged: Vec::new(),
                loser_finalized_at_commit: None,
            }
        }
    }

    impl TransferEffectBroker for CommitOrderingBroker {
        fn reserve(&mut self, intent: &TransferEffectIntent) -> Result<(), AtpRefusal> {
            self.reserved.insert(intent.key());
            Ok(())
        }

        fn commit(
            &mut self,
            key: TransferEffectKey,
            _receipt: TransferEffectReceipt,
        ) -> Result<(), AtpRefusal> {
            self.loser_finalized_at_commit = Some(self.loser_finalized.load(Ordering::SeqCst));
            self.committed.push(key);
            Ok(())
        }

        fn abort(
            &mut self,
            key: TransferEffectKey,
            _reason: TransferAbortReason,
        ) -> Result<(), AtpRefusal> {
            self.aborted.push(key);
            Ok(())
        }

        fn acknowledge(
            &mut self,
            key: TransferEffectKey,
            _receipt: TransferEffectReceipt,
        ) -> Result<(), AtpRefusal> {
            self.acknowledged.push(key);
            Ok(())
        }
    }

    fn dummy_head() -> RepositoryAuthorityHeadId {
        let digest = DigestBytes::try_new(&[0x11; 32]).expect("sha256 digest");
        RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(1).expect("alg"),
            CANONICAL_CODEC_VERSION,
            digest,
        )
    }

    #[test]
    fn losing_probe_task_must_finalize_before_winner_commits_in_broker() {
        let runtime = RuntimeProfile::production(2).build().expect("runtime");
        let handle = runtime.handle();
        let tok = AtpBearerToken::new("unit-race-token").expect("tok");
        let addr: SocketAddr = "127.0.0.1:9".parse().expect("addr");

        let ep_loser = AtpRemoteEndpoint::direct_tcp(PathId::new(1), addr, tok.clone(), 1, "loser");
        let ep_winner =
            AtpRemoteEndpoint::direct_tcp(PathId::new(2), addr, tok.clone(), 2, "winner");
        let mut ep_denied = AtpRemoteEndpoint::direct_tcp(PathId::new(3), addr, tok, 3, "denied");
        ep_denied.admission = PathAdmission::PrivacyScopeDenied;

        let loser_finalized = Arc::new(AtomicBool::new(false));
        let loser_saw_cancel = Arc::new(AtomicBool::new(false));
        let denied_invocations = Arc::new(AtomicUsize::new(0));
        let mut broker = CommitOrderingBroker::new(Arc::clone(&loser_finalized));
        let mut actor =
            TransferActor::new(TransferActorLimits::new(16, 1024).expect("actor limits"));
        actor.begin_race().expect("begin race");

        let report = runtime
            .block_on(race_network_endpoints_with_probe_in(
                &handle,
                ProbeRaceParams {
                    endpoints: &[ep_loser, ep_winner, ep_denied.clone()],
                    expected_format: GitHashAlgorithm::Sha1,
                    regime_epoch: 1,
                    probe_timeout: Duration::from_secs(2),
                    input_root_bytes: [0x22; 32],
                    external_cancel: None,
                },
                &mut actor,
                &mut broker,
                {
                    let loser_finalized = Arc::clone(&loser_finalized);
                    let loser_saw_cancel = Arc::clone(&loser_saw_cancel);
                    let denied_invocations = Arc::clone(&denied_invocations);
                    move |ep, _timeout_budget, cancel, cancel_notify| {
                        let loser_finalized = Arc::clone(&loser_finalized);
                        let loser_saw_cancel = Arc::clone(&loser_saw_cancel);
                        let denied_invocations = Arc::clone(&denied_invocations);
                        async move {
                            if ep.path_id == PathId::new(3) {
                                denied_invocations.fetch_add(1, Ordering::SeqCst);
                                return Err(AtpNetError::Cancelled);
                            }
                            if ep.path_id == PathId::new(1) {
                                let _ = crate::atp_transfer::network::run_cancelable(
                                    std::future::pending::<()>(),
                                    &cancel,
                                    &cancel_notify,
                                    Duration::from_secs(5),
                                )
                                .await;
                                loser_saw_cancel
                                    .store(cancel.load(Ordering::SeqCst), Ordering::SeqCst);
                                // Simulate bounded async teardown/finalization work on the loser.
                                // Dropping the loser JoinHandle instead of awaiting it would let
                                // race_network_endpoints_with_probe_in return and commit the winner
                                // while `loser_finalized` is still false!
                                let _ = timeout(
                                    wall_now(),
                                    Duration::from_millis(60),
                                    std::future::pending::<()>(),
                                )
                                .await;
                                loser_finalized.store(true, Ordering::SeqCst);
                                return Err(AtpNetError::Cancelled);
                            }
                            Ok((
                                AtpProbeResponse {
                                    peer_identity: PeerIdentity::from_bytes([0x33; 32]),
                                    repository_id: RepositoryId::from_bytes([0x44; 16]),
                                    object_format: GitHashAlgorithm::Sha1,
                                    source_head: dummy_head(),
                                    visible_ref_count: 1,
                                    visible_object_count: 3,
                                    supports_compact_v2: true,
                                },
                                AtpRpcMetrics {
                                    rtt_micros: 120,
                                    bytes_sent: 64,
                                    bytes_received: 128,
                                },
                            ))
                        }
                    }
                },
            ))
            .expect("multipath race must succeed once loser drains to quiescence");

        assert!(
            loser_saw_cancel.load(Ordering::SeqCst),
            "loser probe must observe cancellation signal"
        );
        assert!(
            loser_finalized.load(Ordering::SeqCst),
            "loser probe must finish finalization before race returns"
        );
        assert_eq!(
            broker.loser_finalized_at_commit,
            Some(true),
            "loser probe MUST finalize to quiescence BEFORE winner is committed in broker"
        );
        assert!(report.losers_quiescent);
        assert_eq!(report.joined_paths, vec![PathId::new(1), PathId::new(2)]);
        assert_eq!(report.receipt.winner(), Some(PathId::new(2)));
        assert_eq!(report.receipt.drained_losers(), &[PathId::new(1)]);
        assert_eq!(report.receipt.policy_rejected(), &[PathId::new(3)]);
        assert!(
            report.loser_drain_micros >= 40_000,
            "drain duration must cover the 60ms loser teardown (got {}us)",
            report.loser_drain_micros
        );
        assert_eq!(
            denied_invocations.load(Ordering::SeqCst),
            0,
            "policy-denied endpoint must never spawn a probe"
        );
        assert_eq!(broker.aborted.len(), 1);
        assert_eq!(broker.committed.len(), 1);
        assert_eq!(broker.acknowledged.len(), 1);

        // Refusal twin: all policy-denied endpoints refuse with NoEligiblePath and spawn zero probes.
        let mut denied_broker = CommitOrderingBroker::new(Arc::new(AtomicBool::new(false)));
        let mut denied_actor =
            TransferActor::new(TransferActorLimits::new(16, 1024).expect("actor limits"));
        denied_actor.begin_race().expect("begin race");
        let denied_err = runtime
            .block_on(race_network_endpoints_with_probe_in(
                &handle,
                ProbeRaceParams {
                    endpoints: &[ep_denied],
                    expected_format: GitHashAlgorithm::Sha1,
                    regime_epoch: 1,
                    probe_timeout: Duration::from_secs(2),
                    input_root_bytes: [0x22; 32],
                    external_cancel: None,
                },
                &mut denied_actor,
                &mut denied_broker,
                {
                    let denied_invocations = Arc::clone(&denied_invocations);
                    move |_ep, _timeout_budget, _cancel, _cancel_notify| {
                        let denied_invocations = Arc::clone(&denied_invocations);
                        async move {
                            denied_invocations.fetch_add(1, Ordering::SeqCst);
                            Err(AtpNetError::Cancelled)
                        }
                    }
                },
            ))
            .expect_err("all policy-denied endpoints must refuse");
        assert_eq!(denied_err, AtpRefusal::NoEligiblePath);
        assert_eq!(denied_invocations.load(Ordering::SeqCst), 0);
        assert!(denied_broker.reserved.is_empty());
    }
}
