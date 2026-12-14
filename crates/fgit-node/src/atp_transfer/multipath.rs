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
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use asupersync::runtime::{JoinHandle, RuntimeHandle};
use asupersync::sync::Notify;
use fgit_atp_git::{
    AtpRefusal, PathAdmission, PathAttributes, PathCandidate, PathId, PathProbeObservation,
    PathRaceLimits, PathRaceReceipt, PathRacer, PathTransport, PeerIdentity, TransferAbortReason,
    TransferActor, TransferCapability, TransferEffectBroker, TransferEffectIntent,
    TransferEffectKey, TransferEffectKind, TransferEffectReceipt, TransferInputRoot,
};
use fgit_crypto::sha256_digest;
use fgit_types::GitHashAlgorithm;

use super::network::{AtpBearerToken, AtpNetError, AtpProbeResponse, AtpRpcMetrics, atp_rpc_probe};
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
    pub label: String,
}

impl AtpRemoteEndpoint {
    /// Creates a permitted direct TCP endpoint with sensible defaults.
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
            label: label.into(),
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

struct SpawnedProbe {
    path_id: PathId,
    cancel: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
    handle: JoinHandle<()>,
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
    expected_format: GitHashAlgorithm,
    regime_epoch: u64,
    probe_timeout: Duration,
    input_root_bytes: [u8; 32],
    actor: &mut TransferActor,
    broker: &mut impl TransferEffectBroker,
) -> Result<AtpLiveRaceReport, AtpRefusal> {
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
        started_path_ids.push(ep.path_id);
        let key = live_path_effect_key(ep.path_id, input_root_bytes);
        actor.reserve_effect(
            broker,
            TransferEffectIntent::new(
                key,
                TransferEffectKind::PathAttempt,
                TransferCapability::Path(ep.path_id),
                input_root,
                0,
                ep.path_id.get().to_be_bytes().to_vec(),
            ),
        )?;
    }

    // Spawn concurrent Asupersync probe tasks for every admitted endpoint.
    let queue = Arc::new(ArrivalQueue::new());
    let mut tasks: Vec<SpawnedProbe> = Vec::with_capacity(admitted_indices.len());
    for &idx in &admitted_indices {
        let ep = endpoints[idx].clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());
        let task_cancel = Arc::clone(&cancel);
        let task_notify = Arc::clone(&cancel_notify);
        let task_queue = Arc::clone(&queue);
        let handle = runtime_handle
            .try_spawn(async move {
                let started = Instant::now();
                let outcome = atp_rpc_probe(
                    ep.addr,
                    &ep.bearer_token,
                    probe_timeout,
                    &task_cancel,
                    &task_notify,
                )
                .await;
                let elapsed_micros = u64::try_from(started.elapsed().as_micros())
                    .unwrap_or(u64::MAX)
                    .max(1);
                task_queue.push(ProbeArrival {
                    path_id: ep.path_id,
                    outcome,
                    elapsed_micros,
                });
            })
            .map_err(|_| AtpRefusal::InvalidLimits)?;
        tasks.push(SpawnedProbe {
            path_id: ep.path_id,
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

    while arrived_count < total_started && winner_path_id.is_none() {
        let arrival = loop {
            if let Some(item) = queue.pop() {
                break item;
            }
            queue.notify.notified().await;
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

    // Drain EVERY spawned probe task to full completion (quiescence).
    for task in tasks {
        task.cancel.store(true, Ordering::SeqCst);
        task.cancel_notify.notify_waiters();
        task.handle.await;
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
    let losers_quiescent = true;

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

    let limits = PathRaceLimits::new(endpoints.len(), admitted_indices.len())?;
    let receipt = PathRacer::new(limits).race(candidates, &observations)?;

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
