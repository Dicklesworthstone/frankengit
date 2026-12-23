#![forbid(unsafe_code)]
//! Multi-node Raft-style consensus replica (`AuthoritydNode`) with durable WAL
//! `fsync`, strict term/epoch leader fencing, quorum read/write barriers,
//! anti-rollback `HigherAcknowledgedRootUnresolved`, partition fault injection,
//! and clean `request -> drain -> finalize` shutdown.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use fgit_authority::{
    AmbiguityReason, AuthorityFailure, AuthorityLimits, AuthorityRefusal, CasOutcome, HeadInit,
    HeadKey, StoreInstanceId,
};
use fgit_types::HeadGeneration;

use crate::client::PeerEndpoint;
use crate::protocol::{
    ClientRequest, ClientResponse, ClusterStatusSnapshot, PeerRequest, PeerResponse,
    PublicationEpoch, WireRequest, WireResponse, decode_request, decode_response, encode_request,
    encode_response, read_frame, write_frame,
};
use crate::state_machine::{AppliedOutput, ReplicatedCommand, StateMachine};
use crate::wal::{LogEntry, WalError, WriteAheadLog};

/// Consensus role of one `fgit-authorityd` node.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeRole {
    Follower,
    Candidate,
    Leader,
}

impl NodeRole {
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Follower => 0,
            Self::Candidate => 1,
            Self::Leader => 2,
        }
    }
}

/// Typed cluster-level errors including §5.5 anti-rollback refusal.
#[derive(Debug)]
pub enum ClusterError {
    Io(io::Error),
    Wal(WalError),
    HigherAcknowledgedRootUnresolved {
        key: HeadKey,
        acknowledged: HeadGeneration,
        observable: u64,
    },
    InvalidConfig(&'static str),
}

impl std::fmt::Display for ClusterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cluster I/O error: {e}"),
            Self::Wal(e) => write!(f, "cluster WAL error: {e}"),
            Self::HigherAcknowledgedRootUnresolved {
                key,
                acknowledged,
                observable,
            } => write!(
                f,
                "HigherAcknowledgedRootUnresolved for key {:?}: acknowledged generation {} > observable {}",
                String::from_utf8_lossy(key.as_bytes()),
                acknowledged.get(),
                observable
            ),
            Self::InvalidConfig(m) => write!(f, "invalid cluster config: {m}"),
        }
    }
}
impl std::error::Error for ClusterError {}
impl From<io::Error> for ClusterError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<WalError> for ClusterError {
    fn from(e: WalError) -> Self {
        Self::Wal(e)
    }
}

/// Optional deterministic network partition filter shared by in-process tests.
#[derive(Debug, Default)]
pub struct PartitionMatrix {
    blocked_links: Mutex<BTreeSet<(u64, u64)>>,
}

impl PartitionMatrix {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Cuts bidirectional communication between `a` and `b`.
    pub fn sever(&self, a: u64, b: u64) {
        let mut guard = self.blocked_links.lock().expect("partition lock");
        guard.insert((a, b));
        guard.insert((b, a));
    }

    /// Isolates `node` from every node in `others`.
    pub fn isolate(&self, node: u64, others: &[u64]) {
        for &peer in others {
            if peer != node {
                self.sever(node, peer);
            }
        }
    }

    /// Restores all links.
    pub fn heal_all(&self) {
        let mut guard = self.blocked_links.lock().expect("partition lock");
        guard.clear();
    }

    #[must_use]
    pub fn is_blocked(&self, from: u64, to: u64) -> bool {
        let guard = self.blocked_links.lock().expect("partition lock");
        guard.contains(&(from, to))
    }
}

/// Configuration for one `fgit-authorityd` consensus replica.
#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub node_id: u64,
    pub instance_id: StoreInstanceId,
    pub listen_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub peers: Vec<PeerEndpoint>,
    pub limits: AuthorityLimits,
    pub election_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub peer_rpc_timeout: Duration,
    pub partition: Option<Arc<PartitionMatrix>>,
}

impl NodeConfig {
    /// Creates a standard local configuration for `node_id`.
    #[must_use]
    pub fn new(
        node_id: u64,
        instance_id: StoreInstanceId,
        listen_addr: SocketAddr,
        data_dir: PathBuf,
        peers: Vec<PeerEndpoint>,
    ) -> Self {
        Self {
            node_id,
            instance_id,
            listen_addr,
            data_dir,
            peers,
            limits: AuthorityLimits::default(),
            // Deterministic stagger by node_id prevents split-vote livelock.
            election_timeout: Duration::from_millis(220 + (node_id % 5) * 90),
            heartbeat_interval: Duration::from_millis(60),
            peer_rpc_timeout: Duration::from_millis(200),
            partition: None,
        }
    }
}

struct ConsensusCore {
    node_id: u64,
    peers: Vec<PeerEndpoint>,
    wal: WriteAheadLog,
    sm: StateMachine,
    role: NodeRole,
    leader_id: Option<u64>,
    commit_index: u64,
    last_epoch: PublicationEpoch,
    last_leader_contact: Instant,
    next_index: BTreeMap<u64, u64>,
    match_index: BTreeMap<u64, u64>,
    applied_outputs: BTreeMap<u64, AppliedOutput>,
}

impl ConsensusCore {
    fn cluster_size(&self) -> usize {
        self.peers
            .iter()
            .filter(|p| p.node_id != self.node_id)
            .count()
            + 1
    }

    fn quorum_size(&self) -> usize {
        (self.cluster_size() / 2) + 1
    }

    fn step_down(&mut self, new_term: u64) -> Result<(), WalError> {
        if new_term > self.wal.metadata().current_term {
            self.wal.set_term_and_vote(new_term, None)?;
        }
        self.role = NodeRole::Follower;
        self.leader_id = None;
        self.next_index.clear();
        self.match_index.clear();
        Ok(())
    }

    fn step_down_on_durability_failure(&mut self, operation: &'static str, error: &WalError) {
        eprintln!(
            "durability_error: op={operation} class=authorityd_acknowledged_generation error={error} retry_safe=true action=step_down"
        );
        self.role = NodeRole::Follower;
        self.leader_id = None;
        self.next_index.clear();
        self.match_index.clear();
    }

    fn apply_committed(&mut self) {
        while self.sm.last_applied() < self.commit_index {
            let next = self.sm.last_applied().saturating_add(1);
            let Some(entry) = self.wal.entry_at(next).cloned() else {
                break;
            };
            let output = self.sm.apply(entry.index, entry.term, &entry.command);
            // Record highest acknowledged head generation whenever a head commits!
            // If persisting the anti-rollback watermark fails, step down immediately
            // rather than silently acknowledging a higher generation without durability.
            match (&entry.command, &output) {
                (
                    ReplicatedCommand::InitializeHead {
                        key, generation, ..
                    },
                    AppliedOutput::InitializeHead(Ok(HeadInit::Created(_))),
                ) => {
                    if let Err(err) = self
                        .wal
                        .record_acknowledged_generation(key.clone(), *generation)
                    {
                        self.step_down_on_durability_failure(
                            "record_acknowledged_generation_init",
                            &err,
                        );
                        break;
                    }
                }
                (
                    ReplicatedCommand::CompareExchangeHead {
                        key,
                        new_generation,
                        ..
                    },
                    AppliedOutput::CompareExchangeHead(Ok(CasOutcome::Committed(_))),
                )
                | (
                    ReplicatedCommand::PublishHeadWithOutcomes {
                        key,
                        new_generation,
                        ..
                    },
                    AppliedOutput::PublishHeadWithOutcomes(Ok(CasOutcome::Committed(_))),
                ) => {
                    if let Err(err) = self
                        .wal
                        .record_acknowledged_generation(key.clone(), *new_generation)
                    {
                        self.step_down_on_durability_failure(
                            "record_acknowledged_generation_commit",
                            &err,
                        );
                        break;
                    }
                }
                _ => {}
            }
            self.applied_outputs.insert(next, output);
            let prune_before = next.saturating_sub(4096);
            if prune_before > 0 {
                self.applied_outputs.retain(|&idx, _| idx >= prune_before);
            }
        }
    }

    fn check_anti_rollback(&self, key: &HeadKey) -> Option<(HeadGeneration, u64)> {
        let acked = self.wal.metadata().highest_acked_generations.get(key)?;
        let observable = self.sm.head_generation(key).map_or(0, HeadGeneration::get);
        if observable < acked.get() {
            Some((*acked, observable))
        } else {
            None
        }
    }

    fn status_snapshot(&self) -> ClusterStatusSnapshot {
        let highest_acked = self
            .wal
            .metadata()
            .highest_acked_generations
            .values()
            .map(|g| g.get())
            .max()
            .unwrap_or(0);
        ClusterStatusSnapshot {
            node_id: self.node_id,
            term: self.wal.metadata().current_term,
            role_code: self.role.code(),
            leader_id: self.leader_id,
            commit_index: self.commit_index,
            last_log_index: self.wal.last_index(),
            last_applied: self.sm.last_applied(),
            last_epoch: self.last_epoch,
            highest_acked_head_generation: highest_acked,
        }
    }
}

struct NodeShared {
    core: Mutex<ConsensusCore>,
    proposal_lock: Mutex<()>,
    stop: AtomicBool,
    partition: Option<Arc<PartitionMatrix>>,
    election_timeout: Duration,
    heartbeat_interval: Duration,
    peer_rpc_timeout: Duration,
}

/// Running pure-Rust `fgit-authorityd` consensus replica.
pub struct AuthoritydNode {
    local_addr: SocketAddr,
    shared: Arc<NodeShared>,
    accept_thread: Option<JoinHandle<()>>,
    ticker_thread: Option<JoinHandle<()>>,
}

impl AuthoritydNode {
    /// Starts one durable consensus replica and binds its TCP listener.
    pub fn start(config: NodeConfig) -> Result<Self, ClusterError> {
        if config.node_id == 0 {
            return Err(ClusterError::InvalidConfig("node_id must be non-zero"));
        }
        let wal = WriteAheadLog::open(config.data_dir)?;
        let listener = TcpListener::bind(config.listen_addr)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;

        let core = ConsensusCore {
            node_id: config.node_id,
            peers: config.peers,
            wal,
            sm: StateMachine::new(config.instance_id, config.limits),
            role: NodeRole::Follower,
            leader_id: None,
            commit_index: 0,
            last_epoch: PublicationEpoch::Durable,
            last_leader_contact: Instant::now(),
            next_index: BTreeMap::new(),
            match_index: BTreeMap::new(),
            applied_outputs: BTreeMap::new(),
        };
        let shared = Arc::new(NodeShared {
            core: Mutex::new(core),
            proposal_lock: Mutex::new(()),
            stop: AtomicBool::new(false),
            partition: config.partition,
            election_timeout: config.election_timeout,
            heartbeat_interval: config.heartbeat_interval,
            peer_rpc_timeout: config.peer_rpc_timeout,
        });

        let accept_shared = Arc::clone(&shared);
        let accept_thread = thread::Builder::new()
            .name(format!("fgit-authorityd-accept-{}", config.node_id))
            .spawn(move || accept_loop(listener, accept_shared))?;

        let ticker_shared = Arc::clone(&shared);
        let ticker_thread = thread::Builder::new()
            .name(format!("fgit-authorityd-tick-{}", config.node_id))
            .spawn(move || consensus_tick_loop(ticker_shared))?;

        Ok(Self {
            local_addr,
            shared,
            accept_thread: Some(accept_thread),
            ticker_thread: Some(ticker_thread),
        })
    }

    /// Bound TCP socket address of this replica.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Current status snapshot of this replica.
    #[must_use]
    pub fn status(&self) -> ClusterStatusSnapshot {
        self.shared
            .core
            .lock()
            .expect("core lock")
            .status_snapshot()
    }

    /// Records an acknowledged higher root generation (used to verify
    /// `HigherAcknowledgedRootUnresolved` anti-rollback enforcement).
    pub fn record_acknowledged_root_floor(
        &self,
        key: HeadKey,
        generation: HeadGeneration,
    ) -> Result<(), ClusterError> {
        let mut core = self.shared.core.lock().expect("core lock");
        core.wal.record_acknowledged_generation(key, generation)?;
        Ok(())
    }

    /// Triggers an immediate election attempt on this replica (useful for
    /// deterministic tests without waiting for timeout jitter).
    pub fn trigger_election(&self) {
        let _ = run_election(&self.shared);
    }

    /// Updates this node's peer list after dynamic loopback port binding.
    pub fn set_peers(&self, peers: Vec<PeerEndpoint>) {
        let mut core = self.shared.core.lock().expect("core lock");
        core.peers = peers;
    }

    /// Returns `true` once shutdown or `GracefulDrain` has been requested.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        self.shared.stop.load(Ordering::SeqCst)
    }

    /// Graceful `request -> drain -> finalize` shutdown joining all workers.
    pub fn shutdown(mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(50));
        if let Some(h) = self.ticker_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for AuthoritydNode {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_millis(20));
        if let Some(h) = self.ticker_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

fn accept_loop(listener: TcpListener, shared: Arc<NodeShared>) {
    while !shared.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if shared.stop.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let s = Arc::clone(&shared);
                // Handle each short RPC synchronously or on a bounded worker so
                // peer RPCs never starve client requests.
                let _ = thread::Builder::new()
                    .name("fgit-authorityd-conn".to_owned())
                    .spawn(move || handle_connection(&mut stream, &s));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_connection(stream: &mut TcpStream, shared: &Arc<NodeShared>) {
    let Ok(raw_req) = read_frame(stream) else {
        return;
    };
    let Ok(req) = decode_request(&raw_req) else {
        return;
    };
    let resp = match req {
        WireRequest::Peer(peer_req) => WireResponse::Peer(handle_peer_request(shared, peer_req)),
        WireRequest::Client(client_req) => {
            WireResponse::Client(handle_client_request(shared, client_req))
        }
    };
    if let Ok(raw_resp) = encode_response(&resp) {
        let _ = write_frame(stream, &raw_resp);
    }
}

fn consensus_tick_loop(shared: Arc<NodeShared>) {
    while !shared.stop.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(20));
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        let (role, should_elect) = {
            let core = shared.core.lock().expect("core lock");
            let elapsed = core.last_leader_contact.elapsed();
            (
                core.role,
                core.role != NodeRole::Leader && elapsed >= shared.election_timeout,
            )
        };
        if role == NodeRole::Leader {
            let _ = replicate_to_quorum(shared.as_ref());
            thread::sleep(shared.heartbeat_interval);
        } else if should_elect {
            let _ = run_election(shared.as_ref());
        }
    }
}

fn peer_rpc(
    shared: &NodeShared,
    from_id: u64,
    peer: &PeerEndpoint,
    req: PeerRequest,
) -> Option<PeerResponse> {
    if let Some(p) = &shared.partition
        && p.is_blocked(from_id, peer.node_id)
    {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&peer.addr, shared.peer_rpc_timeout).ok()?;
    let _ = stream.set_read_timeout(Some(shared.peer_rpc_timeout));
    let _ = stream.set_write_timeout(Some(shared.peer_rpc_timeout));
    let encoded = encode_request(&WireRequest::Peer(req)).ok()?;
    write_frame(&mut stream, &encoded).ok()?;
    let raw = read_frame(&mut stream).ok()?;
    match decode_response(&raw).ok()? {
        WireResponse::Peer(resp) => Some(resp),
        WireResponse::Client(_) => None,
    }
}

fn run_election(shared: &NodeShared) -> bool {
    let (node_id, term, last_idx, last_term, peers, quorum) = {
        let mut core = shared.core.lock().expect("core lock");
        let self_id = core.node_id;
        let new_term = core.wal.metadata().current_term.saturating_add(1);
        if core.wal.set_term_and_vote(new_term, Some(self_id)).is_err() {
            return false;
        }
        core.role = NodeRole::Candidate;
        core.leader_id = None;
        core.last_leader_contact = Instant::now();
        let peers: Vec<PeerEndpoint> = core
            .peers
            .iter()
            .filter(|p| p.node_id != core.node_id)
            .cloned()
            .collect();
        (
            core.node_id,
            new_term,
            core.wal.last_index(),
            core.wal.last_term(),
            peers,
            core.quorum_size(),
        )
    };

    let mut votes = 1_usize; // self vote
    for peer in &peers {
        if shared.stop.load(Ordering::SeqCst) {
            return false;
        }
        let reply = peer_rpc(
            shared,
            node_id,
            peer,
            PeerRequest::RequestVote {
                term,
                candidate_id: node_id,
                last_log_index: last_idx,
                last_log_term: last_term,
            },
        );
        if let Some(PeerResponse::RequestVoteReply {
            term: reply_term,
            vote_granted,
        }) = reply
        {
            if reply_term > term {
                let mut core = shared.core.lock().expect("core lock");
                let _ = core.step_down(reply_term);
                return false;
            }
            if vote_granted {
                votes += 1;
            }
        }
    }

    if votes < quorum {
        return false;
    }

    // Won majority quorum: promote to Leader and append Raft Figure-8 NoOp barrier!
    {
        let mut core = shared.core.lock().expect("core lock");
        if core.role != NodeRole::Candidate || core.wal.metadata().current_term != term {
            return false;
        }
        core.role = NodeRole::Leader;
        core.leader_id = Some(node_id);
        let next = core.wal.last_index().saturating_add(1);
        let entry = LogEntry {
            index: next,
            term,
            command: ReplicatedCommand::NoOp,
        };
        if core.wal.append_entries(&[entry]).is_err() {
            return false;
        }
        let peers_copy: Vec<u64> = core
            .peers
            .iter()
            .filter(|p| p.node_id != node_id)
            .map(|p| p.node_id)
            .collect();
        for pid in peers_copy {
            core.next_index.insert(pid, next);
            core.match_index.insert(pid, 0);
        }
    }
    let _ = replicate_to_quorum(shared);
    true
}

/// Replicates pending log entries (or heartbeat) to peers and advances
/// `commit_index` if a strict majority quorum acknowledges in the current term.
/// Returns `true` iff a strict majority quorum confirmed leadership in `term`.
fn replicate_to_quorum(shared: &NodeShared) -> bool {
    let (node_id, term, peers, quorum, leader_commit, highest_acked) = {
        let core = shared.core.lock().expect("core lock");
        if core.role != NodeRole::Leader {
            return false;
        }
        let peers: Vec<PeerEndpoint> = core
            .peers
            .iter()
            .filter(|p| p.node_id != core.node_id)
            .cloned()
            .collect();
        let highest: Vec<(HeadKey, HeadGeneration)> = core
            .wal
            .metadata()
            .highest_acked_generations
            .iter()
            .map(|(k, g)| (k.clone(), *g))
            .collect();
        (
            core.node_id,
            core.wal.metadata().current_term,
            peers,
            core.quorum_size(),
            core.commit_index,
            highest,
        )
    };

    let mut acks = 1_usize; // leader itself
    for peer in &peers {
        if shared.stop.load(Ordering::SeqCst) {
            return false;
        }
        let mut attempts = 0_u8;
        while attempts < 32 {
            attempts += 1;
            let (prev_index, prev_term, entries) = {
                let core = shared.core.lock().expect("core lock");
                if core.role != NodeRole::Leader || core.wal.metadata().current_term != term {
                    return false;
                }
                let next_idx = core
                    .next_index
                    .get(&peer.node_id)
                    .copied()
                    .unwrap_or_else(|| core.wal.last_index().saturating_add(1))
                    .max(1);
                let prev_idx = next_idx.saturating_sub(1);
                let prev_t = core.wal.term_at(prev_idx).unwrap_or(0);
                let mut slice = Vec::new();
                let last = core.wal.last_index();
                let end = last.min(next_idx.saturating_add(255));
                for idx in next_idx..=end {
                    if let Some(e) = core.wal.entry_at(idx) {
                        slice.push(e.clone());
                    }
                }
                (prev_idx, prev_t, slice)
            };

            let reply = peer_rpc(
                shared,
                node_id,
                peer,
                PeerRequest::AppendEntries {
                    term,
                    leader_id: node_id,
                    prev_log_index: prev_index,
                    prev_log_term: prev_term,
                    entries,
                    leader_commit,
                    highest_acked_generations: highest_acked.clone(),
                },
            );
            match reply {
                Some(PeerResponse::AppendEntriesReply {
                    term: reply_term,
                    success,
                    match_index,
                }) => {
                    let mut core = shared.core.lock().expect("core lock");
                    if reply_term > term {
                        let _ = core.step_down(reply_term);
                        return false;
                    }
                    if core.role != NodeRole::Leader || core.wal.metadata().current_term != term {
                        return false;
                    }
                    if success {
                        core.match_index.insert(peer.node_id, match_index);
                        core.next_index
                            .insert(peer.node_id, match_index.saturating_add(1));
                        acks += 1;
                        break;
                    }
                    // Fast backtrack next_index cleanly on log divergence or cold catchup.
                    let cur = core.next_index.get(&peer.node_id).copied().unwrap_or(1);
                    let hint = match_index.saturating_add(1);
                    let backed = hint.min(cur.saturating_sub(1)).max(1);
                    core.next_index.insert(peer.node_id, backed);
                }
                None => break,
                _ => break,
            }
        }
    }

    if acks < quorum {
        return false;
    }

    // Advance commit_index to highest log index replicated on >= quorum nodes in current term!
    let mut core = shared.core.lock().expect("core lock");
    if core.role != NodeRole::Leader || core.wal.metadata().current_term != term {
        return false;
    }
    let last_idx = core.wal.last_index();
    let mut match_indices = vec![last_idx];
    for peer in &peers {
        match_indices.push(core.match_index.get(&peer.node_id).copied().unwrap_or(0));
    }
    match_indices.sort_unstable_by(|a, b| b.cmp(a));
    let quorum_idx = match_indices[quorum.saturating_sub(1)];
    if quorum_idx > core.commit_index && core.wal.term_at(quorum_idx) == Some(term) {
        core.commit_index = quorum_idx;
        core.last_epoch = PublicationEpoch::Durable;
        core.apply_committed();
    }
    true
}

fn handle_peer_request(shared: &NodeShared, req: PeerRequest) -> PeerResponse {
    let mut core = shared.core.lock().expect("core lock");
    match req {
        PeerRequest::RequestVote {
            term,
            candidate_id,
            last_log_index,
            last_log_term,
        } => {
            if let Some(p) = &shared.partition
                && p.is_blocked(candidate_id, core.node_id)
            {
                return PeerResponse::RequestVoteReply {
                    term: core.wal.metadata().current_term,
                    vote_granted: false,
                };
            }
            let current_term = core.wal.metadata().current_term;
            if term < current_term {
                return PeerResponse::RequestVoteReply {
                    term: current_term,
                    vote_granted: false,
                };
            }
            if term > current_term && core.step_down(term).is_err() {
                return PeerResponse::RequestVoteReply {
                    term: core.wal.metadata().current_term,
                    vote_granted: false,
                };
            }
            let my_last_term = core.wal.last_term();
            let my_last_idx = core.wal.last_index();
            let up_to_date = last_log_term > my_last_term
                || (last_log_term == my_last_term && last_log_index >= my_last_idx);
            let can_vote = core
                .wal
                .metadata()
                .voted_for
                .is_none_or(|v| v == candidate_id);
            if up_to_date && can_vote {
                if core.wal.set_term_and_vote(term, Some(candidate_id)).is_ok() {
                    core.last_leader_contact = Instant::now();
                    return PeerResponse::RequestVoteReply {
                        term,
                        vote_granted: true,
                    };
                }
            }
            PeerResponse::RequestVoteReply {
                term: core.wal.metadata().current_term,
                vote_granted: false,
            }
        }
        PeerRequest::AppendEntries {
            term,
            leader_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit,
            highest_acked_generations,
        } => {
            if let Some(p) = &shared.partition
                && p.is_blocked(leader_id, core.node_id)
            {
                return PeerResponse::AppendEntriesReply {
                    term: core.wal.metadata().current_term,
                    success: false,
                    match_index: 0,
                };
            }
            let current_term = core.wal.metadata().current_term;
            if term < current_term {
                return PeerResponse::AppendEntriesReply {
                    term: current_term,
                    success: false,
                    match_index: 0,
                };
            }
            if term > current_term && core.step_down(term).is_err() {
                return PeerResponse::AppendEntriesReply {
                    term: core.wal.metadata().current_term,
                    success: false,
                    match_index: 0,
                };
            }
            core.role = NodeRole::Follower;
            core.leader_id = Some(leader_id);
            core.last_leader_contact = Instant::now();

            for (k, g) in highest_acked_generations {
                if let Err(err) = core.wal.record_acknowledged_generation(k, g) {
                    core.step_down_on_durability_failure(
                        "record_acknowledged_generation_append_entries",
                        &err,
                    );
                    return PeerResponse::AppendEntriesReply {
                        term: core.wal.metadata().current_term,
                        success: false,
                        match_index: core.wal.last_index(),
                    };
                }
            }

            // Check log matching property at prev_log_index.
            if core.wal.term_at(prev_log_index) != Some(prev_log_term) {
                return PeerResponse::AppendEntriesReply {
                    term,
                    success: false,
                    match_index: core.wal.last_index(),
                };
            }

            // Truncate conflicting uncommitted suffix if present, then append new entries.
            let mut to_append = Vec::new();
            for entry in entries {
                match core.wal.term_at(entry.index) {
                    Some(existing_term) if existing_term == entry.term => {}
                    Some(_) => {
                        if entry.index <= core.commit_index {
                            return PeerResponse::AppendEntriesReply {
                                term,
                                success: false,
                                match_index: core.wal.last_index(),
                            };
                        }
                        if core.wal.truncate_from(entry.index).is_err() {
                            return PeerResponse::AppendEntriesReply {
                                term,
                                success: false,
                                match_index: core.wal.last_index(),
                            };
                        }
                        to_append.push(entry);
                    }
                    None => to_append.push(entry),
                }
            }
            if !to_append.is_empty() && core.wal.append_entries(&to_append).is_err() {
                return PeerResponse::AppendEntriesReply {
                    term,
                    success: false,
                    match_index: core.wal.last_index(),
                };
            }
            if leader_commit > core.commit_index {
                core.commit_index = leader_commit.min(core.wal.last_index());
                core.last_epoch = PublicationEpoch::Durable;
                core.apply_committed();
            }
            PeerResponse::AppendEntriesReply {
                term,
                success: true,
                match_index: core.wal.last_index(),
            }
        }
    }
}

fn handle_client_request(shared: &Arc<NodeShared>, req: ClientRequest) -> ClientResponse {
    match req {
        ClientRequest::ClusterStatus => {
            let core = shared.core.lock().expect("core lock");
            ClientResponse::Status(core.status_snapshot())
        }
        ClientRequest::GracefulDrain => {
            shared.stop.store(true, Ordering::SeqCst);
            ClientResponse::Drained
        }
        ClientRequest::ReadImmutable { key } => {
            if let Some(redirect) = require_leader(shared) {
                return redirect;
            }
            if !replicate_to_quorum(shared) {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ));
            }
            let core = shared.core.lock().expect("core lock");
            if !leader_has_current_term_commit(&core) {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ));
            }
            ClientResponse::ReadImmutable(core.sm.read_immutable(&key))
        }
        ClientRequest::ReadHead { key } => {
            if let Some(redirect) = require_leader(shared) {
                return redirect;
            }
            if !replicate_to_quorum(shared) {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ));
            }
            let core = shared.core.lock().expect("core lock");
            if !leader_has_current_term_commit(&core) {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ));
            }
            if let Some((acknowledged, observable)) = core.check_anti_rollback(&key) {
                return ClientResponse::HigherAcknowledgedRootUnresolved {
                    key,
                    acknowledged,
                    observable,
                };
            }
            ClientResponse::ReadHead(core.sm.read_head(&key))
        }
        ClientRequest::AuthenticateHeadReceipt { receipt } => {
            if let Some(redirect) = require_leader(shared) {
                return redirect;
            }
            if !replicate_to_quorum(shared) {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ));
            }
            let core = shared.core.lock().expect("core lock");
            if !leader_has_current_term_commit(&core) {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::Unavailable,
                ));
            }
            match core.sm.authenticate_head_receipt(&receipt) {
                Ok(auth) => ClientResponse::AuthenticateHeadReceipt(auth),
                Err(f) => ClientResponse::Failure(f),
            }
        }
        ClientRequest::PutIfAbsent { key, body } => {
            propose_and_commit(shared, ReplicatedCommand::PutIfAbsent { key, body })
        }
        ClientRequest::InitializeHead {
            key,
            generation,
            body,
        } => propose_and_commit(
            shared,
            ReplicatedCommand::InitializeHead {
                key,
                generation,
                body,
            },
        ),
        ClientRequest::CompareExchangeHead {
            key,
            expected,
            new_generation,
            new_body,
        } => propose_and_commit(
            shared,
            ReplicatedCommand::CompareExchangeHead {
                key,
                expected,
                new_generation,
                new_body,
            },
        ),
        ClientRequest::PublishHeadWithOutcomes {
            key,
            expected,
            new_generation,
            new_body,
            outcomes,
            witness_bound_to,
        } => {
            if witness_bound_to != expected {
                return ClientResponse::Failure(AuthorityFailure::Refused(
                    AuthorityRefusal::TokenKeyMismatch,
                ));
            }
            propose_and_commit(
                shared,
                ReplicatedCommand::PublishHeadWithOutcomes {
                    key,
                    expected,
                    new_generation,
                    new_body,
                    outcomes,
                    witness_bound_to,
                },
            )
        }
    }
}

fn leader_has_current_term_commit(core: &ConsensusCore) -> bool {
    core.role == NodeRole::Leader
        && core.wal.term_at(core.commit_index) == Some(core.wal.metadata().current_term)
        && core.sm.last_applied() >= core.commit_index
}

fn require_leader(shared: &NodeShared) -> Option<ClientResponse> {
    let core = shared.core.lock().expect("core lock");
    if core.role != NodeRole::Leader {
        return Some(ClientResponse::NotLeader {
            term: core.wal.metadata().current_term,
            leader_id: core.leader_id,
        });
    }
    None
}

fn propose_and_commit(shared: &NodeShared, cmd: ReplicatedCommand) -> ClientResponse {
    let _proposal_guard = shared.proposal_lock.lock().expect("proposal lock");
    if let Some(redirect) = require_leader(shared) {
        return redirect;
    }
    // Verify we currently hold a live majority quorum AND have applied the
    // current term's barrier BEFORE staging the entry so an isolated minority
    // leader fails closed cleanly (`Refused(Unavailable)`).
    if !replicate_to_quorum(shared) {
        return ClientResponse::Failure(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
    }
    // Check anti-rollback floor BEFORE appending a head mutation.
    if let ReplicatedCommand::CompareExchangeHead { key, .. }
    | ReplicatedCommand::PublishHeadWithOutcomes { key, .. } = &cmd
    {
        let core = shared.core.lock().expect("core lock");
        if !leader_has_current_term_commit(&core) {
            return ClientResponse::Failure(AuthorityFailure::Refused(
                AuthorityRefusal::Unavailable,
            ));
        }
        if let Some((acknowledged, observable)) = core.check_anti_rollback(key) {
            return ClientResponse::HigherAcknowledgedRootUnresolved {
                key: key.clone(),
                acknowledged,
                observable,
            };
        }
    }

    let (proposed_index, proposed_term) = {
        let mut core = shared.core.lock().expect("core lock");
        if !leader_has_current_term_commit(&core) {
            return if core.role != NodeRole::Leader {
                ClientResponse::NotLeader {
                    term: core.wal.metadata().current_term,
                    leader_id: core.leader_id,
                }
            } else {
                ClientResponse::Failure(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
            };
        }
        let term = core.wal.metadata().current_term;
        let idx = core.wal.last_index().saturating_add(1);
        let entry = LogEntry {
            index: idx,
            term,
            command: cmd,
        };
        if core.wal.append_entries(&[entry]).is_err() {
            return ClientResponse::Failure(AuthorityFailure::Refused(
                AuthorityRefusal::Unavailable,
            ));
        }
        core.last_epoch = PublicationEpoch::Staged;
        (idx, term)
    };

    // Replicate across majority quorum and advance commit_index.
    let quorum_ok = replicate_to_quorum(shared);
    if !quorum_ok {
        // Entry was already staged in WAL; partition/loss after staging is Ambiguous!
        return ClientResponse::Failure(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
    }

    let mut core = shared.core.lock().expect("core lock");
    if core.commit_index < proposed_index || core.wal.term_at(proposed_index) != Some(proposed_term)
    {
        return ClientResponse::Failure(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
    }
    core.apply_committed();
    match core.applied_outputs.remove(&proposed_index) {
        Some(AppliedOutput::PutIfAbsent(Ok(outcome))) => ClientResponse::PutIfAbsent(outcome),
        Some(AppliedOutput::PutIfAbsent(Err(failure))) => ClientResponse::Failure(failure),
        Some(AppliedOutput::InitializeHead(Ok(init))) => ClientResponse::InitializeHead(init),
        Some(AppliedOutput::InitializeHead(Err(failure))) => ClientResponse::Failure(failure),
        Some(AppliedOutput::CompareExchangeHead(Ok(cas))) => {
            ClientResponse::CompareExchangeHead(cas)
        }
        Some(AppliedOutput::CompareExchangeHead(Err(failure))) => ClientResponse::Failure(failure),
        Some(AppliedOutput::PublishHeadWithOutcomes(Ok(cas))) => {
            ClientResponse::PublishHeadWithOutcomes(cas)
        }
        Some(AppliedOutput::PublishHeadWithOutcomes(Err(failure))) => {
            ClientResponse::Failure(failure)
        }
        Some(AppliedOutput::NoOp) | None => {
            ClientResponse::Failure(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse))
        }
    }
}

#[cfg(test)]
mod durability_step_down_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn leader_steps_down_when_persisting_acknowledged_generation_fails() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "fg-authorityd-stepdown-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut wal = WriteAheadLog::open(dir.clone()).unwrap();
        let key = HeadKey::new(b"repo/head".to_vec()).unwrap();
        let entry = LogEntry {
            index: 1,
            term: 1,
            command: ReplicatedCommand::InitializeHead {
                key,
                generation: HeadGeneration::try_new(1).unwrap(),
                body: b"head-body".to_vec(),
            },
        };
        wal.append_entries(&[entry]).unwrap();
        let mut core = ConsensusCore {
            node_id: 1,
            peers: Vec::new(),
            wal,
            sm: StateMachine::new(StoreInstanceId::from_raw(1), AuthorityLimits::default()),
            role: NodeRole::Leader,
            leader_id: Some(1),
            commit_index: 1,
            last_epoch: PublicationEpoch::Staged,
            last_leader_contact: Instant::now(),
            next_index: BTreeMap::from([(2, 2)]),
            match_index: BTreeMap::from([(2, 1)]),
            applied_outputs: BTreeMap::new(),
        };

        // Inject directory sync failure during record_acknowledged_generation:
        // leader MUST step down to Follower and clear replication state!
        {
            let _fail = crate::wal::ScopedWalDirSyncFailure::fail_next(1);
            core.apply_committed();
        }
        assert_eq!(core.role, NodeRole::Follower);
        assert_eq!(core.leader_id, None);
        assert!(core.next_index.is_empty());
        assert!(core.match_index.is_empty());
        assert!(
            core.applied_outputs.is_empty(),
            "must not acknowledge committed output when anti-rollback watermark write failed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
