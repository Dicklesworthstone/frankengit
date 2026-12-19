#![forbid(unsafe_code)]
//! Clustered `AuthorityStore` + `AsyncAuthorityStore` client
//! (`ClusteredAuthorityStore`) talking to a `>= 3`-node `fgit-authorityd`
//! cluster with automatic leader discovery, failover, Asupersync cancellation,
//! and anti-rollback `HigherAcknowledgedRootUnresolved` enforcement.

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::time::Duration;

use asupersync::Cx;
use fgit_authority::{
    AmbiguityReason, AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits,
    AuthorityRefusal, AuthorityStore, AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness,
    HeadInit, HeadKey, HeadRead, HeadReadReceipt, ImmutableKey, ImmutableRead, PutOutcome,
    StoreInstanceId,
};
use fgit_types::HeadGeneration;

use crate::node::ClusterError;
use crate::protocol::{
    ClientRequest, ClientResponse, ClusterStatusSnapshot, WireRequest, WireResponse,
    decode_response, encode_request, read_frame, write_frame,
};

/// One `fgit-authorityd` replica endpoint.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerEndpoint {
    pub node_id: u64,
    pub addr: SocketAddr,
}

/// Configuration for [`ClusteredAuthorityStore`].
#[derive(Clone, Debug)]
pub struct ClusteredClientConfig {
    pub instance_id: StoreInstanceId,
    pub peers: Vec<PeerEndpoint>,
    pub limits: AuthorityLimits,
    pub rpc_timeout: Duration,
    pub max_failover_attempts: usize,
}

impl ClusteredClientConfig {
    /// Standard configuration targeting `peers`.
    #[must_use]
    pub fn new(instance_id: StoreInstanceId, peers: Vec<PeerEndpoint>) -> Self {
        Self {
            instance_id,
            peers,
            limits: AuthorityLimits::default(),
            rpc_timeout: Duration::from_secs(2),
            max_failover_attempts: 12,
        }
    }
}

/// Pure-Rust client implementing BOTH [`AuthorityStore`] and
/// [`AsyncAuthorityStore`] against a replicated `fgit-authorityd` cluster.
#[derive(Debug)]
pub struct ClusteredAuthorityStore {
    instance: StoreInstanceId,
    limits: AuthorityLimits,
    peers: Vec<PeerEndpoint>,
    rpc_timeout: Duration,
    max_failover_attempts: usize,
    cached_leader: Mutex<Option<u64>>,
    highest_acked: Mutex<BTreeMap<HeadKey, HeadGeneration>>,
}

impl ClusteredAuthorityStore {
    /// Constructs a new clustered authority client.
    #[must_use]
    pub fn new(config: ClusteredClientConfig) -> Self {
        Self {
            instance: config.instance_id,
            limits: config.limits,
            peers: config.peers,
            rpc_timeout: config.rpc_timeout,
            max_failover_attempts: config.max_failover_attempts.max(1),
            cached_leader: Mutex::new(None),
            highest_acked: Mutex::new(BTreeMap::new()),
        }
    }

    /// Queries the status of one specific replica node by `node_id`.
    pub fn node_status(&self, node_id: u64) -> Result<ClusterStatusSnapshot, AuthorityFailure> {
        let Some(peer) = self.peers.iter().find(|p| p.node_id == node_id) else {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
        };
        match self.send_one(peer, &ClientRequest::ClusterStatus, false)? {
            ClientResponse::Status(s) => Ok(s),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    /// Returns the currently observed leader node ID across the cluster, if any.
    #[must_use]
    pub fn current_leader_id(&self) -> Option<u64> {
        for peer in &self.peers {
            if let Ok(status) = self.node_status(peer.node_id)
                && status.role_code == 2
            {
                return Some(status.node_id);
            }
        }
        None
    }

    /// Records a caller-known acknowledged head generation floor so any lower
    /// observed head fails closed with [`ClusterError::HigherAcknowledgedRootUnresolved`].
    pub fn record_acknowledged_head_floor(&self, key: HeadKey, generation: HeadGeneration) {
        let mut guard = self.highest_acked.lock().expect("acked lock");
        let update = guard.get(&key).is_none_or(|prev| generation > *prev);
        if update {
            guard.insert(key, generation);
        }
    }

    /// Reads head and surfaces explicit [`ClusterError::HigherAcknowledgedRootUnresolved`]
    /// if the observable generation regresses below an acknowledged floor.
    pub fn read_head_checked(&self, key: &HeadKey) -> Result<HeadRead, ClusterError> {
        match self.dispatch(&ClientRequest::ReadHead { key: key.clone() }, false) {
            Ok(ClientResponse::ReadHead(read)) => {
                if let Some(acked) = self
                    .highest_acked
                    .lock()
                    .expect("acked lock")
                    .get(key)
                    .copied()
                {
                    let obs = match &read {
                        HeadRead::Present(r) => r.generation().get(),
                        HeadRead::Absent => 0,
                    };
                    if obs < acked.get() {
                        return Err(ClusterError::HigherAcknowledgedRootUnresolved {
                            key: key.clone(),
                            acknowledged: acked,
                            observable: obs,
                        });
                    }
                }
                if let HeadRead::Present(r) = &read {
                    self.record_acknowledged_head_floor(key.clone(), r.generation());
                }
                Ok(read)
            }
            Ok(ClientResponse::HigherAcknowledgedRootUnresolved {
                key,
                acknowledged,
                observable,
            }) => Err(ClusterError::HigherAcknowledgedRootUnresolved {
                key,
                acknowledged,
                observable,
            }),
            _ => Err(ClusterError::InvalidConfig(
                "cluster unavailable for read_head",
            )),
        }
    }

    fn ordered_peers(&self) -> Vec<PeerEndpoint> {
        let preferred = *self.cached_leader.lock().expect("leader lock");
        let mut list = self.peers.clone();
        if let Some(lid) = preferred
            && let Some(pos) = list.iter().position(|p| p.node_id == lid)
        {
            list.swap(0, pos);
        }
        list
    }

    fn send_one(
        &self,
        peer: &PeerEndpoint,
        req: &ClientRequest,
        is_mutating: bool,
    ) -> Result<ClientResponse, AuthorityFailure> {
        let mut stream = match TcpStream::connect_timeout(&peer.addr, self.rpc_timeout) {
            Ok(s) => s,
            Err(_) => {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
            }
        };
        let _ = stream.set_read_timeout(Some(self.rpc_timeout));
        let _ = stream.set_write_timeout(Some(self.rpc_timeout));
        let payload = encode_request(&WireRequest::Client(req.clone()))
            .map_err(|_| AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?;
        if write_frame(&mut stream, &payload).is_err() {
            return Err(if is_mutating {
                AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse)
            } else {
                AuthorityFailure::Refused(AuthorityRefusal::Unavailable)
            });
        }
        let raw = match read_frame(&mut stream) {
            Ok(b) => b,
            Err(_) => {
                return Err(if is_mutating {
                    AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse)
                } else {
                    AuthorityFailure::Refused(AuthorityRefusal::Unavailable)
                });
            }
        };
        match decode_response(&raw) {
            Ok(WireResponse::Client(resp)) => Ok(resp),
            _ => Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse)),
        }
    }

    fn dispatch(
        &self,
        req: &ClientRequest,
        is_mutating: bool,
    ) -> Result<ClientResponse, AuthorityFailure> {
        self.dispatch_cancellable(req, is_mutating, || false)
    }

    fn dispatch_cancellable<F>(
        &self,
        req: &ClientRequest,
        is_mutating: bool,
        is_cancelled: F,
    ) -> Result<ClientResponse, AuthorityFailure>
    where
        F: Fn() -> bool,
    {
        let mut last_failure = AuthorityFailure::Refused(AuthorityRefusal::Unavailable);
        for attempt in 0..self.max_failover_attempts {
            if is_cancelled() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let candidates = self.ordered_peers();
            for peer in &candidates {
                if is_cancelled() {
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
                }
                match self.send_one(peer, req, is_mutating) {
                    Ok(ClientResponse::NotLeader { leader_id, .. }) => {
                        *self.cached_leader.lock().expect("leader lock") = leader_id;
                        last_failure = AuthorityFailure::Refused(AuthorityRefusal::Unavailable);
                        continue;
                    }
                    Ok(ClientResponse::Failure(AuthorityFailure::Refused(
                        AuthorityRefusal::Unavailable,
                    ))) => {
                        // A partitioned minority leader fails closed with Refused(Unavailable)
                        // before staging; skip it so the client routes to the live majority
                        // leader (while a single-peer client targeting only that partitioned
                        // node still reliably observes Refused(Unavailable)).
                        *self.cached_leader.lock().expect("leader lock") = None;
                        last_failure = AuthorityFailure::Refused(AuthorityRefusal::Unavailable);
                        continue;
                    }
                    Ok(resp) => {
                        *self.cached_leader.lock().expect("leader lock") = Some(peer.node_id);
                        return Ok(resp);
                    }
                    Err(failure) => {
                        // If a mutating RPC became ambiguous after transmission, do NOT
                        // silently retry blindly on a different leader unless idempotent;
                        // surface ambiguity faithfully per NPC §14!
                        if is_mutating && matches!(failure, AuthorityFailure::Ambiguous(_)) {
                            *self.cached_leader.lock().expect("leader lock") = None;
                            return Err(failure);
                        }
                        last_failure = failure;
                    }
                }
            }
            if attempt + 1 < self.max_failover_attempts {
                if is_cancelled() {
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Err(last_failure)
    }

    fn record_head_if_committed(&self, key: &HeadKey, receipt: &HeadReadReceipt) {
        self.record_acknowledged_head_floor(key.clone(), receipt.generation());
    }
}

impl AuthorityStore for ClusteredAuthorityStore {
    fn instance_id(&self) -> StoreInstanceId {
        self.instance
    }

    fn limits(&self) -> AuthorityLimits {
        self.limits
    }

    fn put_if_absent(
        &self,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        if body.len() > self.limits.body_bytes {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                len: body.len(),
                limit: self.limits.body_bytes,
            }));
        }
        match self.dispatch(
            &ClientRequest::PutIfAbsent {
                key: key.clone(),
                body: body.to_vec(),
            },
            true,
        )? {
            ClientResponse::PutIfAbsent(o) => Ok(o),
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    fn read_immutable(&self, key: &ImmutableKey) -> Result<ImmutableRead, AuthorityFailure> {
        match self.dispatch(&ClientRequest::ReadImmutable { key: key.clone() }, false)? {
            ClientResponse::ReadImmutable(r) => Ok(r),
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    fn initialize_head(
        &self,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        if body.len() > self.limits.body_bytes {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                len: body.len(),
                limit: self.limits.body_bytes,
            }));
        }
        match self.dispatch(
            &ClientRequest::InitializeHead {
                key: key.clone(),
                generation,
                body: body.to_vec(),
            },
            true,
        )? {
            ClientResponse::InitializeHead(init) => {
                if let HeadInit::Created(r) | HeadInit::IdenticalRetry(r) = &init {
                    self.record_head_if_committed(key, r);
                }
                Ok(init)
            }
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    fn read_head(&self, key: &HeadKey) -> Result<HeadRead, AuthorityFailure> {
        match self.dispatch(&ClientRequest::ReadHead { key: key.clone() }, false)? {
            ClientResponse::ReadHead(read) => {
                if let Some(acked) = self
                    .highest_acked
                    .lock()
                    .expect("acked lock")
                    .get(key)
                    .copied()
                {
                    let obs = match &read {
                        HeadRead::Present(r) => r.generation().get(),
                        HeadRead::Absent => 0,
                    };
                    if obs < acked.get() {
                        return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
                    }
                }
                if let HeadRead::Present(r) = &read {
                    self.record_head_if_committed(key, r);
                }
                Ok(read)
            }
            ClientResponse::HigherAcknowledgedRootUnresolved { .. } => {
                Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
            }
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    fn compare_exchange_head(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        if new_body.len() > self.limits.body_bytes {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                len: new_body.len(),
                limit: self.limits.body_bytes,
            }));
        }
        match self.dispatch(
            &ClientRequest::CompareExchangeHead {
                key: key.clone(),
                expected,
                new_generation,
                new_body: new_body.to_vec(),
            },
            true,
        )? {
            ClientResponse::CompareExchangeHead(cas) => {
                if let CasOutcome::Committed(r) = &cas {
                    self.record_head_if_committed(key, r);
                }
                Ok(cas)
            }
            ClientResponse::HigherAcknowledgedRootUnresolved { .. } => {
                Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
            }
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    fn publish_head_with_outcomes(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        if witness.bound_to() != expected {
            return Err(AuthorityFailure::Refused(
                AuthorityRefusal::TokenKeyMismatch,
            ));
        }
        if new_body.len() > self.limits.body_bytes {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                len: new_body.len(),
                limit: self.limits.body_bytes,
            }));
        }
        for (_, b) in outcomes {
            if b.len() > self.limits.body_bytes {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                    len: b.len(),
                    limit: self.limits.body_bytes,
                }));
            }
        }
        match self.dispatch(
            &ClientRequest::PublishHeadWithOutcomes {
                key: key.clone(),
                expected,
                new_generation,
                new_body: new_body.to_vec(),
                outcomes: outcomes.to_vec(),
                witness_bound_to: witness.bound_to(),
            },
            true,
        )? {
            ClientResponse::PublishHeadWithOutcomes(cas) => {
                if let CasOutcome::Committed(r) = &cas {
                    self.record_head_if_committed(key, r);
                }
                Ok(cas)
            }
            ClientResponse::HigherAcknowledgedRootUnresolved { .. } => {
                Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
            }
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }

    fn authenticate_head_receipt(
        &self,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, AuthorityFailure> {
        match self.dispatch(
            &ClientRequest::AuthenticateHeadReceipt {
                receipt: receipt.clone(),
            },
            false,
        )? {
            ClientResponse::AuthenticateHeadReceipt(auth) => Ok(auth),
            ClientResponse::Failure(f) => Err(f),
            _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
        }
    }
}

impl AsyncAuthorityStore for ClusteredAuthorityStore {
    type Context = Cx;

    fn instance_id(&self) -> StoreInstanceId {
        self.instance
    }

    fn limits(&self) -> AuthorityLimits {
        self.limits
    }

    fn put_if_absent(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
    ) -> impl std::future::Future<Output = Result<PutOutcome, AuthorityFailure>> + Send {
        let cancelled_before = cx.checkpoint().is_err();
        let key = key.clone();
        let body = body.to_vec();
        async move {
            if cancelled_before {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let out = AuthorityStore::put_if_absent(self, &key, &body)?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }

    fn read_immutable(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
    ) -> impl std::future::Future<Output = Result<ImmutableRead, AuthorityFailure>> + Send {
        let cancelled_before = cx.checkpoint().is_err();
        let key = key.clone();
        async move {
            if cancelled_before {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let out = AuthorityStore::read_immutable(self, &key)?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }

    fn initialize_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> impl std::future::Future<Output = Result<HeadInit, AuthorityFailure>> + Send {
        let cancelled_before = cx.checkpoint().is_err();
        let key = key.clone();
        let body = body.to_vec();
        async move {
            if cancelled_before {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let out = AuthorityStore::initialize_head(self, &key, generation, &body)?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }

    fn read_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
    ) -> impl std::future::Future<Output = Result<HeadRead, AuthorityFailure>> + Send {
        let cancelled_before = cx.checkpoint().is_err();
        let key = key.clone();
        async move {
            if cancelled_before {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let out = AuthorityStore::read_head(self, &key)?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }

    fn compare_exchange_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> impl std::future::Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        let cancelled_before = cx.checkpoint().is_err();
        let key = key.clone();
        let new_body = new_body.to_vec();
        async move {
            if cancelled_before {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let out = AuthorityStore::compare_exchange_head(
                self,
                &key,
                expected,
                new_generation,
                &new_body,
            )?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }

    fn publish_head_with_outcomes(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> impl std::future::Future<Output = Result<CasOutcome, AuthorityFailure>> + Send {
        let key = key.clone();
        let new_body = new_body.to_vec();
        let outcomes = outcomes.to_vec();
        let witness_bound_to = witness.bound_to();
        async move {
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            if witness_bound_to != expected {
                return Err(AuthorityFailure::Refused(
                    AuthorityRefusal::TokenKeyMismatch,
                ));
            }
            if new_body.len() > self.limits.body_bytes {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                    len: new_body.len(),
                    limit: self.limits.body_bytes,
                }));
            }
            for (_, b) in &outcomes {
                if b.len() > self.limits.body_bytes {
                    return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                        len: b.len(),
                        limit: self.limits.body_bytes,
                    }));
                }
            }
            let out = match self.dispatch_cancellable(
                &ClientRequest::PublishHeadWithOutcomes {
                    key: key.clone(),
                    expected,
                    new_generation,
                    new_body,
                    outcomes,
                    witness_bound_to,
                },
                true,
                || cx.checkpoint().is_err(),
            )? {
                ClientResponse::PublishHeadWithOutcomes(cas) => {
                    if let CasOutcome::Committed(r) = &cas {
                        self.record_head_if_committed(&key, r);
                    }
                    Ok(cas)
                }
                ClientResponse::HigherAcknowledgedRootUnresolved { .. } => {
                    Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
                }
                ClientResponse::Failure(f) => Err(f),
                _ => Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable)),
            }?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }

    fn authenticate_head_receipt(
        &self,
        cx: &Self::Context,
        receipt: &HeadReadReceipt,
    ) -> impl std::future::Future<Output = Result<AuthenticatedHead, AuthorityFailure>> + Send {
        let cancelled_before = cx.checkpoint().is_err();
        let receipt = receipt.clone();
        async move {
            if cancelled_before {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            let out = AuthorityStore::authenticate_head_receipt(self, &receipt)?;
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(AmbiguityReason::Cancelled));
            }
            Ok(out)
        }
    }
}
