//! Opened repository nodes that one serving process reuses across connections:
//! smart HTTP, guarded raw Git (`fg serve`) and SSH each keep one pool.
//!
//! The integration profile (section 3.3) pools an `AsyncConnection` "per
//! declared service/lane, not opened without bound per request". Every smart
//! HTTP connection used to open its own node instead -- a new Asupersync
//! runtime, a FrankenSQLite connection with its schema check, two head
//! authentications and a configuration read -- and shut all of it down again
//! when the response ended (frankengit-root-doctrine-x2mv.4.8).
//!
//! Under bounded per-repository residency (`frankengit-t82l`, Plan A6 / §39.3),
//! idle routes evict their resident `OneNode` handles and disposable in-memory
//! caches back to a `Dormant` state with zero open repository descriptors,
//! then coalesce concurrent cold wakes under a listener-wide open concurrency
//! bound while enforcing current incarnation and highest-acknowledged-root
//! monotonicity (never silently rolling back to an older valid root).

use std::collections::BTreeMap;
use std::fmt::{self, Display, Formatter};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use fgit_types::{
    CodecVersion, DigestAlgorithmId, DigestBytes, HeadGeneration, RepositoryAuthorityHeadId,
    RepositoryId, RepositoryIncarnationId, TenantId,
};

use crate::{
    CellState, NodeConfig, NodeRefusal, OneNode, PushQuota,
    read_repository_incarnation_configuration_async,
};

const WAIT_STEP: Duration = Duration::from_millis(5);
const DEFAULT_LEASE_TIMEOUT: Duration = Duration::from_secs(30);
const COALESCED_HANDOFF_GRACE: Duration = Duration::from_millis(150);
const WATERMARK_HEADER: &str = "frankengit-residency-watermark-v1";
const WATERMARK_FILE_NAME: &str = "residency-watermark.v1";
const WATERMARK_MAX_BYTES: u64 = 512;
static WATERMARK_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Validated bounded-residency and cold-wake policy for a shared multi-route
/// listener (`frankengit-t82l`, `frankengit-b74j`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatalogResidencyPolicy {
    /// Maximum routes permitted to keep warm idle `OneNode` handles resident at
    /// once; excess idle routes evict to `Dormant` using `eviction_policy`.
    pub max_resident_routes: usize,
    /// Idle duration after which a route's idle `OneNode` handles are closed
    /// and its disposable in-memory caches are reset.
    pub route_idle_timeout: Duration,
    /// Hard upper bound on simultaneous cold `OneNode::open_existing` calls
    /// across the entire shared listener.
    pub max_concurrent_opens: usize,
    /// Replacement policy used when trimming excess idle routes above
    /// `max_resident_routes` (default [`crate::s3_fifo::EvictionPolicy::S3FifoAdaptive`]).
    pub eviction_policy: crate::s3_fifo::EvictionPolicy,
}

impl CatalogResidencyPolicy {
    /// Validates and builds a finite catalog residency policy using the default
    /// S3-FIFO adaptive route eviction policy.
    pub const fn try_new(
        max_resident_routes: usize,
        route_idle_timeout: Duration,
        max_concurrent_opens: usize,
    ) -> Result<Self, &'static str> {
        if max_resident_routes == 0 {
            return Err("max_resident_routes must be >= 1");
        }
        if route_idle_timeout.is_zero() {
            return Err("route_idle_timeout must be non-zero");
        }
        if max_concurrent_opens == 0 {
            return Err("max_concurrent_opens must be >= 1");
        }
        Ok(Self {
            max_resident_routes,
            route_idle_timeout,
            max_concurrent_opens,
            eviction_policy: crate::s3_fifo::EvictionPolicy::S3FifoAdaptive,
        })
    }

    /// Overrides the route-residency eviction policy (`S3FifoAdaptive`,
    /// `S3FifoStatic`, or `LruBaseline` rollback).
    #[must_use]
    pub const fn with_eviction_policy(
        mut self,
        eviction_policy: crate::s3_fifo::EvictionPolicy,
    ) -> Self {
        self.eviction_policy = eviction_policy;
        self
    }
}

/// Typed refusal from leasing or cold-waking a repository route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeLaneRefusal {
    /// Caller cancellation fired before a serving node could be acquired.
    Cancelled,
    /// Canonical repository incarnation or object format disagreed with the
    /// catalog route's pinned routing expectation.
    StaleRouting { detail: String },
    /// Canonical storage is unavailable or silently rolled back below the
    /// highest acknowledged authority head for this route (Plan §5.5).
    UnavailableHighestAcknowledgedRoot {
        expected_generation: HeadGeneration,
        expected_head: RepositoryAuthorityHeadId,
        observed_generation: Option<HeadGeneration>,
        observed_head: Option<RepositoryAuthorityHeadId>,
        detail: String,
    },
    /// Opening or authenticating the repository failed before any higher root
    /// had been acknowledged.
    OpenFailed(String),
}

impl Display for NodeLaneRefusal {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("repository route wake cancelled"),
            Self::StaleRouting { detail } => {
                write!(f, "stale catalog routing refused: {detail}")
            }
            Self::UnavailableHighestAcknowledgedRoot {
                expected_generation,
                expected_head,
                observed_generation,
                observed_head,
                detail,
            } => write!(
                f,
                "highest acknowledged root unavailable (expected gen={} head={expected_head}, observed gen={:?} head={:?}): {detail}",
                expected_generation.get(),
                observed_generation.map(HeadGeneration::get),
                observed_head
            ),
            Self::OpenFailed(detail) => write!(f, "repository route open failed: {detail}"),
        }
    }
}

impl std::error::Error for NodeLaneRefusal {}

/// Listener-wide semaphore bounding peak simultaneous repository opens across
/// all catalog routes.
#[derive(Debug)]
pub struct OpenConcurrencyLimiter {
    max_concurrent_opens: usize,
    in_flight: Mutex<usize>,
    peak_in_flight: AtomicUsize,
    cvar: Condvar,
}

pub struct OpenSlotGuard<'a> {
    limiter: &'a OpenConcurrencyLimiter,
}

impl Drop for OpenSlotGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .limiter
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = guard.saturating_sub(1);
        self.limiter.cvar.notify_all();
    }
}

impl OpenConcurrencyLimiter {
    pub(crate) fn new(max_concurrent_opens: usize) -> Self {
        Self {
            max_concurrent_opens: max_concurrent_opens.max(1),
            in_flight: Mutex::new(0),
            peak_in_flight: AtomicUsize::new(0),
            cvar: Condvar::new(),
        }
    }

    pub(crate) fn acquire(
        &self,
        is_live: &dyn Fn() -> bool,
    ) -> Result<OpenSlotGuard<'_>, NodeLaneRefusal> {
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        loop {
            if !is_live() {
                return Err(NodeLaneRefusal::Cancelled);
            }
            if *guard < self.max_concurrent_opens {
                *guard += 1;
                let current = *guard;
                self.peak_in_flight.fetch_max(current, Ordering::AcqRel);
                return Ok(OpenSlotGuard { limiter: self });
            }
            let (next, _) = self
                .cvar
                .wait_timeout(guard, WAIT_STEP)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
    }

    pub(crate) fn current_in_flight(&self) -> usize {
        *self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn peak_in_flight(&self) -> usize {
        self.peak_in_flight.load(Ordering::Acquire)
    }
}

/// Point-in-time per-route residency, wake, eviction, and refusal counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteResidencyStats {
    pub is_dormant: bool,
    pub active_leases: usize,
    pub idle_nodes: usize,
    pub cold_wakes: u64,
    pub warm_reuses: u64,
    pub coalesced_waiters: u64,
    pub evictions: u64,
    pub disposable_cache_resets: u64,
    pub cancelled_opens: u64,
    pub stale_routing_refusals: u64,
    pub unavailable_root_refusals: u64,
    pub racing_close_reclaims: u64,
    pub total_opens: u64,
    pub last_wake_micros: Option<u64>,
    pub highest_acknowledged_generation: Option<u64>,
}

/// Point-in-time aggregate residency snapshot across one shared catalog listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogResidencySnapshot {
    pub policy: Option<CatalogResidencyPolicy>,
    pub route_count: usize,
    pub resident_routes: usize,
    pub dormant_routes: usize,
    pub active_routes: usize,
    pub peak_in_flight_opens: usize,
    pub current_in_flight_opens: usize,
    pub total_cold_wakes: u64,
    pub total_warm_reuses: u64,
    pub total_coalesced_waiters: u64,
    pub total_opens: u64,
    pub total_evictions: u64,
    pub evicted_routes: usize,
    pub total_disposable_cache_resets: u64,
    pub total_cancelled_opens: u64,
    pub total_stale_routing_refusals: u64,
    pub total_unavailable_root_refusals: u64,
    pub total_racing_close_reclaims: u64,
    pub routes: BTreeMap<String, RouteResidencyStats>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadWatermark {
    pub(crate) generation: HeadGeneration,
    pub(crate) head_id: RepositoryAuthorityHeadId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResidencyState {
    Dormant,
    Waking { epoch: u64 },
    Warm,
    Evicting,
}

struct IdleEntry {
    node: OneNode,
    idle_since: Instant,
}

struct LanesState {
    config: NodeConfig,
    idle: Vec<IdleEntry>,
    state: ResidencyState,
    active_leases: usize,
    wake_epoch: u64,
    last_wake_outcome: Option<(u64, Result<(), NodeLaneRefusal>)>,
    last_activity: Instant,
    highest_acknowledged: Option<HeadWatermark>,
    watermark_corrupt_detail: Option<String>,
    cold_wakes: u64,
    warm_reuses: u64,
    coalesced_waiters: u64,
    evictions: u64,
    disposable_cache_resets: u64,
    cancelled_opens: u64,
    stale_routing_refusals: u64,
    unavailable_root_refusals: u64,
    racing_close_reclaims: u64,
    total_opens: u64,
    last_wake_micros: Option<u64>,
}

#[cfg(test)]
type OpenHook = Arc<dyn Fn() + Send + Sync>;

/// Deferred eviction batch whose idle nodes can be shut down off the accept
/// loop while guaranteeing `Evicting` -> `Dormant`/`Warm` transition even on
/// drop or panic.
pub struct EvictionBatch {
    lanes: Arc<NodeLanes>,
    nodes: Vec<OneNode>,
    entered_evicting: bool,
    finished: bool,
}

impl EvictionBatch {
    pub(crate) fn finish(mut self) -> usize {
        self.finish_inner()
    }

    fn finish_inner(&mut self) -> usize {
        if self.finished {
            return 0;
        }
        self.finished = true;
        let nodes = std::mem::take(&mut self.nodes);
        let count = nodes.len();
        let entered_evicting = self.entered_evicting;
        let mut guard = EvictingResetGuard::new(&self.lanes, entered_evicting);

        #[cfg(test)]
        if entered_evicting {
            let hook = self
                .lanes
                .before_evict_shutdown_hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }

        for node in nodes {
            self.lanes.close_one(node);
        }

        let mut state = self
            .lanes
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.evictions = state.evictions.saturating_add(count as u64);
        if entered_evicting {
            if state.active_leases == 0 && state.idle.is_empty() {
                state.state = ResidencyState::Dormant;
                state.config.reset_disposable_caches();
                state.disposable_cache_resets = state.disposable_cache_resets.saturating_add(1);
            } else {
                state.state = ResidencyState::Warm;
            }
            guard.disarm();
            self.lanes.cvar.notify_all();
        }
        count
    }
}

impl Drop for EvictionBatch {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish_inner();
        }
    }
}

struct WakePanicGuard<'a> {
    lanes: &'a NodeLanes,
    wake_epoch: Option<u64>,
    armed: bool,
}

impl<'a> WakePanicGuard<'a> {
    const fn new(lanes: &'a NodeLanes, wake_epoch: Option<u64>) -> Self {
        Self {
            lanes,
            wake_epoch,
            armed: true,
        }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WakePanicGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self
            .lanes
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(epoch) = self.wake_epoch {
            if state.state == (ResidencyState::Waking { epoch }) {
                state.state = if state.active_leases == 0 && state.idle.is_empty() {
                    ResidencyState::Dormant
                } else {
                    ResidencyState::Warm
                };
            }
            state.last_wake_outcome = Some((
                epoch,
                Err(NodeLaneRefusal::OpenFailed(
                    "repository cold wake aborted unexpectedly".to_owned(),
                )),
            ));
        } else {
            state.active_leases = state.active_leases.saturating_sub(1);
            if state.active_leases == 0 && state.idle.is_empty() {
                state.state = ResidencyState::Dormant;
            }
        }
        self.lanes.cvar.notify_all();
    }
}

struct EvictingResetGuard<'a> {
    lanes: &'a NodeLanes,
    armed: bool,
}

impl<'a> EvictingResetGuard<'a> {
    const fn new(lanes: &'a NodeLanes, armed: bool) -> Self {
        Self { lanes, armed }
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for EvictingResetGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut state = self
            .lanes
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.state == ResidencyState::Evicting {
            state.state = if state.active_leases == 0 && state.idle.is_empty() {
                ResidencyState::Dormant
            } else {
                ResidencyState::Warm
            };
        }
        self.lanes.cvar.notify_all();
    }
}

/// At most `capacity` idle, in-service nodes for one repository, with coalesced
/// cold wake, bounded open concurrency, idle eviction, and monotonic
/// highest-acknowledged-root protection.
pub struct NodeLanes {
    state: Mutex<LanesState>,
    cvar: Condvar,
    capacity: usize,
    /// Shared listener-wide open concurrency gate.
    open_limiter: Arc<OpenConcurrencyLimiter>,
    /// Optional idle timeout hint used to classify racing close reclaims and
    /// enable durable watermark persistence across reloads/restarts.
    idle_timeout_hint: Option<Duration>,
    /// Durable watermark sidecar path when bounded residency is active.
    watermark_path: Option<PathBuf>,
    /// The serving transport, named in operator diagnostics.
    label: &'static str,
    #[cfg(test)]
    before_open_hook: Mutex<Option<OpenHook>>,
    #[cfg(test)]
    before_evict_shutdown_hook: Mutex<Option<OpenHook>>,
}

impl NodeLanes {
    pub(crate) fn new(config: NodeConfig, capacity: usize, label: &'static str) -> Self {
        Self::with_limiter(
            config,
            capacity,
            Arc::new(OpenConcurrencyLimiter::new(capacity.max(4))),
            None,
            label,
        )
    }

    pub(crate) fn with_limiter(
        mut config: NodeConfig,
        capacity: usize,
        open_limiter: Arc<OpenConcurrencyLimiter>,
        idle_timeout_hint: Option<Duration>,
        label: &'static str,
    ) -> Self {
        let mut highest_acknowledged = None;
        let mut watermark_corrupt_detail = None;
        let watermark_path = if idle_timeout_hint.is_some() {
            // Decouple this lane's disposable caches from any caller Profile
            // clone so evicting to Dormant drops refcounts to zero immediately.
            config.reset_disposable_caches();
            let path = watermark_file_path(&config);
            match read_persisted_watermark(&path, &config) {
                Ok(loaded) => highest_acknowledged = loaded,
                Err(detail) => watermark_corrupt_detail = Some(detail),
            }
            Some(path)
        } else {
            None
        };
        Self {
            state: Mutex::new(LanesState {
                config,
                idle: Vec::new(),
                state: ResidencyState::Dormant,
                active_leases: 0,
                wake_epoch: 0,
                last_wake_outcome: None,
                last_activity: Instant::now(),
                highest_acknowledged,
                watermark_corrupt_detail,
                cold_wakes: 0,
                warm_reuses: 0,
                coalesced_waiters: 0,
                evictions: 0,
                disposable_cache_resets: 0,
                cancelled_opens: 0,
                stale_routing_refusals: 0,
                unavailable_root_refusals: 0,
                racing_close_reclaims: 0,
                total_opens: 0,
                last_wake_micros: None,
            }),
            cvar: Condvar::new(),
            capacity,
            open_limiter,
            idle_timeout_hint,
            watermark_path,
            label,
            #[cfg(test)]
            before_open_hook: Mutex::new(None),
            #[cfg(test)]
            before_evict_shutdown_hook: Mutex::new(None),
        }
    }

    pub(crate) fn config(&self) -> NodeConfig {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .config
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn is_dormant(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.state == ResidencyState::Dormant && state.active_leases == 0 && state.idle.is_empty()
    }

    pub(crate) fn last_activity(&self) -> Instant {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last_activity
    }

    pub(crate) fn residency_stats(&self) -> RouteResidencyStats {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        RouteResidencyStats {
            is_dormant: state.state == ResidencyState::Dormant
                && state.active_leases == 0
                && state.idle.is_empty(),
            active_leases: state.active_leases,
            idle_nodes: state.idle.len(),
            cold_wakes: state.cold_wakes,
            warm_reuses: state.warm_reuses,
            coalesced_waiters: state.coalesced_waiters,
            evictions: state.evictions,
            disposable_cache_resets: state.disposable_cache_resets,
            cancelled_opens: state.cancelled_opens,
            stale_routing_refusals: state.stale_routing_refusals,
            unavailable_root_refusals: state.unavailable_root_refusals,
            racing_close_reclaims: state.racing_close_reclaims,
            total_opens: state.total_opens,
            last_wake_micros: state.last_wake_micros,
            highest_acknowledged_generation: state.highest_acknowledged.map(|w| w.generation.get()),
        }
    }

    /// Returns the route's highest acknowledged authority head watermark, if any.
    pub(crate) fn current_watermark(&self) -> Option<HeadWatermark> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .highest_acknowledged
    }

    /// Seeds the highest-acknowledged authority head watermark (for example,
    /// after startup route authentication or across a live catalog reload)
    /// without holding an open node.
    pub(crate) fn seed_acknowledged_head(
        &self,
        generation: HeadGeneration,
        head_id: RepositoryAuthorityHeadId,
    ) {
        let observed = HeadWatermark {
            generation,
            head_id,
        };
        let to_persist = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let advanced = advance_watermark(&mut state.highest_acknowledged, observed);
            if advanced {
                Some((state.config.clone(), observed))
            } else {
                None
            }
        };
        if let Some((config, wm)) = to_persist {
            self.maybe_persist_watermark(&config, None, wm);
        }
    }

    fn maybe_persist_watermark(
        &self,
        config: &NodeConfig,
        observed_incarnation: Option<RepositoryIncarnationId>,
        watermark: HeadWatermark,
    ) {
        let Some(path) = &self.watermark_path else {
            return;
        };
        let incarnation = observed_incarnation.or_else(|| {
            config
                .resolution_input
                .map(crate::RepositoryResolutionInput::repository_incarnation_id)
        });
        let Some(incarnation) = incarnation else {
            return;
        };
        if let Err(err) = persist_watermark_atomic(path, config, incarnation, watermark) {
            eprintln!(
                "{} failed to persist highest-acknowledged watermark: {err}",
                self.label
            );
        }
    }

    /// A node in service for one connection, bounded by a finite wait deadline
    /// (`DEFAULT_LEASE_TIMEOUT`) so callers never block indefinitely behind a
    /// wedged or overloaded open limiter.
    pub(crate) fn lease(&self) -> Option<OneNode> {
        let deadline = Instant::now() + DEFAULT_LEASE_TIMEOUT;
        match self.lease_with_cancel(&|| Instant::now() < deadline) {
            Ok(node) => Some(node),
            Err(error) => {
                eprintln!("{} refused repository lease: {error}", self.label);
                None
            }
        }
    }

    /// Leases an in-service node with cooperative cancellation, coalesced cold
    /// wake with single-open node handoff, bounded open concurrency,
    /// racing-close safety, stale-routing refusal, and durable monotonic
    /// highest-acknowledged-root enforcement.
    pub(crate) fn lease_with_cancel(
        &self,
        is_live: &dyn Fn() -> bool,
    ) -> Result<OneNode, NodeLaneRefusal> {
        let mut coalesced_from_wake: Option<Instant> = None;
        let mut counted_coalesced = false;
        loop {
            if !is_live() {
                return Err(NodeLaneRefusal::Cancelled);
            }

            let action = {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(detail) = state.watermark_corrupt_detail.clone() {
                    state.unavailable_root_refusals =
                        state.unavailable_root_refusals.saturating_add(1);
                    return Err(NodeLaneRefusal::UnavailableHighestAcknowledgedRoot {
                        expected_generation: HeadGeneration::FIRST,
                        expected_head: zero_placeholder_head_id(),
                        observed_generation: None,
                        observed_head: None,
                        detail,
                    });
                }
                loop {
                    if !is_live() {
                        return Err(NodeLaneRefusal::Cancelled);
                    }
                    match state.state {
                        ResidencyState::Evicting => {
                            let (next, _) = self
                                .cvar
                                .wait_timeout(state, WAIT_STEP)
                                .unwrap_or_else(PoisonError::into_inner);
                            state = next;
                        }
                        ResidencyState::Waking { epoch } => {
                            if !counted_coalesced {
                                state.coalesced_waiters = state.coalesced_waiters.saturating_add(1);
                                counted_coalesced = true;
                            }
                            while state.state == (ResidencyState::Waking { epoch }) {
                                if !is_live() {
                                    return Err(NodeLaneRefusal::Cancelled);
                                }
                                let (next, _) = self
                                    .cvar
                                    .wait_timeout(state, WAIT_STEP)
                                    .unwrap_or_else(PoisonError::into_inner);
                                state = next;
                            }
                            if let Some((done_epoch, ref outcome)) = state.last_wake_outcome
                                && done_epoch == epoch
                            {
                                match outcome {
                                    Ok(()) => {
                                        coalesced_from_wake.get_or_insert_with(Instant::now);
                                    }
                                    Err(NodeLaneRefusal::Cancelled) => {
                                        // First opener cancelled: promote this
                                        // waiter cleanly to try waking the route!
                                    }
                                    Err(refusal) => return Err(refusal.clone()),
                                }
                            }
                        }
                        ResidencyState::Dormant | ResidencyState::Warm => {
                            if let Some(entry) = state.idle.pop() {
                                if self
                                    .idle_timeout_hint
                                    .is_some_and(|limit| entry.idle_since.elapsed() >= limit)
                                {
                                    state.racing_close_reclaims =
                                        state.racing_close_reclaims.saturating_add(1);
                                }
                                state.active_leases = state.active_leases.saturating_add(1);
                                state.state = ResidencyState::Warm;
                                state.last_activity = Instant::now();
                                let watermark = state.highest_acknowledged;
                                break LeaseAction::Revalidate {
                                    node: entry.node,
                                    watermark,
                                };
                            }
                            // Coalesced waiters that arrived during a cold wake
                            // briefly await the waker's `restore(node)` handoff
                            // so bursts of concurrent cold arrivals share the
                            // single opened `OneNode` (`total_opens == 1`),
                            // while long-running leases past the handoff grace
                            // window still open an extra bounded lane without
                            // deadlock or starvation.
                            if self.capacity > 0
                                && state.state == ResidencyState::Warm
                                && state.active_leases > 0
                                && let Some(handoff_started) = coalesced_from_wake
                                && handoff_started.elapsed() < COALESCED_HANDOFF_GRACE
                            {
                                let (next, _) = self
                                    .cvar
                                    .wait_timeout(state, WAIT_STEP)
                                    .unwrap_or_else(PoisonError::into_inner);
                                state = next;
                                continue;
                            }
                            let is_cold_wake = state.state == ResidencyState::Dormant;
                            let epoch = if is_cold_wake {
                                state.wake_epoch = state.wake_epoch.saturating_add(1);
                                let e = state.wake_epoch;
                                state.state = ResidencyState::Waking { epoch: e };
                                Some(e)
                            } else {
                                state.active_leases = state.active_leases.saturating_add(1);
                                None
                            };
                            let config = state.config.clone();
                            let watermark = state.highest_acknowledged;
                            break LeaseAction::Open {
                                config,
                                watermark,
                                wake_epoch: epoch,
                            };
                        }
                    }
                }
            };

            match action {
                LeaseAction::Revalidate {
                    mut node,
                    watermark,
                } => match revalidate_and_verify(&node, watermark) {
                    Ok(observed) => {
                        let observed_incarnation = node.repository_incarnation_id;
                        let to_persist = {
                            let mut state =
                                self.state.lock().unwrap_or_else(PoisonError::into_inner);
                            let advanced =
                                advance_watermark(&mut state.highest_acknowledged, observed);
                            state.warm_reuses = state.warm_reuses.saturating_add(1);
                            state.last_activity = Instant::now();
                            if advanced {
                                Some(state.config.clone())
                            } else {
                                None
                            }
                        };
                        if let Some(cfg) = to_persist {
                            self.maybe_persist_watermark(
                                &cfg,
                                Some(observed_incarnation),
                                observed,
                            );
                        }
                        node.push_quota = PushQuota::default();
                        return Ok(node);
                    }
                    Err(RevalidateError::PoolNodeDrifted(error)) => {
                        eprintln!("{} retired a pooled repository node: {error}", self.label);
                        self.close_one(node);
                        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        state.active_leases = state.active_leases.saturating_sub(1);
                        if state.active_leases == 0 && state.idle.is_empty() {
                            state.state = ResidencyState::Dormant;
                        }
                        self.cvar.notify_all();
                        // Retry via fresh open_existing so canonical storage
                        // is checked directly against route config.
                    }
                    Err(RevalidateError::Fatal(refusal)) => {
                        self.close_one(node);
                        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                        state.active_leases = state.active_leases.saturating_sub(1);
                        if state.active_leases == 0 && state.idle.is_empty() {
                            state.state = ResidencyState::Dormant;
                        }
                        record_refusal_counter(&mut state, &refusal);
                        self.cvar.notify_all();
                        return Err(refusal);
                    }
                },
                LeaseAction::Open {
                    config,
                    watermark,
                    wake_epoch,
                } => {
                    let mut panic_guard = WakePanicGuard::new(self, wake_epoch);
                    let started = Instant::now();
                    let open_result = self.open_under_limiter(config.clone(), watermark, is_live);
                    let elapsed_us =
                        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
                    match open_result {
                        Ok((node, observed)) => {
                            let observed_incarnation = node.repository_incarnation_id;
                            let advanced = {
                                let mut state =
                                    self.state.lock().unwrap_or_else(PoisonError::into_inner);
                                let adv =
                                    advance_watermark(&mut state.highest_acknowledged, observed);
                                state.total_opens = state.total_opens.saturating_add(1);
                                state.last_activity = Instant::now();
                                if let Some(epoch) = wake_epoch {
                                    state.cold_wakes = state.cold_wakes.saturating_add(1);
                                    state.last_wake_micros = Some(elapsed_us);
                                    state.active_leases = state.active_leases.saturating_add(1);
                                    state.state = ResidencyState::Warm;
                                    state.last_wake_outcome = Some((epoch, Ok(())));
                                }
                                panic_guard.disarm();
                                self.cvar.notify_all();
                                adv
                            };
                            if advanced {
                                self.maybe_persist_watermark(
                                    &config,
                                    Some(observed_incarnation),
                                    observed,
                                );
                            }
                            return Ok(node);
                        }
                        Err(refusal) => {
                            let mut state =
                                self.state.lock().unwrap_or_else(PoisonError::into_inner);
                            record_refusal_counter(&mut state, &refusal);
                            if let Some(epoch) = wake_epoch {
                                state.state = if state.active_leases == 0 && state.idle.is_empty() {
                                    ResidencyState::Dormant
                                } else {
                                    ResidencyState::Warm
                                };
                                state.last_wake_outcome = Some((epoch, Err(refusal.clone())));
                            } else {
                                state.active_leases = state.active_leases.saturating_sub(1);
                                if state.active_leases == 0 && state.idle.is_empty() {
                                    state.state = ResidencyState::Dormant;
                                }
                            }
                            panic_guard.disarm();
                            self.cvar.notify_all();
                            return Err(refusal);
                        }
                    }
                }
            }
        }
    }

    fn open_under_limiter(
        &self,
        config: NodeConfig,
        watermark: Option<HeadWatermark>,
        is_live: &dyn Fn() -> bool,
    ) -> Result<(OneNode, HeadWatermark), NodeLaneRefusal> {
        let _slot = self.open_limiter.acquire(is_live)?;
        #[cfg(test)]
        {
            let hook = self
                .before_open_hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        if !is_live() {
            return Err(NodeLaneRefusal::Cancelled);
        }
        let mut node = OneNode::open_existing(config)
            .map_err(|error| classify_open_refusal(&error, watermark))?;
        if !is_live() {
            self.close_one(node);
            return Err(NodeLaneRefusal::Cancelled);
        }
        let observed = match authenticate_head_watermark(&node) {
            Ok(obs) => obs,
            Err(error) => {
                self.close_one(node);
                return Err(classify_open_refusal(&error, watermark));
            }
        };
        if let Some(expected) = watermark
            && let Err(refusal) = check_watermark_monotonic(expected, observed)
        {
            self.close_one(node);
            return Err(refusal);
        }
        if let Err(error) = node.bring_into_service(observed.generation) {
            self.close_one(node);
            return Err(NodeLaneRefusal::OpenFailed(error.to_string()));
        }
        if !is_live() {
            self.close_one(node);
            return Err(NodeLaneRefusal::Cancelled);
        }
        Ok((node, observed))
    }

    /// Takes back a node whose connection completed its response.
    ///
    /// Records the latest observed canonical authority head watermark before
    /// pooling or shutting down so subsequent cold wakes can never silently
    /// roll back below an acknowledged write.
    pub(crate) fn restore(&self, node: OneNode) -> Result<(), NodeRefusal> {
        let observed_watermark = authenticate_head_watermark(&node).ok();
        let observed_incarnation = node.repository_incarnation_id;
        let can_pool = if node.cell_state() == CellState::Serving {
            node.runtime()
                .block_on(node.drain_merge_workspaces_in(&node.request_context()))
                .is_ok()
        } else {
            false
        };

        let mut shutdown_entering_dormant = false;
        let (to_shutdown, to_persist) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let persist = observed_watermark.and_then(|wm| {
                if advance_watermark(&mut state.highest_acknowledged, wm) {
                    Some((state.config.clone(), wm))
                } else {
                    None
                }
            });
            state.active_leases = state.active_leases.saturating_sub(1);
            state.last_activity = Instant::now();
            if can_pool && state.idle.len() < self.capacity {
                state.idle.push(IdleEntry {
                    node,
                    idle_since: Instant::now(),
                });
                state.state = ResidencyState::Warm;
                self.cvar.notify_all();
                (None, persist)
            } else {
                if state.active_leases == 0 && state.idle.is_empty() {
                    state.state = ResidencyState::Evicting;
                    shutdown_entering_dormant = true;
                }
                (Some(node), persist)
            }
        };

        if let Some((cfg, wm)) = to_persist {
            self.maybe_persist_watermark(&cfg, Some(observed_incarnation), wm);
        }

        if let Some(node) = to_shutdown {
            let mut guard = EvictingResetGuard::new(self, shutdown_entering_dormant);
            let result = node.shutdown();
            if shutdown_entering_dormant {
                let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if state.active_leases == 0 && state.idle.is_empty() {
                    state.state = ResidencyState::Dormant;
                    state.config.reset_disposable_caches();
                    state.evictions = state.evictions.saturating_add(1);
                    state.disposable_cache_resets = state.disposable_cache_resets.saturating_add(1);
                } else {
                    state.state = ResidencyState::Warm;
                }
                guard.disarm();
                self.cvar.notify_all();
            }
            return result;
        }
        Ok(())
    }

    /// Atomically extracts expired idle nodes under the lane mutex without
    /// running `node.shutdown()`, returning an [`EvictionBatch`] that can be
    /// finalized off the accept loop thread.
    pub(crate) fn begin_evict_idle_older_than(
        self: &Arc<Self>,
        max_idle: Duration,
    ) -> Option<EvictionBatch> {
        let now = Instant::now();
        let (evicted_nodes, entered_evicting) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(
                state.state,
                ResidencyState::Evicting | ResidencyState::Waking { .. } | ResidencyState::Dormant
            ) {
                return None;
            }
            let mut keep = Vec::with_capacity(state.idle.len());
            let mut evict = Vec::new();
            for entry in state.idle.drain(..) {
                if max_idle.is_zero() || now.saturating_duration_since(entry.idle_since) >= max_idle
                {
                    evict.push(entry.node);
                } else {
                    keep.push(entry);
                }
            }
            state.idle = keep;
            if evict.is_empty() {
                return None;
            }
            let entering_evicting = state.active_leases == 0 && state.idle.is_empty();
            if entering_evicting {
                state.state = ResidencyState::Evicting;
            }
            (evict, entering_evicting)
        };
        Some(EvictionBatch {
            lanes: Arc::clone(self),
            nodes: evicted_nodes,
            entered_evicting,
            finished: false,
        })
    }

    /// Evicts idle nodes older than `max_idle` (or all idle nodes when
    /// `max_idle == Duration::ZERO`), shutting them down cleanly outside the
    /// mutex and resetting disposable in-memory caches if the route transitions
    /// to `Dormant`. Safe against concurrent `lease_with_cancel` calls.
    #[cfg(test)]
    pub(crate) fn evict_idle_older_than(&self, max_idle: Duration) -> usize {
        let now = Instant::now();
        let (evicted_nodes, entered_evicting) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(
                state.state,
                ResidencyState::Evicting | ResidencyState::Waking { .. } | ResidencyState::Dormant
            ) {
                return 0;
            }
            let mut keep = Vec::with_capacity(state.idle.len());
            let mut evict = Vec::new();
            for entry in state.idle.drain(..) {
                if max_idle.is_zero() || now.saturating_duration_since(entry.idle_since) >= max_idle
                {
                    evict.push(entry.node);
                } else {
                    keep.push(entry);
                }
            }
            state.idle = keep;
            if evict.is_empty() {
                return 0;
            }
            let entering_evicting = state.active_leases == 0 && state.idle.is_empty();
            if entering_evicting {
                state.state = ResidencyState::Evicting;
            }
            (evict, entering_evicting)
        };

        let mut guard = EvictingResetGuard::new(self, entered_evicting);
        if entered_evicting {
            let hook = self
                .before_evict_shutdown_hook
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }

        let count = evicted_nodes.len();
        for node in evicted_nodes {
            self.close_one(node);
        }

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.evictions = state.evictions.saturating_add(count as u64);
        if entered_evicting {
            if state.active_leases == 0 && state.idle.is_empty() {
                state.state = ResidencyState::Dormant;
                state.config.reset_disposable_caches();
                state.disposable_cache_resets = state.disposable_cache_resets.saturating_add(1);
            } else {
                state.state = ResidencyState::Warm;
            }
            guard.disarm();
            self.cvar.notify_all();
        }
        count
    }

    /// Shuts down every idle node, so the service reports drained only after
    /// each database worker and runtime it kept has closed.
    pub(crate) fn close(&self) -> Result<(), NodeRefusal> {
        let (nodes, entered_evicting) = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let entries = std::mem::take(&mut state.idle);
            let entering = state.active_leases == 0;
            if entering {
                state.state = ResidencyState::Evicting;
            }
            (entries, entering)
        };
        let mut guard = EvictingResetGuard::new(self, entered_evicting);
        let mut first = None;
        for entry in nodes {
            if let Err(error) = entry.node.shutdown() {
                if first.is_some() {
                    eprintln!(
                        "{} could not close a pooled repository node: {error}",
                        self.label
                    );
                } else {
                    first = Some(error);
                }
            }
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active_leases == 0 && state.idle.is_empty() {
            state.state = ResidencyState::Dormant;
            state.config.reset_disposable_caches();
        }
        guard.disarm();
        self.cvar.notify_all();
        first.map_or(Ok(()), Err)
    }

    fn close_one(&self, node: OneNode) {
        if let Err(cleanup) = node.shutdown() {
            eprintln!(
                "{} could not close the repository node: {cleanup}",
                self.label
            );
        }
    }
}

enum LeaseAction {
    Revalidate {
        node: OneNode,
        watermark: Option<HeadWatermark>,
    },
    Open {
        config: NodeConfig,
        watermark: Option<HeadWatermark>,
        wake_epoch: Option<u64>,
    },
}

enum RevalidateError {
    PoolNodeDrifted(NodeRefusal),
    Fatal(NodeLaneRefusal),
}

fn advance_watermark(slot: &mut Option<HeadWatermark>, observed: HeadWatermark) -> bool {
    match slot {
        None => {
            *slot = Some(observed);
            true
        }
        Some(existing) if observed.generation > existing.generation => {
            *slot = Some(observed);
            true
        }
        Some(_) => false,
    }
}

fn zero_placeholder_head_id() -> RepositoryAuthorityHeadId {
    RepositoryAuthorityHeadId::from_digest(
        DigestAlgorithmId::try_new(2).expect("valid digest alg"),
        CodecVersion::new(1, 0),
        DigestBytes::try_new(&[0_u8; 32]).expect("32 zero bytes"),
    )
}

fn watermark_file_path(config: &NodeConfig) -> PathBuf {
    config
        .storage_root
        .join("maintenance")
        .join(WATERMARK_FILE_NAME)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

fn decode_hex(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = raw.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd hex length".to_owned());
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| "invalid hex digit".to_owned())?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| "invalid hex digit".to_owned())?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_opaque_16(raw: &str, field: &'static str) -> Result<[u8; 16], String> {
    let bytes = decode_hex(raw)?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid {field} length in residency watermark"))
}

fn read_persisted_watermark(
    path: &Path,
    config: &NodeConfig,
) -> Result<Option<HeadWatermark>, String> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot stat residency watermark: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("residency watermark path must be a regular non-symlink file".to_owned());
    }
    if meta.len() > WATERMARK_MAX_BYTES {
        return Err("residency watermark file exceeds bounded size".to_owned());
    }
    let text = fs::read_to_string(path)
        .map_err(|err| format!("cannot read residency watermark: {err}"))?;
    let line = text.trim();
    let parts: Vec<&str> = line.split_ascii_whitespace().collect();
    if parts.len() != 9 || parts[0] != WATERMARK_HEADER {
        return Err("malformed residency watermark header or field count".to_owned());
    }
    let tenant = TenantId::from_bytes(decode_opaque_16(parts[1], "tenant")?);
    let repo = RepositoryId::from_bytes(decode_opaque_16(parts[2], "repository")?);
    let incarnation =
        RepositoryIncarnationId::from_bytes(decode_opaque_16(parts[3], "incarnation")?);
    if tenant != config.tenant_id || repo != config.repository_id {
        return Err("residency watermark tenant/repository mismatch".to_owned());
    }
    if let Some(expected_inc) = config
        .resolution_input
        .map(crate::RepositoryResolutionInput::repository_incarnation_id)
        && incarnation != expected_inc
    {
        return Err("residency watermark incarnation mismatch".to_owned());
    }
    let gen_raw = parts[4]
        .parse::<u64>()
        .map_err(|_| "invalid generation in residency watermark".to_owned())?;
    let generation = HeadGeneration::try_new(gen_raw)
        .map_err(|_| "zero generation in residency watermark".to_owned())?;
    let alg_raw = parts[5]
        .parse::<u16>()
        .map_err(|_| "invalid digest algorithm in residency watermark".to_owned())?;
    let algorithm = DigestAlgorithmId::try_new(alg_raw)
        .map_err(|_| "unsupported digest algorithm in residency watermark".to_owned())?;
    let major = parts[6]
        .parse::<u16>()
        .map_err(|_| "invalid codec major in residency watermark".to_owned())?;
    let minor = parts[7]
        .parse::<u16>()
        .map_err(|_| "invalid codec minor in residency watermark".to_owned())?;
    let digest_vec = decode_hex(parts[8])?;
    let digest = DigestBytes::try_new(&digest_vec)
        .map_err(|_| "invalid digest bytes in residency watermark".to_owned())?;
    let head_id =
        RepositoryAuthorityHeadId::from_digest(algorithm, CodecVersion::new(major, minor), digest);
    Ok(Some(HeadWatermark {
        generation,
        head_id,
    }))
}

fn persist_watermark_atomic(
    path: &Path,
    config: &NodeConfig,
    incarnation: RepositoryIncarnationId,
    watermark: HeadWatermark,
) -> Result<(), String> {
    if let Ok(Some(existing)) = read_persisted_watermark(path, config)
        && existing.generation >= watermark.generation
    {
        return Ok(());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "residency watermark path has no parent directory".to_owned())?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err("residency watermark parent must be a real directory".to_owned());
        }
    } else {
        fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create residency watermark directory: {err}"))?;
    }
    let internal = watermark.head_id.as_internal_object_id();
    let payload = format!(
        "{WATERMARK_HEADER} {} {} {} {} {} {} {} {}\n",
        config.tenant_id,
        config.repository_id,
        incarnation,
        watermark.generation.get(),
        internal.algorithm().code_point(),
        internal.codec_version().major(),
        internal.codec_version().minor(),
        encode_hex(internal.digest().as_bytes()),
    );
    let seq = WATERMARK_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{WATERMARK_FILE_NAME}.tmp.{}.{seq}",
        std::process::id()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|err| format!("cannot create watermark temp file: {err}"))?;
    if let Err(err) = file
        .write_all(payload.as_bytes())
        .and_then(|()| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("cannot flush watermark temp file: {err}"));
    }
    drop(file);
    crate::durable_fs::rename_and_sync_dir(
        &tmp_path,
        path,
        "replace_lane_watermark",
        "node_lane_watermark",
    )
    .map_err(|err| format!("cannot atomically replace watermark file: {err}"))?;
    Ok(())
}

fn check_watermark_monotonic(
    expected: HeadWatermark,
    observed: HeadWatermark,
) -> Result<(), NodeLaneRefusal> {
    if observed.generation < expected.generation
        || (observed.generation == expected.generation && observed.head_id != expected.head_id)
    {
        return Err(NodeLaneRefusal::UnavailableHighestAcknowledgedRoot {
            expected_generation: expected.generation,
            expected_head: expected.head_id,
            observed_generation: Some(observed.generation),
            observed_head: Some(observed.head_id),
            detail: "canonical authority head regressed below highest acknowledged root".to_owned(),
        });
    }
    Ok(())
}

fn classify_open_refusal(error: &NodeRefusal, watermark: Option<HeadWatermark>) -> NodeLaneRefusal {
    match error {
        NodeRefusal::RepositoryIncarnationMismatch { .. }
        | NodeRefusal::ObjectFormatMismatch { .. } => NodeLaneRefusal::StaleRouting {
            detail: error.to_string(),
        },
        other => {
            if let Some(expected) = watermark {
                NodeLaneRefusal::UnavailableHighestAcknowledgedRoot {
                    expected_generation: expected.generation,
                    expected_head: expected.head_id,
                    observed_generation: None,
                    observed_head: None,
                    detail: other.to_string(),
                }
            } else {
                NodeLaneRefusal::OpenFailed(other.to_string())
            }
        }
    }
}

const fn record_refusal_counter(state: &mut LanesState, refusal: &NodeLaneRefusal) {
    match refusal {
        NodeLaneRefusal::Cancelled => {
            state.cancelled_opens = state.cancelled_opens.saturating_add(1);
        }
        NodeLaneRefusal::StaleRouting { .. } => {
            state.stale_routing_refusals = state.stale_routing_refusals.saturating_add(1);
        }
        NodeLaneRefusal::UnavailableHighestAcknowledgedRoot { .. } => {
            state.unavailable_root_refusals = state.unavailable_root_refusals.saturating_add(1);
        }
        NodeLaneRefusal::OpenFailed(_) => {}
    }
}

fn authenticate_head_watermark(node: &OneNode) -> Result<HeadWatermark, NodeRefusal> {
    node.runtime().block_on(async {
        let authenticated = node.authenticate_authority_head().await?;
        let generation = authenticated.receipt().generation();
        let body = authenticated
            .body()
            .map_err(fgit_authority::OutcomeFailure::from)?;
        let head_id = fgit_authority::authority_head_identity(&body)
            .map_err(fgit_authority::OutcomeFailure::from)?;
        Ok(HeadWatermark {
            generation,
            head_id,
        })
    })
}

/// Re-authenticates an idle node's repository before it serves again and checks
/// highest-acknowledged-root monotonicity.
fn revalidate_and_verify(
    node: &OneNode,
    watermark: Option<HeadWatermark>,
) -> Result<HeadWatermark, RevalidateError> {
    let configuration_cx = node.authority_context();
    let result: Result<HeadWatermark, NodeRefusal> = node.runtime().block_on(async {
        let authenticated = node.authenticate_authority_head().await?;
        let generation = authenticated.receipt().generation();
        let head = authenticated
            .body()
            .map_err(fgit_authority::OutcomeFailure::from)?;
        let head_id = fgit_authority::authority_head_identity(&head)
            .map_err(fgit_authority::OutcomeFailure::from)?;
        let configuration = read_repository_incarnation_configuration_async(
            &node.authority,
            &configuration_cx,
            &head.configuration_root,
        )
        .await?;
        if configuration.object_format != node.object_format {
            return Err(NodeRefusal::ObjectFormatMismatch {
                stored: configuration.object_format,
                supplied: node.object_format,
            });
        }
        if configuration.repository_incarnation_id != node.repository_incarnation_id {
            return Err(NodeRefusal::RepositoryIncarnationMismatch {
                expected: node.repository_incarnation_id,
                observed: configuration.repository_incarnation_id,
            });
        }
        Ok(HeadWatermark {
            generation,
            head_id,
        })
    });
    match result {
        Ok(observed) => {
            if let Some(expected) = watermark {
                check_watermark_monotonic(expected, observed).map_err(RevalidateError::Fatal)?;
            }
            Ok(observed)
        }
        Err(error) => Err(RevalidateError::PoolNodeDrifted(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    use fgit_types::{
        CellTransitionCause, DecisionOutcome, GitHashAlgorithm, HeadGeneration, PrincipalId,
        RepositoryId, RepositoryIncarnationId, TenantId,
    };

    use super::*;

    static NEXT: AtomicU64 = AtomicU64::new(1);
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A persisted repository whose creating node is already closed.
    fn repository() -> (Scratch, NodeConfig) {
        repository_with_format(GitHashAlgorithm::Sha1)
    }

    fn repository_with_format(format: GitHashAlgorithm) -> (Scratch, NodeConfig) {
        let scratch = Scratch(std::env::temp_dir().join(format!(
            "fg-node-lanes-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        let config = NodeConfig::new(
            scratch.0.clone(),
            TenantId::from_bytes([0x71; 16]),
            RepositoryId::from_bytes([0x72; 16]),
        )
        .with_object_format(format);
        let (node, _) = OneNode::init(config.clone()).unwrap();
        let incarnation = node.repository_incarnation_id();
        node.shutdown().unwrap();
        (
            scratch,
            config.with_expected_repository_incarnation(incarnation),
        )
    }

    fn opened(lanes: &NodeLanes) -> usize {
        usize::try_from(lanes.residency_stats().total_opens).unwrap()
    }

    fn idle(lanes: &NodeLanes) -> usize {
        lanes.residency_stats().idle_nodes
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = dst.join(entry.file_name());
            if path.is_dir() {
                copy_dir_recursive(&path, &target);
            } else {
                fs::copy(&path, &target).unwrap();
            }
        }
    }

    #[test]
    fn sequential_connections_reuse_one_opened_node() {
        let (_scratch, config) = repository();
        let lanes = NodeLanes::new(config, 4, "test");
        for _ in 0..8 {
            let node = lanes.lease().unwrap();
            assert_eq!(node.cell_state(), CellState::Serving);
            node.runtime()
                .block_on(node.authenticate_authority_head())
                .unwrap();
            lanes.restore(node).unwrap();
        }
        assert_eq!(opened(&lanes), 1);
        assert_eq!(idle(&lanes), 1);
        lanes.close().unwrap();
        assert_eq!(idle(&lanes), 0);
    }

    #[test]
    fn concurrent_connections_each_own_a_node_and_the_pool_keeps_its_capacity() {
        let (_scratch, config) = repository();
        let lanes = NodeLanes::new(config, 1, "test");
        let first = lanes.lease().unwrap();
        let second = lanes.lease().unwrap();
        assert_eq!(opened(&lanes), 2);
        lanes.restore(first).unwrap();
        // The pool is full, so the second node closes instead of idling.
        lanes.restore(second).unwrap();
        assert_eq!(idle(&lanes), 1);
        let reused = lanes.lease().unwrap();
        assert_eq!(opened(&lanes), 2);
        lanes.restore(reused).unwrap();
        lanes.close().unwrap();
    }

    #[test]
    fn a_node_that_left_service_is_closed_not_pooled() {
        let (_scratch, config) = repository();
        let lanes = NodeLanes::new(config, 4, "test");
        let mut draining = lanes.lease().unwrap();
        draining
            .transition_cell_state(
                CellState::Draining,
                CellTransitionCause::Operator,
                HeadGeneration::FIRST,
            )
            .unwrap();
        lanes.restore(draining).unwrap();
        assert_eq!(idle(&lanes), 0);
        // Twin: the same lease left in service is pooled and reused.
        let serving = lanes.lease().unwrap();
        lanes.restore(serving).unwrap();
        assert_eq!(idle(&lanes), 1);
        let _ = lanes.lease().unwrap();
        assert_eq!(opened(&lanes), 2);
    }

    #[test]
    fn a_pooled_node_whose_repository_changed_is_retired_before_it_serves() {
        let (_scratch, config) = repository();
        let lanes = NodeLanes::new(config, 4, "test");
        let mut stale = lanes.lease().unwrap();
        let current = stale.repository_incarnation_id;
        // As if the repository were re-created while this node sat idle.
        stale.repository_incarnation_id = RepositoryIncarnationId::from_bytes([0x7f; 16]);
        lanes.restore(stale).unwrap();
        assert_eq!(idle(&lanes), 1);
        let fresh = lanes.lease().unwrap();
        assert_eq!(opened(&lanes), 2, "the stale node must not serve");
        assert_eq!(fresh.repository_incarnation_id, current);
        assert_eq!(idle(&lanes), 0);
        lanes.restore(fresh).unwrap();
        // Twin: an unchanged pooled node is reused without another open.
        let _ = lanes.lease().unwrap();
        assert_eq!(opened(&lanes), 2);
    }

    #[test]
    fn every_lease_starts_with_a_fresh_node_local_push_quota() {
        let (_scratch, config) = repository();
        let lanes = NodeLanes::new(config, 4, "test");
        let principal = PrincipalId::from_bytes([0x73; 16]);
        let mut node = lanes.lease().unwrap();
        node.push_quota = PushQuota {
            limit: fgit_resource::quota::abuse::RateLimit {
                max_events: 1,
                window: Duration::from_secs(60),
            },
            windows: Mutex::new(BTreeMap::new()),
        };
        assert!(node.push_quota.evaluate(&principal).is_ok());
        assert!(node.push_quota.evaluate(&principal).is_err());
        lanes.restore(node).unwrap();
        let reused = lanes.lease().unwrap();
        assert_eq!(opened(&lanes), 1);
        assert!(reused.push_quota.evaluate(&principal).is_ok());
    }

    #[test]
    fn racing_last_close_waits_for_eviction_and_reopens_cleanly_without_leak() {
        let (_scratch, config) = repository();
        let limiter = Arc::new(OpenConcurrencyLimiter::new(2));
        let lanes = Arc::new(NodeLanes::with_limiter(
            config,
            1,
            Arc::clone(&limiter),
            Some(Duration::from_millis(1)),
            "racing-close-test",
        ));

        let initial = lanes.lease_with_cancel(&|| true).unwrap();
        lanes.restore(initial).unwrap();
        assert_eq!(idle(&lanes), 1);
        assert!(!lanes.is_dormant());

        // Pause inside eviction shutdown right after state became Evicting so
        // the racing lease deterministically collides with the last close!
        let entered_evict = Arc::new(Barrier::new(2));
        let allow_evict_finish = Arc::new(Barrier::new(2));
        {
            let entered = Arc::clone(&entered_evict);
            let finish = Arc::clone(&allow_evict_finish);
            *lanes.before_evict_shutdown_hook.lock().unwrap() = Some(Arc::new(move || {
                entered.wait();
                finish.wait();
            }));
        }

        let lanes_evict = Arc::clone(&lanes);
        let evictor = std::thread::spawn(move || lanes_evict.evict_idle_older_than(Duration::ZERO));

        // Wait until eviction has deterministically entered `Evicting`.
        entered_evict.wait();

        let lanes_racer = Arc::clone(&lanes);
        let racer_finished = Arc::new(AtomicBool::new(false));
        let racer_done_flag = Arc::clone(&racer_finished);
        let racer = std::thread::spawn(move || {
            let node = lanes_racer
                .lease_with_cancel(&|| true)
                .expect("racing lease must wait for eviction then reopen cleanly");
            racer_done_flag.store(true, Ordering::Release);
            node
        });

        // Confirm the racer stays parked while eviction is still closing the last node.
        std::thread::sleep(Duration::from_millis(15));
        assert!(
            !racer_finished.load(Ordering::Acquire),
            "racer must not overtake an active last-node eviction shutdown"
        );

        // Release eviction shutdown and verify both threads settle cleanly!
        allow_evict_finish.wait();
        let evicted_count = evictor.join().unwrap();
        assert_eq!(evicted_count, 1);

        let reopened = racer.join().unwrap();
        assert_eq!(reopened.cell_state(), CellState::Serving);
        lanes.restore(reopened).unwrap();

        let stats = lanes.residency_stats();
        assert_eq!(stats.evictions, 1);
        assert_eq!(stats.disposable_cache_resets, 1);
        assert_eq!(stats.cold_wakes, 2);
        assert_eq!(stats.active_leases, 0);
        assert_eq!(limiter.current_in_flight(), 0);
        lanes.close().unwrap();
        assert!(lanes.is_dormant());
    }

    #[test]
    fn cancelled_first_opener_releases_slot_and_promotes_waiting_caller() {
        let (_scratch, config) = repository();
        let limiter = Arc::new(OpenConcurrencyLimiter::new(1));
        let lanes = Arc::new(NodeLanes::with_limiter(
            config,
            1,
            Arc::clone(&limiter),
            Some(Duration::from_secs(60)),
            "cancel-opener-test",
        ));

        let opener_entered = Arc::new(Barrier::new(2));
        let release_opener = Arc::new(Barrier::new(2));
        let first_hook_fired = Arc::new(AtomicBool::new(false));
        {
            let entered = Arc::clone(&opener_entered);
            let release = Arc::clone(&release_opener);
            let fired = Arc::clone(&first_hook_fired);
            *lanes.before_open_hook.lock().unwrap() = Some(Arc::new(move || {
                if !fired.swap(true, Ordering::AcqRel) {
                    entered.wait();
                    release.wait();
                }
            }));
        }

        let opener_live = Arc::new(AtomicBool::new(true));
        let opener_live_clone = Arc::clone(&opener_live);
        let lanes_first = Arc::clone(&lanes);
        let first = std::thread::spawn(move || {
            lanes_first.lease_with_cancel(&|| opener_live_clone.load(Ordering::Acquire))
        });

        // Wait until first opener owns the Waking state and open slot.
        opener_entered.wait();
        assert_eq!(limiter.current_in_flight(), 1);

        // Start second waiter while first opener is blocked in Waking!
        let lanes_second = Arc::clone(&lanes);
        let second = std::thread::spawn(move || lanes_second.lease_with_cancel(&|| true));

        // Wait until second waiter has registered on the coalesced wake queue.
        for _ in 0..100 {
            if lanes.residency_stats().coalesced_waiters >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(lanes.residency_stats().coalesced_waiters >= 1);

        // Cancel first opener and unblock it!
        opener_live.store(false, Ordering::Release);
        release_opener.wait();

        let first_res = first.join().unwrap();
        assert!(
            matches!(first_res, Err(NodeLaneRefusal::Cancelled)),
            "cancelled first opener must return Cancelled, got {first_res:?}"
        );

        let second_node = second
            .join()
            .unwrap()
            .expect("waiting caller must be promoted and succeed after first opener cancels");
        assert_eq!(second_node.cell_state(), CellState::Serving);
        lanes.restore(second_node).unwrap();

        let stats = lanes.residency_stats();
        assert_eq!(stats.cancelled_opens, 1);
        assert_eq!(stats.cold_wakes, 1);
        assert_eq!(stats.total_opens, 1);
        assert_eq!(limiter.current_in_flight(), 0);
        assert_eq!(limiter.peak_in_flight(), 1);
        lanes.close().unwrap();
    }

    #[test]
    fn two_waiters_coalesce_single_cold_wake_within_open_concurrency_bound() {
        let (_scratch, config) = repository_with_format(GitHashAlgorithm::Sha256);
        let limiter = Arc::new(OpenConcurrencyLimiter::new(1));
        let lanes = Arc::new(NodeLanes::with_limiter(
            config,
            2,
            Arc::clone(&limiter),
            Some(Duration::from_secs(60)),
            "two-waiters-test",
        ));

        let opener_entered = Arc::new(Barrier::new(2));
        let release_opener = Arc::new(Barrier::new(2));
        let fired = Arc::new(AtomicBool::new(false));
        let independent_in_flight = Arc::new(AtomicUsize::new(0));
        let independent_peak = Arc::new(AtomicUsize::new(0));
        let independent_calls = Arc::new(AtomicUsize::new(0));
        {
            let entered = Arc::clone(&opener_entered);
            let release = Arc::clone(&release_opener);
            let once = Arc::clone(&fired);
            let cur = Arc::clone(&independent_in_flight);
            let peak = Arc::clone(&independent_peak);
            let calls = Arc::clone(&independent_calls);
            *lanes.before_open_hook.lock().unwrap() = Some(Arc::new(move || {
                calls.fetch_add(1, Ordering::AcqRel);
                let active = cur.fetch_add(1, Ordering::AcqRel) + 1;
                peak.fetch_max(active, Ordering::AcqRel);
                if !once.swap(true, Ordering::AcqRel) {
                    entered.wait();
                    release.wait();
                }
                cur.fetch_sub(1, Ordering::AcqRel);
            }));
        }

        // First caller wakes the dormant route, then immediately restores it so
        // the two coalesced waiters reuse the SINGLE opened OneNode!
        let lanes_first = Arc::clone(&lanes);
        let first = std::thread::spawn(move || {
            let node = lanes_first.lease_with_cancel(&|| true).unwrap();
            assert_eq!(node.cell_state(), CellState::Serving);
            lanes_first.restore(node).unwrap();
        });

        opener_entered.wait();

        let lanes_w1 = Arc::clone(&lanes);
        let lanes_w2 = Arc::clone(&lanes);
        let waiter1 = std::thread::spawn(move || {
            let node = lanes_w1.lease_with_cancel(&|| true).unwrap();
            assert_eq!(node.cell_state(), CellState::Serving);
            lanes_w1.restore(node).unwrap();
        });
        let waiter2 = std::thread::spawn(move || {
            let node = lanes_w2.lease_with_cancel(&|| true).unwrap();
            assert_eq!(node.cell_state(), CellState::Serving);
            lanes_w2.restore(node).unwrap();
        });

        for _ in 0..100 {
            if lanes.residency_stats().coalesced_waiters >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            lanes.residency_stats().coalesced_waiters,
            2,
            "both concurrent arrivals must coalesce onto the single cold wake"
        );
        assert_eq!(independent_peak.load(Ordering::Acquire), 1);
        assert_eq!(limiter.peak_in_flight(), 1);

        release_opener.wait();
        first.join().unwrap();
        waiter1.join().unwrap();
        waiter2.join().unwrap();

        let stats = lanes.residency_stats();
        assert_eq!(stats.cold_wakes, 1, "only one cold wake occurred");
        assert_eq!(
            stats.total_opens, 1,
            "coalesced waiters must share the single opened OneNode without opening extra nodes"
        );
        assert_eq!(
            independent_calls.load(Ordering::Acquire),
            1,
            "independent open hook must observe exactly one open_existing call"
        );
        assert_eq!(
            stats.warm_reuses, 2,
            "both coalesced waiters must reuse the single woken OneNode"
        );
        assert_eq!(stats.coalesced_waiters, 2);
        assert_eq!(independent_peak.load(Ordering::Acquire), 1);
        assert_eq!(limiter.peak_in_flight(), 1, "open concurrency bound held");
        assert_eq!(limiter.current_in_flight(), 0);
        lanes.close().unwrap();
    }

    #[test]
    fn coalesced_waiter_opens_concurrent_lane_when_waker_holds_lease() {
        let (_scratch, config) = repository();
        let limiter = Arc::new(OpenConcurrencyLimiter::new(2));
        let lanes = Arc::new(NodeLanes::with_limiter(
            config,
            2,
            Arc::clone(&limiter),
            Some(Duration::from_secs(60)),
            "coalesced-long-hold-test",
        ));

        let opener_entered = Arc::new(Barrier::new(2));
        let release_opener = Arc::new(Barrier::new(2));
        let waker_got_node = Arc::new(Barrier::new(2));
        let release_waker_lease = Arc::new(Barrier::new(2));
        let fired = Arc::new(AtomicBool::new(false));
        {
            let entered = Arc::clone(&opener_entered);
            let release = Arc::clone(&release_opener);
            let once = Arc::clone(&fired);
            *lanes.before_open_hook.lock().unwrap() = Some(Arc::new(move || {
                if !once.swap(true, Ordering::AcqRel) {
                    entered.wait();
                    release.wait();
                }
            }));
        }

        let lanes_first = Arc::clone(&lanes);
        let got = Arc::clone(&waker_got_node);
        let rel_lease = Arc::clone(&release_waker_lease);
        let first = std::thread::spawn(move || {
            let node = lanes_first.lease_with_cancel(&|| true).unwrap();
            got.wait();
            // Hold the lease until the coalesced waiter finishes (proving no deadlock!).
            rel_lease.wait();
            lanes_first.restore(node).unwrap();
        });

        opener_entered.wait();

        let lanes_waiter = Arc::clone(&lanes);
        let waiter = std::thread::spawn(move || {
            let node = lanes_waiter.lease_with_cancel(&|| true).unwrap();
            assert_eq!(node.cell_state(), CellState::Serving);
            lanes_waiter.restore(node).unwrap();
        });

        for _ in 0..100 {
            if lanes.residency_stats().coalesced_waiters >= 1 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(lanes.residency_stats().coalesced_waiters, 1);

        release_opener.wait();
        waker_got_node.wait();

        // Waiter completes after COALESCED_HANDOFF_GRACE by opening a second bounded lane.
        waiter.join().unwrap();
        release_waker_lease.wait();
        first.join().unwrap();

        let stats = lanes.residency_stats();
        assert_eq!(stats.cold_wakes, 1);
        assert_eq!(stats.total_opens, 2);
        assert!(limiter.peak_in_flight() <= 2);
        assert_eq!(limiter.current_in_flight(), 0);
        lanes.close().unwrap();
    }

    #[test]
    fn panicking_waker_resets_waking_state_so_next_caller_succeeds() {
        let (_scratch, config) = repository();
        let limiter = Arc::new(OpenConcurrencyLimiter::new(1));
        let lanes = Arc::new(NodeLanes::with_limiter(
            config,
            1,
            Arc::clone(&limiter),
            Some(Duration::from_secs(60)),
            "panic-waker-test",
        ));

        let panicked_once = Arc::new(AtomicBool::new(false));
        {
            let flag = Arc::clone(&panicked_once);
            *lanes.before_open_hook.lock().unwrap() = Some(Arc::new(move || {
                assert!(flag.swap(true, Ordering::AcqRel), "simulated waker panic");
            }));
        }

        let lanes_panic = Arc::clone(&lanes);
        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _ = lanes_panic.lease_with_cancel(&|| true);
        }));
        assert!(panic_result.is_err(), "first waker must have panicked");
        assert!(
            lanes.is_dormant(),
            "WakePanicGuard must reset Waking back to Dormant"
        );
        assert_eq!(
            limiter.current_in_flight(),
            0,
            "OpenSlotGuard must release open slot on panic"
        );

        let recovered = lanes
            .lease_with_cancel(&|| true)
            .expect("next caller must wake cleanly after waker panic");
        assert_eq!(recovered.cell_state(), CellState::Serving);
        lanes.restore(recovered).unwrap();
        lanes.close().unwrap();
    }

    #[test]
    fn persisted_watermark_survives_cold_restart_and_refuses_authority_rollback() {
        let (scratch, config) = repository_with_format(GitHashAlgorithm::Sha256);
        let auth_files = [
            crate::AUTHORITY_DATABASE_FILE.to_owned(),
            format!("{}-wal", crate::AUTHORITY_DATABASE_FILE),
            format!("{}-shm", crate::AUTHORITY_DATABASE_FILE),
        ];
        let snapshot_auth = |root: &Path| -> Vec<(String, Option<Vec<u8>>)> {
            auth_files
                .iter()
                .map(|name| (name.clone(), fs::read(root.join(name)).ok()))
                .collect()
        };
        let restore_auth = |root: &Path, snap: &[(String, Option<Vec<u8>>)]| {
            for (name, bytes) in snap {
                let p = root.join(name);
                match bytes {
                    Some(data) => fs::write(&p, data).expect("restore authority file"),
                    None => {
                        let _ = fs::remove_file(&p);
                    }
                }
            }
        };
        let gen1_snap = snapshot_auth(&scratch.0);

        let limiter = Arc::new(OpenConcurrencyLimiter::new(2));
        let lanes = NodeLanes::with_limiter(
            config.clone(),
            1,
            Arc::clone(&limiter),
            Some(Duration::from_millis(10)),
            "persisted-wm-test",
        );

        // Advance canonical authority head to generation >= 2 via a real import.
        let src = Scratch(std::env::temp_dir().join(format!(
            "fg-node-lanes-wm-src-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )));
        fs::create_dir_all(src.0.join("refs/heads")).unwrap();
        fs::write(src.0.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(
            src.0.join("config"),
            "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n",
        )
        .unwrap();
        let write_loose = |kind: fgit_crypto::GitObjectKind, hdr: &str, body: &[u8]| {
            let id = fgit_crypto::git_object_id(GitHashAlgorithm::Sha256, kind, body);
            let raw = [format!("{hdr} {}\0", body.len()).as_bytes(), body].concat();
            let len = u16::try_from(raw.len()).unwrap();
            let mut z = vec![0x78, 0x01, 0x01];
            z.extend(len.to_le_bytes());
            z.extend((!len).to_le_bytes());
            z.extend(&raw);
            let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
                let a = (a + u32::from(*byte)) % 65_521;
                (a, (b + a) % 65_521)
            });
            z.extend(((b << 16) | a).to_be_bytes());
            let hex = id.to_string();
            let dir = src.0.join("objects").join(&hex[..2]);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(&hex[2..]), z).unwrap();
            id
        };
        let blob = write_loose(fgit_crypto::GitObjectKind::Blob, "blob", b"wm-persist\n");
        let mut tree_body = Vec::new();
        tree_body.extend_from_slice(b"100644 wm.txt\0");
        tree_body.extend_from_slice(blob.as_bytes());
        let tree = write_loose(fgit_crypto::GitObjectKind::Tree, "tree", &tree_body);
        let commit_body = format!(
            "tree {tree}\nauthor Wm <wm@example.invalid> 2 +0000\ncommitter Wm <wm@example.invalid> 2 +0000\n\nwm\n"
        );
        let commit = write_loose(
            fgit_crypto::GitObjectKind::Commit,
            "commit",
            commit_body.as_bytes(),
        );
        fs::write(src.0.join("refs/heads/main"), format!("{commit}\n")).unwrap();

        let node = lanes.lease_with_cancel(&|| true).unwrap();
        let res = node
            .runtime()
            .block_on(node.import_loose_git_directory_durable_in(
                &node.request_context(),
                &src.0,
                PrincipalId::from_bytes([0x78; 16]),
                b"persist-wm-key",
            ))
            .unwrap();
        assert!(matches!(
            res.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
        lanes.restore(node).unwrap();
        lanes.close().unwrap();
        drop(lanes);

        // Save gen-2 authority db (incl. optional WAL/SHM) and roll back to gen-1.
        let gen2_snap = snapshot_auth(&scratch.0);
        restore_auth(&scratch.0, &gen1_snap);

        // Brand-new NodeLanes (simulating full listener process restart!) MUST
        // load the persisted watermark and refuse silent rollback to gen-1!
        let restarted = NodeLanes::with_limiter(
            config,
            1,
            Arc::new(OpenConcurrencyLimiter::new(2)),
            Some(Duration::from_millis(10)),
            "persisted-wm-restarted",
        );
        assert!(
            restarted
                .residency_stats()
                .highest_acknowledged_generation
                .unwrap_or(0)
                >= 2,
            "restarted lane must load persisted generation >= 2 watermark"
        );
        let err = restarted
            .lease_with_cancel(&|| true)
            .expect_err("restarted lane must refuse silent authority rollback");
        assert!(
            matches!(
                err,
                NodeLaneRefusal::UnavailableHighestAcknowledgedRoot {
                    expected_generation,
                    observed_generation: Some(obs_gen),
                    ..
                } if expected_generation.get() >= 2 && obs_gen.get() == 1
            ),
            "expected UnavailableHighestAcknowledgedRoot across restart, got {err:?}"
        );

        // Permitted twin: restoring gen-2 authority db lets restarted lane serve!
        restore_auth(&scratch.0, &gen2_snap);
        let recovered = restarted
            .lease_with_cancel(&|| true)
            .expect("restored gen-2 authority must wake cleanly after restart");
        assert_eq!(recovered.cell_state(), CellState::Serving);
        restarted.restore(recovered).unwrap();
        restarted.close().unwrap();
    }

    #[test]
    fn stale_routing_incarnation_mismatch_refuses_closed_without_serving() {
        let (_scratch, config) = repository();
        let wrong_incarnation = RepositoryIncarnationId::from_bytes([0xEE; 16]);
        let stale_config = config.with_expected_repository_incarnation(wrong_incarnation);
        let lanes = NodeLanes::new(stale_config, 1, "stale-routing-test");

        let err = lanes
            .lease_with_cancel(&|| true)
            .expect_err("stale expected incarnation must refuse closed");
        assert!(
            matches!(err, NodeLaneRefusal::StaleRouting { .. }),
            "expected StaleRouting refusal, got {err:?}"
        );
        let stats = lanes.residency_stats();
        assert_eq!(stats.stale_routing_refusals, 1);
        assert_eq!(stats.cold_wakes, 0);
        assert!(lanes.is_dormant());
        lanes.close().unwrap();
    }

    #[test]
    fn unavailable_highest_acknowledged_root_refuses_silent_rollback_on_cold_wake() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let (scratch, config) = repository_with_format(format);
            let backup = Scratch(std::env::temp_dir().join(format!(
                "fg-node-lanes-backup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )));
            // Snapshot valid generation-1 canonical storage before mutation.
            copy_dir_recursive(&scratch.0, &backup.0);

            let limiter = Arc::new(OpenConcurrencyLimiter::new(2));
            let lanes = NodeLanes::with_limiter(
                config.clone(),
                1,
                Arc::clone(&limiter),
                Some(Duration::from_millis(1)),
                "rollback-guard-test",
            );

            // Wake at generation 1, import a real commit + ref advancing to generation >= 2,
            // restore (recording highest_acknowledged watermark), then evict to Dormant!
            let source_git = Scratch(std::env::temp_dir().join(format!(
                "fg-node-lanes-src-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )));
            fs::create_dir_all(source_git.0.join("refs/heads")).unwrap();
            fs::write(source_git.0.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
            let cfg_text = match format {
                GitHashAlgorithm::Sha1 => "[core]\nrepositoryformatversion = 0\nbare = true\n",
                GitHashAlgorithm::Sha256 => {
                    "[core]\nrepositoryformatversion = 1\nbare = true\n[extensions]\nobjectformat = sha256\n"
                }
            };
            fs::write(source_git.0.join("config"), cfg_text).unwrap();
            let write_loose = |kind: fgit_crypto::GitObjectKind, hdr: &str, body: &[u8]| {
                let id = fgit_crypto::git_object_id(format, kind, body);
                let raw = [format!("{hdr} {}\0", body.len()).as_bytes(), body].concat();
                let len = u16::try_from(raw.len()).unwrap();
                let mut z = vec![0x78, 0x01, 0x01];
                z.extend(len.to_le_bytes());
                z.extend((!len).to_le_bytes());
                z.extend(&raw);
                let (a, b) = raw.iter().fold((1_u32, 0_u32), |(a, b), byte| {
                    let a = (a + u32::from(*byte)) % 65_521;
                    (a, (b + a) % 65_521)
                });
                z.extend(((b << 16) | a).to_be_bytes());
                let hex = id.to_string();
                let dir = source_git.0.join("objects").join(&hex[..2]);
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join(&hex[2..]), z).unwrap();
                id
            };
            let blob = write_loose(
                fgit_crypto::GitObjectKind::Blob,
                "blob",
                b"hello-rollback-guard\n",
            );
            let mut tree_body = Vec::new();
            tree_body.extend_from_slice(b"100644 file.txt\0");
            tree_body.extend_from_slice(blob.as_bytes());
            let tree = write_loose(fgit_crypto::GitObjectKind::Tree, "tree", &tree_body);
            let commit_body = format!(
                "tree {tree}\nauthor Guard <g@example.invalid> 1 +0000\ncommitter Guard <g@example.invalid> 1 +0000\n\nguard\n"
            );
            let commit = write_loose(
                fgit_crypto::GitObjectKind::Commit,
                "commit",
                commit_body.as_bytes(),
            );
            fs::write(source_git.0.join("refs/heads/main"), format!("{commit}\n")).unwrap();

            let node = lanes.lease_with_cancel(&|| true).unwrap();
            let res = node
                .runtime()
                .block_on(node.import_loose_git_directory_durable_in(
                    &node.request_context(),
                    &source_git.0,
                    PrincipalId::from_bytes([0x77; 16]),
                    b"advance-gen-key",
                ))
                .unwrap();
            assert!(matches!(
                res.commands[0].terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
            lanes.restore(node).unwrap();
            assert!(
                lanes
                    .residency_stats()
                    .highest_acknowledged_generation
                    .unwrap()
                    >= 2
            );

            // Evict cleanly to Dormant (zero open handles).
            assert_eq!(lanes.evict_idle_older_than(Duration::ZERO), 1);
            assert!(lanes.is_dormant());

            // Plant a silent storage rollback to the valid generation-1 backup!
            let saved_gen2 = Scratch(std::env::temp_dir().join(format!(
                "fg-node-lanes-gen2-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )));
            copy_dir_recursive(&scratch.0, &saved_gen2.0);
            fs::remove_dir_all(&scratch.0).unwrap();
            copy_dir_recursive(&backup.0, &scratch.0);

            // Cold wake MUST FAIL CLOSED with UnavailableHighestAcknowledgedRoot!
            let err = lanes
                .lease_with_cancel(&|| true)
                .expect_err("silent rollback to older valid root must fail closed");
            assert!(
                matches!(
                    err,
                    NodeLaneRefusal::UnavailableHighestAcknowledgedRoot {
                        expected_generation,
                        observed_generation: Some(obs_gen),
                        ..
                    } if expected_generation.get() >= 2 && obs_gen.get() == 1
                ),
                "expected UnavailableHighestAcknowledgedRoot, got {err:?}"
            );
            assert_eq!(lanes.residency_stats().unavailable_root_refusals, 1);
            assert!(lanes.is_dormant());

            // Permitted twin: restore the true generation-2 storage and verify wake succeeds!
            fs::remove_dir_all(&scratch.0).unwrap();
            copy_dir_recursive(&saved_gen2.0, &scratch.0);
            let recovered = lanes
                .lease_with_cancel(&|| true)
                .expect("restored highest acknowledged root must wake cleanly");
            assert_eq!(recovered.cell_state(), CellState::Serving);
            lanes.restore(recovered).unwrap();
            lanes.close().unwrap();
        }
    }

    #[test]
    fn watermark_persist_refuses_dir_sync_failure_and_succeeds_on_retry() {
        let (scratch, config) = repository();
        let path = scratch.0.join("maintenance").join(WATERMARK_FILE_NAME);
        // Reading the watermark back checks it against the configured incarnation.
        let incarnation = config
            .resolution_input
            .map(crate::RepositoryResolutionInput::repository_incarnation_id)
            .unwrap();
        let head_id = RepositoryAuthorityHeadId::from_digest(
            DigestAlgorithmId::try_new(2).unwrap(),
            CodecVersion::new(1, 0),
            DigestBytes::try_new(&[0x55; 32]).unwrap(),
        );
        let watermark = HeadWatermark {
            generation: HeadGeneration::try_new(3).unwrap(),
            head_id,
        };
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            assert!(
                persist_watermark_atomic(&path, &config, incarnation, watermark).is_err(),
                "injected folder sync failure must refuse watermark persist"
            );
        }
        // Bump generation to 4 so the retry actually rewrites (generation 3 became visible
        // before dir sync failed, and monotonic check skips <= existing generation).
        let retry_watermark = HeadWatermark {
            generation: HeadGeneration::try_new(4).unwrap(),
            head_id,
        };
        persist_watermark_atomic(&path, &config, incarnation, retry_watermark)
            .expect("permitted twin must succeed");
        let loaded = read_persisted_watermark(&path, &config)
            .unwrap()
            .expect("persisted watermark must load");
        assert_eq!(loaded, retry_watermark);
    }
}
