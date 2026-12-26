//! Exact-head disclosure for the production upload-pack transport.
//!
//! Cumulative admission proves storage provenance, not current disclosure.
//! Derive one complete visible native graph before negotiation, then use that
//! same private proof for wants, ACKs, and pack selection. Never narrow or
//! rewrite the canonical per-decision closure or the trusted local exporter.
use super::{
    AcceptanceProfile, AdmissionUploadPackRepository, AdvertisedRef, AnyGitOid, Arc, BTreeMap,
    BTreeSet, BudgetClass, CacheBinding, CacheScope, CeiledFabricSource, Cell, FabricReadCeiling,
    GitDaemonSessionDeadline, GitHashAlgorithm, GitOid, HeadGeneration, MaterializedAdmission,
    NodeAdmissionViewRefusal, NodeGitDaemonServeRefusal, NodePackMaterializationRefusal,
    NodeRequestContext, ObjectType, OneNode, OpaqueHandle, PackError, PackLimits, PackOrderKey,
    PackRequest, PackWriteError, ParseLimits, ParsedObject, PermittedClosureTraversalSource,
    PermittedObjectClosure, PublicationBasis, RefusalCode, RwLock, UploadPackRepository,
    VerifiedFabricPackSource, WireError, WireLimits, entry_limit_error, parse_object_body,
    selected_pack_ids_and_held_with_edge_limit,
};
#[cfg(test)]
use super::{
    AdmissionContext, AdmissionLimits, AdmissionSnapshot, AtomicBool, Capabilities, Duration,
    FsqliteCx, GitDaemonSessionOutcome, GitDaemonSessionTimeout, GitDaemonSessionWorkScaling,
    GitObjectKind, IdempotencyKey, LoopbackReceiveSession, NodeConfig, NodeSmartHttpRefusal,
    Ordering, PackPlanner, PackWriteProfile, PackWriter, Packet, PathBuf, PrincipalId,
    ReceiveContext, ReceiveLimits, RefName, RefVisibility, RepositoryId, SegmentLimits, Shutdown,
    SignedPushProfile, SourceImportOrigin, SourceImportReceipt, SourceRefUpdate, TcpListener,
    TcpStream, TenantId, UploadPackVersion, V2UploadPack, ValidatedClosure,
    VerifiedFabricBlobReader, crypto_object_kind, encode_packets, git_object_id,
    permitted_object_closure_root, validate_source_import,
};
#[cfg(test)]
use super::{CanonicalBlobReader, PackPayloadSource, selected_pack_ids_and_held};
use fgit_pack::basename_path_hash;
use std::cell::RefCell;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration as StdDuration, Instant};
pub mod object_info;
mod partial_clone;
pub use partial_clone::unserved_filter_name;
mod persistence;
pub mod shallow;
pub mod tags;
pub mod warmup;

fn trace_visibility() -> bool {
    std::env::var_os("FGIT_TRACE_UPLOAD_VISIBILITY").as_deref() == Some("1".as_ref())
}

/// The default ceiling on typed edges (tree entries, commit tree and parent
/// headers, tag targets) one visible-graph proof may charge. The proof walks the
/// complete visible history, so a repository whose history passes this many
/// edges cannot be fetched until the operator raises it explicitly with
/// [`crate::NodeConfig::with_upload_visible_graph_edges`] (`--upload-max-graph-edges`).
pub const DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES: usize = 4_000_000;
/// The largest ceiling an operator may select. Each edge costs one verified
/// typed read step in the walk; this keeps one proof's work finite.
pub const MAX_UPLOAD_VISIBLE_GRAPH_EDGES: usize = 256 * 1024 * 1024;
/// The ceiling of the walks that belong to one local command or transfer and not
/// to a served fetch. The walk keeps each edge as a whole object ID with its kind,
/// path hint and name, about 60 bytes, so its memory grows with the history.
const MAX_DISCLOSURE_EDGES: usize = fgit_git_object::MAX_GRAPH_EDGES;
const DISCLOSURE_OPERATION: &str = "verify visible upload-pack graph";
const VISIBLE_PROJECTION_CACHE_SCOPE: &[u8] = b"node/upload-visibility-cache/v1";

/// Detailed reuse, session-computation, background warm-up, and single-flight
/// wait counters for [`VisibleProjectionCache`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VisibleProjectionCacheStats {
    /// Upload-pack sessions that reused a published projection (either already
    /// cached or completed by an in-flight single-flight walk).
    pub reused: u64,
    /// Upload-pack sessions that started a projection walk of their own.
    pub computed: u64,
    /// Background warm-up walks that computed and published a projection.
    pub warmed: u64,
    /// Upload-pack sessions that arrived during an in-flight walk for the same
    /// exact basis, waited for that single walk, and reused its published result.
    pub single_flight_waits: u64,
}

/// Persistence and incremental-maintenance counters for
/// [`VisibleProjectionCache`] (frankengit-ij46).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VisibleProjectionPersistenceStats {
    /// Cold-cache loads satisfied directly from a verified on-disk derived
    /// projection file at the exact requested basis and limits.
    pub persisted_hits: u64,
    /// Cold-cache loads that hydrated an earlier verified on-disk derived
    /// projection file to seed an incremental or seeded walk after a push.
    pub persisted_seeds: u64,
    /// Verified projections written atomically to the derived-index file.
    pub persisted_writes: u64,
    /// Advances proved by the delta walk, optionally following a bounded
    /// number of cached ancestry edges instead of rebuilding the graph.
    pub incremental_deltas: u64,
    /// Projections computed via a full (unseeded or seeded) graph walk.
    pub full_walks: u64,
}

#[cfg(test)]
type WalkHook = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug)]
enum InFlightState {
    Running,
    Published(Arc<VisibleProjection>),
    Failed,
}

#[derive(Debug)]
struct InFlightSlot {
    key: StoredKey,
    state: Mutex<InFlightState>,
    ready: Condvar,
}

impl InFlightSlot {
    const fn new(key: StoredKey) -> Self {
        Self {
            key,
            state: Mutex::new(InFlightState::Running),
            ready: Condvar::new(),
        }
    }
}

enum ProjectionClaim<'a> {
    Hit(Arc<VisibleProjection>),
    Wait(Arc<InFlightSlot>),
    Lead(InFlightGuard<'a>),
}

enum WaitOutcome {
    Published(Arc<VisibleProjection>),
    Failed,
    Interrupted,
}

struct InFlightGuard<'a> {
    cache: &'a VisibleProjectionCache,
    slot: Arc<InFlightSlot>,
    finished: bool,
}

impl InFlightGuard<'_> {
    fn finish_ok(mut self, projection: Arc<VisibleProjection>, is_warmup: bool) {
        let mut in_flight = self
            .cache
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.cache.publish(Arc::clone(&projection));
        if is_warmup {
            self.cache.warmed.fetch_add(1, AtomicOrdering::Relaxed);
        }
        in_flight.retain(|existing| !Arc::ptr_eq(existing, &self.slot));
        {
            let mut state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *state = InFlightState::Published(projection);
        }
        drop(in_flight);
        self.slot.ready.notify_all();
        self.finished = true;
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let mut in_flight = self
            .cache
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        in_flight.retain(|existing| !Arc::ptr_eq(existing, &self.slot));
        {
            let mut state = self
                .slot
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *state = InFlightState::Failed;
        }
        drop(in_flight);
        self.slot.ready.notify_all();
    }
}

// When an idle projection donates its tables, remember its generation even
// if the new walk stops. A late older leader must not publish into the gap
// or replace a newer checkpoint. The marker never satisfies a cache read.
#[derive(Default)]
enum ProjectionSlot {
    #[default]
    Empty,
    Published(Arc<VisibleProjection>),
    Retired(HeadGeneration),
}

impl ProjectionSlot {
    const fn as_ref(&self) -> Option<&Arc<VisibleProjection>> {
        match self {
            Self::Published(projection) => Some(projection),
            Self::Empty | Self::Retired(_) => None,
        }
    }

    fn generation(&self) -> Option<HeadGeneration> {
        match self {
            Self::Published(projection) => projection.generation(),
            Self::Retired(generation) => Some(*generation),
            Self::Empty => None,
        }
    }
}

/// One reusable visible projection, shared by the service children opened
/// from one configuration (frankengit-8g42, frankengit-bwhf).
///
/// `project_visible_graph` reads every visible commit, tree and tag and every
/// blob header, so before this cache every ls-remote, fetch and clone of a long
/// history paid for the whole history even when the head had not moved. The
/// projection is a pure function of the materialization's exact authenticated
/// basis (its repository, head identity and generation, as a [`CacheBinding`]),
/// the advertised roots, and the object format and limits it was computed
/// under; an entry is reused only when all of them match. It never selects objects or grants disclosure on its own: every
/// session still materializes and authenticates its own basis first, wants and
/// packs are still checked against it, and a refused or deadline-cut
/// projection is never stored. Losing the entry only costs a recomputation.
/// Every history-sized membership, object-fact and packing-hint allocation is
/// shared immutably with matching sessions. Adapters retain their own deadline
/// proofs; selecting a graph no longer copies its complete membership twice.
///
/// Concurrent callers for the exact same basis share one in-flight walk
/// (single-flight per basis), each bounded by its own deadline and liveness;
/// callers for a different basis or stricter limits proceed independently.
#[derive(Default)]
pub struct VisibleProjectionCache {
    entry: RwLock<ProjectionSlot>,
    in_flight: Mutex<Vec<Arc<InFlightSlot>>>,
    persist_write_lock: Mutex<()>,
    reused: AtomicU64,
    computed: AtomicU64,
    warmed: AtomicU64,
    single_flight_waits: AtomicU64,
    persisted_hits: AtomicU64,
    persisted_seeds: AtomicU64,
    persisted_writes: AtomicU64,
    incremental_deltas: AtomicU64,
    full_walks: AtomicU64,
    head_change_epoch: AtomicU64,
    #[cfg(test)]
    walk_hook: RwLock<Option<WalkHook>>,
    #[cfg(test)]
    wait_entered_hook: RwLock<Option<WalkHook>>,
}

impl std::fmt::Debug for VisibleProjectionCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VisibleProjectionCache")
            .field("stats", &self.detailed_stats())
            .field("persistence_stats", &self.persistence_stats())
            .field("head_change_epoch", &self.head_change_epoch())
            .finish_non_exhaustive()
    }
}

impl VisibleProjectionCache {
    /// Sessions that reused the entry, and sessions that computed one.
    pub fn stats(&self) -> (u64, u64) {
        (
            self.reused.load(AtomicOrdering::Relaxed),
            self.computed.load(AtomicOrdering::Relaxed),
        )
    }

    /// Detailed counters separating background warm-ups and single-flight waits
    /// from direct client session computations.
    pub fn detailed_stats(&self) -> VisibleProjectionCacheStats {
        VisibleProjectionCacheStats {
            reused: self.reused.load(AtomicOrdering::Relaxed),
            computed: self.computed.load(AtomicOrdering::Relaxed),
            warmed: self.warmed.load(AtomicOrdering::Relaxed),
            single_flight_waits: self.single_flight_waits.load(AtomicOrdering::Relaxed),
        }
    }

    /// Detailed persistence and incremental-update counters (frankengit-ij46).
    pub fn persistence_stats(&self) -> VisibleProjectionPersistenceStats {
        VisibleProjectionPersistenceStats {
            persisted_hits: self.persisted_hits.load(AtomicOrdering::Relaxed),
            persisted_seeds: self.persisted_seeds.load(AtomicOrdering::Relaxed),
            persisted_writes: self.persisted_writes.load(AtomicOrdering::Relaxed),
            incremental_deltas: self.incremental_deltas.load(AtomicOrdering::Relaxed),
            full_walks: self.full_walks.load(AtomicOrdering::Relaxed),
        }
    }

    fn record_persisted_hit(&self) {
        self.persisted_hits.fetch_add(1, AtomicOrdering::Relaxed);
    }

    fn record_persisted_seed(&self) {
        self.persisted_seeds.fetch_add(1, AtomicOrdering::Relaxed);
    }

    fn record_persisted_write(&self) {
        self.persisted_writes.fetch_add(1, AtomicOrdering::Relaxed);
    }

    fn record_incremental_delta(&self) {
        self.incremental_deltas
            .fetch_add(1, AtomicOrdering::Relaxed);
    }

    fn record_full_walk(&self) {
        self.full_walks.fetch_add(1, AtomicOrdering::Relaxed);
    }

    fn is_current_generation(&self, generation: HeadGeneration) -> bool {
        self.entry
            .read()
            .ok()
            .and_then(|entry| entry.generation())
            .is_none_or(|current| current <= generation)
    }

    /// Notify background warm-up owners sharing this cache that the repository
    /// authority head advanced.
    pub(crate) fn notify_head_changed(&self) {
        self.head_change_epoch.fetch_add(1, AtomicOrdering::AcqRel);
    }

    pub(crate) fn head_change_epoch(&self) -> u64 {
        self.head_change_epoch.load(AtomicOrdering::Acquire)
    }

    /// Wake any single-flight waiters promptly (used when a listener begins
    /// draining so a warm-up waiting on a client walk exits without waiting for
    /// the poll timeout).
    pub(crate) fn wake_waiters(&self) {
        let slots: Vec<Arc<InFlightSlot>> = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for slot in slots {
            slot.ready.notify_all();
        }
    }

    #[cfg(test)]
    pub(crate) fn set_walk_hook(&self, hook: Option<WalkHook>) {
        *self
            .walk_hook
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn walk_hook(&self) -> Option<WalkHook> {
        self.walk_hook
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone))
    }

    #[cfg(test)]
    pub(crate) fn set_wait_entered_hook(&self, hook: Option<WalkHook>) {
        *self
            .wait_entered_hook
            .write()
            .unwrap_or_else(PoisonError::into_inner) = hook;
    }

    #[cfg(test)]
    fn notify_wait_entered(&self) {
        let hook = self
            .wait_entered_hook
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(Arc::clone));
        if let Some(hook) = hook {
            hook();
        }
    }

    fn lookup_cached(&self, key: &ProjectionKey<'_>) -> Option<Arc<VisibleProjection>> {
        // A poisoned lock only loses the reuse; the session recomputes.
        self.entry.read().ok().and_then(|entry| {
            entry
                .as_ref()
                .filter(|projection| projection.matches(key))
                .map(Arc::clone)
        })
    }

    /// Atomically look up a matching cached projection, join an identical
    /// in-flight walk, or claim leadership for a new walk.
    ///
    /// Lock hierarchy is always `in_flight` -> `entry` -> `slot.state`.
    fn claim(&self, key: &ProjectionKey<'_>, is_warmup: bool) -> ProjectionClaim<'_> {
        let mut in_flight = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = self.lookup_cached(key) {
            if !is_warmup {
                self.reused.fetch_add(1, AtomicOrdering::Relaxed);
            }
            return ProjectionClaim::Hit(found);
        }
        if let Some(existing) = in_flight.iter().find(|slot| slot.key.matches(key)) {
            return ProjectionClaim::Wait(Arc::clone(existing));
        }
        let slot = Arc::new(InFlightSlot::new(StoredKey::from_projection_key(key)));
        in_flight.push(Arc::clone(&slot));
        if !is_warmup {
            self.computed.fetch_add(1, AtomicOrdering::Relaxed);
        }
        ProjectionClaim::Lead(InFlightGuard {
            cache: self,
            slot,
            finished: false,
        })
    }

    fn wait_for_slot(
        &self,
        slot: &InFlightSlot,
        is_warmup: bool,
        live: &dyn Fn() -> bool,
    ) -> WaitOutcome {
        const WAIT_SLICE: StdDuration = StdDuration::from_millis(5);
        #[cfg(test)]
        self.notify_wait_entered();
        let mut state = slot.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match &*state {
                InFlightState::Published(projection) => {
                    if !live() {
                        return WaitOutcome::Interrupted;
                    }
                    if !is_warmup {
                        self.reused.fetch_add(1, AtomicOrdering::Relaxed);
                        self.single_flight_waits
                            .fetch_add(1, AtomicOrdering::Relaxed);
                    }
                    return WaitOutcome::Published(Arc::clone(projection));
                }
                InFlightState::Failed => return WaitOutcome::Failed,
                InFlightState::Running => {
                    if !live() {
                        return WaitOutcome::Interrupted;
                    }
                    let (next, _) = slot
                        .ready
                        .wait_timeout(state, WAIT_SLICE)
                        .unwrap_or_else(PoisonError::into_inner);
                    state = next;
                }
            }
        }
    }

    /// The current entry, at any basis and roots, when it was computed under
    /// the same object format and limits: its per-object facts seed the next
    /// walk (slice 2). Facts describe content-addressed objects, so they hold
    /// at every basis; the walk re-applies every check and budget itself.
    fn seed(&self, key: &ProjectionKey<'_>) -> Option<Arc<VisibleProjection>> {
        self.entry.read().ok().and_then(|entry| {
            entry
                .as_ref()
                .filter(|projection| projection.same_terms(key))
                .map(Arc::clone)
        })
    }

    // Called only after admission and reachability have been proved. Avoid
    // taking the cache offline for a reader, a competing seed or a disk load.
    // Counts are an optimization only. The consuming merge still uses
    // try_unwrap and copy-on-write for every independently pinned table.
    fn retire_idle_seed(&self, seed: &Arc<VisibleProjection>, next: HeadGeneration) {
        let Some(generation) = seed.generation().filter(|g| *g < next) else {
            return;
        };
        let Ok(mut entry) = self.entry.try_write() else {
            return;
        };
        if entry.as_ref().is_some_and(|old| Arc::ptr_eq(old, seed))
            && Arc::strong_count(seed) == 2
            && Arc::strong_count(&seed.closure) == 1
            && Arc::strong_count(&seed.objects) == 1
        {
            // The caller owns the other reference, so no tables are dropped
            // or modified under the lock. A stopped merge costs a cache miss.
            *entry = ProjectionSlot::Retired(generation);
        }
    }

    fn publish(&self, projection: Arc<VisibleProjection>) {
        let Ok(mut entry) = self.entry.write() else {
            return;
        };
        // A late session at an older basis must not displace a newer entry.
        let Some(generation) = projection.generation() else {
            return;
        };
        if entry
            .generation()
            .is_none_or(|current| current <= generation)
        {
            *entry = ProjectionSlot::Published(projection);
        }
    }
}

/// Everything a cached projection was computed from.
struct ProjectionKey<'a> {
    binding: CacheBinding,
    format: GitHashAlgorithm,
    limits: &'a PackLimits,
    maximum_object_bytes: usize,
    /// The edge ceiling the projection was proven under: a projection proven
    /// under a higher ceiling is not reused where a lower one applies.
    max_edges: usize,
    roots: &'a [GitOid],
}

// A completed walk from a single distinct advertised tip proved that
// every member is reachable from it. A checked monotone advance preserves
// the entire old set and adds exactly the delta keys. Keep at most one
// such difference, never an old projection or a chain of predecessors.
#[derive(Debug)]
struct SingleTip {
    tip: GitOid,
    /// Visibility charge including gitlinks, or the ceiling under which
    /// a complete selection walk succeeded after restore.
    edge_bound: usize,
    change: Option<TipChange>,
}

#[derive(Debug)]
struct TipChange {
    base: GitOid,
    added: Vec<GitOid>,
}

impl SingleTip {
    fn walked(mut roots: impl ExactSizeIterator<Item = GitOid>, edge_bound: usize) -> Option<Self> {
        // A branch and its symbolic HEAD may advertise the same ID.
        if roots.len() > INDEX_CHECKPOINT_STRIDE {
            return None;
        }
        let tip = roots.next()?;
        if roots.any(|id| id != tip) {
            return None;
        }
        Some(Self {
            tip,
            edge_bound,
            change: None,
        })
    }

    fn advance(&self, roots: &[GitOid], delta: &ProjectionDelta) -> Option<Self> {
        let mut next = Self::walked(roots.iter().copied(), delta.totals.total_edges)?;
        // Bound both memory and work between the merge's cancellation polls.
        if delta.objects.len() <= INDEX_CHECKPOINT_STRIDE && delta.objects.contains_key(&next.tip) {
            let mut added = Vec::new();
            if added.try_reserve_exact(delta.objects.len()).is_ok() {
                added.extend(delta.objects.keys().copied());
                next.change = Some(TipChange {
                    base: self.tip,
                    added,
                });
            }
        }
        Some(next)
    }
}

/// The session-independent part of a [`VisibleUploadPack`].
#[derive(Debug)]
struct VisibleProjection {
    /// `None` only when no cache key could be built; such a projection is
    /// used by its own session and never published.
    key: Option<StoredKey>,
    /// Shared only by sessions pinned to these immutable tables. Empty on
    /// disk restore until a complete selection independently walks the tip.
    single_tip: Arc<OnceLock<SingleTip>>,
    closure: Arc<PermittedObjectClosure>,
    tag_targets: Arc<BTreeMap<GitOid, GitOid>>,
    path_hashes: Arc<BTreeMap<GitOid, u64>>,
    objects: Arc<BTreeMap<GitOid, partial_clone::FilterObject>>,
    facts: Arc<BTreeMap<GitOid, WalkFacts>>,
    totals: WalkTotals,
    /// Write scheduling only. A concurrent delta that beats the first
    /// completed save sees no checkpoint and conservatively writes its own.
    checkpoint: std::sync::OnceLock<persistence::Checkpoint>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct StoredKey {
    binding: CacheBinding,
    format: GitHashAlgorithm,
    limits: PackLimits,
    maximum_object_bytes: usize,
    max_edges: usize,
    roots: Vec<GitOid>,
}

impl StoredKey {
    fn from_projection_key(key: &ProjectionKey<'_>) -> Self {
        Self {
            binding: key.binding,
            format: key.format,
            limits: key.limits.clone(),
            maximum_object_bytes: key.maximum_object_bytes,
            max_edges: key.max_edges,
            roots: key.roots.to_vec(),
        }
    }

    fn matches(&self, key: &ProjectionKey<'_>) -> bool {
        self.same_terms(key) && self.binding == key.binding && self.roots == key.roots
    }

    fn same_terms(&self, key: &ProjectionKey<'_>) -> bool {
        self.format == key.format
            && self.limits == *key.limits
            && self.maximum_object_bytes == key.maximum_object_bytes
            && self.max_edges == key.max_edges
    }
}

impl VisibleProjection {
    fn new(key: Option<&ProjectionKey<'_>>, graph: VisibleGraph) -> Self {
        let VisibleGraph {
            closure,
            tag_targets,
            objects,
            path_hashes,
            facts,
            totals,
        } = graph;
        Self {
            key: key.map(StoredKey::from_projection_key),
            single_tip: Arc::new(
                key.and_then(|key| {
                    SingleTip::walked(key.roots.iter().copied(), totals.total_edges)
                })
                .map(OnceLock::from)
                .unwrap_or_default(),
            ),
            closure: Arc::new(closure),
            tag_targets: Arc::new(tag_targets),
            path_hashes: Arc::new(path_hashes),
            objects: Arc::new(objects),
            facts: Arc::new(facts),
            totals,
            checkpoint: std::sync::OnceLock::new(),
        }
    }

    fn matches(&self, key: &ProjectionKey<'_>) -> bool {
        self.key.as_ref().is_some_and(|stored| stored.matches(key))
    }

    fn same_terms(&self, key: &ProjectionKey<'_>) -> bool {
        self.key
            .as_ref()
            .is_some_and(|stored| stored.same_terms(key))
    }

    fn memo(&self) -> ProjectionMemo<'_> {
        ProjectionMemo {
            objects: &self.objects,
            facts: &self.facts,
        }
    }

    fn generation(&self) -> Option<HeadGeneration> {
        self.key.as_ref().map(|stored| stored.binding.generation())
    }
}

/// Constructible only after the entire selected graph has been checked:
/// every commit, tree and tag body is read and native-verified, and every blob
/// reached through a typed edge is checked by kind and exact size from its
/// stored envelope. A blob body is verified when a pack selects it, never
/// disclosed unverified. The aggregate read budget therefore counts commit,
/// tree and tag bytes; packs charge blob bytes (frankengit-8xyq).
/// The derived set is not an RCR root; when persisted as a disposable derived
/// index (frankengit-ij46), it never decides disclosure on its own and is
/// rebuilt from canonical authority whenever missing, corrupt, or stale.
pub struct VisibleUploadPack {
    basis: PublicationBasis,
    single_tip: Arc<OnceLock<SingleTip>>,
    closure: Arc<PermittedObjectClosure>,
    repository: AdmissionUploadPackRepository,
    pub(super) tags: tags::TagProjection,
    objects: Arc<BTreeMap<GitOid, partial_clone::FilterObject>>,
    /// Exact local tree names from verified bodies, shared with the projection.
    /// No complete paths or per-request copies are retained here.
    facts: Arc<BTreeMap<GitOid, WalkFacts>>,
    /// One deterministic ordering hint per named visible object. These never
    /// authorize membership or retain names; body verification still governs
    /// every selected object. Unnamed roots retain the zero hint.
    path_hashes: Arc<BTreeMap<GitOid, u64>>,
    /// Configured visible-graph edge ceiling that admitted this projection
    /// (`--upload-max-graph-edges`), reused by want/have closure selection
    /// so graphs admitted above `PackLimits::max_entries` do not false-refuse
    /// during selection (frankengit-s1sk).
    max_edges: usize,
}

impl VisibleUploadPack {
    /// Use only reachability already proved by this immutable projection.
    /// Any uncertainty takes the ordinary bounded walks, including their
    /// exact refusal order when an envelope is too small.
    fn select_single_tip(
        &self,
        request: &PackRequest,
        limits: &PackLimits,
        source: &impl PermittedClosureTraversalSource,
    ) -> Result<Option<SingleTipSelection>, NodePackMaterializationRefusal> {
        let Some(proof) = self.single_tip.get() else {
            return Ok(None);
        };
        let members = self.closure.objects();
        let bounds = super::ClosureTraversalLimits::from(limits);
        if request.wants.as_slice() != [proof.tip]
            || proof.tip.algorithm() != source.object_format()
            || !members.contains(&proof.tip)
            || request.filter.is_some()
            || request.haves.len() > INDEX_CHECKPOINT_STRIDE
            || members.len() > bounds.unique_nodes.min(bounds.frontier)
            || proof.edge_bound > self.max_edges
        {
            return Ok(None);
        }
        if request.haves.is_empty() {
            // The only requested tip reaches every member. Copy the same
            // ordered IDs as the walk without rebuilding its visited set.
            source.selection_checkpoint()?;
            let mut selected = Vec::new();
            selected.try_reserve_exact(members.len()).map_err(|_| {
                PackWriteError::from(PackError::AllocationFailed {
                    requested: members.len(),
                })
            })?;
            for &id in members {
                source.selection_checkpoint()?;
                selected.push(id);
            }
            return Ok(Some((selected, BTreeSet::new())));
        }
        let Some(change) = &proof.change else {
            return Ok(None);
        };
        // A have in the delta can exclude more than the old graph. Other
        // haves are either already in that graph or outside disclosure.
        let mut held_base = false;
        for have in &request.haves {
            source.selection_checkpoint()?;
            if change.added.binary_search(have).is_ok() {
                return Ok(None);
            }
            held_base |= *have == change.base;
        }
        if !held_base {
            return Ok(None);
        }
        // Preserve the complete held set for thin-pack and custody checks.
        // Both inputs are immutable and in native ID order.
        let mut held = BTreeSet::new();
        let mut added = change.added.iter().copied().peekable();
        for &id in members {
            source.selection_checkpoint()?;
            if added.next_if_eq(&id).is_none() {
                held.insert(id);
            }
        }
        if added.next().is_some() || !held.contains(&change.base) {
            return Ok(None);
        }
        source.selection_checkpoint()?;
        let mut selected = Vec::new();
        selected
            .try_reserve_exact(change.added.len())
            .map_err(|_| {
                PackWriteError::from(PackError::AllocationFailed {
                    requested: change.added.len(),
                })
            })?;
        selected.extend_from_slice(&change.added);
        Ok(Some((selected, held)))
    }

    /// Selects once over the verified graph, then counts the final pack's exact
    /// object bytes. Sparse filters may read their bounded authorized pattern
    /// blobs; no selected pack body is read by this preparation.
    pub(super) fn prepare_selection(
        &self,
        request: &PackRequest,
        limits: &PackLimits,
        buffered_object_bytes: usize,
        load_pattern: &mut partial_clone::PatternLoader<'_>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(Vec<PackOrderKey>, BTreeSet<GitOid>, usize), NodePackMaterializationRefusal> {
        let trace_start = trace_visibility().then(Instant::now);
        let shallow = shallow::requested(request);
        let mut reused = false;
        let (mut ids, held) = if shallow {
            (Vec::new(), BTreeSet::new())
        } else {
            let source = PreparedGraphSelection {
                format: self.repository.object_format,
                objects: &self.objects,
                live: RefCell::new(&mut *live),
            };
            match self.select_single_tip(request, limits, &source)? {
                Some(selection) => {
                    reused = true;
                    selection
                }
                None => selected_pack_ids_and_held_with_edge_limit(
                    &source,
                    &self.closure,
                    Some(&request.wants),
                    &request.haves,
                    limits,
                    self.max_edges,
                )?,
            }
        };
        // Before any partial-clone restoration or tag expansion, an
        // ordinary walk yields distinct members of this exact closure.
        // Equal cardinality therefore excludes disconnected members.
        let walked_all = !shallow
            && request.filter.is_none()
            && request.haves.is_empty()
            && ids.len() == self.closure.objects().len();
        self.select_partial(&mut ids, request, limits, load_pattern, live)?;
        if request.options.include_tag() {
            self.tags.extend_selected(&mut ids, limits, live)?;
        }
        let mut keys = Vec::new();
        keys.try_reserve_exact(ids.len()).map_err(|_| {
            PackWriteError::from(PackError::AllocationFailed {
                requested: ids.len(),
            })
        })?;
        let mut expanded_bytes = 0_usize;
        for id in ids {
            if !live() {
                return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
            }
            let object = self
                .objects
                .get(&id)
                .ok_or(PackWriteError::MissingCanonicalObject(id))?;
            NodePackMaterializationRefusal::check_selected_size(
                object.kind,
                object.size,
                limits.max_object_bytes,
                buffered_object_bytes,
            )?;
            expanded_bytes = expanded_bytes.checked_add(object.size).ok_or_else(|| {
                PackWriteError::from(PackError::IntegerOverflow {
                    context: "selected upload expanded bytes",
                })
            })?;
            keys.push(PackOrderKey {
                id,
                object_type: object.kind,
                recency: 0,
                path_hash: self.path_hash_of(&id),
            });
        }
        // Complete the bounded metadata pass so the refusal reports the actual
        // selected total, rather than the first object that crosses the limit.
        if expanded_bytes > limits.max_total_expanded_bytes {
            return Err(PackWriteError::from(PackError::TotalExpandedLimit {
                actual: expanded_bytes,
                limit: limits.max_total_expanded_bytes,
            })
            .into());
        }
        // Source adapters look up metadata by identity without retaining a
        // second map. The writer independently applies its frozen pack order.
        keys.sort_unstable_by_key(|key| key.id);
        // Publish only after all selection checks succeed. A racing reader
        // can only establish the same result for this immutable projection.
        if walked_all
            && self.single_tip.get().is_none()
            && let [want] = request.wants.as_slice()
            && let Some(proof) = SingleTip::walked(
                self.repository.advertised_refs().iter().map(|r| r.oid),
                self.max_edges,
            )
            && proof.tip == *want
        {
            let _ = self.single_tip.set(proof);
        }
        if let Some(start) = trace_start {
            let state = match (shallow, reused, request.haves.is_empty()) {
                (true, _, _) => "shallow",
                (_, false, _) => "walk",
                (_, true, true) => "tip",
                (_, true, false) => "change",
            };
            eprintln!(
                "{{\"type\":\"upload_visibility_selection\",\"state\":\"{state}\",\"elapsed_us\":{},\"selected\":{},\"held\":{},\"expanded_bytes\":{expanded_bytes}}}",
                start.elapsed().as_micros(),
                keys.len(),
                held.len()
            );
        }
        Ok((keys, held, expanded_bytes))
    }

    pub(super) fn select_partial(
        &self,
        ids: &mut Vec<GitOid>,
        request: &PackRequest,
        limits: &PackLimits,
        load_pattern: &mut partial_clone::PatternLoader<'_>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), NodePackMaterializationRefusal> {
        if !shallow::requested(request) {
            return partial_clone::apply_selection_with_sparse(
                &self.objects,
                &self.facts,
                self.repository.advertised_refs(),
                ids,
                request,
                limits,
                load_pattern,
                live,
            );
        }
        let mut selected = shallow::select(&self.objects, request, limits, live)?;
        // History has already been clipped and validated. Reuse the existing
        // partial-clone engine for omission predicates and explicit lazy roots.
        let mut filtered = request.clone();
        filtered.options = filtered.options.with_deepen_relative(false);
        filtered.shallows.clear();
        filtered.deepen = None;
        filtered.deepen_since = None;
        filtered.deepen_not.clear();
        partial_clone::apply_selection_with_sparse(
            &self.objects,
            &self.facts,
            self.repository.advertised_refs(),
            &mut selected,
            &filtered,
            limits,
            load_pattern,
            live,
        )?;
        *ids = selected;
        Ok(())
    }

    pub(super) const fn repository(&self) -> &AdmissionUploadPackRepository {
        &self.repository
    }

    /// The verified kind of a visible object, which orders a streamed pack
    /// before any body is read (frankengit-8xyq).
    pub(super) fn kind_of(&self, id: &GitOid) -> Option<ObjectType> {
        self.objects.get(id).map(|object| object.kind)
    }

    /// A packing hint from verified visible tree metadata, never authority.
    pub(super) fn path_hash_of(&self, id: &GitOid) -> u64 {
        self.path_hashes.get(id).copied().unwrap_or(0)
    }

    /// Configured graph-edge ceiling for this visible upload-pack view.
    pub(super) const fn max_edges(&self) -> usize {
        self.max_edges
    }

    /// Pack selection over this proof's verified graph (frankengit-8xyq).
    /// `source` supplies the object format and liveness checkpoints only.
    pub(super) fn selection_source<'a, S>(&'a self, source: &'a S) -> VisibleGraphSelection<'a, S> {
        VisibleGraphSelection {
            objects: &self.objects,
            source,
        }
    }

    pub(super) fn closure_for(
        &self,
        materialized: &MaterializedAdmission,
    ) -> Result<&PermittedObjectClosure, NodePackMaterializationRefusal> {
        if self.basis != *materialized.basis() {
            return Err(disclosure_refusal(RefusalCode::AuthorityReceiptStale));
        }
        Ok(&self.closure)
    }
}

/// The disclosure graph is already verified. Preflight needs its edges and a
/// Transfer checkpoint, never a body-capable fabric source.
struct PreparedGraphSelection<'a, F> {
    format: GitHashAlgorithm,
    objects: &'a BTreeMap<GitOid, partial_clone::FilterObject>,
    live: RefCell<&'a mut F>,
}

impl<F: FnMut() -> bool> PermittedClosureTraversalSource for PreparedGraphSelection<'_, F> {
    fn object_format(&self) -> GitHashAlgorithm {
        self.format
    }

    fn selection_checkpoint(&self) -> Result<(), PackWriteError> {
        if (self.live.borrow_mut())() {
            Ok(())
        } else {
            Err(PackError::DeadlineExceeded.into())
        }
    }

    fn references(&self, id: &GitOid) -> Result<impl IntoIterator<Item = GitOid>, PackWriteError> {
        self.selection_checkpoint()?;
        graph_references(self.objects, id)
    }
}

/// Read each edge only as the bounded selection walk advances. In
/// particular, a refusal partway through a wide tree leaves its tail alone.
fn graph_references<'a>(
    objects: &'a BTreeMap<GitOid, partial_clone::FilterObject>,
    id: &GitOid,
) -> Result<impl Iterator<Item = GitOid> + 'a, PackWriteError> {
    let object = objects
        .get(id)
        .ok_or(PackWriteError::MissingCanonicalObject(*id))?;
    Ok(object.edges.iter().map(|(child, _)| *child))
}

#[cfg(test)]
struct HookedVisibilitySource<'a, S> {
    inner: &'a S,
    hook: Option<&'a WalkHook>,
}

#[cfg(test)]
impl<S: VisibilitySource> VisibilitySource for HookedVisibilitySource<'_, S> {
    fn advise_pending(&self, pending: &mut BTreeMap<GitOid, bool>) {
        self.inner.advise_pending(pending);
    }

    fn format(&self) -> GitHashAlgorithm {
        self.inner.format()
    }

    fn parse_limits(&self) -> ParseLimits {
        self.inner.parse_limits()
    }

    fn checkpoint(&self) -> Result<(), NodePackMaterializationRefusal> {
        self.inner.checkpoint()?;
        if let Some(hook) = self.hook {
            hook();
            self.inner.checkpoint()?;
        }
        Ok(())
    }

    fn load(&self, id: GitOid) -> Result<(ObjectType, Vec<u8>), NodePackMaterializationRefusal> {
        self.inner.load(id)
    }

    fn load_header(
        &self,
        id: GitOid,
    ) -> Result<(ObjectType, usize), NodePackMaterializationRefusal> {
        self.inner.load_header(id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WarmupOutcome {
    Warmed {
        objects: usize,
        generation: HeadGeneration,
    },
    Reused {
        objects: usize,
        generation: HeadGeneration,
    },
}

impl OneNode {
    pub(super) fn prepare_visible_upload_pack(
        &self,
        request: &NodeRequestContext,
        materialized: &MaterializedAdmission,
        limits: &WireLimits,
        deadline: &GitDaemonSessionDeadline,
    ) -> Result<VisibleUploadPack, NodeGitDaemonServeRefusal> {
        self.prepare_visible_upload_pack_while(request, materialized, limits, deadline, &|| true)
    }

    pub(super) fn prepare_visible_upload_pack_while(
        &self,
        request: &NodeRequestContext,
        materialized: &MaterializedAdmission,
        limits: &WireLimits,
        deadline: &GitDaemonSessionDeadline,
        peer_alive: &dyn Fn() -> bool,
    ) -> Result<VisibleUploadPack, NodeGitDaemonServeRefusal> {
        let (mut repository, projection, tags, _) = self.resolve_visible_projection_while(
            request,
            materialized,
            limits,
            deadline,
            peer_alive,
            false,
        )?;
        // All history-sized indexes are frozen by the completed walk. Each
        // session pins those same allocations after its own basis/roots/limits
        // match, rather than copying the full membership twice and the path
        // hints once even for a metadata-only or up-to-date fetch.
        let closure = Arc::clone(&projection.closure);
        repository = repository.with_shared_closure_objects(Arc::clone(&closure));
        repository.tag_peels = tags.peels.clone();
        let objects = Arc::clone(&projection.objects);
        repository.object_info_proof = Some(object_info::ObjectInfoProof::new(
            Arc::clone(&objects),
            deadline.clone(),
        ));
        repository.shallow_proof = Some(shallow::ShallowProof::new(
            Arc::clone(&objects),
            self.selected_pack_limits.clone(),
            deadline.clone(),
        ));
        repository.ref_in_want_deadline = Some(deadline.clone());
        // The graph proof and ordinary negotiation deadline exist regardless
        // of optional command enablement. Apply this service's ceilings only
        // to its request-local adapter, after any shared projection lookup.
        repository.ref_in_want_enabled = self.service_config.upload_pack_ref_in_want_enabled();
        repository.object_info_enabled = self.service_config.upload_pack_object_info_enabled();
        Ok(VisibleUploadPack {
            basis: materialized.basis().clone(),
            single_tip: Arc::clone(&projection.single_tip),
            closure,
            repository,
            tags,
            objects,
            facts: Arc::clone(&projection.facts),
            path_hashes: Arc::clone(&projection.path_hashes),
            max_edges: self.service_config.upload_visible_graph_edges,
        })
    }

    /// Background warm-up entry point: proves and publishes the exact-head
    /// visible projection under the same budgets, ceilings, tag verification,
    /// and single-flight coordination as a client upload-pack session
    /// (frankengit-bwhf). A refused or cancelled warm-up publishes nothing.
    pub(crate) fn warm_visible_upload_pack_while(
        &self,
        request: &NodeRequestContext,
        materialized: &MaterializedAdmission,
        limits: &WireLimits,
        deadline: &GitDaemonSessionDeadline,
        peer_alive: &dyn Fn() -> bool,
    ) -> Result<WarmupOutcome, NodeGitDaemonServeRefusal> {
        let (_, projection, _, computed_now) = self.resolve_visible_projection_while(
            request,
            materialized,
            limits,
            deadline,
            peer_alive,
            true,
        )?;
        let objects = projection.objects.len();
        let generation = materialized.basis().generation();
        Ok(if computed_now {
            WarmupOutcome::Warmed {
                objects,
                generation,
            }
        } else {
            WarmupOutcome::Reused {
                objects,
                generation,
            }
        })
    }

    fn resolve_visible_projection_while(
        &self,
        request: &NodeRequestContext,
        materialized: &MaterializedAdmission,
        limits: &WireLimits,
        deadline: &GitDaemonSessionDeadline,
        peer_alive: &dyn Fn() -> bool,
        is_warmup: bool,
    ) -> Result<
        (
            AdmissionUploadPackRepository,
            Arc<VisibleProjection>,
            tags::TagProjection,
            bool,
        ),
        NodeGitDaemonServeRefusal,
    > {
        deadline.check(DISCLOSURE_OPERATION)?;
        let repository = AdmissionUploadPackRepository::from_snapshot(
            materialized.snapshot(),
            self.object_format,
            limits,
        )
        .map_err(NodeAdmissionViewRefusal::from)?;
        let exhaustion = Cell::new(None);
        let live = || !deadline.expired() && peer_alive();
        let wait_live =
            || !deadline.expired() && peer_alive() && !request.authority().is_cancel_requested();
        let maximum_object_bytes = self
            .selected_pack_limits
            .max_object_bytes
            .min(usize::try_from(self.max_object_bytes).unwrap_or(usize::MAX));
        let source = VerifiedFabricPackSource {
            fabric: &self.fabric,
            object_format: self.object_format,
            maximum_object_bytes,
            database_context: request.authority(),
            database_exhaustion: &exhaustion,
            session_is_live: Some(&live),
        };
        let ceiling = FabricReadCeiling::for_upload(self, request.authority(), deadline);
        let ceiled = CeiledFabricSource {
            inner: &source,
            ceiling: ceiling.as_ref(),
        };
        let cache = &self.service_config.upload_visibility_cache;
        #[cfg(test)]
        let walk_hook = cache.walk_hook();
        #[cfg(test)]
        let source = HookedVisibilitySource {
            inner: &ceiled,
            hook: walk_hook.as_ref(),
        };
        #[cfg(not(test))]
        let source = ceiled;
        let roots = repository
            .advertised_refs()
            .iter()
            .map(|reference| reference.oid)
            .collect::<Vec<_>>();
        let persistence_scope = persistence::PersistenceScope {
            tenant_id: self.tenant_id,
            repository_id: self.repository_id,
            incarnation_id: self.repository_incarnation_id,
        };
        let persist_enabled = self.service_config.persistent_upload_visibility();
        // The binding names the exact authenticated basis this session
        // materialized; the scope cannot fail to build from a constant, and
        // without one the session simply does not reuse or publish.
        let key = OpaqueHandle::new(VISIBLE_PROJECTION_CACHE_SCOPE)
            .ok()
            .map(|scope| ProjectionKey {
                binding: CacheBinding::new(
                    self.repository_id,
                    materialized.basis().id(),
                    materialized.basis().generation(),
                    CacheScope::new(scope),
                ),
                format: self.object_format,
                limits: &self.selected_pack_limits,
                maximum_object_bytes,
                max_edges: self.service_config.upload_visible_graph_edges,
                roots: &roots,
            });

        let mut prior_checkpoint = None;
        let mut load_us = 0;
        let mut walk_started = None;
        let (projection, guard, computed_now, loaded_exact_from_disk) = if let Some(key) =
            key.as_ref()
        {
            loop {
                deadline.check(DISCLOSURE_OPERATION)?;
                match cache.claim(key, is_warmup) {
                    ProjectionClaim::Hit(existing) => break (Ok(existing), None, false, false),
                    ProjectionClaim::Wait(slot) => match cache
                        .wait_for_slot(&slot, is_warmup, &wait_live)
                    {
                        WaitOutcome::Published(published) => {
                            break (Ok(published), None, false, false);
                        }
                        WaitOutcome::Failed => {}
                        WaitOutcome::Interrupted => {
                            let _ = source.checkpoint();
                            deadline.check(DISCLOSURE_OPERATION)?;
                            if let Some(dimension) = exhaustion.get() {
                                return Err(NodePackMaterializationRefusal::BudgetClassExhausted {
                                    class: BudgetClass::Database,
                                    dimension,
                                    operation: DISCLOSURE_OPERATION,
                                }
                                .into());
                            }
                            return Err(NodePackMaterializationRefusal::from(
                                PackWriteError::from(PackError::DeadlineExceeded),
                            )
                            .into());
                        }
                    },
                    ProjectionClaim::Lead(guard) => {
                        let admitted = materialized.selected_closure().closure();
                        let mut seed = cache.seed(key);
                        if seed.is_none() && persist_enabled {
                            let started = Instant::now();
                            let loaded = persistence::load_persisted_projection(
                                &self.service_config.storage_root,
                                persistence_scope,
                                key,
                                admitted,
                                &|| source.checkpoint(),
                            );
                            load_us = started.elapsed().as_micros();
                            match loaded {
                                Ok(persistence::PersistedLoad::ExactHit(loaded)) => {
                                    cache.record_persisted_hit();
                                    break (Ok(loaded), Some(guard), true, true);
                                }
                                Ok(persistence::PersistedLoad::Seed(loaded)) => {
                                    cache.record_persisted_seed();
                                    seed = Some(loaded);
                                }
                                Ok(persistence::PersistedLoad::Miss) => {}
                                Err(err) => {
                                    break (Err(err), Some(guard), true, false);
                                }
                            }
                        }
                        walk_started = Some(Instant::now());
                        let walked = if let Some(prev) = seed {
                            match try_incremental_delta_walk(&source, admitted, key, &prev) {
                                Ok(Some(delta)) => {
                                    // Only a proven monotone delta may inherit a disk
                                    // checkpoint. A seeded full walk always replaces it.
                                    if prev
                                        .generation()
                                        .is_some_and(|g| g < key.binding.generation())
                                    {
                                        prior_checkpoint = prev.checkpoint.get().copied();
                                    }
                                    delta.apply(&source, key, prev, cache).map(|projection| {
                                        cache.record_incremental_delta();
                                        Arc::new(projection)
                                    })
                                }
                                Ok(None) => {
                                    cache.record_full_walk();
                                    if let Some(ceiling) = &ceiling {
                                        ceiling.visibility.restart_walk();
                                    }
                                    walk_visible_graph(
                                        &source,
                                        admitted,
                                        roots.iter().copied(),
                                        &self.selected_pack_limits,
                                        self.service_config.upload_visible_graph_edges,
                                        Some(&prev.memo()),
                                    )
                                    .map(|graph| Arc::new(VisibleProjection::new(Some(key), graph)))
                                }
                                Err(err) => Err(err),
                            }
                        } else {
                            cache.record_full_walk();
                            walk_visible_graph(
                                &source,
                                admitted,
                                roots.iter().copied(),
                                &self.selected_pack_limits,
                                self.service_config.upload_visible_graph_edges,
                                None,
                            )
                            .map(|graph| Arc::new(VisibleProjection::new(Some(key), graph)))
                        };
                        break (walked, Some(guard), true, false);
                    }
                }
            }
        } else {
            cache.record_full_walk();
            walk_started = Some(Instant::now());
            let walked = walk_visible_graph(
                &source,
                materialized.selected_closure().closure(),
                roots.iter().copied(),
                &self.selected_pack_limits,
                self.service_config.upload_visible_graph_edges,
                None,
            )
            .map(|graph| Arc::new(VisibleProjection::new(None, graph)));
            (walked, None, true, false)
        };

        let walk_us = walk_started.map_or(0, |start| start.elapsed().as_micros());
        let derived = projection.and_then(|projection| {
            tags::TagProjection::new(
                &projection.tag_targets,
                repository.advertised_refs(),
                || source.checkpoint(),
            )
            .map(|tags| (projection, tags))
        });
        if computed_now
            && let Some(ceiling) = &ceiling
            && trace_visibility()
        {
            use std::io::Write;
            let state = if deadline.expired() {
                "session_deadline"
            } else if exhaustion.get() == Some(super::Exhaustion::Deadline) {
                "database_deadline"
            } else if derived.is_err() || exhaustion.get().is_some() {
                "refused"
            } else {
                "complete"
            };
            let _ = writeln!(
                std::io::stderr().lock(),
                "{{\"type\":\"upload_visibility_reads\",\"state\":\"{state}\",\"load_us\":{load_us},\"walk_us\":{walk_us},\"elapsed_us\":{},\"armed_us\":{},\"verified_bytes\":{},\"body_reads\":{},\"blob_headers\":{},\"credited_headers\":{}}}",
                deadline.started.elapsed().as_micros(),
                ceiling
                    .armed
                    .get()
                    .saturating_duration_since(deadline.started)
                    .as_micros(),
                deadline
                    .shared
                    .verified_fabric_bytes
                    .load(AtomicOrdering::Relaxed),
                ceiling.visibility.bodies.get(),
                ceiling.visibility.headers.get(),
                deadline
                    .shared
                    .disclosure_headers
                    .load(AtomicOrdering::Relaxed),
            );
        }
        // Preserve the established outer-session > Database > object-refusal
        // precedence, including a deadline crossed inside an immutable read.
        deadline.check(DISCLOSURE_OPERATION)?;
        if let Some(dimension) = exhaustion.get() {
            return Err(NodePackMaterializationRefusal::BudgetClassExhausted {
                class: BudgetClass::Database,
                dimension,
                operation: DISCLOSURE_OPERATION,
            }
            .into());
        }
        let (projection, tags) = derived?;
        let published_by_this_caller = guard.is_some();
        if let Some(guard) = guard {
            guard.finish_ok(Arc::clone(&projection), is_warmup);
        }
        if persist_enabled
            && published_by_this_caller
            && !loaded_exact_from_disk
            && cache.is_current_generation(materialized.basis().generation())
            && !deadline.expired()
            && !request.authority().is_cancel_requested()
            && peer_alive()
            && !prior_checkpoint.is_some_and(|base| {
                base.retain_for_delta(
                    &self.service_config.storage_root,
                    persistence_scope,
                    &projection,
                )
            })
            && matches!(
                persistence::store_persisted_projection(
                    &self.service_config.storage_root,
                    persistence_scope,
                    &projection,
                    &cache.persist_write_lock,
                    peer_alive,
                    || {
                        !deadline.expired()
                            && !request.authority().is_cancel_requested()
                            && cache.is_current_generation(materialized.basis().generation())
                    },
                ),
                Ok(true)
            )
        {
            cache.record_persisted_write();
        }
        Ok((repository, projection, tags, computed_now))
    }
}

const fn disclosure_refusal(code: RefusalCode) -> NodePackMaterializationRefusal {
    NodePackMaterializationRefusal::DisclosureGraph(code)
}

// An eight-object stride bounds the extra opens. Each authorized frontier
// entry carries one bit until its ordinary native-ID-ordered removal.
const DISCLOSURE_ADVICE_STRIDE: usize = 8;
#[cfg(any(target_os = "linux", test))]
fn advise_pending_pages(
    pending: &mut BTreeMap<GitOid, bool>,
    mut advise: impl FnMut(GitOid) -> bool,
) {
    for (&id, advised) in pending.iter_mut().take(16) {
        if !*advised {
            if !advise(id) {
                break;
            }
            *advised = true;
        }
    }
}

/// The production implementation always returns native-verified immutable
/// bodies. The narrow seam allows budget and read-set assertions in tests.
trait VisibilitySource {
    fn advise_pending(&self, _pending: &mut BTreeMap<GitOid, bool>) {}

    fn format(&self) -> GitHashAlgorithm;
    fn parse_limits(&self) -> ParseLimits;
    fn checkpoint(&self) -> Result<(), NodePackMaterializationRefusal>;
    fn load(&self, id: GitOid) -> Result<(ObjectType, Vec<u8>), NodePackMaterializationRefusal>;
    /// Kind and exact size without the body, for a blob the walk reached
    /// through a typed edge. Nothing the walk returns discloses its bytes.
    fn load_header(
        &self,
        id: GitOid,
    ) -> Result<(ObjectType, usize), NodePackMaterializationRefusal>;
}

impl VisibilitySource for VerifiedFabricPackSource<'_> {
    fn format(&self) -> GitHashAlgorithm {
        self.object_format
    }
    fn parse_limits(&self) -> ParseLimits {
        VerifiedFabricPackSource::parse_limits(self)
    }
    fn checkpoint(&self) -> Result<(), NodePackMaterializationRefusal> {
        self.session_checkpoint()?;
        if !self.database_read_is_live() {
            return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
        }
        Ok(())
    }
    fn load(&self, id: GitOid) -> Result<(ObjectType, Vec<u8>), NodePackMaterializationRefusal> {
        self.read_object(&id)
            .map_err(NodePackMaterializationRefusal::buffered_read_refusal)
    }
    fn load_header(
        &self,
        id: GitOid,
    ) -> Result<(ObjectType, usize), NodePackMaterializationRefusal> {
        // The fabric bounds and validates the envelope and stored file. This
        // header-only read allocates no payload. The selected-pack payload
        // ceiling must not reject blobs that a filtered or up-to-date request
        // will never read; every selected body still passes `read_object`.
        self.read_object_header_within(&id, usize::MAX)
            .map_err(NodePackMaterializationRefusal::from)
    }
}

/// Reads completed by the owner of a disclosure proof. Both walks pop each
/// admitted ID once. Start the per-walk count over on fallback, retaining
/// actual I/O totals for the operator and the session high-water for credit.
#[derive(Default)]
pub struct VisibilityReadCounts {
    bodies: Cell<u64>,
    headers: Cell<u64>,
    previous_headers: Cell<u64>,
}

impl VisibilityReadCounts {
    fn restart_walk(&self) {
        self.previous_headers.set(self.headers.get());
    }
}

impl FabricReadCeiling<'_> {
    pub(super) fn note_disclosure_header(&self, context: &super::FsqliteCx) {
        let Some(session) = self.session else { return };
        let counts = &self.visibility;
        let total = counts.headers.get().saturating_add(1);
        counts.headers.set(total);
        if session.expired() || self.live_budget(context).is_none() {
            return;
        }
        let completed = total.saturating_sub(counts.previous_headers.get());
        session
            .shared
            .disclosure_headers
            .fetch_max(completed, AtomicOrdering::Relaxed);
        self.rearm(context);
    }
}

impl VisibilitySource for CeiledFabricSource<'_, '_> {
    #[cfg(target_os = "linux")]
    fn advise_pending(&self, pending: &mut BTreeMap<GitOid, bool>) {
        if let Some(ceiling) = self.ceiling {
            advise_pending_pages(pending, |id| {
                // Advice never earns time. Stop issuing opens at the armed
                // Database deadline without spending another metered poll.
                if std::time::Instant::now() >= ceiling.armed.get()
                    || self.inner.database_context.is_cancel_requested()
                    || self.inner.session_is_live.is_some_and(|live| !live())
                {
                    return false;
                }
                self.inner.fabric.advise_first_page(id);
                true
            });
        }
    }

    fn format(&self) -> GitHashAlgorithm {
        self.inner.format()
    }

    fn parse_limits(&self) -> ParseLimits {
        self.inner.parse_limits()
    }

    fn checkpoint(&self) -> Result<(), NodePackMaterializationRefusal> {
        self.inner.checkpoint()
    }

    fn load(&self, id: GitOid) -> Result<(ObjectType, Vec<u8>), NodePackMaterializationRefusal> {
        let object = self
            .inner
            .read_object_within(&id, self.ceiling)
            .map_err(NodePackMaterializationRefusal::buffered_read_refusal)?;
        if let Some(ceiling) = self.ceiling {
            let bodies = &ceiling.visibility.bodies;
            bodies.set(bodies.get().saturating_add(1));
        }
        Ok(object)
    }

    fn load_header(
        &self,
        id: GitOid,
    ) -> Result<(ObjectType, usize), NodePackMaterializationRefusal> {
        let header = self.inner.load_header(id)?;
        if header.0 == ObjectType::Blob
            && let Some(ceiling) = self.ceiling
        {
            ceiling.note_disclosure_header(self.inner.database_context);
        }
        Ok(header)
    }
}

/// Every edge here was taken from a native-verified body (or, for a blob, is
/// absent) during the disclosure walk. Want and have reachability therefore
/// reads no object, and the planner reads and verifies only what it packs.
/// Before, selection re-read every reachable body, blobs included, so even a
/// small incremental fetch read the whole repository once.
pub struct VisibleGraphSelection<'a, S> {
    objects: &'a BTreeMap<GitOid, partial_clone::FilterObject>,
    source: &'a S,
}

impl<S: PermittedClosureTraversalSource> PermittedClosureTraversalSource
    for VisibleGraphSelection<'_, S>
{
    fn object_format(&self) -> GitHashAlgorithm {
        self.source.object_format()
    }

    fn selection_checkpoint(&self) -> Result<(), PackWriteError> {
        self.source.selection_checkpoint()
    }

    fn references(&self, id: &GitOid) -> Result<impl IntoIterator<Item = GitOid>, PackWriteError> {
        self.source.selection_checkpoint()?;
        graph_references(self.objects, id)
    }
}

/// Exact budget and root-type summary accumulated during one visible-graph walk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WalkTotals {
    /// Aggregate bytes charged across every full-body verified object (`facts`).
    total_bytes: usize,
    /// Aggregate edge-budget units charged across every object in `facts`.
    total_edges: usize,
    /// True iff any root was reached as an untyped blob root (loaded whole and
    /// therefore recorded in `facts`).
    has_untyped_blob_root: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct VisibleGraph {
    closure: PermittedObjectClosure,
    tag_targets: BTreeMap<GitOid, GitOid>,
    objects: BTreeMap<GitOid, partial_clone::FilterObject>,
    path_hashes: BTreeMap<GitOid, u64>,
    /// How the walk handled each object it read whole, so a later walk can
    /// reproduce that without reading it again (frankengit-8g42).
    facts: BTreeMap<GitOid, WalkFacts>,
    totals: WalkTotals,
}

/// What one whole-object read contributed to a walk, beyond its
/// [`partial_clone::FilterObject`]. Objects are content-addressed, so these
/// never depend on the basis; the budgets they are charged against do, and a
/// seeded walk re-applies them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WalkFacts {
    /// Edge-budget units the read charged (a tree's gitlink entries included).
    charged: usize,
    /// For a tree, the basename hint of each local edge, in edge order.
    hints: Arc<[u64]>,
    /// Exact local names in edge order; gitlinks are omitted. Their bytes are
    /// bounded by the original tree-body bytes charged to this walk's budget.
    names: Arc<[Arc<[u8]>]>,
}

/// Deduplicates repeated tree entry basenames during a single walk so
/// history-sized repositories share one immutable byte slice per unique name.
#[derive(Default)]
struct NameInterner {
    interned: HashSet<Arc<[u8]>>,
}

impl NameInterner {
    fn intern(&mut self, bytes: &[u8]) -> Result<Arc<[u8]>, NodePackMaterializationRefusal> {
        if let Some(existing) = self.interned.get(bytes) {
            return Ok(Arc::clone(existing));
        }
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(bytes.len())
            .map_err(|_| disclosure_refusal(RefusalCode::ResourceBudgetExceeded))?;
        owned.extend_from_slice(bytes);
        let shared: Arc<[u8]> = Arc::from(owned);
        self.interned.insert(Arc::clone(&shared));
        Ok(shared)
    }
}

/// Facts from an earlier walk under the same object format and limits.
struct ProjectionMemo<'a> {
    objects: &'a BTreeMap<GitOid, partial_clone::FilterObject>,
    facts: &'a BTreeMap<GitOid, WalkFacts>,
}

fn is_deadline_or_budget_class_stop(err: &NodePackMaterializationRefusal) -> bool {
    match err {
        NodePackMaterializationRefusal::Pack(write_err) => matches!(
            write_err.as_ref(),
            PackWriteError::Pack(PackError::DeadlineExceeded)
        ),
        NodePackMaterializationRefusal::BudgetClassExhausted { .. } => true,
        _ => false,
    }
}

// Cap speculative work independently of repository size. Exhaustion just
// sends the request to the ordinary seeded walk under its original limits.
const MAX_RETAINED_ANCESTRY_EDGES: usize = 4096;

/// Every boundary object is reachable from a current advertised root.
/// A deleted branch may still be an ancestor of one of those objects. Prove
/// this using only the same verified edges available to the seeded walk.
/// Never infer reachability from membership in the admitted or cached set.
fn previous_roots_reachable(
    source: &impl VisibilitySource,
    objects: &BTreeMap<GitOid, partial_clone::FilterObject>,
    previous_roots: &[GitOid],
    mut reached: BTreeSet<GitOid>,
) -> Result<bool, NodePackMaterializationRefusal> {
    let mut missing = BTreeSet::new();
    for (index, &root) in previous_roots.iter().enumerate() {
        if index.is_multiple_of(4096) {
            source.checkpoint()?;
        }
        if !reached.contains(&root) {
            if reached.len() > MAX_RETAINED_ANCESTRY_EDGES
                || !matches!(
                    objects.get(&root).map(|object| object.kind),
                    Some(ObjectType::Commit | ObjectType::Tag)
                )
            {
                return Ok(false);
            }
            missing.insert(root);
            if missing.len() > MAX_RETAINED_ANCESTRY_EDGES {
                return Ok(false);
            }
        }
    }
    if missing.is_empty() {
        return Ok(true);
    }

    // Breadth first from the sorted boundary. Charge even repeated parents
    // and non-ancestry edges. Never expand a tree or follow a gitlink.
    let mut pending: std::collections::VecDeque<_> = reached.iter().copied().collect();
    let mut remaining = MAX_RETAINED_ANCESTRY_EDGES;
    while let Some(id) = pending.pop_front() {
        source.checkpoint()?;
        let Some(object) = objects.get(&id) else {
            return Ok(false);
        };
        if !matches!(object.kind, ObjectType::Commit | ObjectType::Tag) {
            continue;
        }
        for &(child, kind) in &object.edges {
            if remaining == 0 {
                return Ok(false);
            }
            remaining -= 1;
            source.checkpoint()?;
            if matches!(kind, ObjectType::Commit | ObjectType::Tag) && reached.insert(child) {
                if missing.remove(&child) && missing.is_empty() {
                    return Ok(true);
                }
                pending.push_back(child);
            }
        }
    }
    Ok(false)
}

/// Incremental visible-graph update from a verified previous projection
/// (`prev`) under identical format and limit terms (frankengit-ij46).
/// The admission subset proof still visits the retained membership. Keep
/// the seed intact until the entire delta is proven (frankengit-cr3p).
///
/// Walks ONLY newly introduced objects outside `prev.objects` from `new_roots`,
/// stopping at boundary edges into `prev.objects` while verifying expected
/// object kinds and current `admitted` membership. Returns a delta ONLY when:
/// 1. `prev` has no untyped blob root and `prev.closure ⊆ admitted`;
/// 2. every root of `prev` is still reachable from `new_roots` (on the delta
///    boundary or reached through its cached commit or tag ancestry), proving
///    `Reach(new_roots) == prev.objects ⊔ delta`; and
/// 3. combined object count, non-blob byte budget, and edge budget stay within
///    exact limits.
///
/// Returns `Ok(None)` for unproven prior roots, budget boundary cases,
/// untyped blob roots, or any refusal so the caller runs the canonical seeded
/// walk and preserves bit-for-bit identical output and refusal precedence.
/// Propagates deadline/cancellation and root-validation refusals immediately.
fn try_incremental_delta_walk(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    key: &ProjectionKey<'_>,
    prev: &VisibleProjection,
) -> Result<Option<ProjectionDelta>, NodePackMaterializationRefusal> {
    source.checkpoint()?;
    let Some(prev_key) = prev.key.as_ref() else {
        return Ok(None);
    };
    if prev.totals.has_untyped_blob_root || !prev_key.same_terms(key) {
        return Ok(None);
    }
    let new_roots = key.roots;
    let limits = key.limits;
    let max_edges = key.max_edges;
    let format = source.format();
    let maximum = usize::try_from(limits.max_entries).unwrap_or(usize::MAX);

    // Validate ALL roots before any read, matching walk_visible_graph exactly.
    let mut unique_new_roots = BTreeSet::new();
    for &root in new_roots {
        source.checkpoint()?;
        if root.is_zero() || root.algorithm() != format {
            return Err(disclosure_refusal(RefusalCode::ObjectHeaderInvalid));
        }
        if !admitted.objects().contains(&root) {
            return Err(disclosure_refusal(RefusalCode::ObjectClosureIncomplete));
        }
        if unique_new_roots.len() >= maximum {
            if !unique_new_roots.contains(&root) {
                return Err(disclosure_refusal(RefusalCode::ResourceBudgetExceeded));
            }
        } else {
            unique_new_roots.insert(root);
        }
    }

    // Dynamically prove every object retained from `prev` is still admitted at
    // this authenticated authority head (never assume GC did not run).
    if !persistence::sorted_oids_subset_of(prev.closure.objects().iter(), admitted, &|| {
        source.checkpoint()
    })? {
        return Ok(None);
    }

    let edge_budget = limits.max_total_expanded_bytes.min(max_edges);
    let Some(mut delta_edges_left) = edge_budget.checked_sub(prev.totals.total_edges) else {
        return Ok(None);
    };
    let Some(mut delta_bytes_left) = limits
        .max_total_expanded_bytes
        .checked_sub(prev.totals.total_bytes)
    else {
        return Ok(None);
    };
    let Some(delta_max_objects) = maximum.checked_sub(prev.objects.len()) else {
        return Ok(None);
    };

    let mut boundary_hits = BTreeSet::new();
    let mut delta_required = BTreeMap::<GitOid, Option<ObjectType>>::new();
    let mut delta_pending = BTreeMap::<GitOid, bool>::new();
    let mut delta_tag_targets = BTreeMap::new();
    let mut delta_objects = BTreeMap::new();
    let mut delta_path_hashes = BTreeMap::new();
    let mut delta_facts = BTreeMap::new();
    let mut interner = NameInterner::default();
    let empty_edges: partial_clone::SharedSlice<(GitOid, ObjectType)> =
        partial_clone::SharedSlice::default();
    let empty_hints: Arc<[u64]> = Arc::from([]);
    let empty_names: Arc<[Arc<[u8]>]> = Arc::from([]);

    for &root in &unique_new_roots {
        source.checkpoint()?;
        if let Some(existing) = prev.objects.get(&root) {
            if existing.kind == ObjectType::Blob {
                // A new ref pointing directly at an existing blob may be popped
                // before any referencing tree in the canonical walk, changing
                // body-verification and byte-budget accounting; fall back cleanly.
                return Ok(None);
            }
            boundary_hits.insert(root);
        } else {
            if delta_required.len() >= delta_max_objects {
                return Ok(None);
            }
            delta_required.insert(root, None);
            delta_pending.insert(root, false);
        }
    }

    let mut delta_bytes = 0_usize;
    let mut delta_edges = 0_usize;
    let parse_limits = source.parse_limits();

    while let Some((id, _)) = delta_pending.pop_first() {
        source.checkpoint()?;
        if delta_objects.len().is_multiple_of(DISCLOSURE_ADVICE_STRIDE) {
            source.advise_pending(&mut delta_pending);
        }
        let Some(required_kind) = delta_required.get_mut(&id) else {
            return Ok(None);
        };
        if *required_kind == Some(ObjectType::Blob) {
            let header = match source.load_header(id) {
                Ok(header) => header,
                Err(err) if is_deadline_or_budget_class_stop(&err) => return Err(err),
                Err(_) => return Ok(None),
            };
            source.checkpoint()?;
            let (kind, size) = header;
            if kind != ObjectType::Blob {
                return Ok(None);
            }
            delta_objects.insert(
                id,
                partial_clone::FilterObject {
                    commit_time: None,
                    kind,
                    size,
                    edges: empty_edges.clone(),
                },
            );
            continue;
        }

        let loaded = match source.load(id) {
            Ok(loaded) => loaded,
            Err(err) if is_deadline_or_budget_class_stop(&err) => return Err(err),
            Err(_) => return Ok(None),
        };
        source.checkpoint()?;
        let (kind, body) = loaded;
        // Untyped blob roots alter byte-budget accounting if also reached via
        // typed edges; defer to the canonical walk for exact parity.
        if kind == ObjectType::Blob {
            return Ok(None);
        }
        if body.len() > limits.max_object_bytes || body.len() > parse_limits.max_object_bytes {
            return Ok(None);
        }
        if body.len() > delta_bytes_left {
            return Ok(None);
        }
        delta_bytes_left -= body.len();
        delta_bytes = match delta_bytes.checked_add(body.len()) {
            Some(next) => next,
            None => return Ok(None),
        };
        if constrain_kind(required_kind, kind).is_err() {
            return Ok(None);
        }

        let parsed = match parse_object_body(
            kind,
            &body,
            AcceptanceProfile::GitCompatibleImport,
            &parse_limits,
        ) {
            Ok(parsed) => parsed,
            Err(_) => return Ok(None),
        };
        source.checkpoint()?;

        let commit_time = shallow::cutoffs::committer_time(&parsed);
        let charge_before = delta_edges_left;
        let mut stopped = None;
        let edges_res = crate::loose_import::graph::references(
            format,
            &parsed,
            &body,
            &parse_limits,
            &mut delta_edges_left,
            &mut || {
                if stopped.is_some() {
                    return false;
                }
                match source.checkpoint() {
                    Ok(()) => true,
                    Err(error) => {
                        stopped = Some(error);
                        false
                    }
                }
            },
        );
        if let Some(error) = stopped {
            return Err(error);
        }
        source.checkpoint()?;
        let Ok(edges) = edges_res else {
            return Ok(None);
        };
        let charged = charge_before - delta_edges_left;
        delta_edges = match delta_edges.checked_add(charged) {
            Some(next) => next,
            None => return Ok(None),
        };

        if kind == ObjectType::Tag {
            let [(target, _)] = edges.as_slice() else {
                return Ok(None);
            };
            delta_tag_targets.insert(id, *target);
        }
        for edge in checked_edge_runs(source, &edges) {
            let (child, expected) = edge?;
            if child.is_zero() || child.algorithm() != format {
                return Ok(None);
            }
            if let Some(existing) = prev.objects.get(&child) {
                if existing.kind != expected {
                    return Ok(None);
                }
                boundary_hits.insert(child);
            } else if enqueue(
                format,
                admitted,
                child,
                Some(expected),
                delta_max_objects,
                &mut delta_required,
                &mut delta_pending,
            )
            .is_err()
            {
                // As with the other speculative checks, let the full walk
                // establish the refusal in canonical order.
                return Ok(None);
            }
        }

        let (hints, names) = if let ParsedObject::Tree(entries) = &parsed {
            match tree_path_facts_interned(source, entries, &edges, &mut interner) {
                Ok(pair) => pair,
                Err(err) if is_deadline_or_budget_class_stop(&err) => return Err(err),
                Err(_) => return Ok(None),
            }
        } else {
            (Arc::clone(&empty_hints), Arc::clone(&empty_names))
        };
        merge_path_hints(source, &edges, &hints, &mut delta_path_hashes)?;
        delta_objects.insert(
            id,
            partial_clone::FilterObject {
                commit_time,
                kind,
                size: body.len(),
                edges: edges.into(),
            },
        );
        delta_facts.insert(
            id,
            WalkFacts {
                charged,
                hints,
                names,
            },
        );
    }

    if !previous_roots_reachable(source, &prev.objects, &prev_key.roots, boundary_hits)? {
        return Ok(None);
    }

    source.checkpoint()?;
    Ok(Some(ProjectionDelta {
        objects: delta_objects,
        facts: delta_facts,
        tag_targets: delta_tag_targets,
        path_hashes: delta_path_hashes,
        totals: WalkTotals {
            total_bytes: prev.totals.total_bytes + delta_bytes,
            total_edges: prev.totals.total_edges + delta_edges,
            has_untyped_blob_root: false,
        },
    }))
}

/// New entries only, with the proven totals for the combined graph.
struct ProjectionDelta {
    objects: BTreeMap<GitOid, partial_clone::FilterObject>,
    facts: BTreeMap<GitOid, WalkFacts>,
    tag_targets: BTreeMap<GitOid, GitOid>,
    path_hashes: BTreeMap<GitOid, u64>,
    totals: WalkTotals,
}

impl ProjectionDelta {
    fn apply(
        self,
        source: &impl VisibilitySource,
        key: &ProjectionKey<'_>,
        seed: Arc<VisibleProjection>,
        cache: &VisibleProjectionCache,
    ) -> Result<VisibleProjection, NodePackMaterializationRefusal> {
        source.checkpoint()?;
        let single_tip = seed
            .single_tip
            .get()
            .and_then(|base| base.advance(key.roots, &self));
        if !self.objects.is_empty() {
            cache.retire_idle_seed(&seed, key.binding.generation());
        }
        // Move private tables before asking for mutable access. A pinned
        // older reader keeps its own snapshot, even on a stopped merge.
        let mut next = Arc::try_unwrap(seed).unwrap_or_else(|prev| VisibleProjection {
            key: None,
            single_tip: Arc::default(),
            closure: Arc::clone(&prev.closure),
            tag_targets: Arc::clone(&prev.tag_targets),
            objects: Arc::clone(&prev.objects),
            path_hashes: Arc::clone(&prev.path_hashes),
            facts: Arc::clone(&prev.facts),
            totals: prev.totals,
            checkpoint: std::sync::OnceLock::new(),
        });
        next.key = Some(StoredKey::from_projection_key(key));
        // Even a uniquely owned projection can have pinned session readers.
        // Never let their late selection populate the new generation.
        next.single_tip = Arc::new(single_tip.map(OnceLock::from).unwrap_or_default());
        next.totals = self.totals;
        next.checkpoint = std::sync::OnceLock::new();
        if !self.objects.is_empty() {
            let mut members = Arc::unwrap_or_clone(next.closure).into_objects();
            source.checkpoint()?;
            let objects = Arc::make_mut(&mut next.objects);
            for (index, (id, object)) in self.objects.into_iter().enumerate() {
                if index.is_multiple_of(INDEX_CHECKPOINT_STRIDE) {
                    source.checkpoint()?;
                }
                members.insert(id);
                objects.insert(id, object);
            }
            next.closure = Arc::new(PermittedObjectClosure::new(members));
        }
        merge_new_entries(source, &mut next.facts, self.facts)?;
        merge_new_entries(source, &mut next.tag_targets, self.tag_targets)?;
        for (index, (child, hint)) in self.path_hashes.into_iter().enumerate() {
            if index.is_multiple_of(INDEX_CHECKPOINT_STRIDE) {
                source.checkpoint()?;
            }
            if next.path_hashes.get(&child).is_none_or(|old| hint < *old) {
                Arc::make_mut(&mut next.path_hashes).insert(child, hint);
            }
        }
        source.checkpoint()?;
        Ok(next)
    }
}

fn merge_new_entries<T: Clone>(
    source: &impl VisibilitySource,
    table: &mut Arc<BTreeMap<GitOid, T>>,
    entries: BTreeMap<GitOid, T>,
) -> Result<(), NodePackMaterializationRefusal> {
    if !entries.is_empty() {
        source.checkpoint()?;
        let table = Arc::make_mut(table);
        for (index, (id, value)) in entries.into_iter().enumerate() {
            if index.is_multiple_of(INDEX_CHECKPOINT_STRIDE) {
                source.checkpoint()?;
            }
            table.insert(id, value);
        }
    }
    Ok(())
}

#[cfg(test)]
fn project_visible_closure(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
) -> Result<PermittedObjectClosure, NodePackMaterializationRefusal> {
    project_visible_graph(source, admitted, roots, limits).map(|graph| graph.closure)
}

fn project_visible_graph(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
) -> Result<VisibleGraph, NodePackMaterializationRefusal> {
    walk_visible_graph(source, admitted, roots, limits, MAX_DISCLOSURE_EDGES, None)
}

/// Walks the visible graph from `roots`, charging at most `max_edges` typed
/// edges (still narrowed by the expanded-byte envelope). With a `memo`, an
/// object an earlier walk already read is not read again: its stored facts
/// pass through the same checks, in the same order, as a read would
/// (frankengit-8g42), so the result, including any refusal, equals an
/// unseeded walk's.
fn walk_visible_graph(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
    max_edges: usize,
    memo: Option<&ProjectionMemo<'_>>,
) -> Result<VisibleGraph, NodePackMaterializationRefusal> {
    let edge_budget = limits.max_total_expanded_bytes.min(max_edges);
    walk_within_edge_budget(source, admitted, roots, limits, edge_budget, memo)
}

/// [`walk_visible_graph`] with its edge budget named, so the budget a seeded
/// walk charges can be exercised below the byte envelope.
fn walk_within_edge_budget(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
    edge_budget: usize,
    memo: Option<&ProjectionMemo<'_>>,
) -> Result<VisibleGraph, NodePackMaterializationRefusal> {
    walk_within_edge_budget_and_root_blobs(
        source,
        admitted,
        roots,
        limits,
        edge_budget,
        memo,
        false,
    )
}

/// Streaming bundle selection may identify an untyped blob root from its
/// envelope: the emitted payload is verified by the later blob stream. Other
/// disclosure callers retain their existing root-body verification policy.
fn walk_within_edge_budget_and_root_blobs(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
    edge_budget: usize,
    memo: Option<&ProjectionMemo<'_>>,
    blob_root_headers: bool,
) -> Result<VisibleGraph, NodePackMaterializationRefusal> {
    source.checkpoint()?;
    let maximum = usize::try_from(limits.max_entries).unwrap_or(usize::MAX);
    let mut required = BTreeMap::<GitOid, Option<ObjectType>>::new();
    let mut pending = BTreeMap::new();
    let mut tag_targets = BTreeMap::new();
    let mut objects = BTreeMap::new();
    let mut path_hashes = BTreeMap::new();
    let mut facts = BTreeMap::new();
    // Validate ALL roots before a read. A visible ref outside the authenticated
    // admitted set is inconsistent state, never permission to search storage.
    for root in roots {
        source.checkpoint()?;
        enqueue(
            source.format(),
            admitted,
            root,
            None,
            maximum,
            &mut required,
            &mut pending,
        )?;
    }
    let mut bytes = 0_usize;
    let mut edges_left = edge_budget;
    let mut has_untyped_blob_root = false;
    let mut interner = NameInterner::default();
    let empty_edges: partial_clone::SharedSlice<(GitOid, ObjectType)> =
        partial_clone::SharedSlice::default();
    let empty_hints: Arc<[u64]> = Arc::from([]);
    let empty_names: Arc<[Arc<[u8]>]> = Arc::from([]);
    let parse_limits = source.parse_limits();
    while let Some((id, _)) = pending.pop_first() {
        source.checkpoint()?;
        if objects.len().is_multiple_of(DISCLOSURE_ADVICE_STRIDE) {
            source.advise_pending(&mut pending);
        }
        let remembered = memo.and_then(|memo| memo.objects.get(&id).map(|object| (memo, object)));
        let required_kind = required
            .get_mut(&id)
            .ok_or_else(|| disclosure_refusal(RefusalCode::EvidenceInvalid))?;
        let root_blob = if blob_root_headers && required_kind.is_none() {
            let header = source.load_header(id);
            source.checkpoint()?;
            let header = header?;
            (header.0 == ObjectType::Blob).then_some(header)
        } else {
            None
        };
        // A blob reached through a typed edge has no edges of its own, so the
        // walk needs only its kind and size (frankengit-8xyq). Reading the
        // header keeps every ls-remote and fetch independent of blob bytes,
        // and a blob's body is read and verified only when a pack selects it.
        if *required_kind == Some(ObjectType::Blob) || root_blob.is_some() {
            let (kind, size) = if let Some(header) = root_blob {
                header
            } else if let Some((_, object)) = remembered {
                (object.kind, object.size)
            } else {
                let header = source.load_header(id);
                source.checkpoint()?;
                header?
            };
            // A typed blob has no outgoing edges. Retain its exact size for
            // filter selection without applying a body-allocation limit to
            // metadata. The pack source checks that limit before any selected
            // body allocation, and verifies the body before emitting bytes.
            require_kind(kind, ObjectType::Blob)?;
            *required_kind = Some(kind);
            objects.insert(
                id,
                partial_clone::FilterObject {
                    commit_time: None,
                    kind,
                    size,
                    edges: empty_edges.clone(),
                },
            );
            continue;
        }
        if let Some((object, stored)) =
            remembered.and_then(|(memo, object)| Some((object, memo.facts.get(&id)?)))
        {
            // The checks a read of these exact bytes would make, in order.
            if object.size > limits.max_object_bytes || object.size > parse_limits.max_object_bytes
            {
                return Err(disclosure_refusal(RefusalCode::ResourceBudgetExceeded));
            }
            bytes = bytes
                .checked_add(object.size)
                .ok_or_else(|| disclosure_refusal(RefusalCode::ResourceBudgetExceeded))?;
            if bytes > limits.max_total_expanded_bytes {
                return Err(disclosure_refusal(RefusalCode::ResourceBudgetExceeded));
            }
            constrain_kind(required_kind, object.kind)?;
            if object.kind == ObjectType::Blob {
                has_untyped_blob_root = true;
            }
            edges_left = edges_left
                .checked_sub(stored.charged)
                .ok_or_else(|| disclosure_refusal(RefusalCode::ResourceBudgetExceeded))?;
            visit_edges(
                source,
                admitted,
                maximum,
                id,
                object.kind,
                &object.edges,
                &mut tag_targets,
                &mut required,
                &mut pending,
            )?;
            merge_path_hints(source, &object.edges, &stored.hints, &mut path_hashes)?;
            objects.insert(id, object.clone());
            facts.insert(id, stored.clone());
            continue;
        }
        let loaded = source.load(id);
        source.checkpoint()?;
        let (kind, body) = loaded?;
        if body.len() > limits.max_object_bytes || body.len() > parse_limits.max_object_bytes {
            return Err(disclosure_refusal(RefusalCode::ResourceBudgetExceeded));
        }
        bytes = bytes
            .checked_add(body.len())
            .ok_or_else(|| disclosure_refusal(RefusalCode::ResourceBudgetExceeded))?;
        if bytes > limits.max_total_expanded_bytes {
            return Err(disclosure_refusal(RefusalCode::ResourceBudgetExceeded));
        }
        constrain_kind(required_kind, kind)?;
        if kind == ObjectType::Blob {
            has_untyped_blob_root = true;
        }
        // Blobs have no local edges. Avoid a second full-body parsed copy.
        let parsed = if kind == ObjectType::Blob {
            None
        } else {
            let parsed = parse_object_body(
                kind,
                &body,
                AcceptanceProfile::GitCompatibleImport,
                &parse_limits,
            );
            source.checkpoint()?;
            Some(parsed.map_err(|_| disclosure_refusal(RefusalCode::ObjectHeaderInvalid))?)
        };
        let commit_time = parsed.as_ref().and_then(shallow::cutoffs::committer_time);
        let charge_before = edges_left;
        let edges = if let Some(parsed) = &parsed {
            let mut stopped = None;
            let edges = crate::loose_import::graph::references(
                source.format(),
                parsed,
                &body,
                &parse_limits,
                &mut edges_left,
                &mut || {
                    if stopped.is_some() {
                        return false;
                    }
                    match source.checkpoint() {
                        Ok(()) => true,
                        Err(error) => {
                            stopped = Some(error);
                            false
                        }
                    }
                },
            );
            // A later successful probe cannot erase an already observed stop.
            if let Some(error) = stopped {
                return Err(error);
            }
            source.checkpoint()?;
            edges.map_err(disclosure_refusal)?
        } else {
            Vec::new()
        };
        let charged = charge_before - edges_left;
        visit_edges(
            source,
            admitted,
            maximum,
            id,
            kind,
            &edges,
            &mut tag_targets,
            &mut required,
            &mut pending,
        )?;
        let (hints, names) = if let Some(ParsedObject::Tree(entries)) = &parsed {
            // Every local edge was admitted and charged above, so this map
            // cannot grow beyond the bounded set of required objects. The
            // Retained local names fit within the already charged tree body.
            // Sessions share them; sparse traversal never caches full paths.
            tree_path_facts_interned(source, entries, &edges, &mut interner)?
        } else {
            (Arc::clone(&empty_hints), Arc::clone(&empty_names))
        };
        merge_path_hints(source, &edges, &hints, &mut path_hashes)?;
        objects.insert(
            id,
            partial_clone::FilterObject {
                commit_time,
                kind,
                size: body.len(),
                edges: edges.into(),
            },
        );
        facts.insert(
            id,
            WalkFacts {
                charged,
                hints,
                names,
            },
        );
    }
    source.checkpoint()?;
    Ok(VisibleGraph {
        closure: PermittedObjectClosure::new(objects.keys().copied().collect()),
        tag_targets,
        objects,
        path_hashes,
        facts,
        totals: WalkTotals {
            total_bytes: bytes,
            total_edges: edge_budget - edges_left,
            has_untyped_blob_root,
        },
    })
}

/// Each edge has already been charged. Poll every occurrence, including
/// duplicates. Between consecutive identical edges neither the selected
/// closure nor the child's required kind can change. Only the map lookup
/// is shared. Keep the original edges for sparse paths and pack selection.
fn checked_edge_runs<'a>(
    source: &'a impl VisibilitySource,
    edges: &'a [(GitOid, ObjectType)],
) -> impl Iterator<Item = Result<(GitOid, ObjectType), NodePackMaterializationRefusal>> + 'a {
    let mut previous = None;
    edges.iter().filter_map(move |edge| {
        if let Err(error) = source.checkpoint() {
            return Some(Err(error));
        }
        (previous.replace(edge) != Some(edge)).then_some(Ok(*edge))
    })
}

/// Records a loaded object's tag target and admits its edges.
fn visit_edges(
    source: &impl VisibilitySource,
    admitted: &PermittedObjectClosure,
    maximum: usize,
    id: GitOid,
    kind: ObjectType,
    edges: &[(GitOid, ObjectType)],
    tag_targets: &mut BTreeMap<GitOid, GitOid>,
    required: &mut BTreeMap<GitOid, Option<ObjectType>>,
    pending: &mut BTreeMap<GitOid, bool>,
) -> Result<(), NodePackMaterializationRefusal> {
    if kind == ObjectType::Tag {
        let [(target, _)] = edges else {
            return Err(disclosure_refusal(RefusalCode::ObjectHeaderInvalid));
        };
        tag_targets.insert(id, *target);
    }
    for edge in checked_edge_runs(source, edges) {
        let (child, expected) = edge?;
        enqueue(
            source.format(),
            admitted,
            child,
            Some(expected),
            maximum,
            required,
            pending,
        )?;
    }
    Ok(())
}

const INDEX_CHECKPOINT_STRIDE: usize = 4096;

/// Reduce adjacent names locally before merging into the global minimum.
/// Commit and tag edges carry no name hints.
fn merge_path_hints(
    source: &impl VisibilitySource,
    edges: &[(GitOid, ObjectType)],
    hints: &[u64],
    path_hashes: &mut BTreeMap<GitOid, u64>,
) -> Result<(), NodePackMaterializationRefusal> {
    let mut minimum = u64::MAX;
    let mut names = edges.iter().zip(hints).enumerate().peekable();
    while let Some((index, ((child, _), &hint))) = names.next() {
        if index != 0 && index.is_multiple_of(INDEX_CHECKPOINT_STRIDE) {
            source.checkpoint()?;
        }
        minimum = minimum.min(hint);
        if names
            .peek()
            .is_some_and(|(_, ((next, _), _))| next == child)
        {
            continue;
        }
        path_hashes
            .entry(*child)
            .and_modify(|previous| *previous = (*previous).min(minimum))
            .or_insert(minimum);
        minimum = u64::MAX;
    }
    Ok(())
}

type SingleTipSelection = (Vec<GitOid>, BTreeSet<GitOid>);
type TreePathFacts = (Arc<[u64]>, Arc<[Arc<[u8]>]>);

#[cfg(test)]
fn tree_path_facts(
    source: &impl VisibilitySource,
    entries: &[fgit_git_object::TreeEntry],
    edges: &[(GitOid, ObjectType)],
) -> Result<TreePathFacts, NodePackMaterializationRefusal> {
    let mut interner = NameInterner::default();
    tree_path_facts_interned(source, entries, edges, &mut interner)
}

/// Fold names in the same edge order as the shared native graph classifier.
/// The mode's type bits, rather than spelling, exclude imported gitlinks.
/// Multiple names choose the minimum hash independent of root or tree order;
/// collisions can affect compression only, never object disclosure.
fn tree_path_facts_interned(
    source: &impl VisibilitySource,
    entries: &[fgit_git_object::TreeEntry],
    edges: &[(GitOid, ObjectType)],
    interner: &mut NameInterner,
) -> Result<TreePathFacts, NodePackMaterializationRefusal> {
    let mut hints = Vec::new();
    let mut names = Vec::new();
    hints
        .try_reserve_exact(edges.len())
        .map_err(|_| disclosure_refusal(RefusalCode::ResourceBudgetExceeded))?;
    names
        .try_reserve_exact(edges.len())
        .map_err(|_| disclosure_refusal(RefusalCode::ResourceBudgetExceeded))?;
    let mut local_edges = edges.iter();
    for entry in entries {
        source.checkpoint()?;
        let mode = std::str::from_utf8(&entry.mode)
            .ok()
            .and_then(|mode| u32::from_str_radix(mode, 8).ok())
            .ok_or_else(|| disclosure_refusal(RefusalCode::ObjectHeaderInvalid))?;
        if mode & 0o170_000 == 0o160_000 {
            continue;
        }
        let (child, _) = local_edges
            .next()
            .ok_or_else(|| disclosure_refusal(RefusalCode::EvidenceInvalid))?;
        if child.as_bytes() != entry.object_id.as_slice() {
            return Err(disclosure_refusal(RefusalCode::EvidenceInvalid));
        }
        let hint = basename_path_hash(&entry.name);
        source.checkpoint()?;
        hints.push(hint);
        names.push(interner.intern(&entry.name)?);
    }
    if local_edges.next().is_some() {
        return Err(disclosure_refusal(RefusalCode::EvidenceInvalid));
    }
    Ok((Arc::from(hints), Arc::from(names)))
}

fn enqueue(
    format: GitHashAlgorithm,
    admitted: &PermittedObjectClosure,
    id: GitOid,
    expected: Option<ObjectType>,
    maximum: usize,
    required: &mut BTreeMap<GitOid, Option<ObjectType>>,
    pending: &mut BTreeMap<GitOid, bool>,
) -> Result<(), NodePackMaterializationRefusal> {
    if id.is_zero() || id.algorithm() != format {
        return Err(disclosure_refusal(RefusalCode::ObjectHeaderInvalid));
    }
    if let Some(previous) = required.get_mut(&id) {
        if let Some(kind) = expected {
            constrain_kind(previous, kind)?;
        }
        return Ok(());
    }
    if !admitted.objects().contains(&id) {
        return Err(disclosure_refusal(RefusalCode::ObjectClosureIncomplete));
    }
    // Count on enqueue, not dequeue: a broad frontier is bounded as well as
    // the completed set. Duplicate edges cannot repeatedly grow either set.
    if required.len() >= maximum {
        return Err(disclosure_refusal(RefusalCode::ResourceBudgetExceeded));
    }
    required.insert(id, expected);
    pending.insert(id, false);
    Ok(())
}

// An admitted ID stays in the map after leaving the queue. Either an
// incoming edge or the read of an untyped root can establish its kind
// first. Bind it before visiting outgoing edges, including self references.
fn constrain_kind(
    slot: &mut Option<ObjectType>,
    kind: ObjectType,
) -> Result<(), NodePackMaterializationRefusal> {
    match *slot {
        Some(previous) => require_kind(previous, kind),
        None => {
            *slot = Some(kind);
            Ok(())
        }
    }
}

fn require_kind(
    actual: ObjectType,
    expected: ObjectType,
) -> Result<(), NodePackMaterializationRefusal> {
    if actual == expected {
        Ok(())
    } else {
        Err(disclosure_refusal(RefusalCode::EvidenceInvalid))
    }
}

#[cfg(test)]
mod tests;

/// Reuse the transport's complete typed graph verifier for offline transfer.
/// The caller has selected the exact visible ref roots at its authenticated head.
pub fn bundle_visible_closure(
    source: &VerifiedFabricPackSource<'_>,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
) -> Result<PermittedObjectClosure, NodePackMaterializationRefusal> {
    project_visible_graph(source, admitted, roots, limits).map(|graph| graph.closure)
}

/// A bounded visible native-metadata and typed-closure proof for one offline
/// transfer. Blob facts, including untyped roots, use checked envelopes only;
/// this does not certify the present health of omitted blob payloads. The caller
/// binds the admitted set and visible roots to its authenticated snapshot.
pub struct BundleVisibleGraph {
    graph: VisibleGraph,
}

impl BundleVisibleGraph {
    pub(super) const fn closure(&self) -> &PermittedObjectClosure {
        &self.graph.closure
    }

    pub(super) fn object_metadata(&self, id: &GitOid) -> Option<(ObjectType, usize)> {
        self.graph
            .objects
            .get(id)
            .map(|object| (object.kind, object.size))
    }

    /// Traverse facts already checked under the visible roots, without loading
    /// the omitted prerequisite bodies again.
    pub(super) const fn selection_source<'a, S>(
        &'a self,
        source: &'a S,
    ) -> VisibleGraphSelection<'a, S> {
        VisibleGraphSelection {
            objects: &self.graph.objects,
            source,
        }
    }
}

/// Preserve the ordinary visible-closure API and its callers. Streaming export
/// additionally retains the checked facts and applies its independent index,
/// metadata-byte and graph-work ceilings to the complete visibility proof.
pub fn bundle_visible_graph_bounded(
    source: &VerifiedFabricPackSource<'_>,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
    maximum_edges: usize,
) -> Result<BundleVisibleGraph, NodePackMaterializationRefusal> {
    let mut bounded = limits.clone();
    bounded.max_entries = bounded.max_entries.min(
        u32::try_from(
            bounded
                .max_index_entries
                .min(fgit_pack::full_bundle::stream::MAX_INCREMENTAL_EXTERNAL_OBJECTS),
        )
        .unwrap_or(u32::MAX),
    );
    bundle_stream_visible_graph_bounded(
        source,
        admitted,
        roots,
        &bounded,
        maximum_edges.min(MAX_DISCLOSURE_EDGES),
    )
}

/// The full streaming profile already owns independent object/index/edge
/// ceilings. Retain its typed facts under those same ceilings rather than
/// silently importing the incremental omitted-closure or upload edge caps.
/// Root membership, native metadata verification and required edge kinds use
/// the identical disclosure walker; this does not grant additional roots.
pub fn bundle_stream_visible_graph_bounded(
    source: &VerifiedFabricPackSource<'_>,
    admitted: &PermittedObjectClosure,
    roots: impl IntoIterator<Item = GitOid>,
    limits: &PackLimits,
    maximum_edges: usize,
) -> Result<BundleVisibleGraph, NodePackMaterializationRefusal> {
    let mut bounded = limits.clone();
    bounded.max_entries = bounded
        .max_entries
        .min(u32::try_from(bounded.max_index_entries).unwrap_or(u32::MAX));
    let bounded_source = VerifiedFabricPackSource {
        fabric: source.fabric,
        object_format: source.object_format,
        maximum_object_bytes: source.maximum_object_bytes.min(bounded.max_object_bytes),
        database_context: source.database_context,
        database_exhaustion: source.database_exhaustion,
        session_is_live: source.session_is_live,
    };
    walk_within_edge_budget_and_root_blobs(
        &bounded_source,
        admitted,
        roots,
        &bounded,
        maximum_edges,
        None,
        true,
    )
    .map(|graph| BundleVisibleGraph { graph })
}
