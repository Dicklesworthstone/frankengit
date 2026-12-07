//! Authenticated root-mark-grace-revalidate-sweep garbage collection for `OneNode`.
//!
//! Wires `fgit_repair::gc::GcWorker::sweep_async` and `LocalFilesystemFabric`'s
//! `publish_retention_root` / `delete_if_unretained` onto the live
//! `RepositoryAuthorityHead` natively asynchronously (zero nested `block_on`).
//! Dry-run by default (`apply = false`).
//!
//! Invariant 21:
//! - Retention roots come ONLY from re-authenticating `RepositoryAuthorityHead`
//!   plus active staged custody and caller-declared holds.
//! - Derived indexes/caches never authorize deletion; an accelerator mismatch
//!   refuses the entire page before any object is deleted.
//! - Every candidate marked unreachable is durably tombstoned first in a
//!   checksummed, atomically-written tombstone store (`tombstones.v1`) so
//!   `--grace-generations N > 0` genuinely matures across restarts and clears
//!   cleanly if an object is revived by a concurrent push or hold.
//! - Every mature candidate is revalidated asynchronously against a FRESH
//!   authority head read immediately before `LocalFilesystemFabric::delete_if_unretained`.
//! - `sweep_abandoned_staging` fences active writers via OS `flock` leases,
//!   in-process active-staging tracking, live-PID verification, and optional
//!   minimum staging age so concurrent push/import/export sessions cannot lose
//!   in-flight staged files.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, TryLockError};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use asupersync::Outcome;
use fgit_authority::authority_head_identity;
use fgit_crypto::sha256_digest;
use fgit_object_fabric::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, FabricCapabilities, ImmutableObjectFabric,
    RetentionRootProposal, StoreRefusal,
};
use fgit_object_fabric::local::LocalFilesystemFabric;
use fgit_repair::gc::{
    AsyncAuthenticatedGcAuthority, GcCandidate, GcCandidateBatch, GcCandidateDisposition,
    GcCandidateRevalidation, GcCreationReceipt, GcEpoch, GcGraceHorizons, GcPhysicalStore,
    GcProfile, GcRefusal, GcReport, GcRootClass, GcTombstone, GcWorker,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitHashAlgorithm, GitOid, InternalObjectId, RepositoryAuthorityHeadId,
};

use super::raptorq_repair::parse_manifest_id_hex;
use super::{
    StorageMaintenanceRefusal, append_line_synced, atomic_write_synced, hex_encode,
    sha256_type_digest,
};
use crate::{NodeRequestContext, OneNode};

const MAX_GC_PHYSICAL_SCAN: usize = 65_536;
const MAX_TOMBSTONE_STORE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DERIVED_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_LEASE_ACQUIRE_ATTEMPTS: usize = 8;
const TOMBSTONE_STORE_HEADER: &str = "frankengit.gc_tombstone_store.v1";
const TOMBSTONE_STORE_FILE: &str = "tombstones.v1";
const LEASE_PREFIX: &str = ".lease.";

static ACTIVE_NODE_STAGING_LEASES: OnceLock<Mutex<BTreeSet<PathBuf>>> = OnceLock::new();

fn active_node_staging_leases() -> &'static Mutex<BTreeSet<PathBuf>> {
    ACTIVE_NODE_STAGING_LEASES.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn is_node_staging_lease_active(path: &Path) -> bool {
    active_node_staging_leases()
        .lock()
        .is_ok_and(|active| active.contains(path))
}

/// Active-writer ownership lease fencing one staging entry against concurrent GC.
///
/// Holds both an OS-level exclusive advisory file lock (`File::try_lock`) on
/// `<staging_dir>/.lease.<entry_name>` (released automatically by the kernel on
/// drop or `SIGKILL`) and an in-process registration for `<staging_dir>/<entry_name>`.
#[derive(Debug)]
pub struct StagingLease {
    lease_file_path: PathBuf,
    protected_entry_path: PathBuf,
    lock_file: Option<File>,
}

impl StagingLease {
    /// Acquires an exclusive staging lease protecting `<staging_dir>/<entry_name>`.
    pub fn acquire(
        staging_dir: &Path,
        entry_name: &str,
    ) -> Result<Self, StorageMaintenanceRefusal> {
        if entry_name.is_empty()
            || entry_name == "."
            || entry_name == ".."
            || entry_name.contains('/')
            || entry_name.contains('\\')
            || entry_name.starts_with(LEASE_PREFIX)
        {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "invalid staging lease entry name",
            ));
        }
        fs::create_dir_all(staging_dir).map_err(|e| StorageMaintenanceRefusal::Io {
            operation: "create_staging_lease_dir",
            detail: e.to_string(),
        })?;
        let lease_file_path = staging_dir.join(format!("{LEASE_PREFIX}{entry_name}"));
        let lock_file = Self::open_and_lock_regular_lease(&lease_file_path)?;
        let protected_entry_path = staging_dir.join(entry_name);
        if let Ok(mut active) = active_node_staging_leases().lock() {
            active.insert(protected_entry_path.clone());
        }
        Ok(Self {
            lease_file_path,
            protected_entry_path,
            lock_file: Some(lock_file),
        })
    }

    fn open_and_lock_regular_lease(
        lease_file_path: &Path,
    ) -> Result<File, StorageMaintenanceRefusal> {
        for _ in 0..MAX_LEASE_ACQUIRE_ATTEMPTS {
            match fs::symlink_metadata(lease_file_path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "staging lease path must be a regular file, not a link or special file",
                    ));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "stat_staging_lease",
                        detail: err.to_string(),
                    });
                }
            }
            let lock_file = open_regular_lease_rw(lease_file_path)?;
            match lock_file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "staging entry lease is already held by an active writer",
                    ));
                }
                Err(TryLockError::Error(err)) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "lock_staging_lease",
                        detail: err.to_string(),
                    });
                }
            }
            // On Unix, Drop unlinks `.lease.<entry>` before releasing the flock.
            // Confirm the path still resolves to the exact regular inode we just
            // locked; if a concurrent dropper unlinked it between open and lock,
            // release and retry on the freshly created inode.
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let fd_meta = lock_file
                    .metadata()
                    .map_err(|e| StorageMaintenanceRefusal::Io {
                        operation: "stat_locked_staging_lease",
                        detail: e.to_string(),
                    })?;
                if !fd_meta.file_type().is_file() {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "staging lease path must be a regular file, not a link or special file",
                    ));
                }
                match fs::symlink_metadata(lease_file_path) {
                    Ok(path_meta)
                        if path_meta.file_type().is_file()
                            && path_meta.dev() == fd_meta.dev()
                            && path_meta.ino() == fd_meta.ino() =>
                    {
                        return Ok(lock_file);
                    }
                    Ok(path_meta) if !path_meta.file_type().is_file() => {
                        return Err(StorageMaintenanceRefusal::InvalidQuery(
                            "staging lease path must be a regular file, not a link or special file",
                        ));
                    }
                    Ok(_) => continue,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        return Err(StorageMaintenanceRefusal::Io {
                            operation: "verify_staging_lease_path",
                            detail: err.to_string(),
                        });
                    }
                }
            }
            #[cfg(not(unix))]
            {
                return Ok(lock_file);
            }
        }
        Err(StorageMaintenanceRefusal::InvalidQuery(
            "staging entry lease contended across bounded retry attempts",
        ))
    }

    /// The protected staging entry path covered by this lease.
    #[must_use]
    pub fn protected_path(&self) -> &Path {
        &self.protected_entry_path
    }
}

impl Drop for StagingLease {
    fn drop(&mut self) {
        // On Unix, unlink the lease file while still holding the exclusive OS
        // flock so a concurrent acquirer cannot create/lock the same path
        // between unlock and unlink and have its live lease unlinked out from
        // under it. Remove the in-process registration last.
        #[cfg(unix)]
        {
            let _ = fs::remove_file(&self.lease_file_path);
            drop(self.lock_file.take());
        }
        #[cfg(not(unix))]
        {
            drop(self.lock_file.take());
            let _ = fs::remove_file(&self.lease_file_path);
        }
        if let Ok(mut active) = active_node_staging_leases().lock() {
            active.remove(&self.protected_entry_path);
        }
    }
}

/// Configuration for `OneNode::run_gc_controlled_in`.
#[derive(Clone, Debug)]
pub struct NodeGcOptions {
    /// When `false` (default), computes exact mark/grace/revalidate findings
    /// and reclaimable bytes without deleting any files.
    pub apply: bool,
    /// Minimum logical generation gap before a newly observed unreachable
    /// object's grace horizons mature (0 = eligible immediately on current head).
    pub grace_generations: u64,
    /// Per-page candidate bound passed to `GcWorker`.
    pub max_candidates: u16,
    /// Explicit administrative/legal holds pinned by the operator.
    pub held_objects: BTreeSet<GitOid>,
    /// Optional additional candidate OIDs supplied from an authority audit.
    pub extra_candidates: Vec<GitOid>,
    /// Test/audit hook: inject a simulated derived-index accelerator answer for
    /// one OID to verify fail-closed refusal when accelerator != exact authority.
    pub injected_accelerator_disagreement: Option<(GitOid, bool)>,
    /// Optional minimum age before an unleased staging entry may be swept.
    /// Lease ownership and live-PID fencing ALWAYS apply even when zero.
    pub staging_min_age: Duration,
    /// Optional explicit derived index generations to retain alongside live
    /// index heads and active reader pins.
    pub pinned_index_generations: BTreeSet<fgit_graph::GraphGenerationId>,
}

impl Default for NodeGcOptions {
    fn default() -> Self {
        Self {
            apply: false,
            grace_generations: 0,
            max_candidates: 4096,
            held_objects: BTreeSet::new(),
            extra_candidates: Vec::new(),
            injected_accelerator_disagreement: None,
            staging_min_age: Duration::ZERO,
            pinned_index_generations: BTreeSet::new(),
        }
    }
}

/// Typed GC execution report across physical objects, abandoned staging, and
/// superseded pack/index/maintenance caches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeGcReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub apply: bool,
    pub retention_root_published: bool,
    pub total_candidates: usize,
    pub retained_objects: usize,
    pub retained_on_revalidation: usize,
    pub tombstoned_in_grace: usize,
    pub persisted_tombstones: usize,
    pub physically_deleted_objects: usize,
    pub reclaimable_object_bytes: u64,
    pub freed_object_bytes: u64,
    pub abandoned_staging_entries: usize,
    pub protected_staging_entries: usize,
    pub reclaimable_staging_bytes: u64,
    pub freed_staging_bytes: u64,
    pub superseded_cache_entries: usize,
    pub reclaimable_cache_bytes: u64,
    pub freed_cache_bytes: u64,
    pub superseded_index_bodies: usize,
    pub deleted_index_bodies: usize,
    pub reclaimable_index_bytes: u64,
    pub freed_index_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_freed_bytes: u64,
    pub gc_pages: Vec<GcReport>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PersistedTombstone {
    first_head: RepositoryAuthorityHeadId,
    first_generation: u64,
    grace_until: u64,
}

struct DryRunPhysicalStore;

impl GcPhysicalStore for DryRunPhysicalStore {
    fn capabilities(&self) -> FabricCapabilities {
        // Empty capabilities cause GcWorker to emit PhysicalDeletionUnsupported
        // after running full mark, tombstone, grace, and live-authority revalidation!
        FabricCapabilities::new(&[])
    }

    fn delete_if_authorized(
        &self,
        _registry: &impl AuthenticatedRetentionRegistry,
        _identity: GitOid,
    ) -> Result<DeletionReceipt, StoreRefusal> {
        Err(StoreRefusal::RetentionRevalidationFailed)
    }
}

/// Zero-`block_on` synchronous registry used to publish a retention root after
/// `authenticate_authority_head_in` has already been awaited asynchronously.
struct LiveHeadRootRegistry {
    live_head: RepositoryAuthorityHeadId,
}

impl AuthenticatedRetentionRegistry for LiveHeadRootRegistry {
    fn revalidate_root(&self, proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
        if self.live_head != proposal.authority_head() {
            return Err(StoreRefusal::RetentionRevalidationFailed);
        }
        Ok(())
    }

    fn permits_placement_deletion(&self, _object: GitOid) -> Result<(), StoreRefusal> {
        Err(StoreRefusal::RetentionRevalidationFailed)
    }
}

/// Zero-`block_on` synchronous deletion guard attesting the exact candidate
/// just asynchronously revalidated by `NodeGcAuthority`.
struct AttestedDeletionRegistry<'a> {
    initial_head: RepositoryAuthorityHeadId,
    attested: Option<(RepositoryAuthorityHeadId, GitOid)>,
    held_objects: &'a BTreeSet<GitOid>,
    initial_retained: &'a BTreeSet<GitOid>,
}

impl AuthenticatedRetentionRegistry for AttestedDeletionRegistry<'_> {
    fn revalidate_root(&self, proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
        if proposal.authority_head() != self.initial_head {
            return Err(StoreRefusal::RetentionRevalidationFailed);
        }
        match self.attested {
            Some((head, _)) if head == proposal.authority_head() => Ok(()),
            _ => Err(StoreRefusal::RetentionRevalidationFailed),
        }
    }

    fn permits_placement_deletion(&self, object: GitOid) -> Result<(), StoreRefusal> {
        if self.held_objects.contains(&object) || self.initial_retained.contains(&object) {
            return Err(StoreRefusal::DeletionRetained);
        }
        match self.attested {
            Some((head, attested_oid)) if head == self.initial_head && attested_oid == object => {
                Ok(())
            }
            _ => Err(StoreRefusal::RetentionRevalidationFailed),
        }
    }
}

struct NodeGcAuthority<'a, F: FnMut()> {
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    initial_epoch: GcEpoch,
    initial_retained: BTreeSet<GitOid>,
    held_objects: BTreeSet<GitOid>,
    candidates: Vec<GcCandidate>,
    tombstone_log_path: PathBuf,
    apply: bool,
    injected_accelerator: Option<(GitOid, bool)>,
    attested_candidate: Mutex<Option<(RepositoryAuthorityHeadId, GitOid)>>,
    before_revalidate_hook: Mutex<Option<F>>,
}

impl<F: FnMut()> NodeGcAuthority<'_, F> {
    async fn live_authority_head_id(&self) -> Result<RepositoryAuthorityHeadId, StoreRefusal> {
        let authenticated = self
            .node
            .authenticate_authority_head_in(self.request)
            .await
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?;
        let body = authenticated
            .body()
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?;
        authority_head_identity(&body).map_err(|_| StoreRefusal::RetentionRevalidationFailed)
    }
}

impl<F: FnMut()> AsyncAuthenticatedGcAuthority for NodeGcAuthority<'_, F> {
    fn load_candidates(
        &self,
        after: Option<GitOid>,
        limit: u16,
    ) -> Result<GcCandidateBatch, GcRefusal> {
        let filtered: Vec<GcCandidate> = self
            .candidates
            .iter()
            .copied()
            .filter(|candidate| after.is_none_or(|cursor| candidate.identity() > cursor))
            .collect();
        let take_count = filtered.len().min(usize::from(limit));
        let remaining =
            u32::try_from(filtered.len().saturating_sub(take_count)).unwrap_or(u32::MAX);
        GcCandidateBatch::new(
            self.initial_epoch.clone(),
            remaining,
            filtered[..take_count].to_vec(),
        )
    }

    fn exact_reachable(&self, _epoch: &GcEpoch, identity: GitOid) -> Result<bool, GcRefusal> {
        Ok(self.initial_retained.contains(&identity) || self.held_objects.contains(&identity))
    }

    fn accelerator_reachable(
        &self,
        epoch: &GcEpoch,
        identity: GitOid,
    ) -> Result<Option<bool>, GcRefusal> {
        if let Some((target, answer)) = self.injected_accelerator
            && target == identity
        {
            return Ok(Some(answer));
        }
        // Transient operator holds are external to the derived admission
        // closure cache; consult the real derived cache for all non-held OIDs
        // so any cache-vs-authority drift fails closed.
        if self.held_objects.contains(&identity) {
            return Ok(None);
        }
        Ok(self
            .node
            .admission_materializer
            .cached_derived_closure_contains(epoch.authority_head(), identity))
    }

    fn stage_tombstone(&self, tombstone: &GcTombstone) -> Result<(), GcRefusal> {
        if !self.apply {
            return Ok(());
        }
        let line = format!(
            "{{\"schema\":\"frankengit.gc_tombstone.v1\",\"authority_head\":\"{}\",\"epoch_seq\":{},\"oid\":\"{}\",\"grace_until\":{},\"reason\":\"{:?}\"}}",
            tombstone.epoch().authority_head(),
            tombstone.epoch().sequence(),
            tombstone.candidate().identity(),
            tombstone.candidate().horizons().latest(),
            tombstone.reason(),
        );
        append_line_synced(&self.tombstone_log_path, &line)
            .map_err(|_| GcRefusal::AuthorityEvidenceUnavailable)
    }

    async fn revalidate_root_async(
        &self,
        proposal: &RetentionRootProposal,
    ) -> Result<(), StoreRefusal> {
        // Optional test/race hook invoked right before live-head revalidation.
        let hook = self
            .before_revalidate_hook
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(mut hook) = hook {
            hook();
        }
        let live_head = self.live_authority_head_id().await?;
        if live_head != proposal.authority_head() {
            if let Ok(mut attested) = self.attested_candidate.lock() {
                *attested = None;
            }
            return Err(StoreRefusal::RetentionRevalidationFailed);
        }
        Ok(())
    }

    async fn revalidate_candidate_async(
        &self,
        tombstone: &GcTombstone,
    ) -> Result<GcCandidateRevalidation, GcRefusal> {
        let oid = tombstone.candidate().identity();
        if self.held_objects.contains(&oid) {
            if let Ok(mut attested) = self.attested_candidate.lock() {
                *attested = None;
            }
            return Ok(GcCandidateRevalidation::NowRetained);
        }
        let live_head = self
            .live_authority_head_id()
            .await
            .map_err(|_| GcRefusal::AuthorityEvidenceUnavailable)?;
        // O(1) fast path: the pinned authority head is content-addressed and
        // immutable, so when the live head has not moved its exact retained
        // closure is identically `initial_retained` without re-materializing.
        if live_head == self.initial_epoch.authority_head() {
            if self.initial_retained.contains(&oid) {
                if let Ok(mut attested) = self.attested_candidate.lock() {
                    *attested = None;
                }
                return Ok(GcCandidateRevalidation::NowRetained);
            }
            if let Ok(mut attested) = self.attested_candidate.lock() {
                *attested = Some((live_head, oid));
            }
            return Ok(GcCandidateRevalidation::StillUnretained);
        }
        // Concurrent head advance observed: materialize the new head once
        // asynchronously to detect revival, and fail closed otherwise.
        if let Ok(mut attested) = self.attested_candidate.lock() {
            *attested = None;
        }
        let materialized = self
            .node
            .materialize_admission_in(self.request)
            .await
            .map_err(|_| GcRefusal::AuthorityEvidenceUnavailable)?;
        if materialized
            .selected_closure()
            .closure()
            .objects()
            .contains(&oid)
        {
            return Ok(GcCandidateRevalidation::NowRetained);
        }
        Err(GcRefusal::RootRevalidation(
            StoreRefusal::RetentionRevalidationFailed,
        ))
    }

    fn attested_deletion_registry(&self) -> impl AuthenticatedRetentionRegistry + '_ {
        let attested = self.attested_candidate.lock().ok().and_then(|guard| *guard);
        AttestedDeletionRegistry {
            initial_head: self.initial_epoch.authority_head(),
            attested,
            held_objects: &self.held_objects,
            initial_retained: &self.initial_retained,
        }
    }
}

impl OneNode {
    /// Runs authenticated GC/retention over this node's object fabric,
    /// abandoned staging residue, and superseded caches. Dry-run by default.
    pub async fn run_gc_in(
        &self,
        request: &NodeRequestContext,
        options: NodeGcOptions,
    ) -> Result<NodeGcReport, StorageMaintenanceRefusal> {
        self.run_gc_controlled_in(request, options, &mut || true)
            .await
    }

    /// Cancellable GC run with sticky `caller_live` checkpoints.
    pub async fn run_gc_controlled_in(
        &self,
        request: &NodeRequestContext,
        options: NodeGcOptions,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<NodeGcReport, StorageMaintenanceRefusal> {
        self.run_gc_with_revalidation_hook_in(request, options, None::<fn()>, caller_live)
            .await
    }

    /// GC run exposing a deterministic hook immediately before live-authority
    /// revalidation so race tests can commit a concurrent push between mark and
    /// physical sweep and prove newly referenced objects survive.
    pub async fn run_gc_with_revalidation_hook_in<F: FnMut()>(
        &self,
        request: &NodeRequestContext,
        options: NodeGcOptions,
        before_revalidate: Option<F>,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<NodeGcReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        if !caller_live() || !request.is_live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let profile = GcProfile::new(options.max_candidates)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        let authority_head = materialized.basis().id();
        let generation = materialized.basis().generation().get();

        let canonical_closure = materialized.selected_closure().closure().objects();
        let mut initial_retained = canonical_closure.clone();
        for &held in &options.held_objects {
            initial_retained.insert(held);
        }

        // Load and integrity-verify persisted grace tombstones across restarts.
        // Any corruption in `tombstones.v1` fails closed before mark/sweep.
        let tombstone_store_path = self.maintenance_root().join(TOMBSTONE_STORE_FILE);
        let persisted_tombstones = load_tombstone_store(&tombstone_store_path, self.object_format)?;

        // Compute deterministic canonical retention root digest over the
        // immutable authority closure for `authority_head` (so repeated GC runs
        // or extra transient `--hold` pins at the same authority head publish
        // the exact same idempotent retention root; holds only tighten deletion).
        let mut root_preimage = Vec::new();
        root_preimage.extend_from_slice(b"fgit.gc.retention_root.v1\0");
        root_preimage.extend_from_slice(authority_head.as_internal_object_id().digest().as_bytes());
        root_preimage.extend_from_slice(&generation.to_be_bytes());
        for oid in canonical_closure {
            root_preimage.extend_from_slice(oid.as_bytes());
        }
        let retention_root = sha256_type_digest(&root_preimage);
        let proposal = RetentionRootProposal::new(authority_head, retention_root, Vec::new())?;
        let epoch = GcEpoch::new(proposal.clone(), generation, GcRootClass::ALL.to_vec())?;

        // Discover untrusted physical object candidates + explicit candidates.
        let physical = self
            .fabric
            .list_untrusted_physical_object_candidates(self.object_format, MAX_GC_PHYSICAL_SCAN)?;
        let mut size_by_oid: BTreeMap<GitOid, u64> = physical.into_iter().collect();
        for oid in &options.extra_candidates {
            if oid.algorithm() == self.object_format {
                size_by_oid.entry(*oid).or_insert(0);
            }
        }

        let candidates: Vec<GcCandidate> = size_by_oid
            .keys()
            .copied()
            .map(|oid| {
                if let Some(existing) = persisted_tombstones.get(&oid) {
                    let effective_grace = if options.grace_generations == 0 {
                        generation
                    } else {
                        existing.grace_until.max(
                            existing
                                .first_generation
                                .saturating_add(options.grace_generations),
                        )
                    };
                    let horizons = GcGraceHorizons::new(
                        effective_grace,
                        effective_grace,
                        effective_grace,
                        effective_grace,
                        effective_grace,
                    );
                    let creation =
                        GcCreationReceipt::new(existing.first_head, existing.first_generation);
                    GcCandidate::new(oid, creation, horizons)
                } else {
                    let grace_target = generation.saturating_add(options.grace_generations);
                    let horizons = GcGraceHorizons::new(
                        grace_target,
                        grace_target,
                        grace_target,
                        grace_target,
                        grace_target,
                    );
                    let creation = GcCreationReceipt::new(authority_head, generation);
                    GcCandidate::new(oid, creation, horizons)
                }
            })
            .collect();
        let total_candidates = candidates.len();

        let authority = NodeGcAuthority {
            node: self,
            request,
            initial_epoch: epoch,
            initial_retained: initial_retained.clone(),
            held_objects: options.held_objects.clone(),
            candidates,
            tombstone_log_path: self.maintenance_root().join("tombstones.log"),
            apply: options.apply,
            injected_accelerator: options.injected_accelerator_disagreement,
            attested_candidate: Mutex::new(None),
            before_revalidate_hook: Mutex::new(before_revalidate),
        };

        let mut retention_root_published = false;
        if options.apply {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let live_head = authority
                .live_authority_head_id()
                .await
                .map_err(|err| StorageMaintenanceRefusal::Gc(GcRefusal::RootRevalidation(err)))?;
            let root_registry = LiveHeadRootRegistry { live_head };
            let _ = self
                .fabric
                .publish_retention_root(&root_registry, &proposal)?;
            retention_root_published = true;
        }

        let worker = GcWorker::new(profile);
        let cx = request.authority().attached_native_cx().unwrap_or_else(|| {
            self.runtime
                .request_cx(fgit_runtime::BudgetClass::BackgroundController)
        });
        let mut after = None;
        let mut gc_pages = Vec::new();
        let mut retained_objects = 0_usize;
        let mut retained_on_revalidation = 0_usize;
        let mut tombstoned_in_grace = 0_usize;
        let mut physically_deleted_objects = 0_usize;
        let mut reclaimable_object_bytes = 0_u64;
        let mut freed_object_bytes = 0_u64;
        let mut next_tombstones: BTreeMap<GitOid, PersistedTombstone> = BTreeMap::new();

        loop {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let outcome = if options.apply {
                worker
                    .sweep_async(&cx, &authority, &self.fabric, after)
                    .await
            } else {
                worker
                    .sweep_async(&cx, &authority, &DryRunPhysicalStore, after)
                    .await
            };
            let report = match outcome {
                Outcome::Ok(report) => report,
                Outcome::Err(refusal) => return Err(StorageMaintenanceRefusal::Gc(refusal)),
                Outcome::Cancelled(_) | Outcome::Panicked(_) => {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
            };
            for disp in &report.dispositions {
                let oid = disp.identity();
                let sz = size_by_oid.get(&oid).copied().unwrap_or(0);
                match *disp {
                    GcCandidateDisposition::Retained { .. }
                    | GcCandidateDisposition::ProtectedByNewerCreation { .. } => {
                        retained_objects = retained_objects.saturating_add(1);
                    }
                    GcCandidateDisposition::RetainedOnRevalidation { .. }
                    | GcCandidateDisposition::ProtectedOnRevalidation { .. } => {
                        retained_on_revalidation = retained_on_revalidation.saturating_add(1);
                    }
                    GcCandidateDisposition::GraceExtendedOnRevalidation { grace_until, .. } => {
                        retained_on_revalidation = retained_on_revalidation.saturating_add(1);
                        let prior = persisted_tombstones.get(&oid).copied();
                        next_tombstones.insert(
                            oid,
                            PersistedTombstone {
                                first_head: prior.map_or(authority_head, |p| p.first_head),
                                first_generation: prior.map_or(generation, |p| p.first_generation),
                                grace_until,
                            },
                        );
                    }
                    GcCandidateDisposition::Tombstoned { grace_until, .. } => {
                        tombstoned_in_grace = tombstoned_in_grace.saturating_add(1);
                        let prior = persisted_tombstones.get(&oid).copied();
                        next_tombstones.insert(
                            oid,
                            PersistedTombstone {
                                first_head: prior.map_or(authority_head, |p| p.first_head),
                                first_generation: prior.map_or(generation, |p| p.first_generation),
                                grace_until,
                            },
                        );
                    }
                    GcCandidateDisposition::PhysicalDeletionUnsupported { .. } => {
                        // Dry-run mode: passed exact mark, grace, AND live revalidation!
                        reclaimable_object_bytes = reclaimable_object_bytes.saturating_add(sz);
                        if let Some(prior) = persisted_tombstones.get(&oid).copied() {
                            next_tombstones.insert(oid, prior);
                        }
                    }
                    GcCandidateDisposition::PhysicallyDeleted { .. } => {
                        physically_deleted_objects = physically_deleted_objects.saturating_add(1);
                        reclaimable_object_bytes = reclaimable_object_bytes.saturating_add(sz);
                        freed_object_bytes = freed_object_bytes.saturating_add(sz);
                    }
                    GcCandidateDisposition::AlreadyPhysicallyAbsent { .. } => {}
                }
            }
            let remaining = report.remaining_candidates;
            after = report.resume_after;
            gc_pages.push(report);
            if remaining == 0 || after.is_none() {
                break;
            }
        }

        // Persist updated tombstone store atomically only on `--apply` so
        // grace horizons mature across restarts and revived/deleted OIDs prune.
        let persisted_tombstones_count = if options.apply {
            save_tombstone_store(&tombstone_store_path, &next_tombstones)?;
            next_tombstones.len()
        } else {
            persisted_tombstones.len()
        };

        // Sweep genuinely abandoned quarantine/staging residue under `<fabric_root>/staging/`
        // while preserving every leased, locked, or live-process-owned entry.
        let (
            abandoned_staging_entries,
            protected_staging_entries,
            reclaimable_staging_bytes,
            freed_staging_bytes,
        ) = sweep_abandoned_staging(
            &self.fabric,
            &self.fabric.root().join("staging"),
            options.staging_min_age,
            options.apply,
        )?;

        // Sweep superseded received-pack caches, old derived index generations,
        // and obsolete maintenance/raptorq + maintenance/compaction debris.
        let (superseded_cache_entries, reclaimable_cache_bytes, freed_cache_bytes) =
            sweep_superseded_derived_caches(
                &self.storage_root,
                &self.maintenance_root(),
                &self.fabric,
                &authority_head,
                &initial_retained,
                options.apply,
            )?;

        // Sweep superseded derived lexical and symbol index generation bodies
        // using authenticated live index heads + active reader pins as roots.
        let index_gc = self
            .sweep_superseded_derived_indexes_in(
                request,
                &options.pinned_index_generations,
                options.apply,
            )
            .await?;

        let total_reclaimable_bytes = reclaimable_object_bytes
            .saturating_add(reclaimable_staging_bytes)
            .saturating_add(reclaimable_cache_bytes)
            .saturating_add(index_gc.reclaimable_index_bytes);
        let total_freed_bytes = freed_object_bytes
            .saturating_add(freed_staging_bytes)
            .saturating_add(freed_cache_bytes)
            .saturating_add(index_gc.freed_index_bytes);

        Ok(NodeGcReport {
            authority_head,
            generation,
            apply: options.apply,
            retention_root_published,
            total_candidates,
            retained_objects,
            retained_on_revalidation,
            tombstoned_in_grace,
            persisted_tombstones: persisted_tombstones_count,
            physically_deleted_objects,
            reclaimable_object_bytes,
            freed_object_bytes,
            abandoned_staging_entries,
            protected_staging_entries,
            reclaimable_staging_bytes,
            freed_staging_bytes,
            superseded_cache_entries,
            reclaimable_cache_bytes,
            freed_cache_bytes,
            superseded_index_bodies: index_gc.superseded_index_bodies,
            deleted_index_bodies: index_gc.deleted_index_bodies,
            reclaimable_index_bytes: index_gc.reclaimable_index_bytes,
            freed_index_bytes: index_gc.freed_index_bytes,
            total_reclaimable_bytes,
            total_freed_bytes,
            gc_pages,
        })
    }
}

fn serialize_head_id(head: RepositoryAuthorityHeadId) -> String {
    let internal = head.as_internal_object_id();
    format!(
        "{}:{}",
        internal.algorithm().code_point(),
        hex_encode(internal.digest().as_bytes())
    )
}

fn parse_head_id(raw: &str) -> Result<RepositoryAuthorityHeadId, StorageMaintenanceRefusal> {
    let (alg_str, hex_str) = raw
        .split_once(':')
        .ok_or(StorageMaintenanceRefusal::InvalidQuery(
            "corrupt persisted GC tombstone store",
        ))?;
    let alg_code: u16 = alg_str.parse().map_err(|_| {
        StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
    })?;
    let alg = DigestAlgorithmId::try_new(alg_code).map_err(|_| {
        StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
    })?;
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "corrupt persisted GC tombstone store",
        ));
    }
    let mut bytes = [0_u8; 32];
    for (idx, chunk) in hex_str.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        bytes[idx] = (hi << 4) | lo;
    }
    let digest = DigestBytes::try_new(&bytes).map_err(|_| {
        StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
    })?;
    let internal = InternalObjectId::new(
        alg,
        RepositoryAuthorityHeadId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        digest,
    );
    RepositoryAuthorityHeadId::from_internal_object_id(internal).map_err(|_| {
        StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
    })
}

const fn hex_nibble(byte: u8) -> Result<u8, StorageMaintenanceRefusal> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(StorageMaintenanceRefusal::InvalidQuery(
            "corrupt persisted GC tombstone store",
        )),
    }
}

fn open_regular_lease_rw(path: &Path) -> Result<File, StorageMaintenanceRefusal> {
    let file = {
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags};
            use rustix::io::Errno;
            match rustix::fs::open(
                path,
                OFlags::RDWR
                    | OFlags::CREATE
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => File::from(fd),
                Err(Errno::LOOP | Errno::ISDIR | Errno::NXIO) => {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "staging lease path must be a regular file, not a link or special file",
                    ));
                }
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "open_staging_lease",
                        detail: err.to_string(),
                    });
                }
            }
        }
        #[cfg(not(unix))]
        {
            fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(path)
                .map_err(|e| StorageMaintenanceRefusal::Io {
                    operation: "open_staging_lease",
                    detail: e.to_string(),
                })?
        }
    };
    let meta = file.metadata().map_err(|e| StorageMaintenanceRefusal::Io {
        operation: "stat_staging_lease",
        detail: e.to_string(),
    })?;
    if !meta.file_type().is_file() {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "staging lease path must be a regular file, not a link or special file",
        ));
    }
    Ok(file)
}

enum RegularOpenResult {
    File(File),
    NotFound,
    NotRegular,
    Io(String),
}

fn open_regular_file_readonly(path: &Path) -> RegularOpenResult {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;
        let file = match rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return RegularOpenResult::NotFound,
            Err(Errno::LOOP | Errno::ISDIR | Errno::NXIO) => return RegularOpenResult::NotRegular,
            Err(err) => return RegularOpenResult::Io(err.to_string()),
        };
        match file.metadata() {
            Ok(meta) if meta.file_type().is_file() => RegularOpenResult::File(file),
            Ok(_) => RegularOpenResult::NotRegular,
            Err(err) => RegularOpenResult::Io(err.to_string()),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_file() => return RegularOpenResult::NotRegular,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return RegularOpenResult::NotFound;
            }
            Err(err) => return RegularOpenResult::Io(err.to_string()),
        }
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return RegularOpenResult::NotFound;
            }
            Err(err) => return RegularOpenResult::Io(err.to_string()),
        };
        match file.metadata() {
            Ok(meta) if meta.file_type().is_file() => RegularOpenResult::File(file),
            Ok(_) => RegularOpenResult::NotRegular,
            Err(err) => RegularOpenResult::Io(err.to_string()),
        }
    }
}

fn read_bounded_regular_utf8(path: &Path, max_bytes: u64) -> Option<String> {
    let RegularOpenResult::File(file) = open_regular_file_readonly(path) else {
        return None;
    };
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > max_bytes {
        return None;
    }
    String::from_utf8(raw).ok()
}

fn load_tombstone_store(
    path: &Path,
    format: GitHashAlgorithm,
) -> Result<BTreeMap<GitOid, PersistedTombstone>, StorageMaintenanceRefusal> {
    let file = match open_regular_file_readonly(path) {
        RegularOpenResult::File(file) => file,
        RegularOpenResult::NotFound => return Ok(BTreeMap::new()),
        RegularOpenResult::NotRegular => {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "corrupt persisted GC tombstone store",
            ));
        }
        RegularOpenResult::Io(detail) => {
            return Err(StorageMaintenanceRefusal::Io {
                operation: "read_tombstone_store",
                detail,
            });
        }
    };
    let mut raw_bytes = Vec::new();
    file.take(MAX_TOMBSTONE_STORE_BYTES.saturating_add(1))
        .read_to_end(&mut raw_bytes)
        .map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "read_tombstone_store",
            detail: err.to_string(),
        })?;
    if raw_bytes.len() as u64 > MAX_TOMBSTONE_STORE_BYTES {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "corrupt persisted GC tombstone store",
        ));
    }
    let raw = String::from_utf8(raw_bytes).map_err(|_| {
        StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
    })?;
    let trimmed = raw.strip_suffix('\n').unwrap_or(&raw);
    let (body_without_nl, trailer) =
        trimmed
            .rsplit_once('\n')
            .ok_or(StorageMaintenanceRefusal::InvalidQuery(
                "corrupt persisted GC tombstone store",
            ))?;
    let expected_hex =
        trailer
            .strip_prefix("sha256:")
            .ok_or(StorageMaintenanceRefusal::InvalidQuery(
                "corrupt persisted GC tombstone store",
            ))?;
    let body_with_nl = format!("{body_without_nl}\n");
    let computed_hex = hex_encode(&sha256_digest(body_with_nl.as_bytes()));
    if computed_hex != expected_hex {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "corrupt persisted GC tombstone store",
        ));
    }
    let mut lines = body_without_nl.lines();
    if lines.next() != Some(TOMBSTONE_STORE_HEADER) {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "corrupt persisted GC tombstone store",
        ));
    }
    let mut entries = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 4 {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "corrupt persisted GC tombstone store",
            ));
        }
        let oid = GitOid::from_hex(format, parts[0]).map_err(|_| {
            StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
        })?;
        let first_head = parse_head_id(parts[1])?;
        let first_generation: u64 = parts[2].parse().map_err(|_| {
            StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
        })?;
        let grace_until: u64 = parts[3].parse().map_err(|_| {
            StorageMaintenanceRefusal::InvalidQuery("corrupt persisted GC tombstone store")
        })?;
        if entries
            .insert(
                oid,
                PersistedTombstone {
                    first_head,
                    first_generation,
                    grace_until,
                },
            )
            .is_some()
        {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "corrupt persisted GC tombstone store",
            ));
        }
    }
    Ok(entries)
}

fn save_tombstone_store(
    path: &Path,
    entries: &BTreeMap<GitOid, PersistedTombstone>,
) -> Result<(), StorageMaintenanceRefusal> {
    use std::fmt::Write as _;
    let mut body = String::new();
    body.push_str(TOMBSTONE_STORE_HEADER);
    body.push('\n');
    for (oid, entry) in entries {
        let _ = writeln!(
            &mut body,
            "{oid} {} {} {}",
            serialize_head_id(entry.first_head),
            entry.first_generation,
            entry.grace_until,
        );
    }
    let digest_hex = hex_encode(&sha256_digest(body.as_bytes()));
    let _ = writeln!(&mut body, "sha256:{digest_hex}");
    atomic_write_synced(path, body.as_bytes())
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() {
        return meta.len();
    }
    if !meta.is_dir() {
        return 0;
    }
    let mut total = 0_u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}

/// Parses an embedded PID from FrankenGit staging naming conventions:
/// - `<8-hex-pid>-<32-hex-start>-<16-hex-seq>.stage` (LocalFilesystemFabric)
/// - `.fg-bundle-import-<8-hex-pid>-<hex>` / `.fg-bundle-incremental-<8-hex-pid>-<hex>`
/// - `.fg-stream-<8-hex-pid>-<hex>`
/// - `.tmp-<dec-pid>-<hex>` (atomic_write_synced)
fn parse_embedded_staging_pid(name: &str) -> Option<u32> {
    if name.ends_with(".stage") {
        let (prefix, _) = name.split_once('-')?;
        if prefix.len() == 8 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return u32::from_str_radix(prefix, 16).ok();
        }
        return None;
    }
    if let Some(rest) = name
        .strip_prefix(".fg-bundle-import-")
        .or_else(|| name.strip_prefix(".fg-bundle-incremental-"))
        .or_else(|| name.strip_prefix(".fg-stream-"))
    {
        let (prefix, _) = rest.split_once('-')?;
        if prefix.len() == 8 && prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
            return u32::from_str_radix(prefix, 16).ok();
        }
        return None;
    }
    if let Some(rest) = name.strip_prefix(".tmp-") {
        let (pid_str, _) = rest.split_once('-')?;
        if !pid_str.is_empty() && pid_str.bytes().all(|b| b.is_ascii_digit()) {
            return pid_str.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn is_other_process_alive(pid: u32) -> bool {
    if pid == 0 || pid == std::process::id() {
        return false;
    }
    let stat_path = PathBuf::from(format!("/proc/{pid}/stat"));
    let Ok(stat) = fs::read_to_string(stat_path) else {
        return false;
    };
    let state = stat
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.trim_start().as_bytes().first().copied());
    !matches!(state, Some(b'Z' | b'X' | b'x'))
}

#[cfg(not(target_os = "linux"))]
fn is_other_process_alive(_pid: u32) -> bool {
    false
}

/// Checks whether a regular file currently has an OS advisory lock held by
/// another open file description (in this process or another process).
/// Refuses to open symlinks, FIFOs, sockets, or directories so a hostile entry
/// cannot block or redirect GC.
fn is_path_flock_held(path: &Path) -> bool {
    let RegularOpenResult::File(file) = open_regular_file_readonly(path) else {
        return false;
    };
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            false
        }
        Err(TryLockError::WouldBlock) => true,
        Err(TryLockError::Error(_)) => false,
    }
}

fn is_staging_entry_protected(
    fabric: &LocalFilesystemFabric,
    staging_dir: &Path,
    name: &str,
    path: &Path,
    min_age: Duration,
) -> bool {
    // 1. In-process active StageFile / StagingLease ownership (protects even
    //    the post-close/pre-link window in batch object placement).
    if fabric.is_staging_path_active(path) || is_node_staging_lease_active(path) {
        return true;
    }
    // 2. Sibling OS flock lease file `.lease.<entry_name>`.
    let lease_path = staging_dir.join(format!("{LEASE_PREFIX}{name}"));
    if fs::symlink_metadata(&lease_path).is_ok_and(|meta| meta.file_type().is_file())
        && is_path_flock_held(&lease_path)
    {
        return true;
    }
    // 3. Direct OS flock held on the staging entry itself.
    if is_path_flock_held(path) {
        return true;
    }
    // 4. Cross-process live-PID fence for entries carrying an owner PID.
    if let Some(pid) = parse_embedded_staging_pid(name)
        && is_other_process_alive(pid)
    {
        return true;
    }
    // 5. Optional minimum age grace for unleased entries (a future mtime from
    //    clock step-back fails closed as younger than `min_age`).
    if !min_age.is_zero()
        && let Ok(meta) = fs::symlink_metadata(path)
        && let Ok(modified) = meta.modified()
        && match modified.elapsed() {
            Ok(age) => age < min_age,
            Err(_) => true,
        }
    {
        return true;
    }
    false
}

fn sweep_abandoned_staging(
    fabric: &LocalFilesystemFabric,
    staging_dir: &Path,
    min_age: Duration,
    apply: bool,
) -> Result<(usize, usize, u64, u64), StorageMaintenanceRefusal> {
    let entries = match fs::read_dir(staging_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0, 0, 0)),
        Err(err) => {
            return Err(StorageMaintenanceRefusal::Io {
                operation: "read_staging_dir",
                detail: err.to_string(),
            });
        }
    };
    let mut count = 0_usize;
    let mut protected = 0_usize;
    let mut reclaimable = 0_u64;
    let mut freed = 0_u64;
    let mut lease_files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| StorageMaintenanceRefusal::Io {
            operation: "read_staging_entry",
            detail: e.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(target_name) = name.strip_prefix(LEASE_PREFIX) {
            lease_files.push((target_name.to_owned(), entry.path()));
            continue;
        }
        let is_staging_candidate = name.ends_with(".stage")
            || name.starts_with(".fg-bundle-")
            || name.starts_with(".fg-stream-")
            || name.starts_with(".tmp-");
        if !is_staging_candidate {
            continue;
        }
        let path = entry.path();
        if is_staging_entry_protected(fabric, staging_dir, &name, &path, min_age) {
            protected = protected.saturating_add(1);
            continue;
        }
        let bytes = dir_size_bytes(&path);
        count = count.saturating_add(1);
        reclaimable = reclaimable.saturating_add(bytes);
        if apply {
            let is_real_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
            let removed = if is_real_dir {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            if removed.is_ok() {
                freed = freed.saturating_add(bytes);
                let stale_lease = staging_dir.join(format!("{LEASE_PREFIX}{name}"));
                if fs::symlink_metadata(&stale_lease).is_ok()
                    && !is_node_staging_lease_active(&path)
                    && !is_path_flock_held(&stale_lease)
                {
                    let _ = fs::remove_file(&stale_lease);
                }
            }
        }
    }
    // Reclaim orphaned, unlocked `.lease.<target>` files left by crashed writers
    // whose target entry is already gone (honoring `min_age` when configured so
    // an open-before-lock window in another process is never disrupted).
    if apply {
        for (target_name, lease_path) in lease_files {
            let target_path = staging_dir.join(&target_name);
            let within_min_age = !min_age.is_zero()
                && fs::symlink_metadata(&lease_path)
                    .and_then(|meta| meta.modified())
                    .ok()
                    .is_some_and(|modified| match modified.elapsed() {
                        Ok(age) => age < min_age,
                        Err(_) => true,
                    });
            if fs::symlink_metadata(&target_path).is_err()
                && !within_min_age
                && !is_node_staging_lease_active(&target_path)
                && !is_path_flock_held(&lease_path)
            {
                let _ = fs::remove_file(&lease_path);
            }
        }
    }
    Ok((count, protected, reclaimable, freed))
}

fn extract_json_string_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pattern = format!("\"{key}\":\"");
    let start = json.find(&pattern)? + pattern.len();
    let rest = &json[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_json_string_array(json: &str, key: &str) -> Vec<String> {
    let pattern = format!("\"{key}\":[");
    let Some(start) = json.find(&pattern).map(|pos| pos + pattern.len()) else {
        return Vec::new();
    };
    let rest = &json[start..];
    let Some(end) = rest.find(']') else {
        return Vec::new();
    };
    let inner = &rest[..end];
    let mut items = Vec::new();
    let mut cursor = inner;
    while let Some(open) = cursor.find('"') {
        let after_open = &cursor[open + 1..];
        let Some(close) = after_open.find('"') else {
            break;
        };
        items.push(after_open[..close].to_owned());
        cursor = &after_open[close + 1..];
    }
    items
}

fn sweep_superseded_derived_caches(
    storage_root: &Path,
    maintenance_root: &Path,
    fabric: &LocalFilesystemFabric,
    current_head: &RepositoryAuthorityHeadId,
    retained: &BTreeSet<GitOid>,
    apply: bool,
) -> Result<(usize, u64, u64), StorageMaintenanceRefusal> {
    let head_hex = hex_encode(current_head.as_internal_object_id().digest().as_bytes());
    let current_head_display = current_head.to_string();
    let mut count = 0_usize;
    let mut reclaimable = 0_u64;
    let mut freed = 0_u64;

    // 1. Derived cache directories whose stale/superseded entries are safely
    //    rebuildable from canonical authority and object fabric.
    for sub in [
        "received-packs",
        "derived-index-generations",
        "superseded-packs",
    ] {
        let dir = storage_root.join(sub);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // Never delete an entry explicitly pinned to the current authority head.
            if name.contains(&head_hex) {
                continue;
            }
            let path = entry.path();
            let bytes = dir_size_bytes(&path);
            count = count.saturating_add(1);
            reclaimable = reclaimable.saturating_add(bytes);
            if apply {
                let is_real_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
                let removed = if is_real_dir {
                    fs::remove_dir_all(&path)
                } else {
                    fs::remove_file(&path)
                };
                if removed.is_ok() {
                    freed = freed.saturating_add(bytes);
                }
            }
        }
    }

    // 2. Reclaim obsolete `<maintenance_root>/raptorq/*.rq` bundles whose
    //    manifest is absent/corrupt or covers zero currently-retained objects.
    //    Bundles covering at least one currently-retained object are ALWAYS kept
    //    so partial-branch deletion never strips RaptorQ repair symbols from
    //    surviving live objects sharing the same microsegment.
    let rq_dir = maintenance_root.join("raptorq");
    if let Ok(entries) = fs::read_dir(&rq_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".rq") else {
                continue;
            };
            let is_live = parse_manifest_id_hex(stem)
                .ok()
                .and_then(|manifest_id| fabric.read_manifest(manifest_id).ok())
                .is_some_and(|manifest| {
                    !manifest.entries().is_empty()
                        && manifest
                            .entries()
                            .iter()
                            .any(|e| retained.contains(&e.object_identity()))
                });
            if is_live {
                continue;
            }
            let bytes = dir_size_bytes(&path);
            count = count.saturating_add(1);
            reclaimable = reclaimable.saturating_add(bytes);
            if apply && fs::remove_file(&path).is_ok() {
                freed = freed.saturating_add(bytes);
            }
        }
    }

    // 3. Reclaim superseded `<maintenance_root>/compaction/*.gen.json` and
    //    `*.microseg` files not belonging to the active published compaction
    //    generation or the current authority head.
    let comp_dir = maintenance_root.join("compaction");
    if let Ok(entries) = fs::read_dir(&comp_dir) {
        let mut active_generation_id: Option<String> = None;
        let mut live_manifest_digests: BTreeSet<String> = BTreeSet::new();
        for pointer_name in ["active.gen.json", "active.json"] {
            if let Some(text) =
                read_bounded_regular_utf8(&comp_dir.join(pointer_name), MAX_DERIVED_METADATA_BYTES)
            {
                if let Some(gen_id) = extract_json_string_field(&text, "generation_id") {
                    active_generation_id = Some(gen_id.to_owned());
                }
                for digest in extract_json_string_array(&text, "manifest_digests") {
                    live_manifest_digests.insert(digest);
                }
            }
        }
        let mut gen_files = Vec::new();
        let mut microseg_files = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "active.gen.json" || name == "active.json" {
                continue;
            }
            if name.ends_with(".gen.json") {
                gen_files.push((name, path));
            } else if let Some(stem) = name.strip_suffix(".microseg") {
                microseg_files.push((stem.to_owned(), path));
            }
        }
        let mut has_legacy_kept_gen = false;
        for (_name, path) in gen_files {
            let text =
                read_bounded_regular_utf8(&path, MAX_DERIVED_METADATA_BYTES).unwrap_or_default();
            let input_head_matches = extract_json_string_field(&text, "input_head")
                .is_some_and(|head| head == current_head_display || head.contains(&head_hex));
            let active_gen_matches = active_generation_id.as_deref().is_some_and(|active| {
                extract_json_string_field(&text, "generation_id") == Some(active)
            });
            if input_head_matches || active_gen_matches {
                let digests = extract_json_string_array(&text, "manifest_digests");
                if digests.is_empty() {
                    has_legacy_kept_gen = true;
                } else {
                    live_manifest_digests.extend(digests);
                }
                continue;
            }
            let bytes = dir_size_bytes(&path);
            count = count.saturating_add(1);
            reclaimable = reclaimable.saturating_add(bytes);
            if apply && fs::remove_file(&path).is_ok() {
                freed = freed.saturating_add(bytes);
            }
        }
        for (stem, path) in microseg_files {
            let kept = live_manifest_digests.contains(&stem)
                || (has_legacy_kept_gen
                    && parse_manifest_id_hex(&stem)
                        .ok()
                        .and_then(|manifest_id| fabric.read_manifest(manifest_id).ok())
                        .is_some_and(|manifest| {
                            !manifest.entries().is_empty()
                                && manifest
                                    .entries()
                                    .iter()
                                    .any(|e| retained.contains(&e.object_identity()))
                        }));
            if kept {
                continue;
            }
            let bytes = dir_size_bytes(&path);
            count = count.saturating_add(1);
            reclaimable = reclaimable.saturating_add(bytes);
            if apply && fs::remove_file(&path).is_ok() {
                freed = freed.saturating_add(bytes);
            }
        }
    }

    Ok((count, reclaimable, freed))
}
