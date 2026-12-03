//! Authenticated root-mark-grace-revalidate-sweep garbage collection for `OneNode`.
//!
//! Wires `fgit_repair::gc::GcWorker` and `LocalFilesystemFabric`'s
//! `publish_retention_root` / `delete_if_unretained` onto the live
//! `RepositoryAuthorityHead`. Dry-run by default (`apply = false`).
//!
//! Invariant 21:
//! - Retention roots come ONLY from re-authenticating `RepositoryAuthorityHead`
//!   plus active staged custody and caller-declared holds.
//! - Derived indexes/caches never authorize deletion; an accelerator mismatch
//!   refuses the entire page before any object is deleted.
//! - Every candidate marked unreachable is durably tombstoned first, then
//!   revalidated against a FRESH authority head read immediately before
//!   `LocalFilesystemFabric::delete_if_unretained`, protecting objects that
//!   became live via a concurrent push!

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use asupersync::Outcome;
use fgit_object_fabric::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, FabricCapabilities, ImmutableObjectFabric,
    RetentionRootProposal, StoreRefusal,
};
use fgit_repair::gc::{
    AuthenticatedGcAuthority, GcCandidate, GcCandidateBatch, GcCandidateDisposition,
    GcCandidateRevalidation, GcCreationReceipt, GcEpoch, GcGraceHorizons, GcPhysicalStore,
    GcProfile, GcRefusal, GcReport, GcRootClass, GcTombstone, GcWorker,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};

use super::{StorageMaintenanceRefusal, append_line_synced, sha256_type_digest};
use crate::{NodeRequestContext, OneNode};

const MAX_GC_PHYSICAL_SCAN: usize = 65_536;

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
        }
    }
}

/// Typed GC execution report across physical objects, abandoned staging, and
/// superseded pack/index caches.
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
    pub physically_deleted_objects: usize,
    pub reclaimable_object_bytes: u64,
    pub freed_object_bytes: u64,
    pub abandoned_staging_entries: usize,
    pub reclaimable_staging_bytes: u64,
    pub freed_staging_bytes: u64,
    pub superseded_cache_entries: usize,
    pub reclaimable_cache_bytes: u64,
    pub freed_cache_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_freed_bytes: u64,
    pub gc_pages: Vec<GcReport>,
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

struct NodeGcAuthority<'a, F: FnMut()> {
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    initial_epoch: GcEpoch,
    initial_retained: BTreeSet<GitOid>,
    held_objects: BTreeSet<GitOid>,
    candidates: Vec<GcCandidate>,
    tombstone_log_path: std::path::PathBuf,
    apply: bool,
    injected_accelerator: Option<(GitOid, bool)>,
    revalidated_retained: RefCell<BTreeSet<GitOid>>,
    before_revalidate_hook: RefCell<Option<F>>,
}

impl<'a, F: FnMut()> NodeGcAuthority<'a, F> {
    fn fresh_retained_set(&self) -> Result<BTreeSet<GitOid>, GcRefusal> {
        let materialized = self
            .node
            .runtime()
            .block_on(self.node.materialize_admission_in(self.request))
            .map_err(|_| GcRefusal::AuthorityEvidenceUnavailable)?;
        let mut retained = materialized.selected_closure().closure().objects().clone();
        for &held in &self.held_objects {
            retained.insert(held);
        }
        Ok(retained)
    }
}

impl<F: FnMut()> AuthenticatedRetentionRegistry for NodeGcAuthority<'_, F> {
    fn revalidate_root(&self, proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
        let materialized = self
            .node
            .runtime()
            .block_on(self.node.materialize_admission_in(self.request))
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?;
        if materialized.basis().id() != proposal.authority_head() {
            return Err(StoreRefusal::RetentionRevalidationFailed);
        }
        Ok(())
    }

    fn permits_placement_deletion(&self, object: GitOid) -> Result<(), StoreRefusal> {
        if self.held_objects.contains(&object) {
            return Err(StoreRefusal::DeletionRetained);
        }
        // Always check freshly revalidated authority state right at the deletion boundary!
        let retained = self
            .fresh_retained_set()
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?;
        if retained.contains(&object) {
            return Err(StoreRefusal::DeletionRetained);
        }
        *self.revalidated_retained.borrow_mut() = retained;
        Ok(())
    }
}

impl<F: FnMut()> AuthenticatedGcAuthority for NodeGcAuthority<'_, F> {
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
        _epoch: &GcEpoch,
        identity: GitOid,
    ) -> Result<Option<bool>, GcRefusal> {
        if let Some((target, answer)) = self.injected_accelerator
            && target == identity
        {
            return Ok(Some(answer));
        }
        Ok(None)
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

    fn revalidate_candidate(
        &self,
        tombstone: &GcTombstone,
    ) -> Result<GcCandidateRevalidation, GcRefusal> {
        // Optional test/race hook invoked right before current-authority revalidation!
        if let Some(mut hook) = self.before_revalidate_hook.borrow_mut().take() {
            hook();
        }
        let fresh_retained = self.fresh_retained_set()?;
        *self.revalidated_retained.borrow_mut() = fresh_retained.clone();
        if fresh_retained.contains(&tombstone.candidate().identity()) {
            return Ok(GcCandidateRevalidation::NowRetained);
        }
        Ok(GcCandidateRevalidation::StillUnretained)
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

    /// GC run exposing a deterministic hook immediately before candidate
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

        let grace_target = generation.saturating_add(options.grace_generations);
        let horizons = GcGraceHorizons::new(
            grace_target,
            grace_target,
            grace_target,
            grace_target,
            grace_target,
        );
        let creation = GcCreationReceipt::new(authority_head, generation);
        let candidates: Vec<GcCandidate> = size_by_oid
            .keys()
            .copied()
            .map(|oid| GcCandidate::new(oid, creation, horizons))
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
            revalidated_retained: RefCell::new(initial_retained),
            before_revalidate_hook: RefCell::new(before_revalidate),
        };

        let mut retention_root_published = false;
        if options.apply {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let _ = self.fabric.publish_retention_root(&authority, &proposal)?;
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

        loop {
            if !caller_live() || !request.is_live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let outcome = if options.apply {
                worker.sweep(&cx, &authority, &self.fabric, after)
            } else {
                worker.sweep(&cx, &authority, &DryRunPhysicalStore, after)
            };
            let report = match outcome {
                Outcome::Ok(report) => report,
                Outcome::Err(refusal) => return Err(StorageMaintenanceRefusal::Gc(refusal)),
                Outcome::Cancelled(_) | Outcome::Panicked(_) => {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
            };
            for disp in &report.dispositions {
                let sz = size_by_oid.get(&disp.identity()).copied().unwrap_or(0);
                match disp {
                    GcCandidateDisposition::Retained { .. }
                    | GcCandidateDisposition::ProtectedByNewerCreation { .. } => {
                        retained_objects = retained_objects.saturating_add(1);
                    }
                    GcCandidateDisposition::RetainedOnRevalidation { .. }
                    | GcCandidateDisposition::ProtectedOnRevalidation { .. }
                    | GcCandidateDisposition::GraceExtendedOnRevalidation { .. } => {
                        retained_on_revalidation = retained_on_revalidation.saturating_add(1);
                    }
                    GcCandidateDisposition::Tombstoned { .. } => {
                        tombstoned_in_grace = tombstoned_in_grace.saturating_add(1);
                    }
                    GcCandidateDisposition::PhysicalDeletionUnsupported { .. } => {
                        // Dry-run mode: passed exact mark, grace, AND live revalidation!
                        reclaimable_object_bytes = reclaimable_object_bytes.saturating_add(sz);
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

        // Sweep abandoned quarantine/staging residue under `<fabric_root>/staging/`.
        let (abandoned_staging_entries, reclaimable_staging_bytes, freed_staging_bytes) =
            sweep_abandoned_staging(&self.fabric.root().join("staging"), options.apply)?;

        // Sweep superseded received-pack caches and old derived index generations.
        let (superseded_cache_entries, reclaimable_cache_bytes, freed_cache_bytes) =
            sweep_superseded_derived_caches(&self.storage_root, &authority_head, options.apply)?;

        let total_reclaimable_bytes = reclaimable_object_bytes
            .saturating_add(reclaimable_staging_bytes)
            .saturating_add(reclaimable_cache_bytes);
        let total_freed_bytes = freed_object_bytes
            .saturating_add(freed_staging_bytes)
            .saturating_add(freed_cache_bytes);

        Ok(NodeGcReport {
            authority_head,
            generation,
            apply: options.apply,
            retention_root_published,
            total_candidates,
            retained_objects,
            retained_on_revalidation,
            tombstoned_in_grace,
            physically_deleted_objects,
            reclaimable_object_bytes,
            freed_object_bytes,
            abandoned_staging_entries,
            reclaimable_staging_bytes,
            freed_staging_bytes,
            superseded_cache_entries,
            reclaimable_cache_bytes,
            freed_cache_bytes,
            total_reclaimable_bytes,
            total_freed_bytes,
            gc_pages,
        })
    }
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

fn sweep_abandoned_staging(
    staging_dir: &Path,
    apply: bool,
) -> Result<(usize, u64, u64), StorageMaintenanceRefusal> {
    let entries = match fs::read_dir(staging_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0, 0)),
        Err(err) => {
            return Err(StorageMaintenanceRefusal::Io {
                operation: "read_staging_dir",
                detail: err.to_string(),
            });
        }
    };
    let mut count = 0_usize;
    let mut reclaimable = 0_u64;
    let mut freed = 0_u64;
    for entry in entries {
        let entry = entry.map_err(|e| StorageMaintenanceRefusal::Io {
            operation: "read_staging_entry",
            detail: e.to_string(),
        })?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_abandoned = name.ends_with(".stage")
            || name.starts_with(".fg-bundle-")
            || name.starts_with(".fg-stream-")
            || name.starts_with(".tmp-");
        if !is_abandoned {
            continue;
        }
        let path = entry.path();
        let bytes = dir_size_bytes(&path);
        count = count.saturating_add(1);
        reclaimable = reclaimable.saturating_add(bytes);
        if apply {
            let removed = if path.is_dir() {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            if removed.is_ok() {
                freed = freed.saturating_add(bytes);
            }
        }
    }
    Ok((count, reclaimable, freed))
}

fn sweep_superseded_derived_caches(
    storage_root: &Path,
    current_head: &RepositoryAuthorityHeadId,
    apply: bool,
) -> Result<(usize, u64, u64), StorageMaintenanceRefusal> {
    let head_hex = super::hex_encode(current_head.as_internal_object_id().digest().as_bytes());
    let mut count = 0_usize;
    let mut reclaimable = 0_u64;
    let mut freed = 0_u64;

    // Derived cache directories whose stale/superseded entries are safely rebuildable
    // from canonical authority and object fabric.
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
                let removed = if path.is_dir() {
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
    Ok((count, reclaimable, freed))
}
