//! Authenticated root-mark-grace-revalidate-sweep garbage collection for `OneNode`.
//!
//! Wires `fgit_repair::gc::GcWorker` and `LocalFilesystemFabric`'s
//! `publish_retention_root` / `delete_if_unretained` onto the live
//! `RepositoryAuthorityHead`. Dry-run by default (`apply = false`).
//!
//! Invariant 21:
//! - This embedded profile retains the authenticated cumulative admission
//!   closure and caller-declared holds. It does not implement every planned
//!   canonical retention root class or cross-region expiry policy.
//! - Derived indexes/caches never authorize deletion; an accelerator mismatch
//!   refuses the entire page before any object is deleted.
//! - Unreachable candidates retain their promised grace across runs. Physical
//!   deletion fences native publication across its final async authority
//!   revalidation and unlink (zero nested `block_on`). Stage cleanup uses
//!   separate live custody.
//! - Superseded `GRAPH-001` ancestry generations, unretained RaptorQ/compaction
//!   microsegment artifacts, and superseded derived lexical/symbol index bodies
//!   are swept against freshly authenticated authority roots and revalidated
//!   asynchronously before unlink; unknown or foreign files are retained.

mod grace;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use asupersync::Outcome;
use fgit_object_fabric::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, FabricCapabilities, ImmutableObjectFabric,
    RetentionRootProposal, StorageOperation, StoreRefusal,
};
use fgit_repair::gc::{
    AuthenticatedGcAuthority, GcCandidate, GcCandidateBatch, GcCandidateDisposition,
    GcCandidateRevalidation, GcCreationReceipt, GcEpoch, GcGraceHorizons, GcPhysicalStore,
    GcProfile, GcRefusal, GcReport, GcRootClass, GcTombstone, GcWorker,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};

use super::{StorageMaintenanceRefusal, SyncedAppendLog, sha256_type_digest};
use crate::{NodeRequestContext, OneNode};

const MAX_GC_PHYSICAL_SCAN: usize = 65_536;
const DEFAULT_GC_PHYSICAL_SCAN_PAGE_SIZE: usize = 4_096;

/// Configuration for `OneNode::run_gc_controlled_in`.
#[derive(Clone, Debug)]
pub struct NodeGcOptions {
    /// When `false` (default), computes exact mark/grace/revalidate findings
    /// and reclaimable bytes without deleting any files.
    pub apply: bool,
    /// Minimum logical generation gap before a newly observed unreachable
    /// object's grace horizons mature. Applied observations survive restart;
    /// reducing this value never shortens an already promised grace period.
    /// Zero allows a newly observed orphan to be considered immediately.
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
    /// Explicit derived index generations to retain alongside live index
    /// heads and active reader pins.
    pub pinned_index_generations: BTreeSet<fgit_graph::GraphGenerationId>,
    /// Maximum physical loose/segment entries scanned per bounded GC page
    /// (`frankengit-epic-zy8q.40`). Repositories exceeding `65_536` objects
    /// paginate seamlessly across multiple bounded sweeps instead of failing closed.
    pub physical_scan_page_size: usize,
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
            pinned_index_generations: BTreeSet::new(),
            physical_scan_page_size: DEFAULT_GC_PHYSICAL_SCAN_PAGE_SIZE,
        }
    }
}

/// Typed GC execution report across physical objects, abandoned staging,
/// superseded ownership-bound caches (ancestry generations and unretained
/// RaptorQ/compaction microsegment artifacts), and superseded derived index
/// bodies. Unknown or unowned files are retained.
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
    pub superseded_index_bodies: usize,
    pub deleted_index_bodies: usize,
    pub reclaimable_index_bytes: u64,
    pub freed_index_bytes: u64,
    pub reclaimable_custody_entries: usize,
    pub deleted_custody_entries: usize,
    pub reclaimable_custody_bytes: u64,
    pub freed_custody_bytes: u64,
    pub reclaimable_compacted_loose_objects: usize,
    pub reclaimed_compacted_loose_objects: usize,
    pub reclaimable_compacted_loose_bytes: u64,
    pub freed_compacted_loose_bytes: u64,
    pub total_reclaimable_bytes: u64,
    pub total_freed_bytes: u64,
    pub physical_scan_pages: usize,
    pub gc_pages: Vec<GcReport>,
}

/// Summary of superseded loose object reclamation backed by an active durable
/// compaction generation (`frankengit-root-doctrine-x2mv.4.87`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CompactedLooseReclaimSummary {
    pub reclaimable_objects: usize,
    pub reclaimed_objects: usize,
    pub reclaimable_bytes: u64,
    pub freed_bytes: u64,
}

struct DryRunPhysicalStore;

#[derive(Clone, Copy)]
enum LeaseFailure {
    Busy,
    Io(std::io::ErrorKind),
}

/// Executes physical object deletion under an exclusive publication fence
/// already acquired by `run_gc_with_revalidation_hook_in` BEFORE its async
/// authority revalidation, preventing both check-to-delete races and nested
/// `block_on` calls.
struct FencedPhysicalStore<'a> {
    node: &'a OneNode,
    lease_failure: Option<LeaseFailure>,
}

impl GcPhysicalStore for FencedPhysicalStore<'_> {
    fn capabilities(&self) -> FabricCapabilities {
        // The fabric implements both traits; the blanket GcPhysicalStore impl
        // returns this same value, so name the fabric's own method.
        ImmutableObjectFabric::capabilities(&self.node.fabric)
    }

    fn delete_if_authorized(
        &self,
        registry: &impl AuthenticatedRetentionRegistry,
        identity: GitOid,
    ) -> Result<DeletionReceipt, StoreRefusal> {
        if let Some(failure) = self.lease_failure {
            return Err(match failure {
                LeaseFailure::Busy => StoreRefusal::DeletionRetained,
                LeaseFailure::Io(kind) => StoreRefusal::StorageIo {
                    operation: StorageOperation::RemoveBody,
                    kind,
                },
            });
        }
        self.node.fabric.delete_if_unretained(registry, identity)
    }
}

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

struct NodeGcAuthority<'a> {
    node: &'a OneNode,
    initial_epoch: GcEpoch,
    initial_retained: &'a BTreeSet<GitOid>,
    held_objects: &'a BTreeSet<GitOid>,
    candidates: Vec<GcCandidate>,
    tombstone_log_path: std::path::PathBuf,
    tombstone_log: RefCell<Option<SyncedAppendLog>>,
    apply: bool,
    injected_accelerator: Option<(GitOid, bool)>,
    revalidated_head: RefCell<RepositoryAuthorityHeadId>,
    revalidated_retained: RefCell<BTreeSet<GitOid>>,
    grace: &'a RefCell<grace::GraceState>,
    live: &'a dyn Fn() -> bool,
}

impl NodeGcAuthority<'_> {
    fn page_has_unretained_candidates(&self, after: Option<GitOid>, limit: u16) -> bool {
        let start = after.map_or(0, |cursor| {
            self.candidates
                .partition_point(|candidate| candidate.identity() <= cursor)
        });
        let end = start
            .saturating_add(usize::from(limit))
            .min(self.candidates.len());
        self.candidates[start..end].iter().any(|candidate| {
            let id = candidate.identity();
            !self.initial_retained.contains(&id) && !self.held_objects.contains(&id)
        })
    }

    fn page_has_unretained_candidates_after_revalidation(
        &self,
        after: Option<GitOid>,
        limit: u16,
    ) -> bool {
        let start = after.map_or(0, |cursor| {
            self.candidates
                .partition_point(|candidate| candidate.identity() <= cursor)
        });
        let end = start
            .saturating_add(usize::from(limit))
            .min(self.candidates.len());
        let revalidated = self.revalidated_retained.borrow();
        self.candidates[start..end].iter().any(|candidate| {
            let id = candidate.identity();
            !self.initial_retained.contains(&id)
                && !revalidated.contains(&id)
                && !self.held_objects.contains(&id)
        })
    }

    fn sync_tombstone_log(&self) -> Result<(), StorageMaintenanceRefusal> {
        if let Some(log) = self.tombstone_log.borrow_mut().take() {
            log.sync().map_err(|e| StorageMaintenanceRefusal::Io {
                operation: "sync_append_log",
                detail: e.to_string(),
            })?;
        }
        Ok(())
    }
}

impl AuthenticatedRetentionRegistry for NodeGcAuthority<'_> {
    fn revalidate_root(&self, proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
        if !(self.live)() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
        if *self.revalidated_head.borrow() != proposal.authority_head() {
            return Err(StoreRefusal::RetentionRevalidationFailed);
        }
        Ok(())
    }

    fn permits_placement_deletion(&self, object: GitOid) -> Result<(), StoreRefusal> {
        if !(self.live)() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
        if self.held_objects.contains(&object) {
            return Err(StoreRefusal::DeletionRetained);
        }
        if self.revalidated_retained.borrow().contains(&object) {
            return Err(StoreRefusal::DeletionRetained);
        }
        let mut grace = self.grace.borrow_mut();
        if !grace
            .placement_unchanged(self.node, object)
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?
        {
            return Err(StoreRefusal::DeletionRetained);
        }
        // This callback runs with exclusive publication custody held by
        // run_gc_with_revalidation_hook_in across async revalidation and unlink.
        // Never let an old mark survive an attempted unlink and later shorten
        // the grace of a replacement of the same Git OID.
        grace
            .retire(object, &mut || (self.live)())
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?;
        Ok(())
    }
}

impl AuthenticatedGcAuthority for NodeGcAuthority<'_> {
    fn load_candidates(
        &self,
        after: Option<GitOid>,
        limit: u16,
    ) -> Result<GcCandidateBatch, GcRefusal> {
        let start = after.map_or(0, |cursor| {
            self.candidates
                .partition_point(|candidate| candidate.identity() <= cursor)
        });
        let end = start
            .saturating_add(usize::from(limit))
            .min(self.candidates.len());
        let remaining = u32::try_from(self.candidates.len() - end).unwrap_or(u32::MAX);
        GcCandidateBatch::new(
            self.initial_epoch.clone(),
            remaining,
            self.candidates[start..end].to_vec(),
        )
    }

    fn exact_reachable(&self, _epoch: &GcEpoch, identity: GitOid) -> Result<bool, GcRefusal> {
        if !(self.live)() {
            return Err(GcRefusal::AuthorityEvidenceUnavailable);
        }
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
        if !(self.live)() {
            return Err(GcRefusal::AuthorityEvidenceUnavailable);
        }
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
        let mut slot = self.tombstone_log.borrow_mut();
        if slot.is_none() {
            let log = SyncedAppendLog::open(&self.node.storage_root, &self.tombstone_log_path)
                .map_err(|_| GcRefusal::AuthorityEvidenceUnavailable)?;
            *slot = Some(log);
        }
        slot.as_mut()
            .expect("tombstone log opened above")
            .push_line(&line)
            .map_err(|_| GcRefusal::AuthorityEvidenceUnavailable)
    }

    fn revalidate_candidate(
        &self,
        tombstone: &GcTombstone,
    ) -> Result<GcCandidateRevalidation, GcRefusal> {
        if !(self.live)() {
            return Err(GcRefusal::AuthorityEvidenceUnavailable);
        }
        if self
            .revalidated_retained
            .borrow()
            .contains(&tombstone.candidate().identity())
        {
            return Ok(GcCandidateRevalidation::NowRetained);
        }
        Ok(GcCandidateRevalidation::StillUnretained)
    }
}

impl OneNode {
    /// Runs the embedded collector over this node's object fabric and staging
    /// residue with proven retired custody. Preserves unknown caches. Dry-run
    /// by default; broader canonical retention remains a separate contract.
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
        let caller_live = RefCell::new(caller_live);
        let live_state = Cell::new(true);
        let live = || {
            let current = live_state.get() && (caller_live.borrow_mut())() && request.is_live();
            live_state.set(current);
            current
        };
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        if options.extra_candidates.len() > MAX_GC_PHYSICAL_SCAN {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "GC additional candidate bound exceeded",
            ));
        }
        let scan_page_size = options
            .physical_scan_page_size
            .clamp(1, MAX_GC_PHYSICAL_SCAN);
        let profile = GcProfile::new(options.max_candidates)?;
        // Concurrent writers can advance the authority head between initial
        // head selection and `GraceState::load`'s ancestry check. Because no
        // on-disk GC mutation happens before `GraceState::load` succeeds,
        // re-select the current head up to a bounded retry count within the
        // caller's live/cancellation budget before surfacing `StaleAuthorityBasis`.
        const MAX_GC_BASIS_REFRESH_ATTEMPTS: usize = 4;
        let mut basis_attempt = 0usize;
        let (
            authority_head,
            generation,
            initial_retained,
            proposal,
            epoch,
            initial_compacted_oids,
            grace,
        ) = loop {
            basis_attempt += 1;
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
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
            root_preimage
                .extend_from_slice(authority_head.as_internal_object_id().digest().as_bytes());
            root_preimage.extend_from_slice(&generation.to_be_bytes());
            for oid in canonical_closure {
                root_preimage.extend_from_slice(oid.as_bytes());
            }
            let retention_root = sha256_type_digest(&root_preimage);
            let proposal = RetentionRootProposal::new(authority_head, retention_root, Vec::new())?;
            let epoch = GcEpoch::new(proposal.clone(), generation, GcRootClass::ALL.to_vec())?;
            let initial_compacted_oids = self.fabric.active_compacted_object_ids()?;

            match grace::GraceState::load(
                self,
                request,
                authority_head,
                generation,
                options.apply,
                &mut || live(),
            )
            .await
            {
                Ok(grace) => {
                    break (
                        authority_head,
                        generation,
                        initial_retained,
                        proposal,
                        epoch,
                        initial_compacted_oids,
                        grace,
                    );
                }
                Err(StorageMaintenanceRefusal::StaleAuthorityBasis { .. })
                    if basis_attempt < MAX_GC_BASIS_REFRESH_ATTEMPTS =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        };

        let grace_cell = RefCell::new(grace);
        let tombstone_log_path = self.maintenance_root().join("tombstones.log");
        let mut before_revalidate = before_revalidate;

        let mut retention_root_published = false;
        if options.apply {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let fresh = self.materialize_admission_in(request).await.map_err(|_| {
                StorageMaintenanceRefusal::Fabric(Box::new(
                    StoreRefusal::RetentionRevalidationFailed,
                ))
            })?;
            let mut fresh_retained = fresh.selected_closure().closure().objects().clone();
            for &held in &options.held_objects {
                fresh_retained.insert(held);
            }
            let root_authority = NodeGcAuthority {
                node: self,
                initial_epoch: epoch.clone(),
                initial_retained: &initial_retained,
                held_objects: &options.held_objects,
                candidates: Vec::new(),
                tombstone_log_path: tombstone_log_path.clone(),
                tombstone_log: RefCell::new(None),
                apply: options.apply,
                injected_accelerator: options.injected_accelerator_disagreement,
                revalidated_head: RefCell::new(fresh.basis().id()),
                revalidated_retained: RefCell::new(fresh_retained),
                grace: &grace_cell,
                live: &live,
            };
            let _ = self
                .fabric
                .publish_retention_root(&root_authority, &proposal)?;
            retention_root_published = true;
        }

        // Paginate batch-segment inventory (no 65,536 total cliff).
        let mut batch_seg_candidates: Vec<(String, PathBuf, u64, Vec<GitOid>)> = Vec::new();
        let mut batch_seg_all_oids: BTreeSet<GitOid> = BTreeSet::new();
        self.fabric
            .visit_batch_segment_candidates_paginated(scan_page_size, |page| {
                if !live() {
                    return Err(StoreRefusal::RuntimeCheckpointRejected);
                }
                for item in page {
                    for &oid in &item.3 {
                        if oid.algorithm() == self.object_format {
                            batch_seg_all_oids.insert(oid);
                        }
                    }
                    batch_seg_candidates.push(item);
                }
                Ok(())
            })?;

        let worker = GcWorker::new(profile);
        let cx = request.authority().attached_native_cx().unwrap_or_else(|| {
            self.runtime
                .request_cx(fgit_runtime::BudgetClass::BackgroundController)
        });
        let mut gc_pages = Vec::new();
        let mut physical_scan_pages = 0_usize;
        let mut total_candidates = 0_usize;
        let mut retained_objects = 0_usize;
        let mut retained_on_revalidation = 0_usize;
        let mut tombstoned_in_grace = 0_usize;
        let mut physically_deleted_objects = 0_usize;
        let mut reclaimable_object_bytes = 0_u64;
        let mut freed_object_bytes = 0_u64;
        let mut matured_segment_oids: BTreeSet<GitOid> = BTreeSet::new();
        let mut seen_loose_oids: BTreeSet<GitOid> = BTreeSet::new();
        let mut seen_all_oids: BTreeSet<GitOid> = BTreeSet::new();
        let mut swept_any_batch = false;

        // Helper macro-style closure via sequential batch execution so each
        // physical scan page of at most `scan_page_size` candidates completes
        // full mark -> tombstone -> grace -> exclusive-fence revalidation ->
        // unlink before the next page begins. This eliminates the 65,536
        // inventory cliff and keeps both candidate RAM and grace snapshot size
        // bounded per page.
        let mut loose_stream = self
            .fabric
            .stream_untrusted_physical_object_candidates(self.object_format, scan_page_size)?;
        while let Some(loose_page) = loose_stream.next_page()? {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            physical_scan_pages = physical_scan_pages.saturating_add(1);
            swept_any_batch = true;
            let mut page_size_by_oid: BTreeMap<GitOid, u64> = BTreeMap::new();
            let mut page_oids: BTreeSet<GitOid> = BTreeSet::new();
            let mut page_candidates = Vec::with_capacity(loose_page.len());
            {
                let mut grace_mut = grace_cell.borrow_mut();
                for (oid, sz) in loose_page {
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    seen_loose_oids.insert(oid);
                    seen_all_oids.insert(oid);
                    page_oids.insert(oid);
                    page_size_by_oid.insert(oid, sz);
                    let candidate = grace_mut.observe(
                        self,
                        oid,
                        initial_retained.contains(&oid),
                        options.grace_generations,
                    )?;
                    page_candidates.push(candidate);
                }
                grace_mut.prepare_sweep_for_page_retaining(
                    Some(&page_oids),
                    &BTreeSet::new(),
                    &mut || live(),
                )?;
            }
            total_candidates = total_candidates.saturating_add(page_candidates.len());

            let authority = NodeGcAuthority {
                node: self,
                initial_epoch: epoch.clone(),
                initial_retained: &initial_retained,
                held_objects: &options.held_objects,
                candidates: page_candidates,
                tombstone_log_path: tombstone_log_path.clone(),
                tombstone_log: RefCell::new(None),
                apply: options.apply,
                injected_accelerator: options.injected_accelerator_disagreement,
                revalidated_head: RefCell::new(authority_head),
                revalidated_retained: RefCell::new(initial_retained.clone()),
                grace: &grace_cell,
                live: &live,
            };
            let mut after = None;
            loop {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let mut hook_ran = false;
                if let Some(mut hook) = before_revalidate.take() {
                    hook();
                    hook_ran = true;
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                }
                let mut page_needs_delete_fence = options.apply
                    && authority.page_has_unretained_candidates(after, options.max_candidates);
                let mut prewarmed = false;
                if page_needs_delete_fence {
                    let prewarm = self.materialize_admission_in(request).await.map_err(|_| {
                        StorageMaintenanceRefusal::Gc(GcRefusal::AuthorityEvidenceUnavailable)
                    })?;
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    let mut prewarm_retained =
                        prewarm.selected_closure().closure().objects().clone();
                    for &held in &options.held_objects {
                        prewarm_retained.insert(held);
                    }
                    *authority.revalidated_head.borrow_mut() = prewarm.basis().id();
                    *authority.revalidated_retained.borrow_mut() = prewarm_retained;
                    prewarmed = true;
                    page_needs_delete_fence = authority
                        .page_has_unretained_candidates_after_revalidation(
                            after,
                            options.max_candidates,
                        );
                }
                let (_lease_guard, lease_failure) = if page_needs_delete_fence {
                    match self.try_object_gc_lease() {
                        Ok(lease) => (Some(lease), None),
                        Err(crate::object_publication::ObjectPublicationFenceRefusal::Busy) => {
                            (None, Some(LeaseFailure::Busy))
                        }
                        Err(crate::object_publication::ObjectPublicationFenceRefusal::Io(err)) => {
                            (None, Some(LeaseFailure::Io(err.kind())))
                        }
                    }
                } else {
                    (None, Some(LeaseFailure::Busy))
                };
                if _lease_guard.is_some() || (hook_ran && !prewarmed) {
                    let fresh = self.materialize_admission_in(request).await.map_err(|_| {
                        StorageMaintenanceRefusal::Gc(GcRefusal::AuthorityEvidenceUnavailable)
                    })?;
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    let mut fresh_retained = fresh.selected_closure().closure().objects().clone();
                    for &held in &options.held_objects {
                        fresh_retained.insert(held);
                    }
                    *authority.revalidated_head.borrow_mut() = fresh.basis().id();
                    *authority.revalidated_retained.borrow_mut() = fresh_retained;
                }
                let outcome = if options.apply {
                    let store = FencedPhysicalStore {
                        node: self,
                        lease_failure,
                    };
                    worker.sweep(&cx, &authority, &store, after)
                } else {
                    worker.sweep(&cx, &authority, &DryRunPhysicalStore, after)
                };
                drop(_lease_guard);
                authority.sync_tombstone_log()?;
                let report = match outcome {
                    Outcome::Ok(report) => report,
                    Outcome::Err(_) if !live() => return Err(StorageMaintenanceRefusal::Cancelled),
                    Outcome::Err(refusal) => return Err(StorageMaintenanceRefusal::Gc(refusal)),
                    Outcome::Cancelled(_) | Outcome::Panicked(_) => {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                };
                for disp in &report.dispositions {
                    let sz = page_size_by_oid.get(&disp.identity()).copied().unwrap_or(0);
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
                        GcCandidateDisposition::PhysicalDeletionUnsupported { identity } => {
                            reclaimable_object_bytes = reclaimable_object_bytes.saturating_add(sz);
                            if batch_seg_all_oids.contains(identity) {
                                matured_segment_oids.insert(*identity);
                            }
                            // In dry-run mode `prepare_sweep_retaining` does not prune mature
                            // entries from memory; retire them locally so multi-page dry-runs
                            // over >65,536 objects never hit `MAX_ENTRIES`.
                            let _ = grace_cell.borrow_mut().retire(*identity, &mut || live());
                        }
                        GcCandidateDisposition::PhysicallyDeleted { identity } => {
                            physically_deleted_objects =
                                physically_deleted_objects.saturating_add(1);
                            reclaimable_object_bytes = reclaimable_object_bytes.saturating_add(sz);
                            freed_object_bytes = freed_object_bytes.saturating_add(sz);
                            if batch_seg_all_oids.contains(identity) {
                                matured_segment_oids.insert(*identity);
                            }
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
        }

        // Now collect batch-segment-only OIDs and caller-supplied extra_candidates
        // not already visited as loose objects, keeping sibling OIDs from the same
        // `.seg` together in one bounded page whenever a segment fits `scan_page_size`.
        let mut segment_only_paths: BTreeMap<GitOid, PathBuf> = BTreeMap::new();
        let mut scheduled_trailing: BTreeSet<GitOid> = BTreeSet::new();
        let mut trailing_chunks: Vec<Vec<GitOid>> = Vec::new();
        let mut current_chunk: Vec<GitOid> = Vec::new();
        for (_name, path, _len, oids) in &batch_seg_candidates {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let mut seg_oids: Vec<GitOid> = Vec::new();
            for &oid in oids {
                if oid.algorithm() != self.object_format
                    || seen_loose_oids.contains(&oid)
                    || initial_compacted_oids.contains(&oid)
                {
                    continue;
                }
                segment_only_paths
                    .entry(oid)
                    .or_insert_with(|| path.clone());
                if scheduled_trailing.insert(oid) {
                    seg_oids.push(oid);
                }
            }
            if seg_oids.is_empty() {
                continue;
            }
            if !current_chunk.is_empty() && current_chunk.len() + seg_oids.len() > scan_page_size {
                current_chunk.sort();
                trailing_chunks.push(std::mem::take(&mut current_chunk));
            }
            for chunk_part in seg_oids.chunks(scan_page_size) {
                current_chunk.extend_from_slice(chunk_part);
                if current_chunk.len() >= scan_page_size {
                    current_chunk.sort();
                    trailing_chunks.push(std::mem::take(&mut current_chunk));
                }
            }
        }
        for &oid in &options.extra_candidates {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if oid.algorithm() == self.object_format
                && !seen_loose_oids.contains(&oid)
                && scheduled_trailing.insert(oid)
            {
                current_chunk.push(oid);
                if current_chunk.len() >= scan_page_size {
                    current_chunk.sort();
                    trailing_chunks.push(std::mem::take(&mut current_chunk));
                }
            }
        }
        if !current_chunk.is_empty() {
            current_chunk.sort();
            trailing_chunks.push(current_chunk);
        }
        if trailing_chunks.is_empty() && !swept_any_batch {
            // Empty repository: run one empty GcWorker pass so `gc_pages`
            // and `before_revalidate` behave identically to non-empty runs.
            trailing_chunks.push(Vec::new());
        }

        for chunk in &trailing_chunks {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if !chunk.is_empty() {
                physical_scan_pages = physical_scan_pages.saturating_add(1);
            }
            let mut page_candidates = Vec::with_capacity(chunk.len());
            let mut horizon_by_oid: BTreeMap<GitOid, u64> = BTreeMap::new();
            {
                let mut grace_mut = grace_cell.borrow_mut();
                for &oid in chunk {
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    seen_all_oids.insert(oid);
                    let candidate = if let Some(seg_path) = segment_only_paths.get(&oid) {
                        grace_mut.observe_at_path(
                            self,
                            oid,
                            seg_path,
                            initial_retained.contains(&oid),
                            options.grace_generations,
                        )?
                    } else {
                        grace_mut.observe(
                            self,
                            oid,
                            initial_retained.contains(&oid),
                            options.grace_generations,
                        )?
                    };
                    horizon_by_oid.insert(oid, candidate.horizons().latest());
                    page_candidates.push(candidate);
                }
                let mut unit_eligible_batch_oids: BTreeSet<GitOid> = BTreeSet::new();
                for (_name, _path, _len, oids) in &batch_seg_candidates {
                    if oids.is_empty() {
                        continue;
                    }
                    let unit_ready = oids.iter().all(|oid| {
                        initial_compacted_oids.contains(oid)
                            || matured_segment_oids.contains(oid)
                            || (!initial_retained.contains(oid)
                                && horizon_by_oid.get(oid).is_some_and(|&h| h <= generation))
                    });
                    if unit_ready {
                        unit_eligible_batch_oids.extend(oids.iter().copied());
                    }
                }
                let mut deferred_segment_oids: BTreeSet<GitOid> = BTreeSet::new();
                for &oid in chunk {
                    if segment_only_paths.contains_key(&oid)
                        && !initial_retained.contains(&oid)
                        && horizon_by_oid.get(&oid).is_some_and(|&h| h <= generation)
                        && !unit_eligible_batch_oids.contains(&oid)
                    {
                        deferred_segment_oids.insert(oid);
                    }
                }
                let chunk_oids: BTreeSet<GitOid> = chunk.iter().copied().collect();
                grace_mut.prepare_sweep_for_page_retaining(
                    Some(&chunk_oids),
                    &deferred_segment_oids,
                    &mut || live(),
                )?;
                if !deferred_segment_oids.is_empty() {
                    let deferred_horizon = generation.saturating_add(1);
                    for candidate in &mut page_candidates {
                        if deferred_segment_oids.contains(&candidate.identity()) {
                            *candidate = GcCandidate::new(
                                candidate.identity(),
                                GcCreationReceipt::new(authority_head, generation),
                                GcGraceHorizons::new(
                                    deferred_horizon,
                                    deferred_horizon,
                                    deferred_horizon,
                                    deferred_horizon,
                                    deferred_horizon,
                                ),
                            );
                        }
                    }
                }
            }
            total_candidates = total_candidates.saturating_add(page_candidates.len());

            let authority = NodeGcAuthority {
                node: self,
                initial_epoch: epoch.clone(),
                initial_retained: &initial_retained,
                held_objects: &options.held_objects,
                candidates: page_candidates,
                tombstone_log_path: tombstone_log_path.clone(),
                tombstone_log: RefCell::new(None),
                apply: options.apply,
                injected_accelerator: options.injected_accelerator_disagreement,
                revalidated_head: RefCell::new(authority_head),
                revalidated_retained: RefCell::new(initial_retained.clone()),
                grace: &grace_cell,
                live: &live,
            };
            let mut after = None;
            loop {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let mut hook_ran = false;
                if let Some(mut hook) = before_revalidate.take() {
                    hook();
                    hook_ran = true;
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                }
                let mut page_needs_delete_fence = options.apply
                    && authority.page_has_unretained_candidates(after, options.max_candidates);
                let mut prewarmed = false;
                if page_needs_delete_fence {
                    let prewarm = self.materialize_admission_in(request).await.map_err(|_| {
                        StorageMaintenanceRefusal::Gc(GcRefusal::AuthorityEvidenceUnavailable)
                    })?;
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    let mut prewarm_retained =
                        prewarm.selected_closure().closure().objects().clone();
                    for &held in &options.held_objects {
                        prewarm_retained.insert(held);
                    }
                    *authority.revalidated_head.borrow_mut() = prewarm.basis().id();
                    *authority.revalidated_retained.borrow_mut() = prewarm_retained;
                    prewarmed = true;
                    page_needs_delete_fence = authority
                        .page_has_unretained_candidates_after_revalidation(
                            after,
                            options.max_candidates,
                        );
                }
                let (_lease_guard, lease_failure) = if page_needs_delete_fence {
                    match self.try_object_gc_lease() {
                        Ok(lease) => (Some(lease), None),
                        Err(crate::object_publication::ObjectPublicationFenceRefusal::Busy) => {
                            (None, Some(LeaseFailure::Busy))
                        }
                        Err(crate::object_publication::ObjectPublicationFenceRefusal::Io(err)) => {
                            (None, Some(LeaseFailure::Io(err.kind())))
                        }
                    }
                } else {
                    (None, Some(LeaseFailure::Busy))
                };
                if _lease_guard.is_some() || (hook_ran && !prewarmed) {
                    let fresh = self.materialize_admission_in(request).await.map_err(|_| {
                        StorageMaintenanceRefusal::Gc(GcRefusal::AuthorityEvidenceUnavailable)
                    })?;
                    if !live() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    let mut fresh_retained = fresh.selected_closure().closure().objects().clone();
                    for &held in &options.held_objects {
                        fresh_retained.insert(held);
                    }
                    *authority.revalidated_head.borrow_mut() = fresh.basis().id();
                    *authority.revalidated_retained.borrow_mut() = fresh_retained;
                }
                let outcome = if options.apply {
                    let store = FencedPhysicalStore {
                        node: self,
                        lease_failure,
                    };
                    worker.sweep(&cx, &authority, &store, after)
                } else {
                    worker.sweep(&cx, &authority, &DryRunPhysicalStore, after)
                };
                drop(_lease_guard);
                authority.sync_tombstone_log()?;
                let report = match outcome {
                    Outcome::Ok(report) => report,
                    Outcome::Err(_) if !live() => return Err(StorageMaintenanceRefusal::Cancelled),
                    Outcome::Err(refusal) => return Err(StorageMaintenanceRefusal::Gc(refusal)),
                    Outcome::Cancelled(_) | Outcome::Panicked(_) => {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                };
                for disp in &report.dispositions {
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
                        GcCandidateDisposition::PhysicalDeletionUnsupported { identity } => {
                            if batch_seg_all_oids.contains(identity) {
                                matured_segment_oids.insert(*identity);
                            }
                            let _ = grace_cell.borrow_mut().retire(*identity, &mut || live());
                        }
                        GcCandidateDisposition::PhysicallyDeleted { identity } => {
                            physically_deleted_objects =
                                physically_deleted_objects.saturating_add(1);
                            if batch_seg_all_oids.contains(identity) {
                                matured_segment_oids.insert(*identity);
                            }
                        }
                        GcCandidateDisposition::AlreadyPhysicallyAbsent { identity } => {
                            if segment_only_paths.contains_key(identity) {
                                matured_segment_oids.insert(*identity);
                            }
                        }
                    }
                }
                let remaining = report.remaining_candidates;
                after = report.resume_after;
                gc_pages.push(report);
                if remaining == 0 || after.is_none() {
                    break;
                }
            }
        }

        // After scanning all physical pages, prune vanished candidates from grace state.
        {
            let mut grace_mut = grace_cell.borrow_mut();
            grace_mut.retain_candidates(&seen_all_oids);
            grace_mut.persist(&mut || live())?;
        }

        // Only the fabric owner can establish that a stage has no live custody.
        // Loop when applying against huge staging backlogs so >65,536 files drain cleanly.
        let mut abandoned_staging_entries = 0_usize;
        let mut reclaimable_staging_bytes = 0_u64;
        let mut freed_staging_bytes = 0_u64;
        loop {
            let staging = self
                .fabric
                .sweep_abandoned_staging_controlled(
                    options.apply,
                    MAX_GC_PHYSICAL_SCAN,
                    &mut || live(),
                )
                .map_err(StorageMaintenanceRefusal::StagingGc)?;
            abandoned_staging_entries =
                abandoned_staging_entries.saturating_add(staging.candidate_files);
            reclaimable_staging_bytes =
                reclaimable_staging_bytes.saturating_add(staging.reclaimable_bytes);
            freed_staging_bytes = freed_staging_bytes.saturating_add(staging.removed_bytes);
            if !options.apply
                || staging.removed_files == 0
                || staging.candidate_files < MAX_GC_PHYSICAL_SCAN
            {
                break;
            }
        }

        // Ownership-aware reclamation for superseded GRAPH-001 ancestry
        // generations and unretained RaptorQ / compaction microsegment
        // artifacts. Received-pack custody retains its own bounded eviction
        // protocol, and unknown/foreign filenames are always retained.
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let ancestry_gc = self
            .sweep_superseded_ancestry_generations_in(request, options.apply, &mut || live())
            .await?;
        let microseg_gc = self
            .sweep_superseded_microsegment_artifacts_in(
                request,
                &options.held_objects,
                &matured_segment_oids,
                options.apply,
                &mut || live(),
            )
            .await?;
        let superseded_cache_entries = ancestry_gc
            .superseded_entries
            .saturating_add(microseg_gc.superseded_entries);
        let reclaimable_cache_bytes = ancestry_gc
            .reclaimable_bytes
            .saturating_add(microseg_gc.reclaimable_bytes);
        let freed_cache_bytes = ancestry_gc
            .freed_bytes
            .saturating_add(microseg_gc.freed_bytes);

        // Derived lexical and symbol index bodies do have an ownership-aware
        // path: live authenticated index heads and reader pins are the roots.
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let index_gc = self
            .sweep_superseded_derived_indexes_in(
                request,
                &options.pinned_index_generations,
                options.apply,
            )
            .await?;

        // Native release asset and attachment custody (`frankengit-epic-zy8q.32`):
        // roots come strictly from the freshly authenticated set of live canonical
        // release and attachment records at `RepositoryAuthorityHead` (AGENTS.md §5.5).
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let custody_gc = self
            .sweep_unretained_forge_custody_in(request, options.apply, &mut || live())
            .await?;

        // Safe reclamation of loose object files superseded by an active,
        // verified, durable compaction generation (`x2mv.4.87`). Runs ONLY
        // under the exclusive GC lease + async authority revalidation + fresh
        // cryptographic readback directly from each compacted `.seg` file.
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let compacted_loose_gc = self
            .reclaim_compacted_loose_objects_in(
                request,
                &options.held_objects,
                options.apply,
                &mut || live(),
            )
            .await?;

        let total_reclaimable_bytes = reclaimable_object_bytes
            .saturating_add(reclaimable_staging_bytes)
            .saturating_add(reclaimable_cache_bytes)
            .saturating_add(index_gc.reclaimable_index_bytes)
            .saturating_add(custody_gc.reclaimable_bytes)
            .saturating_add(compacted_loose_gc.reclaimable_bytes);
        let total_freed_bytes = freed_object_bytes
            .saturating_add(freed_staging_bytes)
            .saturating_add(freed_cache_bytes)
            .saturating_add(index_gc.freed_index_bytes)
            .saturating_add(custody_gc.freed_bytes)
            .saturating_add(compacted_loose_gc.freed_bytes);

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
            superseded_index_bodies: index_gc.superseded_index_bodies,
            deleted_index_bodies: index_gc.deleted_index_bodies,
            reclaimable_index_bytes: index_gc.reclaimable_index_bytes,
            freed_index_bytes: index_gc.freed_index_bytes,
            reclaimable_custody_entries: custody_gc.reclaimable_entries,
            deleted_custody_entries: custody_gc.deleted_entries,
            reclaimable_custody_bytes: custody_gc.reclaimable_bytes,
            freed_custody_bytes: custody_gc.freed_bytes,
            reclaimable_compacted_loose_objects: compacted_loose_gc.reclaimable_objects,
            reclaimed_compacted_loose_objects: compacted_loose_gc.reclaimed_objects,
            reclaimable_compacted_loose_bytes: compacted_loose_gc.reclaimable_bytes,
            freed_compacted_loose_bytes: compacted_loose_gc.freed_bytes,
            total_reclaimable_bytes,
            total_freed_bytes,
            physical_scan_pages,
            gc_pages,
        })
    }

    /// Reclaims loose object files whose identical verified object is already
    /// durably stored in the active root-last published compaction generation.
    ///
    /// Never unlinks a loose file until:
    /// 1. `active_compaction_info()` verifies the active pointer, high-water
    ///    mark, generation descriptor, manifests, and segments fail-closed;
    /// 2. The exclusive GC publication fence is held (when `apply`);
    /// 3. Live `RepositoryAuthorityHead` is freshly revalidated asynchronously;
    /// 4. Fresh cryptographic readback (`verify_compacted_object_readback`) of
    ///    each candidate directly from the compacted `.seg` succeeds.
    pub(crate) async fn reclaim_compacted_loose_objects_in(
        &self,
        request: &NodeRequestContext,
        held_objects: &BTreeSet<GitOid>,
        apply: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<CompactedLooseReclaimSummary, StorageMaintenanceRefusal> {
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let Some(_active) = self.fabric.active_compaction_info()? else {
            return Ok(CompactedLooseReclaimSummary::default());
        };
        let compacted_oids = self.fabric.active_compacted_object_ids()?;
        if compacted_oids.is_empty() {
            return Ok(CompactedLooseReclaimSummary::default());
        }

        let mut eligible: Vec<(GitOid, u64)> = Vec::new();
        self.fabric
            .visit_untrusted_physical_object_candidates_paginated(
                self.object_format,
                DEFAULT_GC_PHYSICAL_SCAN_PAGE_SIZE,
                |page| {
                    for (oid, len) in page {
                        if compacted_oids.contains(&oid) && !held_objects.contains(&oid) {
                            eligible.push((oid, len));
                        }
                    }
                    Ok(())
                },
            )?;
        if eligible.is_empty() {
            return Ok(CompactedLooseReclaimSummary::default());
        }

        if !apply {
            let mut summary = CompactedLooseReclaimSummary::default();
            for (oid, loose_len) in eligible {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                if self.fabric.verify_compacted_object_readback(oid).is_ok() {
                    summary.reclaimable_objects = summary.reclaimable_objects.saturating_add(1);
                    summary.reclaimable_bytes = summary.reclaimable_bytes.saturating_add(loose_len);
                }
            }
            return Ok(summary);
        }

        let _gc_lease = match self.try_object_gc_lease() {
            Ok(lease) => lease,
            Err(crate::object_publication::ObjectPublicationFenceRefusal::Busy) => {
                return Ok(CompactedLooseReclaimSummary {
                    reclaimable_objects: eligible.len(),
                    reclaimed_objects: 0,
                    reclaimable_bytes: eligible
                        .iter()
                        .fold(0_u64, |acc, (_, len)| acc.saturating_add(*len)),
                    freed_bytes: 0,
                });
            }
            Err(crate::object_publication::ObjectPublicationFenceRefusal::Io(err)) => {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "acquire_gc_lease_for_compacted_loose_reclaim",
                    detail: err.to_string(),
                });
            }
        };
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        // Revalidate live authority head under the exclusive fence.
        let _fresh = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let Some(_rechecked_active) = self.fabric.active_compaction_info()? else {
            return Ok(CompactedLooseReclaimSummary::default());
        };
        let rechecked_oids = self.fabric.active_compacted_object_ids()?;

        let mut summary = CompactedLooseReclaimSummary::default();
        for (oid, loose_len) in eligible {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if !rechecked_oids.contains(&oid) || held_objects.contains(&oid) {
                continue;
            }
            // Fresh cryptographic readback directly from compacted segment
            // happens inside `reclaim_superseded_loose_object` before unlink.
            let (receipt, freed) = self.fabric.reclaim_superseded_loose_object(oid)?;
            summary.reclaimable_objects = summary.reclaimable_objects.saturating_add(1);
            summary.reclaimable_bytes = summary.reclaimable_bytes.saturating_add(loose_len);
            if matches!(receipt, DeletionReceipt::Deleted) {
                summary.reclaimed_objects = summary.reclaimed_objects.saturating_add(1);
                summary.freed_bytes = summary.freed_bytes.saturating_add(freed);
            }
        }
        Ok(summary)
    }

    /// Ownership-aware reclamation of RaptorQ (`.rq`) and compaction
    /// (`.microseg`) artifacts whose authenticated `SegmentManifest` protects
    /// zero objects in the freshly revalidated canonical retention closure.
    /// Unknown names, symlinks, subdirectories, and artifacts whose manifest is
    /// missing or still protects any retained/held object are always retained.
    async fn sweep_superseded_microsegment_artifacts_in(
        &self,
        request: &NodeRequestContext,
        held_objects: &BTreeSet<GitOid>,
        matured_segment_oids: &BTreeSet<GitOid>,
        apply: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<MicrosegmentArtifactGcSummary, StorageMaintenanceRefusal> {
        use std::fs;

        use super::raptorq_repair::{parse_manifest_id_hex, read_manifest_bounded_for_gc};

        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let maintenance_root = self.maintenance_root();
        let maintenance_is_real_dir = match fs::symlink_metadata(&maintenance_root) {
            Ok(meta) => meta.file_type().is_dir(),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "stat_maintenance_root",
                    detail: err.to_string(),
                });
            }
        };
        let compacted_parent = self.fabric.root().join("compacted");
        let compacted_root = self.fabric.compacted_dir();
        let compacted_is_real_dir = match fs::symlink_metadata(&compacted_parent) {
            Ok(meta) if meta.file_type().is_dir() => match fs::symlink_metadata(&compacted_root) {
                Ok(child) => child.file_type().is_dir(),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "stat_compacted_namespace_root",
                        detail: err.to_string(),
                    });
                }
            },
            Ok(_) => false,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "stat_compacted_root",
                    detail: err.to_string(),
                });
            }
        };
        let mut dirs: Vec<(PathBuf, &str, bool)> = Vec::new();
        if maintenance_is_real_dir {
            dirs.push((maintenance_root.join("raptorq"), ".rq", false));
            dirs.push((maintenance_root.join("compaction"), ".microseg", false));
        }
        if compacted_is_real_dir {
            dirs.push((compacted_root.join("segments"), ".seg", true));
        }
        let mut batch_seg_candidates: Vec<(String, PathBuf, u64, Vec<GitOid>)> = Vec::new();
        self.fabric.visit_batch_segment_candidates_paginated(
            DEFAULT_GC_PHYSICAL_SCAN_PAGE_SIZE,
            |page| {
                batch_seg_candidates.extend(page);
                Ok(())
            },
        )?;
        let mut any_dir = !batch_seg_candidates.is_empty();
        for (dir, _, _) in &dirs {
            if fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_dir()) {
                any_dir = true;
                break;
            }
        }
        if !any_dir {
            return Ok(MicrosegmentArtifactGcSummary::default());
        }
        let active_segments: BTreeSet<String> = self
            .fabric
            .active_compaction_info()?
            .map_or_else(BTreeSet::new, |info| info.active_segment_filenames);
        let initial_compacted_oids = self.fabric.active_compacted_object_ids()?;

        let initial_materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        let mut initial_retained = initial_materialized
            .selected_closure()
            .closure()
            .objects()
            .clone();
        for &held in held_objects {
            initial_retained.insert(held);
        }

        let mut candidates: Vec<(PathBuf, fgit_types::SegmentManifestId, u64, bool)> = Vec::new();
        let mut scanned = 0_usize;
        for (dir, suffix, is_compacted_seg) in &dirs {
            if !fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_dir()) {
                continue;
            }
            let entries = fs::read_dir(dir).map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "read_microsegment_artifacts_dir",
                detail: err.to_string(),
            })?;
            for entry in entries {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let entry = entry.map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "read_microsegment_artifacts_entry",
                    detail: err.to_string(),
                })?;
                scanned = scanned.saturating_add(1);
                if scanned > MAX_GC_PHYSICAL_SCAN {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "microsegment artifact GC scan bound exceeded",
                    ));
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.file_type().is_file() {
                    continue;
                }
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some(stem) = name.strip_suffix(suffix) else {
                    continue;
                };
                if stem.len() != 64 || !stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    continue;
                }
                let Ok(manifest_id) = parse_manifest_id_hex(stem) else {
                    continue;
                };
                if *is_compacted_seg {
                    if !active_segments.contains(&name) {
                        candidates.push((path, manifest_id, meta.len(), true));
                    }
                    continue;
                }
                let Ok(manifest) = read_manifest_bounded_for_gc(self, manifest_id) else {
                    // Fail closed: without an authenticated manifest we cannot
                    // prove supersession.
                    continue;
                };
                if manifest.entries().is_empty() {
                    continue;
                }
                if manifest
                    .entries()
                    .iter()
                    .all(|entry| !initial_retained.contains(&entry.object_identity()))
                {
                    candidates.push((path, manifest_id, meta.len(), false));
                }
            }
        }

        let mut superseded_batch_segs: Vec<(String, u64, Vec<GitOid>)> = Vec::new();
        for (name, _path, len, oids) in batch_seg_candidates {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if oids.is_empty() {
                continue;
            }
            let all_superseded = oids.iter().all(|oid| {
                initial_compacted_oids.contains(oid)
                    || (!initial_retained.contains(oid) && matured_segment_oids.contains(oid))
            });
            if all_superseded {
                superseded_batch_segs.push((name, len, oids));
            }
        }

        if candidates.is_empty() && superseded_batch_segs.is_empty() {
            return Ok(MicrosegmentArtifactGcSummary::default());
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut summary = MicrosegmentArtifactGcSummary {
            superseded_entries: candidates.len().saturating_add(superseded_batch_segs.len()),
            reclaimable_bytes: candidates
                .iter()
                .fold(0_u64, |acc, (_, _, len, _)| acc.saturating_add(*len))
                .saturating_add(
                    superseded_batch_segs
                        .iter()
                        .fold(0_u64, |acc, (_, len, _)| acc.saturating_add(*len)),
                ),
            freed_bytes: 0,
        };
        if !apply {
            return Ok(summary);
        }

        // Hold the exclusive publication fence across final async authority
        // revalidation and unlinks. If a publisher or repair run holds the
        // fence, defer safely without deleting anything.
        let _gc_lease = match self.try_object_gc_lease() {
            Ok(lease) => lease,
            Err(crate::object_publication::ObjectPublicationFenceRefusal::Busy) => {
                return Ok(summary);
            }
            Err(crate::object_publication::ObjectPublicationFenceRefusal::Io(err)) => {
                return Err(StorageMaintenanceRefusal::Io {
                    operation: "acquire_gc_lease_for_microsegments",
                    detail: err.to_string(),
                });
            }
        };
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        let fresh_materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        let mut fresh_retained = fresh_materialized
            .selected_closure()
            .closure()
            .objects()
            .clone();
        for &held in held_objects {
            fresh_retained.insert(held);
        }

        let fresh_active_segments: BTreeSet<String> = self
            .fabric
            .active_compaction_info()?
            .map_or_else(BTreeSet::new, |info| info.active_segment_filenames);
        let fresh_compacted_oids = self.fabric.active_compacted_object_ids()?;
        let mut deleted = 0_usize;
        let mut reclaimable = 0_u64;
        for (path, manifest_id, len, is_compacted_seg) in candidates {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if is_compacted_seg {
                if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|name| fresh_active_segments.contains(name))
                {
                    continue;
                }
            } else {
                let Ok(manifest) = read_manifest_bounded_for_gc(self, manifest_id) else {
                    continue;
                };
                if manifest.entries().is_empty()
                    || manifest
                        .entries()
                        .iter()
                        .any(|entry| fresh_retained.contains(&entry.object_identity()))
                {
                    continue;
                }
            }
            if !path.parent().is_some_and(|parent| {
                fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_dir())
            }) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {
                    deleted = deleted.saturating_add(1);
                    reclaimable = reclaimable.saturating_add(len);
                    summary.freed_bytes = summary.freed_bytes.saturating_add(len);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "remove_superseded_microsegment_artifact",
                        detail: err.to_string(),
                    });
                }
            }
        }
        for (name, len, oids) in superseded_batch_segs {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let mut safe_to_remove = true;
            for oid in &oids {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let covered_by_compaction = fresh_compacted_oids.contains(oid)
                    && self.fabric.verify_compacted_object_readback(*oid).is_ok();
                let matured_unreferenced =
                    !fresh_retained.contains(oid) && matured_segment_oids.contains(oid);
                if !covered_by_compaction && !matured_unreferenced {
                    safe_to_remove = false;
                    break;
                }
            }
            if !safe_to_remove {
                continue;
            }
            if self.fabric.remove_superseded_batch_segment(&name)?
                == fgit_object_fabric::fabric::DeletionReceipt::Deleted
            {
                deleted = deleted.saturating_add(1);
                reclaimable = reclaimable.saturating_add(len);
                summary.freed_bytes = summary.freed_bytes.saturating_add(len);
            }
        }
        summary.superseded_entries = deleted;
        summary.reclaimable_bytes = reclaimable;
        Ok(summary)
    }

    /// Authenticated GC reclamation for release-asset and attachment custody
    /// (`frankengit-epic-zy8q.32`, `AGENTS.md` §5.5).
    ///
    /// Roots are computed strictly from freshly authenticated live canonical
    /// release and attachment records at `RepositoryAuthorityHead`. Under
    /// `apply == true`, the exclusive publication fence (`try_object_gc_lease`)
    /// is acquired before final async root revalidation and unlinks so concurrent
    /// uploads cannot race with collection.
    async fn sweep_unretained_forge_custody_in(
        &self,
        request: &NodeRequestContext,
        apply: bool,
        live: &mut impl FnMut() -> bool,
    ) -> Result<ForgeCustodyGcSummary, StorageMaintenanceRefusal> {
        #[cfg(not(unix))]
        {
            let _ = (request, apply, live);
            Ok(ForgeCustodyGcSummary::default())
        }
        #[cfg(unix)]
        {
            use std::time::Duration;

            use crate::releases_attachments::custody::{
                CustodyDomain, ForgeCustodyStore, HARD_MAX_CUSTODY_BYTES, custody_root_if_present,
            };

            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let Some(_root) = custody_root_if_present(self.storage_root()).map_err(|err| {
                StorageMaintenanceRefusal::Io {
                    operation: "inspect_forge_custody_root",
                    detail: err.to_string(),
                }
            })?
            else {
                return Ok(ForgeCustodyGcSummary::default());
            };

            let (initial_release_ids, initial_attachment_ids) = self
                .live_custody_artifact_ids_in(request)
                .await
                .map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "read_initial_forge_custody_roots",
                    detail: err.to_string(),
                })?;

            let timeout = Duration::from_secs(300);
            let live_ref = || request.is_live();

            let mut candidates: Vec<(CustodyDomain, fgit_types::Digest, u64)> = Vec::new();
            for (domain, live_ids) in [
                (CustodyDomain::ReleaseAsset, &initial_release_ids),
                (CustodyDomain::Attachment, &initial_attachment_ids),
            ] {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let Some(store) = ForgeCustodyStore::open_if_present(
                    self.storage_root(),
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    domain,
                    HARD_MAX_CUSTODY_BYTES,
                )
                .map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "open_forge_custody_for_gc",
                    detail: err.to_string(),
                })?
                else {
                    continue;
                };
                let entries = store
                    .list_entries(MAX_GC_PHYSICAL_SCAN, timeout, &live_ref)
                    .map_err(|err| StorageMaintenanceRefusal::Io {
                        operation: "list_forge_custody_entries",
                        detail: err.to_string(),
                    })?;
                for (artifact_id, file_len) in entries {
                    if !live_ids.contains(&artifact_id) {
                        candidates.push((domain, artifact_id, file_len));
                    }
                }
            }

            if candidates.is_empty() {
                return Ok(ForgeCustodyGcSummary::default());
            }
            let mut summary = ForgeCustodyGcSummary {
                reclaimable_entries: candidates.len(),
                deleted_entries: 0,
                reclaimable_bytes: candidates
                    .iter()
                    .fold(0_u64, |acc, (_, _, len)| acc.saturating_add(*len)),
                freed_bytes: 0,
            };
            if !apply {
                return Ok(summary);
            }

            // Acquire exclusive publication fence BEFORE final async authority
            // revalidation so no in-flight upload can commit between root check and unlink.
            let _gc_lease = match self.try_object_gc_lease() {
                Ok(lease) => lease,
                Err(crate::object_publication::ObjectPublicationFenceRefusal::Busy) => {
                    return Ok(summary);
                }
                Err(crate::object_publication::ObjectPublicationFenceRefusal::Io(err)) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "acquire_gc_lease_for_forge_custody",
                        detail: err.to_string(),
                    });
                }
            };
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let (fresh_release_ids, fresh_attachment_ids) = self
                .live_custody_artifact_ids_in(request)
                .await
                .map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "revalidate_forge_custody_roots",
                    detail: err.to_string(),
                })?;

            let release_store = ForgeCustodyStore::open_if_present(
                self.storage_root(),
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                CustodyDomain::ReleaseAsset,
                HARD_MAX_CUSTODY_BYTES,
            )
            .map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "open_forge_custody_for_delete",
                detail: err.to_string(),
            })?;
            let attachment_store = ForgeCustodyStore::open_if_present(
                self.storage_root(),
                self.tenant_id,
                self.repository_id,
                self.repository_incarnation_id,
                CustodyDomain::Attachment,
                HARD_MAX_CUSTODY_BYTES,
            )
            .map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "open_forge_custody_for_delete",
                detail: err.to_string(),
            })?;

            let mut deleted_entries = 0_usize;
            let mut reclaimable_bytes = 0_u64;
            let mut freed_bytes = 0_u64;
            for (domain, artifact_id, _) in candidates {
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let retained = match domain {
                    CustodyDomain::ReleaseAsset => fresh_release_ids.contains(&artifact_id),
                    CustodyDomain::Attachment => fresh_attachment_ids.contains(&artifact_id),
                };
                if retained {
                    continue;
                }
                let Some(store) = (match domain {
                    CustodyDomain::ReleaseAsset => release_store.as_ref(),
                    CustodyDomain::Attachment => attachment_store.as_ref(),
                }) else {
                    continue;
                };
                if let Some(freed) = store
                    .delete_unretained(&artifact_id, timeout, &live_ref)
                    .map_err(|err| StorageMaintenanceRefusal::Io {
                        operation: "delete_unretained_forge_custody",
                        detail: err.to_string(),
                    })?
                {
                    deleted_entries = deleted_entries.saturating_add(1);
                    reclaimable_bytes = reclaimable_bytes.saturating_add(freed);
                    freed_bytes = freed_bytes.saturating_add(freed);
                }
            }
            summary.reclaimable_entries = deleted_entries;
            summary.deleted_entries = deleted_entries;
            summary.reclaimable_bytes = reclaimable_bytes;
            summary.freed_bytes = freed_bytes;
            Ok(summary)
        }
    }
}

#[derive(Default)]
struct ForgeCustodyGcSummary {
    reclaimable_entries: usize,
    deleted_entries: usize,
    reclaimable_bytes: u64,
    freed_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct MicrosegmentArtifactGcSummary {
    superseded_entries: usize,
    reclaimable_bytes: u64,
    freed_bytes: u64,
}

#[cfg(test)]
mod microsegment_gc_tests {
    use super::*;
    use fgit_git_object::ObjectType;
    use fgit_object_fabric::fabric::{
        ManifestLimits, PlacementBackend, PlacementReceipt, SegmentManifest,
    };
    use fgit_object_fabric::{
        CryptoDigest, MicrosegmentBuilder, MicrosegmentReader, SegmentRecordInput,
    };
    use fgit_resource::OpaqueHandle;
    use fgit_types::{GitHashAlgorithm, RepositoryId, TenantId};

    use crate::storage_maintenance::{hex_encode, microsegment_limits};
    use crate::{NodeConfig, OneNode, StoredObject};

    #[test]
    fn gc_reclaims_unretained_raptorq_and_compaction_artifacts_while_retaining_live_and_unknown() {
        let dir = std::env::temp_dir().join(format!(
            "fg-microseg-gc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let config = NodeConfig::new(
            dir.clone(),
            TenantId::from_bytes([0x51; 16]),
            RepositoryId::from_bytes([0x52; 16]),
        )
        .with_object_format(GitHashAlgorithm::Sha256)
        .with_worker_threads(2);
        let (mut node, _) = OneNode::init(config).expect("init");
        let head = node
            .runtime()
            .block_on(node.authenticate_authority_head())
            .expect("head");
        node.bring_into_service(head.receipt().generation())
            .expect("bring into service");

        // Place an unreferenced orphan object and register an authenticated
        // SegmentManifest whose ONLY entry is that unreferenced orphan.
        let orphan_bytes = b"superseded-microsegment-orphan-payload".to_vec();
        let orphan_id = match node
            .put_git_object(ObjectType::Blob, orphan_bytes)
            .expect("put orphan")
        {
            StoredObject::Created(id) | StoredObject::AlreadyPresent(id) => id,
        };
        let whole = node.read_git_object(orphan_id).expect("read orphan");
        let seg_limits = microsegment_limits(&node);
        let mut builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());
        builder
            .push(SegmentRecordInput {
                envelope: whole.envelope().clone(),
                payload: whole.payload().to_vec(),
            })
            .expect("push orphan record");
        let segment = builder.build().expect("build microsegment");
        let reader = MicrosegmentReader::open(segment.as_bytes(), &CryptoDigest, &seg_limits)
            .expect("open microsegment");
        let placement = PlacementReceipt::new(
            PlacementBackend::LocalFilesystem,
            OpaqueHandle::new(&segment.segment_digest()).expect("locator"),
            OpaqueHandle::new(b"local-node-raptorq-v1").expect("failure domain"),
            OpaqueHandle::new(b"none").expect("encryption"),
        );
        let manifest = SegmentManifest::from_verified_segment(
            &reader,
            vec![placement],
            &ManifestLimits::default(),
        )
        .expect("segment manifest");
        let manifest_id = node
            .fabric
            .write_manifest(&manifest)
            .expect("write manifest");

        let stem = hex_encode(manifest_id.as_internal_object_id().digest().as_bytes());
        let rq_dir = node.maintenance_root().join("raptorq");
        let comp_dir = node.maintenance_root().join("compaction");
        std::fs::create_dir_all(&rq_dir).expect("create rq dir");
        std::fs::create_dir_all(&comp_dir).expect("create comp dir");

        let superseded_rq = rq_dir.join(format!("{stem}.rq"));
        let superseded_microseg = comp_dir.join(format!("{stem}.microseg"));
        std::fs::write(&superseded_rq, b"superseded-rq-bundle").expect("write superseded rq");
        std::fs::write(&superseded_microseg, b"superseded-microseg-bytes")
            .expect("write superseded microseg");

        // A valid-hex .rq whose manifest is absent from fabric must be retained fail-closed.
        let missing_manifest_rq = rq_dir.join(format!("{}.rq", "ab".repeat(32)));
        std::fs::write(&missing_manifest_rq, b"no-manifest-fail-closed").expect("write orphan rq");
        // Unknown filenames must always be retained.
        let unknown_rq = rq_dir.join("unknown-foreign.rq");
        std::fs::write(&unknown_rq, b"unknown").expect("write unknown rq");

        // Dry-run reports both superseded artifacts without deleting anything.
        let dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("dry gc");
        assert_eq!(dry.superseded_cache_entries, 2);
        assert_eq!(dry.freed_cache_bytes, 0);
        assert!(superseded_rq.is_file());
        assert!(superseded_microseg.is_file());

        // Hold the orphan object: while held, neither artifact is superseded!
        let mut holds = BTreeSet::new();
        holds.insert(orphan_id);
        let held_dry = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: false,
                    held_objects: holds,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("held dry gc");
        assert_eq!(held_dry.superseded_cache_entries, 0);

        // Apply sweeps both unretained artifacts while retaining missing-manifest & unknown files.
        let applied = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("apply gc");
        assert_eq!(applied.superseded_cache_entries, 2);
        assert!(applied.freed_cache_bytes > 0);
        assert!(!superseded_rq.exists());
        assert!(!superseded_microseg.exists());
        assert!(missing_manifest_rq.is_file());
        assert!(unknown_rq.is_file());

        // Replacing maintenance/raptorq or maintenance/ with a symlink to an
        // external directory must never traverse the symlink or delete external
        // matching filenames.
        #[cfg(unix)]
        {
            let external = dir.join("external-victim");
            let external_rq_dir = external.join("raptorq");
            std::fs::create_dir_all(&external_rq_dir).expect("create external rq dir");
            let victim_rq = external_rq_dir.join(format!("{stem}.rq"));
            std::fs::write(&victim_rq, b"external-victim-rq").expect("write external victim");

            // (a) Symlinked maintenance/raptorq subdirectory: run_gc_in retains external file.
            std::fs::remove_dir_all(&rq_dir).expect("remove real raptorq dir");
            std::os::unix::fs::symlink(&external_rq_dir, &rq_dir).expect("symlink raptorq dir");
            let sym_sub = node
                .runtime()
                .block_on(node.run_gc_in(
                    &node.request_context(),
                    NodeGcOptions {
                        apply: true,
                        ..NodeGcOptions::default()
                    },
                ))
                .expect("apply gc with symlinked raptorq subdir");
            assert_eq!(sym_sub.superseded_cache_entries, 0);
            assert_eq!(sym_sub.freed_cache_bytes, 0);
            assert!(victim_rq.is_file());

            // (b) Symlinked maintenance/ root: both run_gc_in and direct sweep fail closed.
            std::fs::remove_dir_all(node.maintenance_root()).expect("remove real maintenance dir");
            std::os::unix::fs::symlink(&external, node.maintenance_root())
                .expect("symlink maintenance root");
            let sym_root_err = node
                .runtime()
                .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
                .expect_err("gc refuses symlinked maintenance root");
            assert!(matches!(
                sym_root_err,
                StorageMaintenanceRefusal::Io {
                    operation: "open_gc_grace_directory",
                    ..
                }
            ));
            let direct = node
                .runtime()
                .block_on(node.sweep_superseded_microsegment_artifacts_in(
                    &node.request_context(),
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                    true,
                    &mut || true,
                ))
                .expect("direct sweep ignores symlinked maintenance root");
            assert_eq!(direct, MicrosegmentArtifactGcSummary::default());
            assert!(victim_rq.is_file());
        }

        node.shutdown().expect("shutdown");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
