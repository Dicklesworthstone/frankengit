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
//!   deletion fences native publication across its final authority and
//!   placement checks and the unlink. Stage cleanup uses separate live custody.
//! - Superseded derived lexical and symbol index bodies are swept against the
//!   live authenticated index heads and reader pins, revalidated before unlink.

mod grace;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use asupersync::Outcome;
use fgit_object_fabric::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, FabricCapabilities, ImmutableObjectFabric,
    RetentionRootProposal, StorageOperation, StoreRefusal,
};
use fgit_repair::gc::{
    AuthenticatedGcAuthority, GcCandidate, GcCandidateBatch, GcCandidateDisposition,
    GcCandidateRevalidation, GcEpoch, GcPhysicalStore, GcProfile, GcRefusal, GcReport, GcRootClass,
    GcTombstone, GcWorker,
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
        }
    }
}

/// Typed GC execution report across physical objects, abandoned staging and
/// superseded derived index bodies.
/// Generic cache counters remain zero until owning stores expose reclamation.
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
    pub total_reclaimable_bytes: u64,
    pub total_freed_bytes: u64,
    pub gc_pages: Vec<GcReport>,
}

struct DryRunPhysicalStore;

/// Hold the publication fence across the final authority check and unlink.
/// Taking a fresh head without this lease leaves a check-to-delete race with
/// an admission that is about to make the same object canonical.
struct NodePhysicalStore<'a>(&'a OneNode);

impl GcPhysicalStore for NodePhysicalStore<'_> {
    fn capabilities(&self) -> FabricCapabilities {
        // The fabric implements both traits; the blanket GcPhysicalStore impl
        // returns this same value, so name the fabric's own method.
        ImmutableObjectFabric::capabilities(&self.0.fabric)
    }

    fn delete_if_authorized(
        &self,
        registry: &impl AuthenticatedRetentionRegistry,
        identity: GitOid,
    ) -> Result<DeletionReceipt, StoreRefusal> {
        let _lease = self.0.try_object_gc_lease().map_err(|error| match error {
            crate::object_publication::ObjectPublicationFenceRefusal::Busy => {
                StoreRefusal::DeletionRetained
            }
            crate::object_publication::ObjectPublicationFenceRefusal::Io(error) => {
                StoreRefusal::StorageIo {
                    operation: StorageOperation::RemoveBody,
                    kind: error.kind(),
                }
            }
        })?;
        self.0.fabric.delete_if_unretained(registry, identity)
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
    grace: RefCell<grace::GraceState>,
    live: &'a dyn Fn() -> bool,
}

impl<'a, F: FnMut()> NodeGcAuthority<'a, F> {
    fn fresh_retained_set(&self) -> Result<BTreeSet<GitOid>, GcRefusal> {
        if !(self.live)() {
            return Err(GcRefusal::AuthorityEvidenceUnavailable);
        }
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
        if !(self.live)() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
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
        if !(self.live)() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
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
        let mut grace = self.grace.borrow_mut();
        if !grace
            .placement_unchanged(self.node, object)
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?
        {
            return Err(StoreRefusal::DeletionRetained);
        }
        // This callback runs with exclusive publication custody held by
        // NodePhysicalStore. Never let an old mark survive an attempted unlink
        // and later shorten the grace of a replacement of the same Git OID.
        grace
            .retire(object, &mut || (self.live)())
            .map_err(|_| StoreRefusal::RetentionRevalidationFailed)?;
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
        append_line_synced(&self.node.storage_root, &self.tombstone_log_path, &line)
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
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if oid.algorithm() == self.object_format {
                size_by_oid.entry(*oid).or_insert(0);
                if size_by_oid.len() > MAX_GC_PHYSICAL_SCAN {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "GC candidate bound exceeded",
                    ));
                }
            }
        }

        let mut grace = grace::GraceState::load(
            self,
            request,
            authority_head,
            generation,
            options.apply,
            &mut || live(),
        )
        .await?;
        let present = size_by_oid.keys().copied().collect();
        grace.retain_candidates(&present);
        let mut candidates = Vec::with_capacity(size_by_oid.len());
        for &oid in size_by_oid.keys() {
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            candidates.push(grace.observe(
                self,
                oid,
                initial_retained.contains(&oid),
                options.grace_generations,
            )?);
        }
        grace.prepare_sweep(&mut || live())?;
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
            grace: RefCell::new(grace),
            live: &live,
        };

        let mut retention_root_published = false;
        if options.apply {
            if !live() {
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
            if !live() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let outcome = if options.apply {
                worker.sweep(&cx, &authority, &NodePhysicalStore(self), after)
            } else {
                worker.sweep(&cx, &authority, &DryRunPhysicalStore, after)
            };
            let report = match outcome {
                Outcome::Ok(report) => report,
                Outcome::Err(_) if !live() => return Err(StorageMaintenanceRefusal::Cancelled),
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

        // Only the fabric owner can establish that a stage has no live custody.
        // The sweep acquires its process-safe lease before inspecting versioned
        // stage names and preserves legacy files, unknown entries and live stages.
        let staging = self
            .fabric
            .sweep_abandoned_staging_controlled(options.apply, MAX_GC_PHYSICAL_SCAN, &mut || live())
            .map_err(StorageMaintenanceRefusal::StagingGc)?;
        let abandoned_staging_entries = staging.candidate_files;
        let reclaimable_staging_bytes = staging.reclaimable_bytes;
        let freed_staging_bytes = staging.removed_bytes;

        // Received-pack custody has its own bounded eviction protocol. Ancestry
        // generations do not yet expose an ownership-aware reclamation API.
        // A filename lacking the current head is not proof of supersession.
        let superseded_cache_entries = 0;
        let reclaimable_cache_bytes = 0_u64;
        let freed_cache_bytes = 0_u64;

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
            total_reclaimable_bytes,
            total_freed_bytes,
            gc_pages,
        })
    }
}
