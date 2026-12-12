//! RaptorQ (`DUR-016` / `microsegment_v1`) protection and `ScrubWorker`
//! authority-governed repair on `OneNode`'s real `LocalFilesystemFabric`.
//!
//! - Protection packs eligible authenticated objects (<= 8 KiB microsegments)
//!   via `MicrosegmentBuilder`, encodes systematic + 8 repair symbols through
//!   `fgit_raptorq::protect_microsegment`, registers immutable `SegmentManifest`s
//!   in `LocalFilesystemFabric`, and persists authenticated symbols under
//!   `<storage_root>/maintenance/raptorq/`.
//! - Scrub & repair drives `fgit_repair::ScrubWorker` + `DurabilityHealthLedger`:
//!   detects missing/corrupt stored objects, decodes in quarantine via
//!   `fgit_raptorq::repair_microsegment`, verifies original length, Merkle root,
//!   segment digest, and native Git object identity, revalidates the CURRENT
//!   `RepositoryAuthorityHead` (refusing stale-authority repair!), and only
//!   then atomically replaces damaged placements body-first.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::path::PathBuf;

use asupersync::Outcome;
use fgit_crypto::sha256_digest;
use fgit_object_fabric::fabric::{
    ImmutableObjectFabric, ManifestLimits, PlacementBackend, PlacementReceipt, SegmentManifest,
    StoreRefusal,
};
use fgit_object_fabric::{
    CryptoDigest, FabricError, MicrosegmentBuilder, MicrosegmentReader, SegmentRecordInput,
};
use fgit_raptorq::{
    MicrosegmentRaptorProfile, ProtectedMicrosegment, RaptorRefusal, RepairPlacementAuthority,
    ScopedSymbol, VerifiedMicrosegment, protect_microsegment,
};
use fgit_repair::{
    AuthenticatedScrubBatch, AuthenticatedScrubSource, AuthenticatedScrubTarget, DurabilityHealth,
    DurabilityHealthLedger, DurabilityHealthMetrics, HealthRecord, ScrubMode, ScrubObservation,
    ScrubProfile, ScrubRefusal, ScrubReport, ScrubWorker,
};
use fgit_resource::kinds::AuthorityRevalidation;
use fgit_resource::{
    Grade, LeakDisposition, ObligationLedger, OpaqueHandle, RegionId, ResourceVector,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{
    CANONICAL_CODEC_VERSION, GitOid, InternalObjectId, RepositoryAuthorityHeadId, SegmentManifestId,
};

use super::{
    StorageMaintenanceRefusal, append_line_synced, atomic_write_synced, hex_encode,
    microsegment_limits, native_object_type, raptorq_security_context,
};
use crate::{NodeRequestContext, OneNode};

mod cursor;
mod custody;
#[cfg(all(test, unix))]
mod publication_tests;
mod targets;

use custody::ProtectedInventory;
use targets::SelectedTarget;

pub use cursor::{MAX_NODE_REPAIR_CURSOR_BYTES, NodeRepairCursor, NodeRepairCursorRefusal};

/// Maximum explicit page budget in one repair call. The inventory has the same
/// finite target ceiling, so a larger budget cannot add coverage.
pub const MAX_NODE_REPAIR_PAGES: u32 = 65_536;

/// Parameters for `OneNode::protect_raptorq_microsegments_in`.
#[derive(Clone, Debug, Default)]
pub struct RaptorProtectOptions {
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
}

/// Receipt and measured storage-amplification metrics from RaptorQ protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaptorProtectReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub objects_in_closure: usize,
    pub objects_protected: usize,
    pub objects_oversized_skipped: usize,
    pub microsegments_created: usize,
    pub raw_object_bytes: u64,
    pub microsegment_bytes: u64,
    pub raptorq_symbol_bytes: u64,
    pub persisted_bundle_bytes: u64,
    pub triple_replica_bytes: u64,
    /// Total persisted bytes (raw + RaptorQ repair symbols) vs raw bytes, in per-mille.
    pub coding_amplification_per_mille: u64,
    /// `raptorq_symbol_bytes < triple_replica_bytes` on the protected microsegments.
    pub coding_beats_triple_replica: bool,
    pub manifest_ids: Vec<SegmentManifestId>,
}

/// Parameters for `OneNode::scrub_and_repair_controlled_in`.
#[derive(Clone, Debug)]
pub struct NodeRepairOptions {
    /// Dry-run by default (`false`). When `true`, restores damaged/missing
    /// objects after quarantine verification and live-authority revalidation.
    pub apply: bool,
    /// Optional expected head comparison; refuses stale-authority repair when moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Maximum microsegment targets walked per scrub page. The source also
    /// bounds each page to 512 targets and 8 MiB of decoded target storage.
    pub max_targets: u16,
    /// Optional maximum worker pages in this call; `None` walks the selected
    /// suffix completely. Every call still performs full inventory preflight.
    pub max_pages: Option<u32>,
    /// Untrusted continuation selector, rebound to current authority and the
    /// complete validated inventory before any worker effects.
    pub cursor: Option<NodeRepairCursor>,
    /// Destructive drill knob: drop this many systematic source symbols before
    /// passing symbols to `RaptorQ` so repair symbols must reconstruct the bytes.
    pub drop_source_symbols_for_drill: usize,
}

impl Default for NodeRepairOptions {
    fn default() -> Self {
        Self {
            apply: false,
            expected_head: None,
            max_targets: 512,
            max_pages: None,
            cursor: None,
            drop_source_symbols_for_drill: 0,
        }
    }
}

/// Typed receipt emitted after one `ScrubWorker` + `RaptorQ` repair walk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRepairReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub apply: bool,
    pub targets_loaded: usize,
    /// Content digest of the complete owned inventory and selected bundles.
    pub inventory_digest: [u8; 32],
    /// Targets preceding the caller-selected suffix. This is not work credit.
    pub skipped_before_cursor: usize,
    /// Selected targets after the last page processed by this call.
    pub remaining_targets: usize,
    /// Whether the selected suffix was exhausted, not whether every target was
    /// repaired or any caller-selected earlier prefix was inspected.
    pub inventory_complete: bool,
    /// Present only after a successful bounded window with targets remaining.
    pub next_cursor: Option<NodeRepairCursor>,
    /// All directory entries examined, including names not owned by RaptorQ.
    pub inventory_entries: usize,
    /// Allocated inventory slots/names and compact selected-target descriptors.
    /// This excludes allocator and kernel overhead; it is not an RSS measure.
    pub inventory_metadata_bytes: usize,
    /// Largest number of decoded targets retained together in a worker page.
    pub peak_loaded_targets: usize,
    /// Encoded bundle bytes represented by the largest loaded worker page.
    pub peak_loaded_bundle_bytes: usize,
    /// Largest logical decoded page allocation, including manifest and symbols.
    pub peak_loaded_target_bytes: usize,
    pub objects_repaired: usize,
    pub dry_run_repairable_targets: usize,
    pub scrub_pages: Vec<ScrubReport>,
    pub health: DurabilityHealthMetrics,
}

struct FileDurabilityHealthLedger<'a> {
    storage_root: PathBuf,
    log_path: PathBuf,
    health: RefCell<DurabilityHealth>,
    apply: bool,
    live: &'a dyn Fn() -> bool,
}

impl DurabilityHealthLedger for FileDurabilityHealthLedger<'_> {
    fn append(&self, record: HealthRecord) -> Result<(), ScrubRefusal> {
        if !(self.live)() {
            return Err(ScrubRefusal::HealthLedgerAppendFailed);
        }
        let mut next = self.health.borrow().clone();
        next.apply(&record)?;
        if self.apply {
            let line = format!(
                "{{\"schema\":\"frankengit.durability_health.v1\",\"sequence\":{},\"record\":\"{record:?}\"}}",
                record.sequence()
            );
            append_line_synced(&self.storage_root, &self.log_path, &line)
                .map_err(|_| ScrubRefusal::HealthLedgerAppendFailed)?;
        }
        *self.health.borrow_mut() = next;
        Ok(())
    }
}

struct NodeScrubSource<'a, F: FnMut()> {
    node: &'a OneNode,
    request: &'a NodeRequestContext,
    inventory: Option<ProtectedInventory>,
    selected: Vec<SelectedTarget>,
    drop_source_symbols_for_drill: usize,
    page_error: RefCell<Option<StorageMaintenanceRefusal>>,
    peak_loaded_targets: Cell<usize>,
    peak_loaded_bundle_bytes: Cell<usize>,
    peak_loaded_target_bytes: Cell<usize>,
    schedule_sequence: u64,
    apply: bool,
    objects_repaired: Cell<usize>,
    dry_run_repairable: Cell<usize>,
    before_revalidate_hook: RefCell<Option<F>>,
    retained: &'a BTreeSet<GitOid>,
    authority_basis: RepositoryAuthorityHeadId,
    live: &'a dyn Fn() -> bool,
}

impl<F: FnMut()> NodeScrubSource<'_, F> {
    fn current_authority(
        &self,
        manifest: &SegmentManifest,
        authority_basis: RepositoryAuthorityHeadId,
    ) -> AuthorityRevalidation {
        if !(self.live)() || authority_basis != self.authority_basis {
            return AuthorityRevalidation::HeadMoved;
        }
        let Ok(authenticated) = self
            .node
            .runtime()
            .block_on(self.node.authenticate_authority_head_in(self.request))
        else {
            return AuthorityRevalidation::HeadMoved;
        };
        let Ok(current) = authenticated.body() else {
            return AuthorityRevalidation::HeadMoved;
        };
        if !(self.live)()
            || fgit_authority::authority_head_identity(&current).ok() != Some(authority_basis)
        {
            return AuthorityRevalidation::HeadMoved;
        }
        // Initial selection authenticated the complete admitted membership.
        // Exact-head equality keeps that proof valid during restoration;
        // an inventory entry cannot independently grant repair authority.
        if manifest
            .entries()
            .iter()
            .any(|entry| !self.retained.contains(&entry.object_identity()))
        {
            return AuthorityRevalidation::RetentionExpired;
        }
        AuthorityRevalidation::StillCurrent
    }
}

impl<F: FnMut()> RepairPlacementAuthority for NodeScrubSource<'_, F> {
    fn revalidate(
        &self,
        manifest: &SegmentManifest,
        authority_basis: RepositoryAuthorityHeadId,
    ) -> AuthorityRevalidation {
        if let Some(mut hook) = self.before_revalidate_hook.borrow_mut().take() {
            hook();
        }
        self.current_authority(manifest, authority_basis)
    }

    fn publish_verified(
        &self,
        candidate: &VerifiedMicrosegment,
        manifest: &SegmentManifest,
        authority_basis: RepositoryAuthorityHeadId,
    ) -> Result<(), RaptorRefusal> {
        if !(self.live)() {
            return Err(RaptorRefusal::PlacementPublicationRefused);
        }
        let seg_limits = microsegment_limits(self.node);
        let reader = MicrosegmentReader::open(candidate.bytes(), &CryptoDigest, &seg_limits)
            .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
        manifest
            .verify_segment_reality(&reader)
            .map_err(|_| RaptorRefusal::CandidateCommitmentMismatch)?;

        // Rebuild every object through OneNode::verified_git_object (verifying
        // native Git SHA-1/SHA-256 identity, length, and payload commitment!).
        let mut rebuilt_objects = Vec::with_capacity(reader.len());
        for idx in 0..reader.len() {
            if !(self.live)() {
                return Err(RaptorRefusal::PlacementPublicationRefused);
            }
            let record = reader
                .record(idx)
                .ok_or(RaptorRefusal::CandidateStructureMismatch)?;
            let kind = native_object_type(record.envelope.object_kind())
                .map_err(|_| RaptorRefusal::CandidateStructureMismatch)?;
            let rebuilt = self
                .node
                .verified_git_object(kind, record.payload.to_vec())
                .map_err(|_| RaptorRefusal::CandidateCommitmentMismatch)?;
            if rebuilt.identity() != record.envelope.object_identity() {
                return Err(RaptorRefusal::CandidateCommitmentMismatch);
            }
            if rebuilt.envelope().payload_commitment() != record.envelope.payload_commitment() {
                return Err(RaptorRefusal::CandidateCommitmentMismatch);
            }
            rebuilt_objects.push(rebuilt);
        }

        // The earlier repair-protocol revalidation is only a preflight. Hold
        // exclusive native publication/GC custody across the final exact-head
        // check and every physical replacement. A publisher or another repair
        // already holding the fence makes this attempt refuse, never race.
        let _lease = self
            .node
            .try_object_gc_lease()
            .map_err(|_| RaptorRefusal::PlacementPublicationRefused)?;
        match self.current_authority(manifest, authority_basis) {
            AuthorityRevalidation::StillCurrent => {}
            AuthorityRevalidation::HeadMoved => return Err(RaptorRefusal::AuthorityHeadMoved),
            AuthorityRevalidation::RetentionExpired => return Err(RaptorRefusal::RetentionExpired),
        }
        if !(self.live)() {
            return Err(RaptorRefusal::PlacementPublicationRefused);
        }

        if !self.apply {
            // Dry-run proved in-quarantine decode + commitment + authority revalidation
            // without modifying a single byte on disk.
            self.dry_run_repairable
                .set(self.dry_run_repairable.get().saturating_add(1));
            return Err(RaptorRefusal::PlacementPublicationRefused);
        }

        for object in &rebuilt_objects {
            if !(self.live)() {
                return Err(RaptorRefusal::PlacementPublicationRefused);
            }
            if self
                .node
                .fabric
                .read_whole_bounded(
                    object.identity(),
                    self.node
                        .max_object_bytes
                        .min(object.payload().len() as u64),
                )
                .is_err()
            {
                if !(self.live)() {
                    return Err(RaptorRefusal::PlacementPublicationRefused);
                }
                self.node
                    .fabric
                    .repair_corrupt_or_missing_object(object)
                    .map_err(|_| RaptorRefusal::PlacementPublicationRefused)?;
                self.objects_repaired
                    .set(self.objects_repaired.get().saturating_add(1));
            }
        }
        Ok(())
    }
}

impl<F: FnMut()> AuthenticatedScrubSource for NodeScrubSource<'_, F> {
    fn load_batch(
        &self,
        after: Option<SegmentManifestId>,
        limit: u16,
    ) -> Result<AuthenticatedScrubBatch, ScrubRefusal> {
        match self.load_page(after, limit) {
            Ok(batch) => Ok(batch),
            Err(error) => {
                // The shared worker has a narrow source-error vocabulary.
                // Preserve the original node refusal for the outer caller.
                *self.page_error.borrow_mut() = Some(error);
                Err(ScrubRefusal::ManifestIdentityUnavailable)
            }
        }
    }

    fn probe(&self, target: &AuthenticatedScrubTarget) -> Result<ScrubObservation, ScrubRefusal> {
        if !(self.live)() {
            return Err(ScrubRefusal::ManifestIdentityUnavailable);
        }
        // Read manifest from fabric and independently verify every Git object in it.
        let Ok(manifest) = targets::read_manifest(self.node, target.identity()) else {
            return Ok(ScrubObservation::Missing);
        };
        let mut saw_missing = false;
        for entry in manifest.entries() {
            if !(self.live)() {
                return Err(ScrubRefusal::ManifestIdentityUnavailable);
            }
            match self.node.fabric.read_whole_bounded(
                entry.object_identity(),
                self.node
                    .max_object_bytes
                    .min(MicrosegmentRaptorProfile::MAX_SOURCE_BYTES as u64),
            ) {
                Ok(whole) => {
                    let Ok(kind) = native_object_type(whole.object.envelope().object_kind()) else {
                        return Ok(ScrubObservation::Corrupt);
                    };
                    let Ok(rechecked) = self
                        .node
                        .verified_git_object(kind, whole.object.payload().to_vec())
                    else {
                        return Ok(ScrubObservation::Corrupt);
                    };
                    if rechecked.identity() != entry.object_identity()
                        || rechecked.envelope().payload_commitment() != entry.payload_commitment()
                        || rechecked.payload().len() as u64 != entry.payload_length()
                    {
                        return Ok(ScrubObservation::Corrupt);
                    }
                }
                Err(StoreRefusal::ObjectAbsent) => {
                    saw_missing = true;
                }
                Err(_) => return Ok(ScrubObservation::Corrupt),
            }
        }
        if saw_missing {
            Ok(ScrubObservation::Missing)
        } else {
            Ok(ScrubObservation::Verified)
        }
    }
}

impl OneNode {
    /// Packs eligible authenticated node objects into `microsegment_v1` segments
    /// (<= 8 KiB each), encodes systematic + 8 repair symbols with `fgit-raptorq`,
    /// registers immutable `SegmentManifest`s in `LocalFilesystemFabric`, and
    /// persists authenticated symbol custody under `<storage_root>/maintenance/raptorq/`.
    pub async fn protect_raptorq_microsegments_in(
        &self,
        request: &NodeRequestContext,
        options: RaptorProtectOptions,
    ) -> Result<RaptorProtectReport, StorageMaintenanceRefusal> {
        self.protect_raptorq_microsegments_controlled_in(request, options, &mut || true)
            .await
    }

    /// Protects eligible objects with liveness checks between bounded reads,
    /// encodes, and durable bundle publications. Cancellation may leave an
    /// already completed immutable prefix; a retry reconstructs the same bytes.
    pub async fn protect_raptorq_microsegments_controlled_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        options: RaptorProtectOptions,
        caller_live: &mut F,
    ) -> Result<RaptorProtectReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        ensure_live(request, caller_live)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        ensure_live(request, caller_live)?;
        let authority_head = materialized.basis().id();
        if let Some(expected) = options.expected_head
            && expected != authority_head
        {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected,
                current: authority_head,
            });
        }

        let closure_ids = materialized.selected_closure().closure().objects();
        let seg_limits = microsegment_limits(self);
        let security = raptorq_security_context(self);
        let rq_dir = self.maintenance_root().join("raptorq");

        let mut objects_protected = 0_usize;
        let mut objects_oversized_skipped = 0_usize;
        let mut raw_object_bytes = 0_u64;
        let mut microsegment_bytes = 0_u64;
        let mut raptorq_symbol_bytes = 0_u64;
        let mut persisted_bundle_bytes = 0_u64;
        let mut manifest_ids = Vec::new();

        let mut current_batch: Vec<SegmentRecordInput> = Vec::new();
        let mut builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());

        let flush_segment = |builder: MicrosegmentBuilder<'_, CryptoDigest>,
                             batch: &mut Vec<SegmentRecordInput>,
                             manifest_ids: &mut Vec<SegmentManifestId>,
                             microsegment_bytes: &mut u64,
                             raptorq_symbol_bytes: &mut u64,
                             persisted_bundle_bytes: &mut u64,
                             caller_live: &mut F|
         -> Result<(), StorageMaintenanceRefusal> {
            if batch.is_empty() {
                return Ok(());
            }
            ensure_live(request, caller_live)?;
            let segment = builder.build()?;
            let seg_bytes = segment.as_bytes();
            let reader = MicrosegmentReader::open(seg_bytes, &CryptoDigest, &seg_limits)?;
            let protected = protect_microsegment(seg_bytes, &seg_limits, &security)?;
            ensure_live(request, caller_live)?;
            let locator = OpaqueHandle::new(&segment.segment_digest())
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("segment locator"))?;
            let failure_domain = OpaqueHandle::new(b"local-node-raptorq-v1")
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("failure domain"))?;
            let encryption_dep = OpaqueHandle::new(b"none")
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("encryption handle"))?;
            let placement = PlacementReceipt::new(
                PlacementBackend::LocalFilesystem,
                locator,
                failure_domain,
                encryption_dep,
            );
            let manifest = SegmentManifest::from_verified_segment(
                &reader,
                vec![placement],
                &ManifestLimits::default(),
            )?;
            ensure_live(request, caller_live)?;
            let manifest_id = self.fabric.write_manifest(&manifest)?;
            let wire = wrap_protected_bundle(&protected)?;
            let file_name = format!(
                "{}.rq",
                hex_encode(manifest_id.as_internal_object_id().digest().as_bytes())
            );
            atomic_write_synced(
                &self.storage_root,
                &rq_dir.join(file_name),
                &wire,
                &mut || caller_live() && request.is_live(),
            )?;

            *microsegment_bytes = microsegment_bytes.saturating_add(seg_bytes.len() as u64);
            let sym_bytes: u64 = protected
                .symbols()
                .iter()
                .map(|s| s.symbol().len() as u64)
                .sum();
            *raptorq_symbol_bytes = raptorq_symbol_bytes.saturating_add(sym_bytes);
            *persisted_bundle_bytes = persisted_bundle_bytes.saturating_add(wire.len() as u64);
            manifest_ids.push(manifest_id);
            batch.clear();
            Ok(())
        };

        let maximum_segment_body = u64::try_from(MicrosegmentRaptorProfile::MAX_SOURCE_BYTES)
            .expect("microsegment profile fits u64");
        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            // Header metadata can exclude bodies which cannot fit the coding
            // profile. It grants no integrity/protection credit. Every included
            // body still takes the verified read below, under the smaller bound
            // even if the file changes after this metadata read.
            let header = self.fabric.read_header_bounded(*oid, u64::MAX)?;
            ensure_live(request, caller_live)?;
            if header.payload_length > maximum_segment_body {
                // Preserve the existing identity-ordered segment boundaries:
                // an oversized record ends the preceding non-empty segment.
                if !current_batch.is_empty() {
                    flush_segment(
                        builder,
                        &mut current_batch,
                        &mut manifest_ids,
                        &mut microsegment_bytes,
                        &mut raptorq_symbol_bytes,
                        &mut persisted_bundle_bytes,
                        caller_live,
                    )?;
                    builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());
                }
                objects_oversized_skipped = objects_oversized_skipped.saturating_add(1);
                continue;
            }
            let whole = self
                .fabric
                .read_whole_bounded(*oid, self.max_object_bytes.min(maximum_segment_body))?;
            ensure_live(request, caller_live)?;
            let record = SegmentRecordInput {
                envelope: whole.object.envelope().clone(),
                payload: whole.object.payload().to_vec(),
            };
            // Try adding to current microsegment; if it overflows 8 KiB, flush first!
            match builder.push(record.clone()) {
                Ok(()) => {
                    raw_object_bytes = raw_object_bytes.saturating_add(record.payload.len() as u64);
                    objects_protected = objects_protected.saturating_add(1);
                    current_batch.push(record);
                }
                Err(
                    FabricError::SegmentTooLarge
                    | FabricError::RecordTooLarge
                    | FabricError::TooManyRecords,
                ) if !current_batch.is_empty() => {
                    flush_segment(
                        builder,
                        &mut current_batch,
                        &mut manifest_ids,
                        &mut microsegment_bytes,
                        &mut raptorq_symbol_bytes,
                        &mut persisted_bundle_bytes,
                        caller_live,
                    )?;
                    builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());
                    match builder.push(record.clone()) {
                        Ok(()) => {
                            raw_object_bytes =
                                raw_object_bytes.saturating_add(record.payload.len() as u64);
                            objects_protected = objects_protected.saturating_add(1);
                            current_batch.push(record);
                        }
                        Err(FabricError::SegmentTooLarge | FabricError::RecordTooLarge) => {
                            objects_oversized_skipped = objects_oversized_skipped.saturating_add(1);
                        }
                        Err(refusal) => return Err(refusal.into()),
                    }
                }
                Err(FabricError::SegmentTooLarge | FabricError::RecordTooLarge) => {
                    // Single object exceeds the 8 KiB microsegment_v1 profile ceiling.
                    objects_oversized_skipped = objects_oversized_skipped.saturating_add(1);
                }
                Err(refusal) => return Err(refusal.into()),
            }
        }
        flush_segment(
            builder,
            &mut current_batch,
            &mut manifest_ids,
            &mut microsegment_bytes,
            &mut raptorq_symbol_bytes,
            &mut persisted_bundle_bytes,
            caller_live,
        )?;
        ensure_live(request, caller_live)?;
        manifest_ids.sort();

        let triple_replica_bytes = raw_object_bytes.saturating_mul(3);
        let coding_amplification_per_mille = if raw_object_bytes == 0 {
            0
        } else {
            raptorq_symbol_bytes
                .saturating_mul(1_000)
                .checked_div(raw_object_bytes)
                .unwrap_or(0)
        };
        let coding_beats_triple_replica =
            raw_object_bytes > 0 && raptorq_symbol_bytes < triple_replica_bytes;

        Ok(RaptorProtectReport {
            authority_head,
            durable_class: MicrosegmentRaptorProfile.durable_class(),
            coding_profile: MicrosegmentRaptorProfile.profile_id(),
            objects_in_closure: closure_ids.len(),
            objects_protected,
            objects_oversized_skipped,
            microsegments_created: manifest_ids.len(),
            raw_object_bytes,
            microsegment_bytes,
            raptorq_symbol_bytes,
            persisted_bundle_bytes,
            triple_replica_bytes,
            coding_amplification_per_mille,
            coding_beats_triple_replica,
            manifest_ids,
        })
    }

    /// Runs `fgit_repair::ScrubWorker` over protected `microsegment_v1` targets
    /// and repairs detected corruption through `fgit_raptorq::repair_microsegment`.
    /// Dry-run by default (`options.apply == false`).
    pub async fn scrub_and_repair_in(
        &self,
        request: &NodeRequestContext,
        options: NodeRepairOptions,
    ) -> Result<NodeRepairReport, StorageMaintenanceRefusal> {
        self.scrub_and_repair_controlled_in(request, options, &mut || true)
            .await
    }

    /// Cancellable scrub & repair walk with `caller_live` checkpoints.
    pub async fn scrub_and_repair_controlled_in(
        &self,
        request: &NodeRequestContext,
        options: NodeRepairOptions,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<NodeRepairReport, StorageMaintenanceRefusal> {
        self.scrub_and_repair_with_revalidation_hook_in(request, options, None::<fn()>, caller_live)
            .await
    }

    /// Scrub & repair walk exposing a hook immediately before
    /// `RepairPlacementAuthority::revalidate` so tests can advance the authority
    /// head mid-repair and prove stale-authority repair is refused.
    pub async fn scrub_and_repair_with_revalidation_hook_in<F: FnMut()>(
        &self,
        request: &NodeRequestContext,
        options: NodeRepairOptions,
        before_revalidate: Option<F>,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<NodeRepairReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        let caller_live = RefCell::new(caller_live);
        let live_state = Cell::new(true);
        let mut live = || {
            let current = live_state.get() && (caller_live.borrow_mut())() && request.is_live();
            live_state.set(current);
            current
        };
        if !live() {
            return Err(StorageMaintenanceRefusal::Cancelled);
        }
        if options.max_targets == 0 {
            return Err(ScrubRefusal::ZeroTargetLimit.into());
        }
        if options
            .max_pages
            .is_some_and(|pages| pages == 0 || pages > MAX_NODE_REPAIR_PAGES)
        {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "repair page budget must be 1..=65536",
            ));
        }
        if let Some(cursor) = &options.cursor
            && (cursor.apply() != options.apply
                || cursor.drop_source_symbols_for_drill() != options.drop_source_symbols_for_drill)
        {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "repair cursor settings differ from this request",
            ));
        }
        let requested_budget = crate::joint_budget::repair_walk_cost(
            options.max_targets,
            &self.joint_budget_profile(),
        );
        let joint_permit = self
            .acquire_joint_budget_permit_in(
                request,
                fgit_resource::ServiceClass::Repair,
                requested_budget,
            )
            .await
            .map_err(|err| match err {
                fgit_resource::JointBudgetRefusal::Cancelled { .. } => {
                    StorageMaintenanceRefusal::Cancelled
                }
                other => StorageMaintenanceRefusal::JointBudget(other),
            })?;
        let granted_budget = joint_permit.amount();
        let outcome: Result<(NodeRepairReport, ResourceVector), StorageMaintenanceRefusal> =
            async {
                let materialized = self
                    .materialize_admission_in(request)
                    .await
                    .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
                let authority_head = materialized.basis().id();
                let generation = materialized.basis().generation().get();
                if let Some(cursor) = &options.cursor
                    && cursor.authority_head() != authority_head
                {
                    return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                        expected: cursor.authority_head(),
                        current: authority_head,
                    });
                }
                if let Some(expected) = options.expected_head
                    && expected != authority_head
                {
                    return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                        expected,
                        current: authority_head,
                    });
                }

                let retained: BTreeSet<GitOid> =
                    materialized.selected_closure().closure().objects().clone();
                let rq_dir = self.maintenance_root().join("raptorq");
                let inventory = ProtectedInventory::open(&self.storage_root, &rq_dir, &mut live)?;
                let selected = match inventory.as_ref() {
                    Some(inventory) => targets::preflight(
                        self,
                        inventory,
                        &retained,
                        authority_head,
                        options.drop_source_symbols_for_drill,
                        &mut live,
                    )?,
                    None => Vec::new(),
                };
                ensure_live(request, &mut live)?;
                let targets_loaded = selected.len();
                let inventory_digest =
                    targets::inventory_digest(inventory.as_ref(), &selected, &mut live)?;
                let skipped_before_cursor = targets::resume_position(
                    inventory.as_ref(),
                    &selected,
                    inventory_digest,
                    options.cursor.as_ref(),
                )?;
                let inventory_entries = inventory
                    .as_ref()
                    .map_or(0, ProtectedInventory::scanned_entries);
                let inventory_metadata_bytes = inventory
                    .as_ref()
                    .map_or(0, ProtectedInventory::metadata_bytes)
                    + targets::selection_bytes(&selected);

                if targets_loaded == 0 {
                    let _final_lease = self.try_object_gc_lease().map_err(|error| {
                        StorageMaintenanceRefusal::Node(Box::new(error.into_node_refusal()))
                    })?;
                    self.require_repair_head_current(request, authority_head, &mut live)
                        .await?;
                    if let Some(inventory) = &inventory {
                        inventory.verify_unchanged(&mut live)?;
                    }
                    return Ok((
                        NodeRepairReport {
                            authority_head,
                            generation,
                            apply: options.apply,
                            targets_loaded: 0,
                            inventory_digest,
                            skipped_before_cursor,
                            remaining_targets: 0,
                            inventory_complete: true,
                            next_cursor: None,
                            inventory_entries,
                            inventory_metadata_bytes,
                            peak_loaded_targets: 0,
                            peak_loaded_bundle_bytes: 0,
                            peak_loaded_target_bytes: 0,
                            objects_repaired: 0,
                            dry_run_repairable_targets: 0,
                            scrub_pages: Vec::new(),
                            health: DurabilityHealth::default().metrics(),
                        },
                        ResourceVector::from_grades(&[(Grade::FailureDomainSlots, 1)]),
                    ));
                }

                let worker_budget = ResourceVector::from_grades(&[
                    (Grade::Bytes, granted_budget.get(Grade::Bytes).max(1)),
                    (
                        Grade::CpuMicros,
                        granted_budget.get(Grade::CpuMicros).max(1),
                    ),
                ]);
                let repair_budget = ResourceVector::from_grades(&[
                    (
                        Grade::Bytes,
                        (64 * 1024).min(worker_budget.get(Grade::Bytes)),
                    ),
                    (
                        Grade::CpuMicros,
                        1_000_000_u64.min(worker_budget.get(Grade::CpuMicros)),
                    ),
                ]);
                // Foreground protection is enforced across all controllers by OneNode's
                // shared JointBudgetController prior to entering this bounded walk.
                let foreground_floor = ResourceVector::ZERO;
                let profile = ScrubProfile::new(
                    ScrubMode::Full,
                    options.max_targets,
                    u64::try_from(MicrosegmentRaptorProfile::MAX_SOURCE_BYTES).unwrap_or(8192),
                    foreground_floor,
                    worker_budget,
                    repair_budget,
                )?;
                let ledger = ObligationLedger::root(
                    RegionId::new(1),
                    LeakDisposition::FailFast,
                    worker_budget,
                );
                let worker = ScrubWorker::new(profile, microsegment_limits(self));
                let security = raptorq_security_context(self);
                let health_ledger = FileDurabilityHealthLedger {
                    storage_root: self.storage_root.clone(),
                    log_path: self.maintenance_root().join("health.log"),
                    health: RefCell::new(DurabilityHealth::default()),
                    apply: options.apply,
                    live: &live,
                };
                let source = NodeScrubSource {
                    node: self,
                    request,
                    inventory,
                    selected,
                    drop_source_symbols_for_drill: options.drop_source_symbols_for_drill,
                    page_error: RefCell::new(None),
                    peak_loaded_targets: Cell::new(0),
                    peak_loaded_bundle_bytes: Cell::new(0),
                    peak_loaded_target_bytes: Cell::new(0),
                    schedule_sequence: generation,
                    apply: options.apply,
                    objects_repaired: Cell::new(0),
                    dry_run_repairable: Cell::new(0),
                    before_revalidate_hook: RefCell::new(before_revalidate),
                    retained: &retained,
                    authority_basis: authority_head,
                    live: &live,
                };

                let cx = request.authority().attached_native_cx().unwrap_or_else(|| {
                    self.runtime
                        .request_cx(fgit_runtime::BudgetClass::BackgroundController)
                });
                let mut after = options.cursor.as_ref().map(NodeRepairCursor::after);
                let mut scrub_pages = Vec::new();
                let walk_result: Result<(), StorageMaintenanceRefusal> = loop {
                    if !live() {
                        break Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    let page_budget = match ledger.grant(ledger.snapshot().available()) {
                        Ok(grant) => grant,
                        Err(err) => break Err(ScrubRefusal::Resource(err).into()),
                    };
                    let outcome = worker.walk_with_budget(
                        &cx,
                        &source,
                        &ledger,
                        page_budget,
                        &health_ledger,
                        &security,
                        after,
                    );
                    let report = match outcome {
                        Outcome::Ok(report) => report,
                        Outcome::Err(_) if !live() => {
                            break Err(StorageMaintenanceRefusal::Cancelled);
                        }
                        Outcome::Err(refusal) => {
                            break Err(source
                                .page_error
                                .borrow_mut()
                                .take()
                                .unwrap_or(StorageMaintenanceRefusal::Scrub(refusal)));
                        }
                        Outcome::Cancelled(_) | Outcome::Panicked(_) => {
                            break Err(StorageMaintenanceRefusal::Cancelled);
                        }
                    };
                    let remaining = report.remaining_targets;
                    if report.resume_after <= after && remaining != 0 {
                        break Err(ScrubRefusal::NonCanonicalTargetOrder.into());
                    }
                    after = report.resume_after;
                    scrub_pages.push(report);
                    if remaining == 0
                        || options
                            .max_pages
                            .is_some_and(|limit| scrub_pages.len() >= limit as usize)
                    {
                        break Ok(());
                    }
                };
                let remaining_budget = ledger.snapshot().available();
                let closed = ledger.close();
                if !closed.is_quiescent() {
                    return Err(StorageMaintenanceRefusal::Raptor(
                        RaptorRefusal::RepairSettlementRefused,
                    ));
                }
                walk_result?;
                if !live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }

                let _final_lease = self.try_object_gc_lease().map_err(|error| {
                    StorageMaintenanceRefusal::Node(Box::new(error.into_node_refusal()))
                })?;
                self.require_repair_head_current(request, authority_head, &mut || live())
                    .await?;
                source.verify_custody()?;
                let health = health_ledger.health.borrow().metrics();
                let remaining_targets = health.remaining_targets as usize;
                let next_cursor = if remaining_targets == 0 {
                    None
                } else {
                    Some(NodeRepairCursor::new(
                        authority_head,
                        inventory_digest,
                        after.ok_or(StorageMaintenanceRefusal::InvalidQuery(
                            "repair window made no progress",
                        ))?,
                        targets_loaded - remaining_targets,
                        options.apply,
                        options.drop_source_symbols_for_drill,
                    )?)
                };
                let consumed = ResourceVector::from_grades(&[
                    (
                        Grade::Bytes,
                        worker_budget
                            .get(Grade::Bytes)
                            .saturating_sub(remaining_budget.get(Grade::Bytes)),
                    ),
                    (
                        Grade::Objects,
                        u64::try_from(source.objects_repaired.get()).unwrap_or(u64::MAX),
                    ),
                    (
                        Grade::CpuMicros,
                        worker_budget
                            .get(Grade::CpuMicros)
                            .saturating_sub(remaining_budget.get(Grade::CpuMicros)),
                    ),
                    (Grade::FailureDomainSlots, 1),
                ]);
                Ok((
                    NodeRepairReport {
                        authority_head,
                        generation,
                        apply: options.apply,
                        targets_loaded,
                        inventory_digest,
                        skipped_before_cursor,
                        remaining_targets,
                        inventory_complete: remaining_targets == 0,
                        next_cursor,
                        inventory_entries,
                        inventory_metadata_bytes,
                        peak_loaded_targets: source.peak_loaded_targets.get(),
                        peak_loaded_bundle_bytes: source.peak_loaded_bundle_bytes.get(),
                        peak_loaded_target_bytes: source.peak_loaded_target_bytes.get(),
                        objects_repaired: source.objects_repaired.get(),
                        dry_run_repairable_targets: source.dry_run_repairable.get(),
                        scrub_pages,
                        health,
                    },
                    consumed,
                ))
            }
            .await;
        match outcome {
            Ok((report, consumed)) => {
                joint_permit.complete(consumed);
                Ok(report)
            }
            Err(StorageMaintenanceRefusal::Cancelled) => {
                joint_permit.cancel(ResourceVector::ZERO);
                Err(StorageMaintenanceRefusal::Cancelled)
            }
            Err(err) => {
                joint_permit.fail(ResourceVector::ZERO);
                Err(err)
            }
        }
    }

    async fn require_repair_head_current(
        &self,
        request: &NodeRequestContext,
        expected: RepositoryAuthorityHeadId,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        ensure_live(request, live)?;
        let authenticated = self
            .authenticate_authority_head_in(request)
            .await
            .map_err(|error| StorageMaintenanceRefusal::Node(Box::new(error)))?;
        let body = authenticated.body().map_err(|error| {
            StorageMaintenanceRefusal::Authority(Box::new(
                crate::AdmissionMaterializationRefusal::HeadBody(error),
            ))
        })?;
        let current = fgit_authority::authority_head_identity(&body).map_err(|error| {
            StorageMaintenanceRefusal::Authority(Box::new(
                crate::AdmissionMaterializationRefusal::DecisionHistory(Box::new(error)),
            ))
        })?;
        ensure_live(request, live)?;
        if current != expected {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis { expected, current });
        }
        Ok(())
    }
}

fn ensure_live(
    request: &NodeRequestContext,
    caller_live: &mut impl FnMut() -> bool,
) -> Result<(), StorageMaintenanceRefusal> {
    if !caller_live() || !request.is_live() {
        return Err(StorageMaintenanceRefusal::Cancelled);
    }
    Ok(())
}

fn wrap_protected_bundle(
    protected: &ProtectedMicrosegment,
) -> Result<Vec<u8>, StorageMaintenanceRefusal> {
    let mut body = protected.encode_wire()?;
    let digest = sha256_digest(&body);
    body.extend_from_slice(&digest);
    Ok(body)
}

fn unwrap_protected_bundle(
    bytes: &[u8],
) -> Result<ProtectedMicrosegment, StorageMaintenanceRefusal> {
    if bytes.len() < 40 {
        return Err(StorageMaintenanceRefusal::Raptor(
            RaptorRefusal::CandidateStructureMismatch,
        ));
    }
    let split = bytes.len() - 32;
    if sha256_digest(&bytes[..split]) != bytes[split..] {
        return Err(StorageMaintenanceRefusal::Raptor(
            RaptorRefusal::AuthenticationRejected,
        ));
    }
    Ok(ProtectedMicrosegment::decode_wire(&bytes[..split])?)
}

pub(super) fn read_manifest_bounded_for_gc(
    node: &OneNode,
    identity: SegmentManifestId,
) -> Result<SegmentManifest, StorageMaintenanceRefusal> {
    targets::read_manifest(node, identity)
}

pub(crate) fn parse_manifest_id_hex(
    hex_str: &str,
) -> Result<SegmentManifestId, StorageMaintenanceRefusal> {
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "invalid manifest digest hex",
        ));
    }
    let mut raw = [0_u8; 32];
    for (idx, chunk) in hex_str.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        raw[idx] = (hi << 4) | lo;
    }
    let alg = DigestAlgorithmId::try_new(2).expect("SHA-256 alg 2");
    let digest = DigestBytes::try_new(&raw).expect("32 bytes");
    let internal = InternalObjectId::new(
        alg,
        SegmentManifestId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        digest,
    );
    SegmentManifestId::from_internal_object_id(internal)
        .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("segment manifest id"))
}

const fn hex_nibble(byte: u8) -> Result<u8, StorageMaintenanceRefusal> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(StorageMaintenanceRefusal::InvalidQuery("invalid hex byte")),
    }
}
