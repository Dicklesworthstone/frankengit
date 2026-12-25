//! Content-addressed immutable batch microsegments for bounded durable
//! multi-object ingestion (`frankengit-pc9g`).
//!
//! Instead of writing, `fsync`ing, linking, and unlinking one file per object
//! during large imports, eligible objects (`<= 4 MiB`, up to `4,096` objects
//! and `12 MiB` raw payload per batch) are sealed into a single deterministic
//! [`Microsegment`](crate::Microsegment) file:
//!
//! - **Staging (`stage_synced_segment_if_absent`):** writes ONE `.seg` file in
//!   `staging/` under `StageFile` lease custody, calls `sync_all()` ONCE, and
//!   closes the file descriptor immediately. Nothing is linked under
//!   `segments/` yet; dropping or abandoning [`SyncedSegment`] unlinks the
//!   single staging file and settles all obligations with zero residue
//!   (`frankengit-tz5z`).
//! - **Private pre-commit readback (`SyncedSegment::read_object_bounded`):**
//!   candidate graph validators read directly from the private staged `.seg`
//!   file at exact verified offsets without linking anything.
//! - **Publication (`publish_synced_segment`):** hard-links the ONE synced
//!   `.seg` file to `<root>/segments/<namespace_hex>/<segment_digest_hex>.seg`,
//!   calls `sync_directory` ONCE, unlinks the temporary staging entry, and
//!   indexes its verified locations in memory — strictly before any authority
//!   head CAS (preserving root-last durability, `INV-010`).
//! - **Verification:** every `.seg` filename is bound to its `Microsegment`
//!   footer `segment_digest` (`SHA-256` over header, index, Merkle root,
//!   records, and footer) with O(index) structural, namespace, Merkle-root, and
//!   filename verification on index open, full-file digest verification on
//!   creation and collision (`MicrosegmentReader::open`), and per-read Merkle
//!   leaf, `ObjectEnvelope`, native `GitOid`, and strong SHA-256 payload
//!   commitment verification before returning any object bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use fgit_resource::BudgetGrant;
use fgit_types::GitOid;

use super::compacted::{
    COMPACTED_MAX_OBJECT_PAYLOAD_BYTES, COMPACTED_MAX_RECORDS, COMPACTED_MAX_SEGMENT_BYTES,
    CompactedObjectLocation, MAX_CACHED_SEGMENT_HANDLES, compacted_segment_limits,
    open_regular_segment_file,
};
use super::{
    AdmissionAbandoned, AdmissionAbortReason, AdmittedObject, DeletionReceipt, Grade,
    LocalCrashPoint, LocalFilesystemFabric, ObjectAdmission, ObjectAdmissionPermit, ObjectClass,
    ObjectEnvelope, ObjectKind, PlacementAdmission, PlacementReceipt, PublicationState,
    PutIfAbsent, ReservedObligation, ResourceVector, StageFile, StorageOperation, StoreRefusal,
    StoredObjectHeader, VerifiedObject, bounded_read, hex, payload_identity,
    settle_admission_abort, storage_error, sync_directory,
};
use crate::{
    CryptoDigest, MicrosegmentBuilder, MicrosegmentIndex, MicrosegmentReader, SegmentRecordInput,
};

/// Maximum number of objects packed into one batch segment (`4,096`).
pub const BATCH_SEGMENT_MAX_RECORDS: usize = COMPACTED_MAX_RECORDS as usize;
/// Maximum payload bytes of a single object eligible for batch-segment placement (`4 MiB`).
pub const BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES: usize = COMPACTED_MAX_OBJECT_PAYLOAD_BYTES;
/// Maximum total raw payload bytes packed into one batch segment (`12 MiB`,
/// leaving headroom below `COMPACTED_MAX_SEGMENT_BYTES = 16 MiB` for envelopes,
/// record framing, index table, and Merkle tree).
pub const BATCH_SEGMENT_MAX_PAYLOAD_BYTES: u64 = 12 * 1024 * 1024;
/// Upper bound on batch-segment files scanned per namespace directory refresh.
const MAX_BATCH_SEGMENT_FILES: usize = 65_536;

#[derive(Debug, Default)]
pub(super) struct BatchSegmentsCache {
    indexed_filenames: BTreeSet<String>,
    corrupt_filenames: BTreeSet<String>,
    locations: BTreeMap<GitOid, CompactedObjectLocation>,
}

pub(super) enum BatchCacheLookup {
    Hit(CompactedObjectLocation),
    Miss,
    EvictedStale,
}

#[cfg(unix)]
pub(super) fn open_file_unlinked(file: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    file.metadata().is_ok_and(|meta| meta.nlink() == 0)
}

#[cfg(not(unix))]
pub(super) fn open_file_unlinked(_file: &File) -> bool {
    false
}

/// One object's reservation state inside a staged [`SyncedSegment`].
enum SegmentObjectEntry {
    AlreadyPresent {
        placement: PlacementReceipt,
    },
    Staged {
        placement: PlacementReceipt,
        reserved: ReservedObligation<ObjectAdmissionPermit>,
        evidence: AdmittedObject,
        actual: ResourceVector,
    },
}

/// One staged, `fsync`ed, closed-FD batch microsegment awaiting publication or
/// abandonment. Holds only the staged path (keeping `StageLease` custody alive),
/// verified object offsets, and per-object placement obligations.
pub struct SyncedSegment {
    identities: Vec<GitOid>,
    segment_digest_hex: Option<String>,
    stage: Option<StageFile>,
    locations: BTreeMap<GitOid, CompactedObjectLocation>,
    already_present: BTreeSet<GitOid>,
    already_present_dirs: BTreeSet<PathBuf>,
    entries: Vec<SegmentObjectEntry>,
}

type StagedSegmentParts = (
    Option<String>,
    Option<StageFile>,
    BTreeMap<GitOid, CompactedObjectLocation>,
    BTreeSet<GitOid>,
    BTreeSet<PathBuf>,
);

/// Verified batch-segment inventory candidate returned by
/// [`LocalFilesystemFabric::list_batch_segment_candidates`].
pub type BatchSegmentCandidate = (String, PathBuf, u64, Vec<GitOid>);

impl std::fmt::Debug for SyncedSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedSegment")
            .field("identities", &self.identities.len())
            .field("staged_file", &self.stage.is_some())
            .field("segment_digest_hex", &self.segment_digest_hex)
            .field("staged_locations", &self.locations.len())
            .field("already_present", &self.already_present.len())
            .finish_non_exhaustive()
    }
}

impl SyncedSegment {
    /// Identity-sorted objects covered by this staged segment batch.
    #[must_use]
    pub fn identities(&self) -> &[GitOid] {
        &self.identities
    }

    /// Exact physical bytes on disk of the staged `.seg` file (0 if all
    /// objects were already present). Matches the exact byte delta added to
    /// `segments/` upon publication (`frankengit-epic-zy8q.38`).
    #[must_use]
    pub fn staged_physical_bytes(&self) -> u64 {
        self.stage
            .as_ref()
            .and_then(|stage| fs::symlink_metadata(stage.path()).ok())
            .map_or(0, |meta| meta.len())
    }

    /// Reads one object owned by this unpublished segment batch directly from
    /// its private staged `.seg` file (or from permanent fabric if the object
    /// was already present before staging), verifying all commitments.
    pub fn read_object_bounded(
        &self,
        fabric: &LocalFilesystemFabric,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<Option<VerifiedObject>, StoreRefusal> {
        if let Some(loc) = self.locations.get(&identity) {
            return fabric
                .load_segment_location_within(loc, identity, Some(maximum_payload_bytes))
                .map(Some);
        }
        if self.already_present.contains(&identity) {
            return fabric
                .read_whole_bounded(identity, maximum_payload_bytes)
                .map(|read| Some(read.object));
        }
        Ok(None)
    }

    /// Reads the whole private `.seg` file back and checks it against the
    /// digest it was built with. An owner that calls this right before
    /// publication never gives a permanent name to a file that has changed
    /// since it was staged. Members that were already present are not in the
    /// file; [`LocalFilesystemFabric::publish_synced_segment`] checks them.
    pub fn reread(&self, fabric: &LocalFilesystemFabric) -> Result<(), StoreRefusal> {
        match (&self.stage, &self.segment_digest_hex) {
            (Some(stage), Some(digest_hex)) => {
                fabric.verify_batch_segment_file_matches(stage.path(), digest_hex)
            }
            _ => Ok(()),
        }
    }

    /// Removes the private staged `.seg` file (if any) without linking it and
    /// aborts every reserved placement obligation cleanly.
    pub fn abandon(mut self) -> Result<(), StoreRefusal> {
        self.stage = None;
        self.locations.clear();
        abort_segment_entries(
            std::mem::take(&mut self.entries),
            AdmissionAbortReason::Cancelled,
        )
    }
}

impl Drop for SyncedSegment {
    fn drop(&mut self) {
        self.stage = None;
        let _aborted = abort_segment_entries(
            std::mem::take(&mut self.entries),
            AdmissionAbortReason::Cancelled,
        );
    }
}

impl LocalFilesystemFabric {
    pub(super) fn new_batch_segments_cache() -> RwLock<BatchSegmentsCache> {
        RwLock::new(BatchSegmentsCache::default())
    }

    /// Filesystem directory holding content-addressed immutable batch segments
    /// for this namespace (`<root>/segments/<namespace_hex>`).
    #[must_use]
    pub fn batch_segments_dir(&self) -> PathBuf {
        self.root.join("segments").join(hex(&self.namespace))
    }

    /// Removes one repository-local batch `.seg` file ONLY after every object
    /// listed inside it is verified durable in an attached cross-repository
    /// dedup pool, evicting stale cache entries and returning reclaimed bytes.
    pub fn delete_migrated_batch_segment(
        &self,
        segment_path: &Path,
        contained_oids: &[GitOid],
    ) -> Result<u64, StoreRefusal> {
        let Some(pool) = &self.dedup_pool else {
            return Err(StoreRefusal::DeletionRetained);
        };
        let seg_dir = self.batch_segments_dir();
        if segment_path.parent() != Some(seg_dir.as_path())
            || !self.managed_directory_exists(&seg_dir, StorageOperation::RemoveBody)?
        {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        for &oid in contained_oids {
            let _ = pool.load_object_within(
                oid,
                None,
                &self.namespace,
                self.max_stored_object_bytes,
                &self.envelope_limits,
            )?;
        }
        let len = match fs::symlink_metadata(segment_path) {
            Ok(meta) if meta.file_type().is_file() => meta.len(),
            Ok(_) => return Err(StoreRefusal::MalformedStoredObject),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(storage_error(StorageOperation::RemoveBody, err)),
        };
        match fs::remove_file(segment_path) {
            Ok(()) => {
                self.evict_batch_segment_path(segment_path);
                sync_directory(&seg_dir)?;
                Ok(len)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.evict_batch_segment_path(segment_path);
                Ok(0)
            }
            Err(err) => Err(storage_error(StorageOperation::RemoveBody, err)),
        }
    }

    /// Stages up to `4,096` identity-sorted objects (`<= 12 MiB` raw payloads,
    /// each `<= 4 MiB`) into ONE deterministic `Microsegment` file in `staging/`,
    /// calls `sync_all()` ONCE, and closes the descriptor without linking any
    /// permanent name (`frankengit-pc9g`, `frankengit-tz5z`).
    pub fn stage_synced_segment_if_absent(
        &self,
        objects: &[VerifiedObject],
        admission: PlacementAdmission<'_>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<SyncedSegment, StoreRefusal> {
        let (ledger, mut budget) = admission.into_parts();
        let mut entries = Vec::with_capacity(objects.len());
        let result =
            self.stage_synced_segment_inner(objects, ledger, &mut budget, &mut entries, live);
        let _released = budget.release();
        match result {
            Ok((segment_digest_hex, stage, locations, already_present, already_present_dirs)) => {
                Ok(SyncedSegment {
                    identities: objects.iter().map(VerifiedObject::identity).collect(),
                    segment_digest_hex,
                    stage,
                    locations,
                    already_present,
                    already_present_dirs,
                    entries,
                })
            }
            Err(error) => {
                let abort_err = abort_segment_entries(
                    entries,
                    if matches!(error, StoreRefusal::RuntimeCheckpointRejected) {
                        AdmissionAbortReason::Cancelled
                    } else {
                        AdmissionAbortReason::PlacementWriteFailed
                    },
                )
                .err();
                Err(abort_err.unwrap_or(error))
            }
        }
    }

    fn stage_synced_segment_inner(
        &self,
        objects: &[VerifiedObject],
        ledger: &fgit_resource::ObligationLedger,
        budget: &mut BudgetGrant,
        entries: &mut Vec<SegmentObjectEntry>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<StagedSegmentParts, StoreRefusal> {
        let required = self.preflight_segment_batch(objects, live)?;
        if let Some(error) = budget.amount().first_deficit(&required) {
            return Err(StoreRefusal::Resource(error));
        }
        if objects.is_empty() {
            return Ok((
                None,
                None,
                BTreeMap::new(),
                BTreeSet::new(),
                BTreeSet::new(),
            ));
        }

        // Validate compaction anti-rollback state and refresh existing segment
        // index ONCE up front instead of repeating directory stats per object.
        self.ensure_compacted_index_fresh()?;
        self.refresh_batch_segments_index()?;

        let mut already_present = BTreeSet::new();
        let mut already_present_dirs = BTreeSet::new();
        let mut to_pack_indices = Vec::with_capacity(objects.len());

        // Cache whether each native hash algorithm's loose objects directory
        // even exists on disk so fresh imports skip thousands of ENOENT stats.
        let mut loose_dir_exists: BTreeMap<u16, bool> = BTreeMap::new();

        for (idx, object) in objects.iter().enumerate() {
            segment_checkpoint(live)?;
            let id = Self::object_envelope_id(object)?;
            let placement = self.placement_for(id)?;
            let identity = object.identity();

            let alg_code = identity.algorithm().code_point();
            let check_loose = *loose_dir_exists.entry(alg_code).or_insert_with(|| {
                let dir = self
                    .objects_dir()
                    .join(hex(&self.namespace))
                    .join(hex(&alg_code.to_be_bytes()));
                fs::symlink_metadata(&dir).is_ok_and(|meta| meta.file_type().is_dir())
            });

            let existing = if check_loose {
                let loose_path = self.object_path(identity);
                match self.load_object_path_within(&loose_path, identity, None) {
                    Ok(found) => Some((found, loose_path.parent().map(PathBuf::from))),
                    Err(StoreRefusal::ObjectAbsent) => {
                        self.load_existing_from_segments(identity)?
                    }
                    Err(err) => return Err(err),
                }
            } else {
                self.load_existing_from_segments(identity)?
            };

            if let Some((existing, parent_dir)) = existing {
                if existing != *object {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                already_present.insert(identity);
                if let Some(dir) = parent_dir {
                    already_present_dirs.insert(dir);
                }
                entries.push(SegmentObjectEntry::AlreadyPresent { placement });
                continue;
            }

            let declared_len =
                u64::try_from(object.payload().len()).map_err(|_| StoreRefusal::LengthOverflow)?;
            let amount = ResourceVector::from_grades(&[
                (Grade::Bytes, declared_len.max(1)),
                (Grade::Objects, 1),
            ]);
            let grant = budget.split_off(&amount).map_err(StoreRefusal::Resource)?;
            let reservation = ObjectAdmission {
                class: ObjectClass::GitObject,
                declared_len,
                staging: id,
            };
            let evidence = AdmittedObject::verified(
                &reservation,
                identity,
                payload_identity(object)?,
                declared_len,
                super::StructureVerdict::Verified,
            )?;
            let reserved = ledger.reserve::<ObjectAdmissionPermit>(reservation, grant)?;
            let actual =
                ResourceVector::from_grades(&[(Grade::Bytes, declared_len), (Grade::Objects, 1)]);
            if let Err(error) = reserved.can_settle(&actual) {
                let _settled = reserved.abort_unused(AdmissionAbandoned {
                    reason: AdmissionAbortReason::QuotaWithdrawn,
                });
                return Err(StoreRefusal::Settlement(error));
            }
            entries.push(SegmentObjectEntry::Staged {
                placement,
                reserved,
                evidence,
                actual,
            });
            to_pack_indices.push(idx);
        }

        if to_pack_indices.is_empty() {
            return Ok((
                None,
                None,
                BTreeMap::new(),
                already_present,
                already_present_dirs,
            ));
        }

        segment_checkpoint(live)?;
        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let mut builder = MicrosegmentBuilder::new(&CryptoDigest, seg_limits.clone());
        for &idx in &to_pack_indices {
            segment_checkpoint(live)?;
            let object = &objects[idx];
            builder.push(SegmentRecordInput {
                envelope: object.envelope().clone(),
                payload: object.payload().to_vec(),
            })?;
        }
        let segment = builder.build()?;
        let seg_bytes = segment.as_bytes();
        let reader = MicrosegmentReader::open(seg_bytes, &CryptoDigest, &seg_limits)?;
        if reader.namespace() != self.namespace.as_slice() {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        let digest_hex = hex(&reader.segment_digest());

        self.create_directory_for_batch(&self.staging_dir())?;
        let mut stage = self.fresh_stage_prepared()?;
        stage
            .write_all(seg_bytes)
            .map_err(|err| storage_error(StorageOperation::WriteStage, err))?;
        segment_checkpoint(live)?;
        stage
            .sync_all()
            .map_err(|err| storage_error(StorageOperation::SyncStage, err))?;
        stage.close();

        let stage_path = stage.path().to_path_buf();
        let mut locations = BTreeMap::new();
        for idx in 0..reader.len() {
            let rec = reader
                .record_location(idx)
                .ok_or(StoreRefusal::MalformedStoredObject)?;
            let loc = CompactedObjectLocation {
                segment_path: stage_path.clone(),
                open_file: None,
                record_offset: u64::try_from(rec.record_offset)
                    .map_err(|_| StoreRefusal::LengthOverflow)?,
                record_len: rec.record_len,
                envelope_offset: u64::try_from(rec.envelope_offset)
                    .map_err(|_| StoreRefusal::LengthOverflow)?,
                envelope_len: rec.envelope_len,
                payload_offset: u64::try_from(rec.payload_offset)
                    .map_err(|_| StoreRefusal::LengthOverflow)?,
                payload_len: u64::try_from(rec.payload_len)
                    .map_err(|_| StoreRefusal::LengthOverflow)?,
                object_kind: rec.object_kind,
                leaf: rec.leaf,
            };
            if locations.insert(rec.identity, loc).is_some() {
                return Err(StoreRefusal::DuplicateObjectIdentity);
            }
        }

        Ok((
            Some(digest_hex),
            Some(stage),
            locations,
            already_present,
            already_present_dirs,
        ))
    }

    /// Hard-links the single synced `.seg` file into `segments/<ns_hex>/`,
    /// syncs that directory ONCE, updates the in-memory index, unlinks the
    /// staging entry, and settles all per-object placement obligations.
    pub fn publish_synced_segment(
        &self,
        mut segment: SyncedSegment,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<PutIfAbsent>, StoreRefusal> {
        let entries = std::mem::take(&mut segment.entries);
        let stage = segment.stage.take();
        let digest_hex = segment.segment_digest_hex.take();
        let locations = std::mem::take(&mut segment.locations);
        let already_present_dirs = std::mem::take(&mut segment.already_present_dirs);

        let published = self
            .recheck_segment_placements(&segment.identities, &entries, live)
            .and_then(|()| {
                self.link_synced_segment(stage, digest_hex, locations, already_present_dirs, live)
            });
        match published {
            Ok(created) => {
                let epochs = PublicationState::new(true, false, true);
                let mut receipts = Vec::with_capacity(entries.len());
                let mut failure = None;
                for entry in entries {
                    match entry {
                        SegmentObjectEntry::AlreadyPresent { placement } => {
                            receipts.push(PutIfAbsent::AlreadyPresent { placement, epochs });
                        }
                        SegmentObjectEntry::Staged {
                            placement,
                            reserved,
                            evidence,
                            actual,
                        } => {
                            if created {
                                match reserved.commit_internal(evidence, &actual) {
                                    Ok(_settled) => {
                                        receipts.push(PutIfAbsent::Created { placement, epochs });
                                    }
                                    Err(refused) => {
                                        let error = refused.error();
                                        let _aborted = settle_admission_abort(
                                            refused.into_obligation(),
                                            AdmissionAbortReason::PlacementWriteFailed,
                                            &actual,
                                        );
                                        if failure.is_none() {
                                            failure = Some(StoreRefusal::Settlement(error));
                                        }
                                    }
                                }
                            } else {
                                if let Err(error) = settle_admission_abort(
                                    reserved,
                                    AdmissionAbortReason::Superseded,
                                    &actual,
                                ) && failure.is_none()
                                {
                                    failure = Some(error);
                                }
                                receipts.push(PutIfAbsent::AlreadyPresent { placement, epochs });
                            }
                        }
                    }
                }
                failure.map_or(Ok(receipts), Err)
            }
            Err(error) => {
                let abort_err = abort_segment_entries(
                    entries,
                    if matches!(error, StoreRefusal::RuntimeCheckpointRejected) {
                        AdmissionAbortReason::Cancelled
                    } else {
                        AdmissionAbortReason::PlacementWriteFailed
                    },
                )
                .err();
                Err(abort_err.unwrap_or(error))
            }
        }
    }

    /// A receive may have staged its objects while waiting for the writer.
    /// Linking by segment digest alone cannot catch a competing loose file
    /// or a different segment covering one of the same native identities.
    /// Compare verified envelopes with the original placement commitments.
    fn recheck_segment_placements(
        &self,
        identities: &[GitOid],
        entries: &[SegmentObjectEntry],
        live: &mut impl FnMut() -> bool,
    ) -> Result<(), StoreRefusal> {
        segment_checkpoint(live)?;
        self.ensure_compacted_index_fresh()?;
        self.refresh_batch_segments_index()?;
        for (&identity, entry) in identities.iter().zip(entries) {
            segment_checkpoint(live)?;
            let expected = match entry {
                SegmentObjectEntry::AlreadyPresent { placement }
                | SegmentObjectEntry::Staged { placement, .. } => placement,
            };
            let check = |object: VerifiedObject| {
                if self.placement_for(Self::object_envelope_id(&object)?)? != *expected {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                Ok(())
            };
            let loose = match self.load_object_path_within(
                &self.object_path(identity),
                identity,
                Some(BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES as u64),
            ) {
                Ok(object) => {
                    check(object)?;
                    true
                }
                Err(StoreRefusal::ObjectAbsent) => false,
                Err(error) => return Err(error),
            };
            if let Some((object, _)) = self.load_existing_from_segments(identity)? {
                check(object)?;
            } else if !loose && matches!(entry, SegmentObjectEntry::AlreadyPresent { .. }) {
                // This member was omitted from the private file. An earlier
                // observation of its presence cannot publish it now.
                return Err(StoreRefusal::ObjectAbsent);
            }
        }
        segment_checkpoint(live)
    }

    /// Stages and immediately publishes up to `4,096` identity-sorted objects
    /// in ONE durable immutable `.seg` file (2 `fsync`s total).
    pub fn put_segment_batch_if_absent(
        &self,
        objects: &[VerifiedObject],
        admission: PlacementAdmission<'_>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<Vec<PutIfAbsent>, StoreRefusal> {
        let segment = self.stage_synced_segment_if_absent(objects, admission, live)?;
        self.publish_synced_segment(segment, live)
    }

    fn link_synced_segment(
        &self,
        stage: Option<StageFile>,
        digest_hex: Option<String>,
        locations: BTreeMap<GitOid, CompactedObjectLocation>,
        already_present_dirs: BTreeSet<PathBuf>,
        live: &mut impl FnMut() -> bool,
    ) -> Result<bool, StoreRefusal> {
        let (Some(stage), Some(digest_hex)) = (stage, digest_hex) else {
            segment_checkpoint(live)?;
            // Even when every object in this batch was already present on disk,
            // another writer may have linked the directory entry without yet
            // completing the directory fsync. Complete the durability fence
            // before returning `durable: true` receipts (matching `put_if_absent`).
            for dir in &already_present_dirs {
                segment_checkpoint(live)?;
                sync_directory(dir)?;
            }
            return Ok(false);
        };
        segment_checkpoint(live)?;
        self.crash_if(LocalCrashPoint::AfterStageSync)?;

        // Record `batch-segments-v1` durably BEFORE creating `segments/` or
        // linking the first `.seg` file (`frankengit-rollback-after-bulk-push-015yy`).
        self.ensure_storage_feature_recorded(super::KnownStorageFeature::BatchSegmentsV1)?;
        self.crash_if(LocalCrashPoint::BeforeImmutablePublish)?;

        let seg_dir = self.batch_segments_dir();
        self.create_directory_for_batch(&seg_dir)?;
        if !self.managed_directory_exists(&seg_dir, StorageOperation::PublishImmutableBody)? {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let filename = format!("{digest_hex}.seg");
        let final_path = seg_dir.join(&filename);
        let created = match fs::hard_link(stage.path(), &final_path) {
            Ok(()) => true,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                // Verify the existing segment file is a regular file with exact
                // cryptographic digest equality before accepting idempotency.
                self.verify_batch_segment_file_matches(&final_path, &digest_hex)?;
                false
            }
            Err(err) => return Err(storage_error(StorageOperation::PublishImmutableBody, err)),
        };
        sync_directory(&seg_dir)?;
        for dir in &already_present_dirs {
            if dir != &seg_dir {
                segment_checkpoint(live)?;
                sync_directory(dir)?;
            }
        }
        self.crash_if(LocalCrashPoint::AfterPublishDirectorySync)?;
        self.crash_if(LocalCrashPoint::BeforeStageCleanup)?;
        drop(stage);

        // Register verified locations immediately in the in-memory cache so
        // same-handle reads incur zero directory rescans and zero repeated openat(2).
        if let Ok(mut cache) = self.segments_cache.write() {
            let cached_file = if cache.indexed_filenames.len() < MAX_CACHED_SEGMENT_HANDLES {
                open_regular_segment_file(&final_path).ok().map(Arc::new)
            } else {
                None
            };
            cache.corrupt_filenames.remove(&filename);
            cache.indexed_filenames.insert(filename);
            for (oid, mut loc) in locations {
                loc.segment_path.clone_from(&final_path);
                loc.open_file.clone_from(&cached_file);
                cache.locations.entry(oid).or_insert(loc);
            }
        }
        segment_checkpoint(live)?;
        Ok(created)
    }

    fn load_existing_from_segments(
        &self,
        identity: GitOid,
    ) -> Result<Option<(VerifiedObject, Option<PathBuf>)>, StoreRefusal> {
        if let Some(loc) = self.lookup_compacted_location_cached(identity)? {
            let parent = loc.segment_path.parent().map(PathBuf::from);
            return self
                .load_segment_location_within(&loc, identity, None)
                .map(|obj| Some((obj, parent)));
        }
        if let Some(loc) = self.lookup_batch_segment_location_cached(identity)? {
            let path_missing = loc.open_file.as_deref().is_some_and(open_file_unlinked)
                || matches!(
                    fs::symlink_metadata(&loc.segment_path),
                    Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound
                );
            if path_missing {
                // Another process's GC deleted this batch segment after
                // compaction or grace expiry: evict the stale entry and
                // re-check compacted storage before reporting absence so we
                // never skip publishing an object whose `.seg` was unlinked.
                self.evict_batch_segment_path(&loc.segment_path);
                self.ensure_compacted_index_fresh()?;
                if let Some(compacted_loc) = self.lookup_compacted_location_cached(identity)? {
                    let parent = compacted_loc.segment_path.parent().map(PathBuf::from);
                    return self
                        .load_segment_location_within(&compacted_loc, identity, None)
                        .map(|obj| Some((obj, parent)));
                }
                return Ok(None);
            }
            let parent = loc.segment_path.parent().map(PathBuf::from);
            match self.load_segment_location_within(&loc, identity, None) {
                Ok(obj) => return Ok(Some((obj, parent))),
                Err(err)
                    if matches!(
                        fs::symlink_metadata(&loc.segment_path),
                        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound
                    ) =>
                {
                    self.evict_batch_segment_path(&loc.segment_path);
                    self.ensure_compacted_index_fresh()?;
                    if let Some(compacted_loc) = self.lookup_compacted_location_cached(identity)? {
                        let parent = compacted_loc.segment_path.parent().map(PathBuf::from);
                        return self
                            .load_segment_location_within(&compacted_loc, identity, None)
                            .map(|obj| Some((obj, parent)));
                    }
                    let _ = err;
                    return Ok(None);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    pub(super) fn evict_batch_segment_object(&self, identity: GitOid) {
        if let Ok(mut cache) = self.segments_cache.write() {
            cache.locations.remove(&identity);
        }
    }

    pub(super) fn evict_batch_segment_path(&self, path: &std::path::Path) {
        if let Ok(mut cache) = self.segments_cache.write() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                cache.indexed_filenames.remove(name);
                cache.corrupt_filenames.remove(name);
            }
            cache.locations.retain(|_, loc| loc.segment_path != path);
        }
    }

    pub(super) fn has_corrupt_batch_segments(&self) -> Result<bool, StoreRefusal> {
        let cache = self
            .segments_cache
            .read()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        Ok(!cache.corrupt_filenames.is_empty())
    }

    pub(super) fn lookup_compacted_location_cached(
        &self,
        identity: GitOid,
    ) -> Result<Option<CompactedObjectLocation>, StoreRefusal> {
        let cache = self
            .compacted_cache
            .read()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        Ok(cache.locations.get(&identity).cloned())
    }

    pub(super) fn lookup_batch_segment_location_cached(
        &self,
        identity: GitOid,
    ) -> Result<Option<CompactedObjectLocation>, StoreRefusal> {
        let cache = self
            .segments_cache
            .read()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        Ok(cache.locations.get(&identity).cloned())
    }

    /// Looks up a cached batch-segment location and proactively evicts it if
    /// its cached open file handle has already been unlinked by cross-process
    /// GC (`nlink == 0`), returning [`BatchCacheLookup::EvictedStale`] so
    /// callers re-check compacted storage before falling through.
    pub(super) fn live_batch_segment_location_cached(
        &self,
        identity: GitOid,
    ) -> Result<BatchCacheLookup, StoreRefusal> {
        let Some(loc) = self.lookup_batch_segment_location_cached(identity)? else {
            return Ok(BatchCacheLookup::Miss);
        };
        if loc.open_file.as_deref().is_some_and(open_file_unlinked) {
            self.evict_batch_segment_path(&loc.segment_path);
            return Ok(BatchCacheLookup::EvictedStale);
        }
        Ok(BatchCacheLookup::Hit(loc))
    }

    /// Looks up `identity` in published batch segments (`segments/<ns_hex>/*.seg`),
    /// refreshing newly linked `.seg` files on cache miss so cross-process writes
    /// become visible immediately without rescanning already-verified segments.
    pub(super) fn lookup_batch_segment_location(
        &self,
        identity: GitOid,
    ) -> Result<Option<CompactedObjectLocation>, StoreRefusal> {
        if let BatchCacheLookup::Hit(loc) = self.live_batch_segment_location_cached(identity)? {
            return Ok(Some(loc));
        }
        self.refresh_batch_segments_index()?;
        match self.live_batch_segment_location_cached(identity)? {
            BatchCacheLookup::Hit(loc) => Ok(Some(loc)),
            BatchCacheLookup::Miss | BatchCacheLookup::EvictedStale => Ok(None),
        }
    }

    /// Scans `segments/<ns_hex>/` for any `.seg` files not yet in memory,
    /// cryptographically verifying each new segment's namespace, structure,
    /// Merkle root, and filename-to-digest binding before indexing its records.
    ///
    /// One corrupt `.seg` file is isolated in `corrupt_filenames` rather than
    /// aborting indexing of intact sibling segments; missing-object lookups fail
    /// closed with [`StoreRefusal::CompactionStateCorrupt`] while any corrupt
    /// segment remains present. Files removed cross-process by GC are pruned.
    pub(super) fn refresh_batch_segments_index(&self) -> Result<(), StoreRefusal> {
        let seg_dir = self.batch_segments_dir();
        if !self.managed_directory_exists(&seg_dir, StorageOperation::ReadBody)? {
            let mut cache = self
                .segments_cache
                .write()
                .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
            cache.indexed_filenames.clear();
            cache.corrupt_filenames.clear();
            cache.locations.clear();
            return Ok(());
        }
        let entries = match fs::read_dir(&seg_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut cache = self
                    .segments_cache
                    .write()
                    .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
                cache.indexed_filenames.clear();
                cache.corrupt_filenames.clear();
                cache.locations.clear();
                return Ok(());
            }
            Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
        };

        let (known_indexed, known_corrupt): (BTreeSet<String>, BTreeSet<String>) = {
            let cache = self
                .segments_cache
                .read()
                .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
            (
                cache.indexed_filenames.clone(),
                cache.corrupt_filenames.clone(),
            )
        };

        let mut present_filenames: BTreeSet<String> = BTreeSet::new();
        let mut pending_files: Vec<(String, PathBuf)> = Vec::new();
        for (visited, entry) in entries.enumerate() {
            if visited >= MAX_BATCH_SEGMENT_FILES {
                return Err(StoreRefusal::PhysicalInventoryLimitExceeded {
                    maximum: MAX_BATCH_SEGMENT_FILES,
                });
            }
            let entry = entry.map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.')
                || !Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("seg"))
            {
                continue;
            }
            present_filenames.insert(name.clone());
            if known_indexed.contains(&name) {
                continue;
            }
            pending_files.push((name, entry.path()));
        }
        let has_removals = !known_indexed.is_subset(&present_filenames)
            || !known_corrupt.is_subset(&present_filenames);
        if pending_files.is_empty() && !has_removals {
            return Ok(());
        }
        pending_files.sort_by(|a, b| a.0.cmp(&b.0));

        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let mut newly_indexed: Vec<(String, Vec<(GitOid, CompactedObjectLocation)>)> =
            Vec::with_capacity(pending_files.len());
        let mut newly_corrupt: Vec<String> = Vec::new();
        let objects_ns_dir = self.objects_dir().join(hex(&self.namespace));
        let check_loose_override =
            fs::symlink_metadata(&objects_ns_dir).is_ok_and(|meta| meta.file_type().is_dir());

        for (name, path) in pending_files {
            let allow_cached_handle = known_indexed.len().saturating_add(newly_indexed.len())
                < MAX_CACHED_SEGMENT_HANDLES;
            match self.open_batch_segment_locations(&name, &path, &seg_limits, allow_cached_handle)
            {
                Ok(locs) => newly_indexed.push((name, locs)),
                Err(_)
                    if matches!(
                        fs::symlink_metadata(&path),
                        Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound
                    ) =>
                {
                    // Concurrently removed by cross-process GC between read_dir
                    // and open; do not misclassify as corruption.
                    present_filenames.remove(&name);
                }
                Err(_) => {
                    newly_corrupt.push(name);
                }
            }
        }

        let mut cache = self
            .segments_cache
            .write()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        if has_removals {
            let removed_paths: BTreeSet<PathBuf> = cache
                .indexed_filenames
                .iter()
                .filter(|name| !present_filenames.contains(*name))
                .map(|name| seg_dir.join(name))
                .collect();
            cache
                .indexed_filenames
                .retain(|name| present_filenames.contains(name));
            cache
                .corrupt_filenames
                .retain(|name| present_filenames.contains(name));
            if !removed_paths.is_empty() {
                cache
                    .locations
                    .retain(|_, loc| !removed_paths.contains(&loc.segment_path));
            }
        }
        for (name, locs) in newly_indexed {
            cache.corrupt_filenames.remove(&name);
            cache.indexed_filenames.insert(name);
            for (oid, loc) in locs {
                if check_loose_override
                    && fs::symlink_metadata(self.object_path(oid))
                        .is_ok_and(|meta| meta.file_type().is_file())
                {
                    continue;
                }
                cache.locations.entry(oid).or_insert(loc);
            }
        }
        for name in newly_corrupt {
            cache.corrupt_filenames.insert(name);
        }
        Ok(())
    }

    fn open_batch_segment_locations(
        &self,
        name: &str,
        path: &Path,
        seg_limits: &crate::SegmentLimits,
        allow_cached_handle: bool,
    ) -> Result<Vec<(GitOid, CompactedObjectLocation)>, StoreRefusal> {
        let stem = name
            .strip_suffix(".seg")
            .ok_or(StoreRefusal::CompactionStateCorrupt)?;
        if stem.len() != 64 || !stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        let mut file =
            open_regular_segment_file(path).map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
        let index = MicrosegmentIndex::open_from_reader(&mut file, &CryptoDigest, seg_limits)
            .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
        if index.namespace() != self.namespace.as_slice() {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        if hex(&index.segment_digest()) != stem {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        let cached_file = if allow_cached_handle {
            Some(Arc::new(file))
        } else {
            None
        };
        let mut locs = Vec::with_capacity(index.len());
        for idx in 0..index.len() {
            let rec = index
                .record_location(idx)
                .ok_or(StoreRefusal::CompactionStateCorrupt)?;
            locs.push((
                rec.identity,
                CompactedObjectLocation {
                    segment_path: path.to_path_buf(),
                    open_file: cached_file.clone(),
                    record_offset: u64::try_from(rec.record_offset)
                        .map_err(|_| StoreRefusal::LengthOverflow)?,
                    record_len: rec.record_len,
                    envelope_offset: u64::try_from(rec.envelope_offset)
                        .map_err(|_| StoreRefusal::LengthOverflow)?,
                    envelope_len: rec.envelope_len,
                    payload_offset: u64::try_from(rec.payload_offset)
                        .map_err(|_| StoreRefusal::LengthOverflow)?,
                    payload_len: u64::try_from(rec.payload_len)
                        .map_err(|_| StoreRefusal::LengthOverflow)?,
                    object_kind: rec.object_kind,
                    leaf: rec.leaf,
                },
            ));
        }
        Ok(locs)
    }

    fn verify_batch_segment_file_matches(
        &self,
        path: &Path,
        expected_digest_hex: &str,
    ) -> Result<(), StoreRefusal> {
        let meta = fs::symlink_metadata(path)
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        if !meta.file_type().is_file() {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        let seg_bytes = bounded_read::read(path, COMPACTED_MAX_SEGMENT_BYTES as u64)
            .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let reader = MicrosegmentReader::open(&seg_bytes, &CryptoDigest, &seg_limits)
            .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
        if reader.namespace() != self.namespace.as_slice() {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        if hex(&reader.segment_digest()) != expected_digest_hex {
            return Err(StoreRefusal::StoredObjectIdentityCollision);
        }
        Ok(())
    }

    pub(super) fn load_batch_segment_object_within(
        &self,
        identity: GitOid,
        maximum_payload: Option<u64>,
        fail_closed_on_corrupt_miss: bool,
    ) -> Result<VerifiedObject, StoreRefusal> {
        match self.lookup_batch_segment_location(identity)? {
            Some(loc) => self.load_segment_location_within(&loc, identity, maximum_payload),
            None if fail_closed_on_corrupt_miss && self.has_corrupt_batch_segments()? => {
                Err(StoreRefusal::CompactionStateCorrupt)
            }
            None => Err(StoreRefusal::ObjectAbsent),
        }
    }

    pub(super) fn read_batch_segment_header_bounded(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<StoredObjectHeader, StoreRefusal> {
        match self.lookup_batch_segment_location(identity)? {
            Some(loc) => self.read_segment_header_at(&loc, identity, maximum_payload_bytes),
            None if self.has_corrupt_batch_segments()? => Err(StoreRefusal::CompactionStateCorrupt),
            None => Err(StoreRefusal::ObjectAbsent),
        }
    }

    pub(super) fn open_batch_segment_payload_slice(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
        expected_kind: Option<ObjectKind>,
    ) -> Result<(File, ObjectEnvelope, u64), StoreRefusal> {
        match self.lookup_batch_segment_location(identity)? {
            Some(loc) => self.open_segment_payload_slice_at(
                &loc,
                identity,
                maximum_payload_bytes,
                expected_kind,
            ),
            None if self.has_corrupt_batch_segments()? => Err(StoreRefusal::CompactionStateCorrupt),
            None => Err(StoreRefusal::ObjectAbsent),
        }
    }

    /// Lists untrusted batch-segment files under `segments/<ns_hex>/` along with
    /// their verified contained `GitOid`s for authenticated GC supersession
    /// evaluation. Physical presence is never retention authority.
    pub fn list_batch_segment_candidates(
        &self,
        max_entries: usize,
    ) -> Result<Vec<BatchSegmentCandidate>, StoreRefusal> {
        let seg_dir = self.batch_segments_dir();
        if !self.managed_directory_exists(&seg_dir, StorageOperation::ReadBody)? {
            return Ok(Vec::new());
        }
        let entries = match fs::read_dir(&seg_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
        };
        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let mut results = Vec::new();
        for (visited, entry) in entries.enumerate() {
            if visited >= max_entries {
                return Err(StoreRefusal::PhysicalInventoryLimitExceeded {
                    maximum: max_entries,
                });
            }
            let entry = entry.map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".seg") else {
                continue;
            };
            if stem.len() != 64 || !stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Ok(seg_bytes) = bounded_read::read(&path, COMPACTED_MAX_SEGMENT_BYTES as u64)
            else {
                continue;
            };
            let Ok(reader) = MicrosegmentReader::open(&seg_bytes, &CryptoDigest, &seg_limits)
            else {
                continue;
            };
            if reader.namespace() != self.namespace.as_slice()
                || hex(&reader.segment_digest()) != stem
            {
                continue;
            }
            let mut oids = Vec::with_capacity(reader.len());
            for idx in 0..reader.len() {
                if let Some(rec) = reader.record_location(idx) {
                    oids.push(rec.identity);
                }
            }
            results.push((name, path, meta.len(), oids));
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }

    /// Streams untrusted batch-segment candidates under `segments/<ns_hex>/` in
    /// bounded chunks of at most `page_size.max(1)` files (`frankengit-epic-zy8q.40`),
    /// eliminating any hard `65_536` inventory cap while keeping per-page memory bounded.
    pub fn visit_batch_segment_candidates_paginated<F>(
        &self,
        page_size: usize,
        mut on_page: F,
    ) -> Result<usize, StoreRefusal>
    where
        F: FnMut(Vec<(String, PathBuf, u64, Vec<GitOid>)>) -> Result<(), StoreRefusal>,
    {
        let page_cap = page_size.max(1);
        let seg_dir = self.batch_segments_dir();
        if !self.managed_directory_exists(&seg_dir, StorageOperation::ReadBody)? {
            return Ok(0);
        }
        let entries = match fs::read_dir(&seg_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
        };
        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let mut pages = 0_usize;
        let mut page = Vec::with_capacity(page_cap.min(256));
        for entry in entries {
            let entry = entry.map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".seg") else {
                continue;
            };
            if stem.len() != 64 || !stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let Ok(seg_bytes) = bounded_read::read(&path, COMPACTED_MAX_SEGMENT_BYTES as u64)
            else {
                continue;
            };
            let Ok(reader) = MicrosegmentReader::open(&seg_bytes, &CryptoDigest, &seg_limits)
            else {
                continue;
            };
            if reader.namespace() != self.namespace.as_slice()
                || hex(&reader.segment_digest()) != stem
            {
                continue;
            }
            let mut oids = Vec::with_capacity(reader.len());
            for idx in 0..reader.len() {
                if let Some(rec) = reader.record_location(idx) {
                    oids.push(rec.identity);
                }
            }
            page.push((name, path, meta.len(), oids));
            if page.len() >= page_cap {
                page.sort_by(|a, b| a.0.cmp(&b.0));
                on_page(std::mem::take(&mut page))?;
                pages = pages.saturating_add(1);
            }
        }
        if !page.is_empty() {
            page.sort_by(|a, b| a.0.cmp(&b.0));
            on_page(page)?;
            pages = pages.saturating_add(1);
        }
        Ok(pages)
    }

    /// Removes all compacted files under `compacted/<ns_hex>/` after an
    /// authenticated repository deletion decision and clears in-memory caches.
    pub(super) fn purge_compacted_namespace_for_deleted_repository(
        &self,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(u64, u64), StoreRefusal> {
        let dir = self.compacted_dir();
        let res = super::purge_managed_dir_contents(&dir, live)?;
        if let Ok(mut cache) = self.compacted_cache.write() {
            *cache = super::compacted::CompactedIndexCache::default();
        }
        if let Ok(mut cache) = self.segments_cache.write() {
            cache.indexed_filenames.clear();
            cache.corrupt_filenames.clear();
            cache.locations.clear();
        }
        Ok(res)
    }

    /// Removes one superseded batch-segment file from `segments/<ns_hex>/` after
    /// authenticated GC revalidation and evicts its cached index entries.
    pub fn remove_superseded_batch_segment(
        &self,
        filename: &str,
    ) -> Result<DeletionReceipt, StoreRefusal> {
        let Some(stem) = filename.strip_suffix(".seg") else {
            return Err(StoreRefusal::MalformedStoredObject);
        };
        if stem.len() != 64 || !stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let seg_dir = self.batch_segments_dir();
        if !self.managed_directory_exists(&seg_dir, StorageOperation::RemoveBody)? {
            return Ok(DeletionReceipt::AlreadyAbsent);
        }
        let path = seg_dir.join(filename);
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(DeletionReceipt::AlreadyAbsent);
            }
            Err(err) => return Err(storage_error(StorageOperation::RemoveBody, err)),
        };
        if !meta.file_type().is_file() {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let receipt = match fs::remove_file(&path) {
            Ok(()) => {
                sync_directory(&seg_dir)?;
                DeletionReceipt::Deleted
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                DeletionReceipt::AlreadyAbsent
            }
            Err(err) => return Err(storage_error(StorageOperation::RemoveBody, err)),
        };
        if let Ok(mut cache) = self.segments_cache.write() {
            cache.indexed_filenames.remove(filename);
            cache.corrupt_filenames.remove(filename);
            cache.locations.retain(|_, loc| loc.segment_path != path);
        }
        Ok(receipt)
    }

    fn preflight_segment_batch(
        &self,
        objects: &[VerifiedObject],
        live: &mut impl FnMut() -> bool,
    ) -> Result<ResourceVector, StoreRefusal> {
        segment_checkpoint(live)?;
        if objects.len() > BATCH_SEGMENT_MAX_RECORDS {
            return Err(StoreRefusal::TooManyEntries);
        }
        let mut total_payload_bytes = 0_u64;
        let mut reserved_bytes = 0_u64;
        let mut previous: Option<GitOid> = None;
        for object in objects {
            segment_checkpoint(live)?;
            if object.envelope().namespace() != self.namespace {
                return Err(StoreRefusal::NamespaceMismatch);
            }
            if let Some(prev) = previous {
                match prev.cmp(&object.identity()) {
                    std::cmp::Ordering::Equal => return Err(StoreRefusal::DuplicateObjectIdentity),
                    std::cmp::Ordering::Greater => {
                        return Err(StoreRefusal::NonCanonicalObjectOrder);
                    }
                    std::cmp::Ordering::Less => {}
                }
            }
            previous = Some(object.identity());
            let payload_len = object.payload().len();
            if payload_len > BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES {
                return Err(StoreRefusal::StreamingBudgetExceeded {
                    offered: payload_len as u64,
                    maximum: BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES as u64,
                });
            }
            let payload_u64 = payload_len as u64;
            let encoded = object.envelope().encode()?.len() as u64;
            let stored = payload_u64
                .checked_add(encoded)
                .and_then(|n| n.checked_add(8))
                .ok_or(StoreRefusal::LengthOverflow)?;
            if stored > self.max_stored_object_bytes {
                return Err(StoreRefusal::StoredObjectTooLarge {
                    offered: stored,
                    maximum: self.max_stored_object_bytes,
                });
            }
            reserved_bytes = reserved_bytes
                .checked_add(payload_u64.max(1))
                .ok_or(StoreRefusal::LengthOverflow)?;
            total_payload_bytes = total_payload_bytes
                .checked_add(payload_u64)
                .ok_or(StoreRefusal::LengthOverflow)?;
            if total_payload_bytes > BATCH_SEGMENT_MAX_PAYLOAD_BYTES {
                return Err(StoreRefusal::StreamingBudgetExceeded {
                    offered: total_payload_bytes,
                    maximum: BATCH_SEGMENT_MAX_PAYLOAD_BYTES,
                });
            }
        }
        Ok(ResourceVector::from_grades(&[
            (Grade::Bytes, reserved_bytes),
            (Grade::Objects, objects.len() as u64),
        ]))
    }
}

fn segment_checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), StoreRefusal> {
    if live() {
        Ok(())
    } else {
        Err(StoreRefusal::RuntimeCheckpointRejected)
    }
}

fn abort_segment_entries(
    entries: Vec<SegmentObjectEntry>,
    reason: AdmissionAbortReason,
) -> Result<(), StoreRefusal> {
    let mut first_error = None;
    for entry in entries {
        if let SegmentObjectEntry::Staged { reserved, .. } = entry
            && let Err(error) = settle_admission_abort(reserved, reason, &ResourceVector::ZERO)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    use fgit_crypto::git_object_id;
    use fgit_resource::{
        Grade, LeakDisposition, ObligationLedger, OpaqueHandle, RegionId, ResourceVector,
    };
    use fgit_types::{CANONICAL_CODEC_VERSION, GitHashAlgorithm};

    use super::{
        LocalCrashPoint, LocalFilesystemFabric, ObjectKind, PlacementAdmission, PutIfAbsent,
        StorageOperation, StoreRefusal, VerifiedObject,
    };
    use crate::fabric::ImmutableObjectFabric;
    use crate::local::LocalFilesystemConfig;
    use crate::{ObjectEnvelope, SegmentLimits};

    struct TempDirGuard(std::path::PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fgit-local-segments-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn test_limits() -> SegmentLimits {
        SegmentLimits {
            max_segment_bytes: 4096,
            max_records: 16,
            max_namespace_bytes: 32,
            max_object_identity_bytes: 32,
            max_envelope_bytes: 256,
            max_record_bytes: 512,
        }
    }

    fn open_fabric(root: &Path, crash: Option<LocalCrashPoint>) -> LocalFilesystemFabric {
        let mut cfg = LocalFilesystemConfig::new(
            root.to_path_buf(),
            b"batch-seg-ns".to_vec(),
            OpaqueHandle::new(b"rack-a").expect("rack"),
            OpaqueHandle::new(b"key-a").expect("key"),
            16 * 1024 * 1024,
            test_limits(),
        );
        if let Some(point) = crash {
            cfg = cfg.with_crash_injection(point);
        }
        LocalFilesystemFabric::open(cfg).expect("open fabric")
    }

    fn make_sorted_blobs(alg: GitHashAlgorithm, count: usize) -> Vec<VerifiedObject> {
        make_sorted_blobs_with_prefix(alg, "segment-object-payload", count)
    }

    fn make_sorted_blobs_with_prefix(
        alg: GitHashAlgorithm,
        prefix: &str,
        count: usize,
    ) -> Vec<VerifiedObject> {
        let mut objects: Vec<VerifiedObject> = (0..count)
            .map(|idx| {
                let payload = format!("{prefix}-{idx:05}\n").into_bytes();
                let oid = git_object_id(alg, fgit_crypto::GitObjectKind::Blob, &payload);
                let commitment = fgit_crypto::git_payload_commitment(
                    fgit_crypto::GitObjectKind::Blob,
                    &payload,
                    CANONICAL_CODEC_VERSION,
                );
                let mut commitment_bytes = [0_u8; 32];
                commitment_bytes.copy_from_slice(commitment.digest().as_bytes());
                let envelope = ObjectEnvelope::new(
                    b"batch-seg-ns".to_vec(),
                    oid,
                    ObjectKind::Blob,
                    u64::try_from(payload.len()).expect("len fits"),
                    commitment_bytes,
                    b"raw".to_vec(),
                    [7; 32],
                    None,
                    &test_limits(),
                )
                .expect("envelope");
                VerifiedObject::new(envelope, payload).expect("verified")
            })
            .collect();
        objects.sort_by_key(VerifiedObject::identity);
        objects
    }

    fn ledger_for(objects: &[VerifiedObject]) -> (ObligationLedger, fgit_resource::BudgetGrant) {
        let bytes: u64 = objects
            .iter()
            .map(|o| (o.payload().len() as u64).max(1))
            .sum();
        let resources = ResourceVector::from_grades(&[
            (Grade::Bytes, bytes),
            (Grade::Objects, objects.len() as u64),
        ]);
        let ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            resources,
        );
        let grant = ledger.grant(resources).expect("grant resources");
        (ledger, grant)
    }

    #[test]
    fn stage_private_readback_abandon_and_publish_across_cold_reopen() {
        for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let dir = TempDirGuard::new("lifecycle");
            let fabric = open_fabric(&dir.0, None);
            let objects = make_sorted_blobs(alg, 64);

            // 1. Stage into private custody: exactly 1 file in staging/, 0 in segments/ & objects/.
            let (ledger, grant) = ledger_for(&objects);
            let staged = fabric
                .stage_synced_segment_if_absent(
                    &objects,
                    PlacementAdmission::new(&ledger, grant),
                    &mut || true,
                )
                .expect("stage segment");
            assert_eq!(fs::read_dir(fabric.staging_dir()).unwrap().count(), 1);
            assert!(!fabric.batch_segments_dir().exists());
            for obj in &objects {
                assert!(matches!(
                    fabric.read_whole_bounded(obj.identity(), 1024),
                    Err(StoreRefusal::ObjectAbsent)
                ));
                let private_read = staged
                    .read_object_bounded(&fabric, obj.identity(), 1024)
                    .expect("private readback")
                    .expect("object present in private staged segment");
                assert_eq!(private_read, *obj);
            }

            // 2. Abandonment removes the staged file, leaves 0 permanent objects, and closes quiescently.
            staged.abandon().expect("abandon staged segment");
            assert!(ledger.close().is_quiescent());
            assert_eq!(fs::read_dir(fabric.staging_dir()).unwrap().count(), 0);
            assert!(!fabric.batch_segments_dir().exists());

            // 3. Stage & publish: links 1 `.seg` file in segments/<ns>/, empties staging/.
            let (ledger, grant) = ledger_for(&objects);
            let staged = fabric
                .stage_synced_segment_if_absent(
                    &objects,
                    PlacementAdmission::new(&ledger, grant),
                    &mut || true,
                )
                .expect("restage segment");
            let receipts = fabric
                .publish_synced_segment(staged, &mut || true)
                .expect("publish segment");
            assert!(ledger.close().is_quiescent());
            assert_eq!(receipts.len(), objects.len());
            assert!(
                receipts
                    .iter()
                    .all(|r| matches!(r, PutIfAbsent::Created { .. }))
            );
            assert_eq!(fs::read_dir(fabric.staging_dir()).unwrap().count(), 0);
            assert_eq!(
                fs::read_dir(fabric.batch_segments_dir()).unwrap().count(),
                1
            );

            // 4. Cold reopen reads every object identically via whole, header, and blob-stream APIs.
            let reopened = open_fabric(&dir.0, None);
            for obj in &objects {
                let whole = reopened
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("cold whole read");
                assert_eq!(whole.object, *obj);
                let hdr = reopened
                    .read_header_bounded(obj.identity(), 1024)
                    .expect("cold header read");
                assert_eq!(hdr.kind, ObjectKind::Blob);
                assert_eq!(hdr.payload_length, obj.payload().len() as u64);
                let integrity = reopened
                    .verify_object_integrity_bounded(obj.identity(), 1024, &mut || true)
                    .expect("cold streaming integrity check");
                assert_eq!(integrity.identity(), obj.identity());
            }

            // 5. Idempotent re-import of identical objects creates 0 extra segment files.
            let (ledger2, grant2) = ledger_for(&objects);
            let receipts2 = reopened
                .put_segment_batch_if_absent(
                    &objects,
                    PlacementAdmission::new(&ledger2, grant2),
                    &mut || true,
                )
                .expect("idempotent segment put");
            assert!(ledger2.close().is_quiescent());
            assert!(
                receipts2
                    .iter()
                    .all(|r| matches!(r, PutIfAbsent::AlreadyPresent { .. }))
            );
            assert_eq!(
                fs::read_dir(reopened.batch_segments_dir()).unwrap().count(),
                1
            );
        }
    }

    #[test]
    fn tampered_or_renamed_batch_segment_fails_closed() {
        let dir = TempDirGuard::new("tamper");
        let fabric = open_fabric(&dir.0, None);
        let objects = make_sorted_blobs(GitHashAlgorithm::Sha1, 8);
        let (ledger, grant) = ledger_for(&objects);
        let _ = fabric
            .put_segment_batch_if_absent(
                &objects,
                PlacementAdmission::new(&ledger, grant),
                &mut || true,
            )
            .expect("publish segment");
        assert!(ledger.close().is_quiescent());

        let seg_entry = fs::read_dir(fabric.batch_segments_dir())
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        let seg_path = seg_entry.path();
        let original_bytes = fs::read(&seg_path).unwrap();

        // Refused twin A1: flip 1 byte inside the segment footer/merkle root ->
        // cold reopen refuses fail-closed before returning any object.
        let mut flipped_footer = original_bytes.clone();
        let footer_byte = flipped_footer.len() - 40;
        flipped_footer[footer_byte] ^= 0xFF;
        fs::write(&seg_path, &flipped_footer).unwrap();
        let cold_bad_footer = open_fabric(&dir.0, None);
        assert!(matches!(
            cold_bad_footer.read_whole_bounded(objects[0].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));

        // Refused twin A2: flip 1 byte inside a record's envelope/payload ->
        // reading across the segment cryptographically detects the tamper and
        // never returns corrupted object bytes.
        let mut flipped_body = original_bytes.clone();
        let mid = flipped_body.len() / 2;
        flipped_body[mid] ^= 0xFF;
        fs::write(&seg_path, &flipped_body).unwrap();
        let cold_bad_body = open_fabric(&dir.0, None);
        let tampered_errors = objects
            .iter()
            .filter(|obj| {
                cold_bad_body
                    .read_whole_bounded(obj.identity(), 1024)
                    .is_err()
            })
            .count();
        assert!(
            tampered_errors >= 1,
            "flipping a payload/envelope byte must fail cryptographic readback"
        );

        // Restore valid bytes -> permitted twin reads cleanly!
        fs::write(&seg_path, &original_bytes).unwrap();
        let cold_ok = open_fabric(&dir.0, None);
        assert_eq!(
            cold_ok
                .read_whole_bounded(objects[0].identity(), 1024)
                .expect("restored segment must read cleanly")
                .object,
            objects[0]
        );

        // Refused twin B: rename `.seg` to a wrong 64-hex digest -> fails closed!
        let renamed_path = fabric
            .batch_segments_dir()
            .join(format!("{}.seg", "a".repeat(64)));
        fs::rename(&seg_path, &renamed_path).unwrap();
        let cold_renamed = open_fabric(&dir.0, None);
        assert!(matches!(
            cold_renamed.read_whole_bounded(objects[0].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));
    }

    #[test]
    fn crash_points_during_segment_publication_settle_obligations_cleanly() {
        let dir = TempDirGuard::new("crash");
        let objects = make_sorted_blobs(GitHashAlgorithm::Sha1, 16);

        // Crash after stage sync (before link): no segment published, obligations settled.
        let fabric_crash = open_fabric(&dir.0, Some(LocalCrashPoint::AfterStageSync));
        let (ledger, grant) = ledger_for(&objects);
        let err = fabric_crash
            .put_segment_batch_if_absent(
                &objects,
                PlacementAdmission::new(&ledger, grant),
                &mut || true,
            )
            .expect_err("crash after stage sync must refuse");
        assert!(matches!(
            err,
            StoreRefusal::StorageIo {
                operation: StorageOperation::SyncStage,
                kind: std::io::ErrorKind::Interrupted,
            }
        ));
        assert!(ledger.close().is_quiescent());
        assert_eq!(fs::read_dir(fabric_crash.staging_dir()).unwrap().count(), 0);
        assert!(!fabric_crash.batch_segments_dir().exists());

        // Crash right after publish directory sync: segment IS durable on disk,
        // staging file cleaned up, obligations aborted cleanly, and every object
        // is completely readable on cold reopen!
        let dir2 = TempDirGuard::new("crash-after-publish-dir-sync");
        let fabric_crash2 = open_fabric(&dir2.0, Some(LocalCrashPoint::AfterPublishDirectorySync));
        let (ledger_c2, grant_c2) = ledger_for(&objects);
        let err2 = fabric_crash2
            .put_segment_batch_if_absent(
                &objects,
                PlacementAdmission::new(&ledger_c2, grant_c2),
                &mut || true,
            )
            .expect_err("crash after publish dir sync must refuse");
        assert!(matches!(
            err2,
            StoreRefusal::StorageIo {
                operation: StorageOperation::SyncDirectory,
                kind: std::io::ErrorKind::Interrupted,
            }
        ));
        assert!(ledger_c2.close().is_quiescent());
        assert_eq!(
            fs::read_dir(fabric_crash2.staging_dir()).unwrap().count(),
            0
        );
        assert_eq!(
            fs::read_dir(fabric_crash2.batch_segments_dir())
                .unwrap()
                .count(),
            1
        );
        let cold2 = open_fabric(&dir2.0, None);
        for obj in &objects {
            assert_eq!(
                cold2
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("durable segment must be readable after post-sync crash")
                    .object,
                *obj
            );
        }

        // Retry cleanly on healthy handle succeeds and persists all objects.
        let fabric_ok = open_fabric(&dir.0, None);
        let (ledger2, grant2) = ledger_for(&objects);
        let receipts = fabric_ok
            .put_segment_batch_if_absent(
                &objects,
                PlacementAdmission::new(&ledger2, grant2),
                &mut || true,
            )
            .expect("retry after crash succeeds");
        assert!(ledger2.close().is_quiescent());
        assert_eq!(receipts.len(), objects.len());
        for obj in &objects {
            assert_eq!(
                fabric_ok
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("readable after retry")
                    .object,
                *obj
            );
        }
    }

    #[test]
    fn cached_segment_handle_fails_closed_when_segment_unlinked_in_process() {
        let dir = TempDirGuard::new("unlink-cached-seg");
        let fabric = open_fabric(&dir.0, None);
        let objects = make_sorted_blobs(GitHashAlgorithm::Sha1, 8);
        let (ledger, grant) = ledger_for(&objects);
        let _ = fabric
            .put_segment_batch_if_absent(
                &objects,
                PlacementAdmission::new(&ledger, grant),
                &mut || true,
            )
            .expect("publish batch segment");
        assert!(ledger.close().is_quiescent());

        // Sanity: cached read succeeds while the file is linked on disk.
        let target = objects[0].identity();
        assert_eq!(
            fabric
                .read_whole_bounded(target, 1024)
                .expect("healthy cached read")
                .object,
            objects[0]
        );
        assert_eq!(
            fabric
                .read_header_bounded(target, 1024)
                .expect("healthy cached header")
                .payload_length,
            objects[0].payload().len() as u64
        );

        let seg_files: Vec<std::path::PathBuf> = fs::read_dir(fabric.batch_segments_dir())
            .expect("list batch segments")
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        assert_eq!(seg_files.len(), 1);
        fs::remove_file(&seg_files[0]).expect("unlink batch segment");

        assert!(
            fabric.read_whole_bounded(target, 1024).is_err(),
            "read_whole_bounded must not serve from an unlinked cached inode"
        );
        assert!(
            fabric.read_header_bounded(target, 1024).is_err(),
            "read_header_bounded must not serve from an unlinked cached inode"
        );
    }

    #[test]
    fn repair_corrupt_batch_segment_object_visible_same_process_cross_process_and_cold_reopen() {
        let dir = TempDirGuard::new("repair-batch-seg");
        let fabric_a = open_fabric(&dir.0, None);
        let objects = make_sorted_blobs(GitHashAlgorithm::Sha1, 8);
        let (ledger, grant) = ledger_for(&objects);
        let _ = fabric_a
            .put_segment_batch_if_absent(
                &objects,
                PlacementAdmission::new(&ledger, grant),
                &mut || true,
            )
            .expect("publish batch segment");
        assert!(ledger.close().is_quiescent());

        // Warm a second independent handle before corruption so both handles
        // hold cached batch-segment locations and open file descriptors.
        let fabric_b = open_fabric(&dir.0, None);
        for obj in &objects {
            assert_eq!(
                fabric_b
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("warm fabric_b")
                    .object,
                *obj
            );
        }

        let seg_path = fs::read_dir(fabric_a.batch_segments_dir())
            .expect("read segments dir")
            .next()
            .expect("one segment")
            .expect("entry")
            .path();
        let mut seg_bytes = fs::read(&seg_path).expect("read segment");

        // Flip 1 byte strictly inside `target`'s payload so the segment index
        // and sibling records remain valid while `target` fails verification.
        let target = &objects[3];
        let target_loc = fabric_a
            .lookup_batch_segment_location_cached(target.identity())
            .expect("lookup target loc")
            .expect("target loc cached");
        seg_bytes[target_loc.payload_offset as usize] ^= 0xFF;

        // Also corrupt the start of `env_target`'s envelope framing so
        // `read_header_bounded` and `open_blob_stream_bounded` fail before
        // repair and recover via loose fallback on both handles after repair.
        let env_target = &objects[5];
        let env_loc = fabric_a
            .lookup_batch_segment_location_cached(env_target.identity())
            .expect("lookup env_target loc")
            .expect("env_target loc cached");
        seg_bytes[env_loc.envelope_offset as usize] ^= 0xFF;
        fs::write(&seg_path, &seg_bytes).expect("write tampered segment");

        // Both same-process and cross-process handles must fail closed before repair.
        assert!(
            fabric_a
                .read_whole_bounded(target.identity(), 1024)
                .is_err()
        );
        assert!(
            fabric_b
                .read_whole_bounded(target.identity(), 1024)
                .is_err()
        );
        assert!(
            fabric_a
                .read_header_bounded(env_target.identity(), 1024)
                .is_err()
        );
        assert!(
            fabric_b
                .read_header_bounded(env_target.identity(), 1024)
                .is_err()
        );
        assert!(
            fabric_b
                .verify_object_integrity_bounded(env_target.identity(), 1024, &mut || true)
                .is_err()
        );
        // Intact sibling in the same segment still verifies cleanly.
        assert_eq!(
            fabric_a
                .read_whole_bounded(objects[0].identity(), 1024)
                .expect("intact sibling")
                .object,
            objects[0]
        );

        // Repair both corrupted objects via `repair_corrupt_or_missing_object`.
        let pub_state = fabric_a
            .repair_corrupt_or_missing_object(target)
            .expect("repair payload-corrupt object");
        assert_eq!(
            pub_state,
            crate::fabric::PublicationState::new(true, true, true)
        );
        let pub_state_env = fabric_a
            .repair_corrupt_or_missing_object(env_target)
            .expect("repair envelope-corrupt object");
        assert_eq!(
            pub_state_env,
            crate::fabric::PublicationState::new(true, true, true)
        );

        // Same-process handle sees repaired objects immediately across all 3 read paths.
        for repaired in [target, env_target] {
            assert_eq!(
                fabric_a
                    .read_whole_bounded(repaired.identity(), 1024)
                    .expect("same-process whole read after repair")
                    .object,
                *repaired
            );
            assert_eq!(
                fabric_a
                    .read_header_bounded(repaired.identity(), 1024)
                    .expect("same-process header read after repair")
                    .payload_length,
                repaired.payload().len() as u64
            );
            assert_eq!(
                fabric_a
                    .verify_object_integrity_bounded(repaired.identity(), 1024, &mut || true)
                    .expect("same-process stream verify after repair")
                    .identity(),
                repaired.identity()
            );
        }

        // Cross-process already-cached handle falls back to verified loose copy and evicts cache.
        assert_eq!(
            fabric_b
                .read_whole_bounded(target.identity(), 1024)
                .expect("cross-process whole read after repair")
                .object,
            *target
        );
        assert_eq!(
            fabric_b
                .verify_object_integrity_bounded(target.identity(), 1024, &mut || true)
                .expect("cross-process stream verify after eviction")
                .identity(),
            target.identity()
        );
        assert_eq!(
            fabric_b
                .read_header_bounded(env_target.identity(), 1024)
                .expect("cross-process header read after repair")
                .payload_length,
            env_target.payload().len() as u64
        );
        assert_eq!(
            fabric_b
                .verify_object_integrity_bounded(env_target.identity(), 1024, &mut || true)
                .expect("cross-process stream verify of env_target")
                .identity(),
            env_target.identity()
        );

        // Cold reopen prefers repaired loose files across whole, header, and streaming APIs.
        let fabric_c = open_fabric(&dir.0, None);
        for repaired in [target, env_target] {
            assert_eq!(
                fabric_c
                    .read_whole_bounded(repaired.identity(), 1024)
                    .expect("cold whole read after repair")
                    .object,
                *repaired
            );
            assert_eq!(
                fabric_c
                    .read_header_bounded(repaired.identity(), 1024)
                    .expect("cold header read after repair")
                    .payload_length,
                repaired.payload().len() as u64
            );
            assert_eq!(
                fabric_c
                    .verify_object_integrity_bounded(repaired.identity(), 1024, &mut || true)
                    .expect("cold stream verify after repair")
                    .identity(),
                repaired.identity()
            );
        }
        assert_eq!(
            fabric_c
                .read_whole_bounded(objects[0].identity(), 1024)
                .expect("cold intact sibling")
                .object,
            objects[0]
        );
    }

    #[test]
    fn corrupt_batch_segment_is_isolated_from_intact_sibling_segments_and_loose_objects() {
        let dir = TempDirGuard::new("corrupt-seg-isolation");
        let fabric = open_fabric(&dir.0, None);

        let batch_a = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "seg-a-payload", 8);
        let batch_b = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "seg-b-payload", 8);
        let loose_only =
            make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "loose-only-payload", 1);
        let absent_obj =
            make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "never-written-payload", 1);

        let (la, ga) = ledger_for(&batch_a);
        let _ = fabric
            .put_segment_batch_if_absent(&batch_a, PlacementAdmission::new(&la, ga), &mut || true)
            .expect("publish batch_a");
        assert!(la.close().is_quiescent());
        let seg_a_path = fs::read_dir(fabric.batch_segments_dir())
            .expect("list segs after batch_a")
            .next()
            .expect("seg_a")
            .expect("entry")
            .path();

        let (lb, gb) = ledger_for(&batch_b);
        let _ = fabric
            .put_segment_batch_if_absent(&batch_b, PlacementAdmission::new(&lb, gb), &mut || true)
            .expect("publish batch_b");
        assert!(lb.close().is_quiescent());

        let (ll, gl) = ledger_for(&loose_only);
        let _ = fabric
            .put_if_absent(loose_only[0].clone(), PlacementAdmission::new(&ll, gl))
            .expect("publish loose object");
        assert!(ll.close().is_quiescent());

        // Corrupt seg_a's footer so its index/Merkle verification fails completely.
        let mut bad_a = fs::read(&seg_a_path).expect("read seg_a");
        let footer_idx = bad_a.len() - 40;
        bad_a[footer_idx] ^= 0xFF;
        fs::write(&seg_a_path, &bad_a).expect("corrupt seg_a footer");

        let cold = open_fabric(&dir.0, None);

        // Intact sibling segment `batch_b` and loose object MUST stay readable!
        for obj in &batch_b {
            assert_eq!(
                cold.read_whole_bounded(obj.identity(), 1024)
                    .expect("intact batch_b whole read")
                    .object,
                *obj
            );
            assert_eq!(
                cold.read_header_bounded(obj.identity(), 1024)
                    .expect("intact batch_b header read")
                    .payload_length,
                obj.payload().len() as u64
            );
            assert_eq!(
                cold.verify_object_integrity_bounded(obj.identity(), 1024, &mut || true)
                    .expect("intact batch_b stream verify")
                    .identity(),
                obj.identity()
            );
        }
        assert_eq!(
            cold.read_whole_bounded(loose_only[0].identity(), 1024)
                .expect("loose object survives corrupt sibling segment")
                .object,
            loose_only[0]
        );

        // Objects in corrupt `batch_a` (and unknown misses) fail closed with CompactionStateCorrupt.
        assert!(matches!(
            cold.read_whole_bounded(batch_a[0].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));
        assert!(matches!(
            cold.read_header_bounded(batch_a[0].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));
        assert!(matches!(
            cold.verify_object_integrity_bounded(batch_a[0].identity(), 1024, &mut || true),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));
        assert!(matches!(
            cold.read_whole_bounded(absent_obj[0].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));

        // Repairing one object from corrupt `batch_a` restores it immediately
        // while unrepaired siblings from `batch_a` still fail closed.
        cold.repair_corrupt_or_missing_object(&batch_a[0])
            .expect("repair batch_a[0]");
        assert_eq!(
            cold.read_whole_bounded(batch_a[0].identity(), 1024)
                .expect("repaired batch_a[0] readable")
                .object,
            batch_a[0]
        );
        assert!(matches!(
            cold.read_whole_bounded(batch_a[1].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));
    }

    #[test]
    fn corrupt_batch_segment_still_permits_verified_loose_and_batch_writes_while_refusing_corrupt_compacted_state()
     {
        let dir = TempDirGuard::new("corrupt-seg-allows-loose-put");
        let fabric = open_fabric(&dir.0, None);
        let batch_a = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "corrupt-put-a", 4);
        let batch_b = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "corrupt-put-b", 4);
        let new_single = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "new-push-obj", 1);
        let new_batch = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "new-batch-obj", 2);
        let new_segmented =
            make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "new-seg-batch-obj", 4);
        let absent_probe = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "still-absent", 1);
        let blocked_compacted =
            make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "blocked-compacted", 1);

        let (la, ga) = ledger_for(&batch_a);
        let _ = fabric
            .put_segment_batch_if_absent(&batch_a, PlacementAdmission::new(&la, ga), &mut || true)
            .expect("publish batch_a");
        assert!(la.close().is_quiescent());
        let seg_a_path = fs::read_dir(fabric.batch_segments_dir())
            .expect("list segs after batch_a")
            .next()
            .expect("seg_a")
            .expect("entry")
            .path();

        let (lb, gb) = ledger_for(&batch_b);
        let _ = fabric
            .put_segment_batch_if_absent(&batch_b, PlacementAdmission::new(&lb, gb), &mut || true)
            .expect("publish batch_b");
        assert!(lb.close().is_quiescent());

        // Corrupt seg_a's footer so its index/Merkle verification fails.
        let mut bad_a = fs::read(&seg_a_path).expect("read seg_a");
        let footer_idx = bad_a.len() - 40;
        bad_a[footer_idx] ^= 0xFF;
        fs::write(&seg_a_path, &bad_a).expect("corrupt seg_a footer");

        // Repair all 4 objects of batch_a as verified loose copies and cold-reopen.
        let cold = open_fabric(&dir.0, None);
        for obj in &batch_a {
            cold.repair_corrupt_or_missing_object(obj)
                .expect("repair object from corrupt batch_a");
        }
        let reopened = open_fabric(&dir.0, None);
        for obj in batch_a.iter().chain(batch_b.iter()) {
            assert_eq!(
                reopened
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("all repaired and sibling objects read cleanly")
                    .object,
                *obj
            );
        }
        // Genuine read misses still fail closed with CompactionStateCorrupt.
        assert!(matches!(
            reopened.read_whole_bounded(absent_probe[0].identity(), 1024),
            Err(StoreRefusal::CompactionStateCorrupt)
        ));

        // Permitted twin 1: single-object `put_if_absent` (push / TreeFS / restore path)
        // succeeds beside the unreadable batch `.seg`, both immediately and on cold reopen.
        let (ln, gn) = ledger_for(&new_single);
        let put_new = reopened
            .put_if_absent(new_single[0].clone(), PlacementAdmission::new(&ln, gn))
            .expect("new single-object put_if_absent must succeed beside unreadable batch .seg");
        assert!(matches!(put_new, PutIfAbsent::Created { .. }));
        assert!(ln.close().is_quiescent());
        assert_eq!(
            reopened
                .read_whole_bounded(new_single[0].identity(), 1024)
                .expect("newly placed loose object reads cleanly")
                .object,
            new_single[0]
        );
        // Repeat put_if_absent sees the verified loose copy as AlreadyPresent.
        let (ln2, gn2) = ledger_for(&new_single);
        let put_dup = reopened
            .put_if_absent(new_single[0].clone(), PlacementAdmission::new(&ln2, gn2))
            .expect("repeat put_if_absent returns AlreadyPresent");
        assert!(matches!(put_dup, PutIfAbsent::AlreadyPresent { .. }));
        assert!(ln2.close().is_quiescent());

        // Permitted twin 2: loose `put_batch_if_absent` also succeeds beside unreadable `.seg`.
        let (lbn, gbn) = ledger_for(&new_batch);
        let _ = reopened
            .put_batch_if_absent(&new_batch, PlacementAdmission::new(&lbn, gbn), &mut || true)
            .expect("loose put_batch_if_absent must succeed beside unreadable batch .seg");
        assert!(lbn.close().is_quiescent());
        for obj in &new_batch {
            assert_eq!(
                reopened
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("new loose batch object reads cleanly")
                    .object,
                *obj
            );
        }

        // Permitted twin 3: segmented `put_batch_if_absent` (>= threshold) also
        // succeeds beside the unreadable `.seg` and survives cold reopen.
        let (lsn, gsn) = ledger_for(&new_segmented);
        let _ = reopened
            .put_batch_if_absent(
                &new_segmented,
                PlacementAdmission::new(&lsn, gsn),
                &mut || true,
            )
            .expect("segmented put_batch_if_absent must succeed beside unreadable batch .seg");
        assert!(lsn.close().is_quiescent());
        let reopened_after_writes = open_fabric(&dir.0, None);
        for obj in &new_segmented {
            assert_eq!(
                reopened_after_writes
                    .read_whole_bounded(obj.identity(), 1024)
                    .expect("new segmented batch object reads cleanly after cold reopen")
                    .object,
                *obj
            );
        }

        // Negative twin 1: a corrupt loose file at the target path MUST still fail closed.
        let loose_path = reopened.object_file_path(new_single[0].identity());
        let mut corrupt_loose = fs::read(&loose_path).expect("read loose file");
        let last = corrupt_loose.len() - 1;
        corrupt_loose[last] ^= 0xFF;
        fs::write(&loose_path, &corrupt_loose).expect("corrupt loose file");
        let (lc, gc) = ledger_for(&new_single);
        let corrupt_put =
            reopened.put_if_absent(new_single[0].clone(), PlacementAdmission::new(&lc, gc));
        assert!(
            corrupt_put.is_err(),
            "corrupt loose file at target path must still fail closed on put_if_absent"
        );
        assert!(lc.close().is_quiescent());

        // Negative twin 2: corrupt compacted-generation authority pointer MUST still fail closed!
        let compacted_dir = reopened.compacted_dir();
        fs::create_dir_all(&compacted_dir).expect("compacted dir");
        fs::write(
            reopened.compacted_active_pointer_path(),
            b"corrupt-pointer\n",
        )
        .expect("plant corrupt active.ptr");
        let (lcomp, gcomp) = ledger_for(&blocked_compacted);
        let blocked_put = reopened.put_if_absent(
            blocked_compacted[0].clone(),
            PlacementAdmission::new(&lcomp, gcomp),
        );
        assert!(
            matches!(blocked_put, Err(StoreRefusal::CompactionStateCorrupt)),
            "corrupt compacted authority pointer must still refuse put_if_absent: {blocked_put:?}"
        );
        assert!(lcomp.close().is_quiescent());
    }

    #[test]
    fn deferred_segment_rechecks_a_late_loose_placement_before_linking() {
        for alg in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            for conflict in [true, false] {
                let dir = TempDirGuard::new("late-loose");
                let fabric = open_fabric(&dir.0, None);
                let objects = make_sorted_blobs(alg, 64);
                let (ledger, grant) = ledger_for(&objects);
                let staged = fabric
                    .stage_synced_segment_if_absent(
                        &objects,
                        PlacementAdmission::new(&ledger, grant),
                        &mut || true,
                    )
                    .unwrap();

                // A separate writer placed the same native object after
                // validation. Its complete envelope must also agree.
                let object = &objects[31];
                let raced = if conflict {
                    let envelope = ObjectEnvelope::new(
                        b"batch-seg-ns".to_vec(),
                        object.identity(),
                        ObjectKind::Blob,
                        object.payload().len() as u64,
                        object.envelope().payload_commitment(),
                        b"raw".to_vec(),
                        [8; 32],
                        None,
                        &test_limits(),
                    )
                    .unwrap();
                    VerifiedObject::new(envelope, object.payload().to_vec()).unwrap()
                } else {
                    object.clone()
                };
                let peer = open_fabric(&dir.0, None);
                let (other, grant) = ledger_for(std::slice::from_ref(&raced));
                peer.put_if_absent(raced, PlacementAdmission::new(&other, grant))
                    .unwrap();
                assert!(other.close().is_quiescent());
                let published = fabric.publish_synced_segment(staged, &mut || true);
                if conflict {
                    assert_eq!(
                        published.unwrap_err(),
                        StoreRefusal::StoredObjectIdentityCollision
                    );
                    assert!(!fabric.batch_segments_dir().exists());
                    assert!(matches!(
                        fabric.read_whole(objects[0].identity()),
                        Err(StoreRefusal::ObjectAbsent)
                    ));
                } else {
                    assert_eq!(published.unwrap().len(), objects.len());
                    assert_eq!(
                        fabric.read_whole(object.identity()).unwrap().object,
                        *object
                    );
                }
                assert!(ledger.close().is_quiescent());
                assert_eq!(fs::read_dir(fabric.staging_dir()).unwrap().count(), 0);
            }
        }
    }

    #[test]
    fn all_already_present_batch_runs_durability_fence_and_honors_cancellation() {
        let dir = TempDirGuard::new("already-present-fence");
        let fabric = open_fabric(&dir.0, None);
        let loose_objs = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "loose-dup", 2);
        let seg_objs = make_sorted_blobs_with_prefix(GitHashAlgorithm::Sha1, "seg-dup", 4);

        // Seed 2 loose objects and 4 batch-segment objects.
        for obj in &loose_objs {
            let (l, g) = ledger_for(std::slice::from_ref(obj));
            let _ = fabric
                .put_if_absent(obj.clone(), PlacementAdmission::new(&l, g))
                .expect("put loose");
            assert!(l.close().is_quiescent());
        }
        let (ls, gs) = ledger_for(&seg_objs);
        let _ = fabric
            .put_segment_batch_if_absent(&seg_objs, PlacementAdmission::new(&ls, gs), &mut || true)
            .expect("put seg batch");
        assert!(ls.close().is_quiescent());

        let mut all_existing = [loose_objs.as_slice(), seg_objs.as_slice()].concat();
        all_existing.sort_by_key(VerifiedObject::identity);

        // Stage the all-already-present batch, then cancel before `publish_synced_segment`
        // can execute the directory fsync fence: must fail closed without durable receipts.
        let (lc, gc) = ledger_for(&all_existing);
        let staged_cancel = fabric
            .stage_synced_segment_if_absent(
                &all_existing,
                PlacementAdmission::new(&lc, gc),
                &mut || true,
            )
            .expect("stage all-already-present");
        let cancel_err = fabric
            .publish_synced_segment(staged_cancel, &mut || false)
            .expect_err("cancelled durability fence must refuse");
        assert_eq!(cancel_err, StoreRefusal::RuntimeCheckpointRejected);
        assert!(lc.close().is_quiescent());

        // Healthy publish executes the directory fsync checkpoints for both
        // `objects/<ns>/<fmt>` and `segments/<ns>` and returns durable AlreadyPresent receipts.
        let (ld, gd) = ledger_for(&all_existing);
        let staged_ok = fabric
            .stage_synced_segment_if_absent(
                &all_existing,
                PlacementAdmission::new(&ld, gd),
                &mut || true,
            )
            .expect("stage all-already-present ok");
        let mut checkpoint_hits = 0_usize;
        let receipts = fabric
            .publish_synced_segment(staged_ok, &mut || {
                checkpoint_hits += 1;
                true
            })
            .expect("publish all-already-present");
        assert!(ld.close().is_quiescent());
        // At least 1 entry checkpoint + 2 distinct parent dir sync checkpoints
        // (loose object dir + batch segments dir).
        assert!(
            checkpoint_hits >= 3,
            "expected durability fence checkpoints for both parent dirs, got {checkpoint_hits}"
        );
        assert_eq!(receipts.len(), all_existing.len());
        assert!(receipts.iter().all(|r| matches!(
            r,
            PutIfAbsent::AlreadyPresent { epochs, .. }
                if *epochs == crate::fabric::PublicationState::new(true, false, true)
        )));
        assert_eq!(
            fs::read_dir(fabric.batch_segments_dir()).unwrap().count(),
            1,
            "all-already-present re-publish must create 0 extra segment files"
        );
    }

    #[test]
    fn cross_process_gc_deletion_evicts_stale_cached_batch_segment_entries() {
        let dir = TempDirGuard::new("cross-proc-gc");
        let fabric_a = open_fabric(&dir.0, None);
        let fabric_b = open_fabric(&dir.0, None);
        let objects = make_sorted_blobs(GitHashAlgorithm::Sha1, 8);

        let (l1, g1) = ledger_for(&objects);
        let _ = fabric_a
            .put_segment_batch_if_absent(&objects, PlacementAdmission::new(&l1, g1), &mut || true)
            .expect("fabric_a publish");
        assert!(l1.close().is_quiescent());

        // Warm fabric_b's in-memory index and cached open handle.
        assert_eq!(
            fabric_b
                .read_whole_bounded(objects[0].identity(), 1024)
                .expect("warm fabric_b")
                .object,
            objects[0]
        );

        let seg_name = fs::read_dir(fabric_a.batch_segments_dir())
            .expect("list segs")
            .next()
            .expect("one seg")
            .expect("entry")
            .file_name()
            .into_string()
            .expect("utf8 name");

        // Cross-process GC removes the `.seg` via fabric_a.
        assert_eq!(
            fabric_a
                .remove_superseded_batch_segment(&seg_name)
                .expect("remove batch seg"),
            crate::fabric::DeletionReceipt::Deleted
        );

        // fabric_b must NOT serve from the unlinked FD nor report false AlreadyPresent on rewrite.
        assert!(matches!(
            fabric_b.read_whole_bounded(objects[0].identity(), 1024),
            Err(StoreRefusal::ObjectAbsent)
        ));
        assert!(matches!(
            fabric_b.read_header_bounded(objects[0].identity(), 1024),
            Err(StoreRefusal::ObjectAbsent)
        ));

        // Re-publishing through fabric_b must write a brand-new durable `.seg` (`Created`),
        // not treat the deleted segment as `AlreadyPresent`!
        let (l2, g2) = ledger_for(&objects);
        let repub = fabric_b
            .put_segment_batch_if_absent(&objects, PlacementAdmission::new(&l2, g2), &mut || true)
            .expect("republish after cross-process GC");
        assert!(l2.close().is_quiescent());
        assert!(
            repub
                .iter()
                .all(|r| matches!(r, PutIfAbsent::Created { .. })),
            "re-publishing objects whose segment was GC-deleted must emit Created"
        );
        let cold = open_fabric(&dir.0, None);
        for obj in &objects {
            assert_eq!(
                cold.read_whole_bounded(obj.identity(), 1024)
                    .expect("republished object readable on cold reopen")
                    .object,
                *obj
            );
        }
    }
}
