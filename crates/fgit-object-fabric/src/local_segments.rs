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
//! - **Verification:** every `.seg` filename is bound cryptographically to its
//!   `Microsegment` `segment_digest` (`SHA-256` over header, index, Merkle
//!   root, records, and footer), and every object read re-verifies `ObjectEnvelope`,
//!   native `GitOid`, and strong SHA-256 payload commitment before returning bytes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::PathBuf;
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
    locations: BTreeMap<GitOid, CompactedObjectLocation>,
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
    entries: Vec<SegmentObjectEntry>,
}

impl std::fmt::Debug for SyncedSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncedSegment")
            .field("identities", &self.identities.len())
            .field("staged_file", &self.stage.is_some())
            .field("segment_digest_hex", &self.segment_digest_hex)
            .field("staged_locations", &self.locations.len())
            .field("already_present", &self.already_present.len())
            .finish()
    }
}

impl SyncedSegment {
    /// Identity-sorted objects covered by this staged segment batch.
    #[must_use]
    pub fn identities(&self) -> &[GitOid] {
        &self.identities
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
            Ok((segment_digest_hex, stage, locations, already_present)) => Ok(SyncedSegment {
                identities: objects.iter().map(VerifiedObject::identity).collect(),
                segment_digest_hex,
                stage,
                locations,
                already_present,
                entries,
            }),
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
    ) -> Result<
        (
            Option<String>,
            Option<StageFile>,
            BTreeMap<GitOid, CompactedObjectLocation>,
            BTreeSet<GitOid>,
        ),
        StoreRefusal,
    > {
        let required = self.preflight_segment_batch(objects, live)?;
        if let Some(error) = budget.amount().first_deficit(&required) {
            return Err(StoreRefusal::Resource(error));
        }
        if objects.is_empty() {
            return Ok((None, None, BTreeMap::new(), BTreeSet::new()));
        }

        // Validate compaction anti-rollback state and refresh existing segment
        // index ONCE up front instead of repeating directory stats per object.
        self.ensure_compacted_index_fresh()?;
        self.refresh_batch_segments_index()?;

        let mut already_present = BTreeSet::new();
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
                match self.load_object_path_within(&self.object_path(identity), identity, None) {
                    Ok(found) => Some(found),
                    Err(StoreRefusal::ObjectAbsent) => {
                        self.load_existing_from_segments(identity)?
                    }
                    Err(err) => return Err(err),
                }
            } else {
                self.load_existing_from_segments(identity)?
            };

            if let Some(existing) = existing {
                if existing != *object {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                already_present.insert(identity);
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
            return Ok((None, None, BTreeMap::new(), already_present));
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

        Ok((Some(digest_hex), Some(stage), locations, already_present))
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

        let published = self.link_synced_segment(stage, digest_hex, locations, live);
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
        live: &mut impl FnMut() -> bool,
    ) -> Result<bool, StoreRefusal> {
        let (Some(stage), Some(digest_hex)) = (stage, digest_hex) else {
            segment_checkpoint(live)?;
            return Ok(false);
        };
        segment_checkpoint(live)?;
        self.crash_if(LocalCrashPoint::AfterStageSync)?;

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
            cache.indexed_filenames.insert(filename);
            for (oid, mut loc) in locations {
                loc.segment_path = final_path.clone();
                loc.open_file = cached_file.clone();
                cache.locations.entry(oid).or_insert(loc);
            }
        }
        segment_checkpoint(live)?;
        Ok(created)
    }

    fn load_existing_from_segments(
        &self,
        identity: GitOid,
    ) -> Result<Option<VerifiedObject>, StoreRefusal> {
        if let Some(loc) = self.lookup_compacted_location_cached(identity)? {
            return self
                .load_segment_location_within(&loc, identity, None)
                .map(Some);
        }
        if let Some(loc) = self.lookup_batch_segment_location_cached(identity)? {
            return self
                .load_segment_location_within(&loc, identity, None)
                .map(Some);
        }
        Ok(None)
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

    /// Looks up `identity` in published batch segments (`segments/<ns_hex>/*.seg`),
    /// refreshing newly linked `.seg` files on cache miss so cross-process writes
    /// become visible immediately without rescanning already-verified segments.
    pub(super) fn lookup_batch_segment_location(
        &self,
        identity: GitOid,
    ) -> Result<Option<CompactedObjectLocation>, StoreRefusal> {
        if let Some(loc) = self.lookup_batch_segment_location_cached(identity)? {
            return Ok(Some(loc));
        }
        self.refresh_batch_segments_index()?;
        self.lookup_batch_segment_location_cached(identity)
    }

    /// Scans `segments/<ns_hex>/` for any `.seg` files not yet in memory,
    /// cryptographically verifying each new segment's namespace, structure,
    /// Merkle root, and filename-to-digest binding before indexing its records.
    pub(super) fn refresh_batch_segments_index(&self) -> Result<(), StoreRefusal> {
        let seg_dir = self.batch_segments_dir();
        if !self.managed_directory_exists(&seg_dir, StorageOperation::ReadBody)? {
            return Ok(());
        }
        let entries = match fs::read_dir(&seg_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(storage_error(StorageOperation::ReadBody, err)),
        };

        let known: BTreeSet<String> = {
            let cache = self
                .segments_cache
                .read()
                .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
            cache.indexed_filenames.clone()
        };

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
            if name.starts_with('.') || !name.ends_with(".seg") {
                continue;
            }
            if known.contains(&name) {
                continue;
            }
            pending_files.push((name, entry.path()));
        }
        if pending_files.is_empty() {
            return Ok(());
        }
        pending_files.sort_by(|a, b| a.0.cmp(&b.0));

        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let mut newly_indexed: Vec<(String, Vec<(GitOid, CompactedObjectLocation)>)> =
            Vec::with_capacity(pending_files.len());

        for (name, path) in pending_files {
            let stem = name
                .strip_suffix(".seg")
                .ok_or(StoreRefusal::CompactionStateCorrupt)?;
            if stem.len() != 64 || !stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(StoreRefusal::CompactionStateCorrupt);
            }
            let mut file = open_regular_segment_file(&path)
                .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
            let index = MicrosegmentIndex::open_from_reader(&mut file, &CryptoDigest, &seg_limits)
                .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
            if index.namespace() != self.namespace.as_slice() {
                return Err(StoreRefusal::CompactionStateCorrupt);
            }
            let observed_hex = hex(&index.segment_digest());
            if observed_hex != stem {
                return Err(StoreRefusal::CompactionStateCorrupt);
            }
            let mut locs = Vec::with_capacity(index.len());
            let cached_file =
                if known.len().saturating_add(newly_indexed.len()) < MAX_CACHED_SEGMENT_HANDLES {
                    Some(Arc::new(file))
                } else {
                    None
                };
            for idx in 0..index.len() {
                let rec = index
                    .record_location(idx)
                    .ok_or(StoreRefusal::CompactionStateCorrupt)?;
                locs.push((
                    rec.identity,
                    CompactedObjectLocation {
                        segment_path: path.clone(),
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
            newly_indexed.push((name, locs));
        }

        let mut cache = self
            .segments_cache
            .write()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        for (name, locs) in newly_indexed {
            cache.indexed_filenames.insert(name);
            for (oid, loc) in locs {
                cache.locations.entry(oid).or_insert(loc);
            }
        }
        Ok(())
    }

    fn verify_batch_segment_file_matches(
        &self,
        path: &PathBuf,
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
    ) -> Result<VerifiedObject, StoreRefusal> {
        let loc = self
            .lookup_batch_segment_location(identity)?
            .ok_or(StoreRefusal::ObjectAbsent)?;
        self.load_segment_location_within(&loc, identity, maximum_payload)
    }

    pub(super) fn read_batch_segment_header_bounded(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<StoredObjectHeader, StoreRefusal> {
        let loc = self
            .lookup_batch_segment_location(identity)?
            .ok_or(StoreRefusal::ObjectAbsent)?;
        self.read_segment_header_at(&loc, identity, maximum_payload_bytes)
    }

    pub(super) fn open_batch_segment_payload_slice(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
        expected_kind: Option<ObjectKind>,
    ) -> Result<(File, ObjectEnvelope, u64), StoreRefusal> {
        let loc = self
            .lookup_batch_segment_location(identity)?
            .ok_or(StoreRefusal::ObjectAbsent)?;
        self.open_segment_payload_slice_at(&loc, identity, maximum_payload_bytes, expected_kind)
    }

    /// Lists untrusted batch-segment files under `segments/<ns_hex>/` along with
    /// their verified contained `GitOid`s for authenticated GC supersession
    /// evaluation. Physical presence is never retention authority.
    pub fn list_batch_segment_candidates(
        &self,
        max_entries: usize,
    ) -> Result<Vec<(String, PathBuf, u64, Vec<GitOid>)>, StoreRefusal> {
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
        let mut objects: Vec<VerifiedObject> = (0..count)
            .map(|idx| {
                let payload = format!("segment-object-payload-{idx:05}\n").into_bytes();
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
}
