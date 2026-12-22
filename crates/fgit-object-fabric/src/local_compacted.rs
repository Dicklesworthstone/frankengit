//! Root-last compacted segment storage, anti-rollback generation activation,
//! derived location indexing, and verified random-access reads for
//! [`LocalFilesystemFabric`].
//!
//! Authority invariants:
//! - Compacted `.seg` files and generation descriptors are NEVER authority by
//!   themselves; `active.ptr` is updated ONLY after `StagedCompaction::publish`
//!   succeeds on `RepositoryAuthorityHead` and durability is confirmed.
//! - Anti-rollback (`INV-012`): once a high-water mark (`hwm.seq`) is persisted,
//!   a missing, truncated, corrupt, or lower-sequence `active.ptr`, a corrupt
//!   generation descriptor, or a missing/corrupt referenced `.seg` file FAILS
//!   CLOSED (`CompactionStateCorrupt` / `CompactionRollbackDetected`) and never
//!   silently rolls back to an older generation or loose-only mode.
//! - Every object read from a compacted segment still cryptographically verifies
//!   both native Git identity (`GitOid`) and the strong SHA-256 payload
//!   commitment before returning bytes to any caller.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use fgit_crypto::sha256_digest;
use fgit_types::{
    CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, GenerationId, GitOid,
    SegmentManifestId,
};

use super::{
    DeletionReceipt, LocalFilesystemFabric, ObjectEnvelope, ObjectKind, StorageOperation,
    StoreRefusal, StoredObjectHeader, VerifiedObject, bounded_read, hex, storage_error,
    sync_directory,
};
use crate::fabric::{ImmutableObjectFabric, ManifestLimits, SegmentManifest};
use crate::{
    CryptoDigest, DigestAlgorithm, DigestDomain, MicrosegmentIndex, MicrosegmentReader,
    SegmentLimits,
};

/// Maximum size of a single compacted immutable segment file (16 MiB).
pub const COMPACTED_MAX_SEGMENT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum payload size of a single compacted object (4 MiB).
pub const COMPACTED_MAX_OBJECT_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum record wire length (4 MiB payload + envelope and length framing).
pub const COMPACTED_MAX_RECORD_BYTES: usize = COMPACTED_MAX_OBJECT_PAYLOAD_BYTES + 4096;
/// Maximum record count in a single compacted segment.
pub const COMPACTED_MAX_RECORDS: u32 = 4_096;
const MAX_COMPACTED_MANIFESTS: usize = 4_096;
const MAX_COMPACTED_DESCRIPTOR_BYTES: u64 = 4 * 1024 * 1024;
const MAX_COMPACTED_PTR_BYTES: u64 = 4_096;
/// Upper bound on cached read-only segment file descriptors per fabric cache,
/// avoiding descriptor exhaustion under low soft `RLIMIT_NOFILE` ceilings.
pub(super) const MAX_CACHED_SEGMENT_HANDLES: usize = 64;

const GENERATION_SCHEMA: &str = "frankengit.compacted_generation.v1";
const ACTIVE_PTR_SCHEMA: &str = "frankengit.compaction_active.v1";
const HWM_SCHEMA: &str = "frankengit.compaction_hwm.v1";
const ACTIVATION_LOCK_FILE: &str = ".activate-v1.lock";

struct ActivationLockGuard {
    file: File,
}

impl Drop for ActivationLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Limits covering both Tier-1 microsegments (`<= 64 KiB`) and Tier-2 medium
/// segments (`<= 4 MiB` payloads, `<= 16 MiB` total segment bytes).
#[must_use]
pub const fn compacted_segment_limits(base: &SegmentLimits) -> SegmentLimits {
    SegmentLimits {
        max_segment_bytes: COMPACTED_MAX_SEGMENT_BYTES,
        max_records: COMPACTED_MAX_RECORDS,
        max_namespace_bytes: base.max_namespace_bytes,
        max_object_identity_bytes: base.max_object_identity_bytes,
        max_envelope_bytes: base.max_envelope_bytes,
        max_record_bytes: COMPACTED_MAX_RECORD_BYTES,
    }
}

type IndexedManifests = (
    BTreeMap<GitOid, CompactedObjectLocation>,
    BTreeSet<String>,
    u64,
);

/// Verified physical location of one object inside a published compacted `.seg` file.
#[derive(Debug, Clone)]
pub(super) struct CompactedObjectLocation {
    pub(super) segment_path: PathBuf,
    pub(super) open_file: Option<Arc<File>>,
    pub(super) record_offset: u64,
    pub(super) record_len: usize,
    pub(super) envelope_offset: u64,
    pub(super) envelope_len: usize,
    pub(super) payload_offset: u64,
    pub(super) payload_len: u64,
    pub(super) object_kind: ObjectKind,
    pub(super) leaf: [u8; 32],
}

/// Summary of the currently active, verified compacted generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveCompactionInfo {
    pub sequence: u64,
    pub generation_id_hex: String,
    pub compaction_generation_link_hex: String,
    pub authority_head_hex: String,
    pub authority_generation: u64,
    pub manifest_ids: Vec<SegmentManifestId>,
    pub active_segment_filenames: BTreeSet<String>,
    pub active_descriptor_filename: String,
    pub indexed_objects: usize,
    pub total_segment_bytes: u64,
}

/// Parameters required to atomically activate a newly published, durable
/// compaction generation under anti-rollback protection.
#[derive(Debug, Clone)]
pub struct CompactionActivationRequest {
    pub generation_id: GenerationId,
    pub compaction_generation_link: Digest,
    pub authority_head_digest: [u8; 32],
    pub authority_generation: u64,
    pub manifest_ids: Vec<SegmentManifestId>,
}

#[derive(Debug, Default)]
pub(super) struct CompactedIndexCache {
    active_ptr_bytes: Option<Vec<u8>>,
    hwm_bytes: Option<Vec<u8>>,
    active_info: Option<ActiveCompactionInfo>,
    pub(super) locations: BTreeMap<GitOid, CompactedObjectLocation>,
}

#[derive(Debug, Clone)]
struct ParsedHwm {
    sequence: u64,
    authority_generation: u64,
    generation_id_hex: String,
}

#[derive(Debug, Clone)]
struct ParsedActivePtr {
    sequence: u64,
    generation_id_hex: String,
    authority_head_hex: String,
    authority_generation: u64,
    descriptor_file: String,
    descriptor_sha256: String,
}

#[derive(Debug, Clone)]
struct ParsedGenerationDescriptor {
    sequence: u64,
    generation_id_hex: String,
    compaction_generation_link_hex: String,
    authority_head_hex: String,
    authority_generation: u64,
    namespace_hex: String,
    manifest_ids: Vec<SegmentManifestId>,
}

impl LocalFilesystemFabric {
    pub(super) fn new_compacted_cache() -> RwLock<CompactedIndexCache> {
        RwLock::new(CompactedIndexCache::default())
    }

    /// Filesystem root of this namespace's root-last compaction state
    /// (`<root>/compacted/<namespace_hex>`), isolated per repository incarnation
    /// and fabric namespace exactly like `objects/<namespace_hex>`.
    #[must_use]
    pub fn compacted_dir(&self) -> PathBuf {
        self.root.join("compacted").join(hex(&self.namespace))
    }

    pub(super) fn compacted_segments_dir(&self) -> PathBuf {
        self.compacted_dir().join("segments")
    }

    pub(super) fn compacted_generations_dir(&self) -> PathBuf {
        self.compacted_dir().join("generations")
    }

    /// Filesystem path of the root-last active compaction generation pointer.
    #[must_use]
    pub fn compacted_active_pointer_path(&self) -> PathBuf {
        self.compacted_dir().join("active.ptr")
    }

    /// Filesystem path of the monotonic compaction anti-rollback high-water mark.
    #[must_use]
    pub fn compacted_hwm_path(&self) -> PathBuf {
        self.compacted_dir().join("hwm.seq")
    }

    /// Filesystem path of one immutable compacted segment file by manifest ID.
    #[must_use]
    pub fn compacted_segment_path(&self, manifest_id: SegmentManifestId) -> PathBuf {
        let name = format!(
            "{}.seg",
            hex(manifest_id.as_internal_object_id().digest().as_bytes())
        );
        self.compacted_segments_dir().join(name)
    }

    /// Writes one verified immutable compacted segment body-first (`StageFile`
    /// -> `sync_all` -> `hard_link` -> `sync_directory`) and verifies the
    /// manifest exists and matches the segment digest.
    pub fn stage_compacted_segment(
        &self,
        manifest: &SegmentManifest,
        segment_bytes: &[u8],
    ) -> Result<(SegmentManifestId, PathBuf), StoreRefusal> {
        let limits = compacted_segment_limits(&self.envelope_limits);
        let reader = MicrosegmentReader::open(segment_bytes, &CryptoDigest, &limits)?;
        if reader.namespace() != self.namespace.as_slice() {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        if reader.segment_digest() != manifest.segment_digest() {
            return Err(StoreRefusal::ManifestRealityMismatch);
        }
        let manifest_id = self.write_manifest(manifest)?;
        // Record `compacted-generation-v1` durably BEFORE any compacted `.seg`
        // file becomes visible (`frankengit-rollback-after-bulk-push-015yy`).
        self.ensure_storage_feature_recorded(super::KnownStorageFeature::CompactedGenerationV1)?;
        let seg_path = self.compacted_segment_path(manifest_id);
        let _outcome = self.write_immutable_bytes(
            &seg_path,
            segment_bytes,
            StorageOperation::PublishImmutableBody,
        )?;
        Ok((manifest_id, seg_path))
    }

    /// Independently reads back a staged compacted `.seg` file from disk and
    /// verifies its complete header, index, Merkle root, segment digest, and
    /// manifest agreement.
    pub fn verify_compacted_segment_file(
        &self,
        manifest_id: SegmentManifestId,
    ) -> Result<Vec<GitOid>, StoreRefusal> {
        let seg_path = self.compacted_segment_path(manifest_id);
        let seg_bytes = bounded_read::read(&seg_path, COMPACTED_MAX_SEGMENT_BYTES as u64)?;
        let limits = compacted_segment_limits(&self.envelope_limits);
        let reader = MicrosegmentReader::open(&seg_bytes, &CryptoDigest, &limits)?;
        if reader.namespace() != self.namespace.as_slice() {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        let manifest = self.read_manifest_bounded(
            manifest_id,
            MAX_COMPACTED_DESCRIPTOR_BYTES,
            &ManifestLimits {
                max_namespace_bytes: self.envelope_limits.max_namespace_bytes,
                max_entries: COMPACTED_MAX_RECORDS,
                max_placements: 16,
            },
        )?;
        if manifest.segment_digest() != reader.segment_digest() {
            return Err(StoreRefusal::ManifestRealityMismatch);
        }
        let mut oids = Vec::with_capacity(reader.len());
        for idx in 0..reader.len() {
            let loc = reader
                .record_location(idx)
                .ok_or(StoreRefusal::CompactionStateCorrupt)?;
            oids.push(loc.identity);
        }
        Ok(oids)
    }

    /// Atomically activates a newly published, durability-confirmed compaction
    /// generation under strict monotonic anti-rollback protection (`INV-012`).
    ///
    /// Fails closed if existing compaction state is corrupt, if `authority_generation`
    /// moved backwards, or if any referenced manifest or `.seg` file fails O(index)
    /// structural, Merkle-root, and manifest-digest verification (individual object
    /// reads additionally re-verify each record's Merkle leaf, `ObjectEnvelope`,
    /// native `GitOid`, and SHA-256 payload commitment on every read).
    pub fn activate_compaction_generation(
        &self,
        request: &CompactionActivationRequest,
    ) -> Result<ActiveCompactionInfo, StoreRefusal> {
        if request.manifest_ids.is_empty() || request.manifest_ids.len() > MAX_COMPACTED_MANIFESTS {
            return Err(StoreRefusal::TooManyEntries);
        }

        // Serialize concurrent cross-process / cross-thread activations under an
        // exclusive OS file lock on `compacted/<ns>/.activate-v1.lock` so the
        // read-hwm -> read-ptr -> write .gen -> rename active.ptr -> rename hwm.seq
        // critical section can never race or regress sequence/authority_generation.
        let _activation_lock = self.acquire_compaction_activation_lock()?;

        // First validate any existing active/hwm state fail-closed.
        let existing_hwm = self.read_hwm_checked()?;
        let existing_ptr = self.read_active_ptr_checked()?;
        let (prev_seq, prev_auth_gen) = match (&existing_hwm, &existing_ptr) {
            (None, None) => (0_u64, 0_u64),
            (Some(_), None) => return Err(StoreRefusal::CompactionStateCorrupt),
            (None, Some(ptr)) => (ptr.sequence, ptr.authority_generation),
            (Some(hwm), Some(ptr)) => {
                if ptr.sequence < hwm.sequence {
                    return Err(StoreRefusal::CompactionRollbackDetected {
                        observed_sequence: ptr.sequence,
                        high_water_sequence: hwm.sequence,
                    });
                }
                if ptr.authority_generation < hwm.authority_generation {
                    return Err(StoreRefusal::CompactionRollbackDetected {
                        observed_sequence: ptr.sequence,
                        high_water_sequence: hwm.sequence,
                    });
                }
                if ptr.sequence == hwm.sequence && ptr.generation_id_hex != hwm.generation_id_hex {
                    return Err(StoreRefusal::CompactionStateCorrupt);
                }
                (
                    ptr.sequence.max(hwm.sequence),
                    ptr.authority_generation.max(hwm.authority_generation),
                )
            }
        };

        if request.authority_generation < prev_auth_gen {
            return Err(StoreRefusal::CompactionRollbackDetected {
                observed_sequence: prev_seq,
                high_water_sequence: prev_seq,
            });
        }
        let next_sequence = prev_seq
            .checked_add(1)
            .ok_or(StoreRefusal::LengthOverflow)?;

        // Verify every referenced manifest & segment from disk BEFORE touching
        // any generation descriptor or active pointer.
        let mut sorted_manifests = request.manifest_ids.clone();
        sorted_manifests.sort();
        sorted_manifests.dedup();
        let (locations, active_seg_names, total_seg_bytes) =
            self.verify_and_index_manifests(&sorted_manifests)?;

        // Ensure `compacted-generation-v1` is durably recorded BEFORE writing
        // the generation descriptor or active pointer.
        self.ensure_storage_feature_recorded(super::KnownStorageFeature::CompactedGenerationV1)?;

        let gen_id_hex = hex(request
            .generation_id
            .as_internal_object_id()
            .digest()
            .as_bytes());
        let link_hex = hex(request.compaction_generation_link.bytes().as_bytes());
        let head_hex = hex(&request.authority_head_digest);
        let ns_hex = hex(&self.namespace);

        let desc_filename = format!("{next_sequence:020}-{gen_id_hex}.gen");
        let (desc_bytes, desc_sha256) = encode_generation_descriptor(
            next_sequence,
            &gen_id_hex,
            &link_hex,
            &head_hex,
            request.authority_generation,
            &ns_hex,
            &sorted_manifests,
        );
        let desc_path = self.compacted_generations_dir().join(&desc_filename);
        let _ = self.write_immutable_bytes(
            &desc_path,
            &desc_bytes,
            StorageOperation::PublishRetentionBody,
        )?;

        let ptr_bytes = encode_active_ptr(
            next_sequence,
            &gen_id_hex,
            &head_hex,
            request.authority_generation,
            &desc_filename,
            &desc_sha256,
        );
        let hwm_bytes = encode_hwm(next_sequence, request.authority_generation, &gen_id_hex);

        // Publish active.ptr first, then hwm.seq: a crash between them yields
        // active (N+1) >= hwm (N) which is valid forward progress, whereas any
        // rollback after hwm.seq lands (active < hwm) fails closed immediately.
        let comp_dir = self.compacted_dir();
        self.create_directory(&comp_dir)?;
        atomic_replace_synced(&comp_dir, &self.compacted_active_pointer_path(), &ptr_bytes)?;
        atomic_replace_synced(&comp_dir, &self.compacted_hwm_path(), &hwm_bytes)?;

        let info = ActiveCompactionInfo {
            sequence: next_sequence,
            generation_id_hex: gen_id_hex,
            compaction_generation_link_hex: link_hex,
            authority_head_hex: head_hex,
            authority_generation: request.authority_generation,
            manifest_ids: sorted_manifests,
            active_segment_filenames: active_seg_names,
            active_descriptor_filename: desc_filename,
            indexed_objects: locations.len(),
            total_segment_bytes: total_seg_bytes,
        };

        if let Ok(mut cache) = self.compacted_cache.write() {
            cache.active_ptr_bytes = Some(ptr_bytes);
            cache.hwm_bytes = Some(hwm_bytes);
            cache.active_info = Some(info.clone());
            cache.locations = locations;
        }
        Ok(info)
    }

    /// Returns the verified active compaction generation summary if one exists,
    /// failing closed if `active.ptr`, `hwm.seq`, the generation descriptor, or
    /// any referenced compacted segment is corrupt or rolled back.
    pub fn active_compaction_info(&self) -> Result<Option<ActiveCompactionInfo>, StoreRefusal> {
        self.ensure_compacted_index_fresh()?;
        let cache = self
            .compacted_cache
            .read()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        Ok(cache.active_info.clone())
    }

    /// Returns all `GitOid`s indexed in the active verified compaction generation.
    pub fn active_compacted_object_ids(&self) -> Result<BTreeSet<GitOid>, StoreRefusal> {
        self.ensure_compacted_index_fresh()?;
        let cache = self
            .compacted_cache
            .read()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        Ok(cache.locations.keys().copied().collect())
    }

    /// Validates active/hwm anti-rollback state and refreshes the derived
    /// in-memory location index whenever `active.ptr` or `hwm.seq` bytes changed.
    pub(super) fn ensure_compacted_index_fresh(&self) -> Result<(), StoreRefusal> {
        // Fast path when no compaction state is cached and `compacted/<ns>` does
        // not yet exist: 1 single statx instead of 2.
        {
            let cache = self
                .compacted_cache
                .read()
                .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
            if cache.active_ptr_bytes.is_none()
                && cache.hwm_bytes.is_none()
                && cache.active_info.is_none()
                && matches!(
                    fs::symlink_metadata(self.compacted_dir()),
                    Err(ref err) if err.kind() == std::io::ErrorKind::NotFound
                )
            {
                return Ok(());
            }
        }
        // Linearizable lock-free read ordering: writers always publish
        // `.gen(N+1)` -> `active.ptr(N+1)` -> `hwm.seq(N+1)` under the
        // exclusive activation lock. Reading `hwm.seq` FIRST and `active.ptr`
        // SECOND guarantees a concurrent activation can only advance
        // `active.ptr` to `>= hwm`, preventing false-positive rollback errors
        // while still failing closed on genuine rollback (`active.ptr < hwm`).
        let hwm_bytes = read_optional_small_file(&self.compacted_hwm_path())?;
        let ptr_bytes = read_optional_small_file(&self.compacted_active_pointer_path())?;
        {
            let cache = self
                .compacted_cache
                .read()
                .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
            if cache.active_ptr_bytes == ptr_bytes && cache.hwm_bytes == hwm_bytes {
                if ptr_bytes.is_none() && hwm_bytes.is_some() {
                    return Err(StoreRefusal::CompactionStateCorrupt);
                }
                return Ok(());
            }
        }

        let parsed_hwm = hwm_bytes.as_deref().map(parse_hwm).transpose()?;
        let parsed_ptr = ptr_bytes.as_deref().map(parse_active_ptr).transpose()?;
        let ptr = match (parsed_hwm, parsed_ptr) {
            (None, None) => {
                let mut cache = self
                    .compacted_cache
                    .write()
                    .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
                cache.active_ptr_bytes = None;
                cache.hwm_bytes = None;
                cache.active_info = None;
                cache.locations.clear();
                return Ok(());
            }
            (Some(_), None) => return Err(StoreRefusal::CompactionStateCorrupt),
            (Some(hwm), Some(ptr)) => {
                if ptr.sequence < hwm.sequence
                    || ptr.authority_generation < hwm.authority_generation
                {
                    return Err(StoreRefusal::CompactionRollbackDetected {
                        observed_sequence: ptr.sequence,
                        high_water_sequence: hwm.sequence,
                    });
                }
                if ptr.sequence == hwm.sequence && ptr.generation_id_hex != hwm.generation_id_hex {
                    return Err(StoreRefusal::CompactionStateCorrupt);
                }
                ptr
            }
            (None, Some(ptr)) => ptr,
        };

        let desc_path = self.compacted_generations_dir().join(&ptr.descriptor_file);
        if !is_simple_filename(&ptr.descriptor_file) {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        let desc_bytes = bounded_read::read(&desc_path, MAX_COMPACTED_DESCRIPTOR_BYTES)
            .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
        let (desc, observed_sha) = parse_generation_descriptor(&desc_bytes)?;
        if observed_sha != ptr.descriptor_sha256
            || desc.sequence != ptr.sequence
            || desc.generation_id_hex != ptr.generation_id_hex
            || desc.authority_head_hex != ptr.authority_head_hex
            || desc.authority_generation != ptr.authority_generation
            || desc.namespace_hex != hex(&self.namespace)
        {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }

        let (locations, active_seg_names, total_seg_bytes) =
            self.verify_and_index_manifests(&desc.manifest_ids)?;

        let info = ActiveCompactionInfo {
            sequence: desc.sequence,
            generation_id_hex: desc.generation_id_hex,
            compaction_generation_link_hex: desc.compaction_generation_link_hex,
            authority_head_hex: desc.authority_head_hex,
            authority_generation: desc.authority_generation,
            manifest_ids: desc.manifest_ids,
            active_segment_filenames: active_seg_names,
            active_descriptor_filename: ptr.descriptor_file,
            indexed_objects: locations.len(),
            total_segment_bytes: total_seg_bytes,
        };

        let mut cache = self
            .compacted_cache
            .write()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        if cache
            .active_info
            .as_ref()
            .is_some_and(|existing| existing.sequence > info.sequence)
        {
            return Ok(());
        }
        cache.active_ptr_bytes = ptr_bytes;
        cache.hwm_bytes = hwm_bytes;
        cache.active_info = Some(info);
        cache.locations = locations;
        Ok(())
    }

    pub(super) fn evict_compacted_object(&self, identity: GitOid) {
        if let Ok(mut cache) = self.compacted_cache.write() {
            cache.locations.remove(&identity);
        }
    }

    pub(super) fn lookup_compacted_location(
        &self,
        identity: GitOid,
    ) -> Result<Option<CompactedObjectLocation>, StoreRefusal> {
        self.ensure_compacted_index_fresh()?;
        let cache = self
            .compacted_cache
            .read()
            .map_err(|_| StoreRefusal::ReferenceStatePoisoned)?;
        Ok(cache.locations.get(&identity).cloned())
    }

    /// Loads and cryptographically verifies one whole object directly from a
    /// verified segment location under `maximum_payload`.
    pub(super) fn load_segment_location_within(
        &self,
        loc: &CompactedObjectLocation,
        identity: GitOid,
        maximum_payload: Option<u64>,
    ) -> Result<VerifiedObject, StoreRefusal> {
        self.load_segment_location_within_inner(loc, identity, maximum_payload, true)
    }

    fn load_segment_location_within_inner(
        &self,
        loc: &CompactedObjectLocation,
        identity: GitOid,
        maximum_payload: Option<u64>,
        allow_cached_fd: bool,
    ) -> Result<VerifiedObject, StoreRefusal> {
        if let Some(maximum) = maximum_payload
            && loc.payload_len > maximum
        {
            return Err(StoreRefusal::StreamingBudgetExceeded {
                offered: loc.payload_len,
                maximum,
            });
        }
        if loc.envelope_len > self.envelope_limits.max_envelope_bytes {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let payload_len =
            usize::try_from(loc.payload_len).map_err(|_| StoreRefusal::LengthOverflow)?;
        let rel_env = usize::try_from(
            loc.envelope_offset
                .checked_sub(loc.record_offset)
                .ok_or(StoreRefusal::MalformedStoredObject)?,
        )
        .map_err(|_| StoreRefusal::LengthOverflow)?;
        let rel_payload = usize::try_from(
            loc.payload_offset
                .checked_sub(loc.record_offset)
                .ok_or(StoreRefusal::MalformedStoredObject)?,
        )
        .map_err(|_| StoreRefusal::LengthOverflow)?;
        let env_end = rel_env
            .checked_add(loc.envelope_len)
            .ok_or(StoreRefusal::LengthOverflow)?;
        let payload_end = rel_payload
            .checked_add(payload_len)
            .ok_or(StoreRefusal::LengthOverflow)?;
        if env_end > rel_payload || payload_end != loc.record_len {
            return Err(StoreRefusal::MalformedStoredObject);
        }

        let mut buf = vec![0_u8; loc.record_len];
        let mut read_via_cached_fd = false;
        #[cfg(unix)]
        if allow_cached_fd && let Some(file) = loc.open_file.as_ref() {
            use std::os::unix::fs::{FileExt, MetadataExt};
            if file.metadata().is_ok_and(|meta| meta.nlink() > 0) {
                file.read_exact_at(&mut buf, loc.record_offset)
                    .map_err(|_| StoreRefusal::MalformedStoredObject)?;
                read_via_cached_fd = true;
            }
        }
        let _ = allow_cached_fd;
        if !read_via_cached_fd {
            let mut file = open_regular_segment_file(&loc.segment_path)?;
            file.seek(SeekFrom::Start(loc.record_offset))
                .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
            file.read_exact(&mut buf)
                .map_err(|_| StoreRefusal::MalformedStoredObject)?;
        }

        // Bind every byte of the record (framing, full ObjectEnvelope, and
        // payload) to the segment's verified Merkle root.
        let computed_leaf = CryptoDigest
            .digest(DigestDomain::MerkleLeaf, &[buf.as_slice()])
            .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
        if computed_leaf != loc.leaf {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }

        let envelope = self.decode_verified_envelope(&buf[rel_env..env_end], loc, identity)?;
        let payload = buf.split_off(rel_payload);
        let object = VerifiedObject::new(envelope, payload)?;
        let reconstructed = object.identity();
        if reconstructed != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed,
            });
        }
        Ok(object)
    }

    /// Reads one verified segment object's envelope header without buffering
    /// its payload.
    pub(super) fn read_segment_header_at(
        &self,
        loc: &CompactedObjectLocation,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<StoredObjectHeader, StoreRefusal> {
        if loc.payload_len > maximum_payload_bytes {
            return Err(StoreRefusal::StreamingBudgetExceeded {
                offered: loc.payload_len,
                maximum: maximum_payload_bytes,
            });
        }
        if loc.envelope_len > self.envelope_limits.max_envelope_bytes {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        #[cfg(unix)]
        if let Some(file) = loc.open_file.as_ref() {
            use std::os::unix::fs::{FileExt, MetadataExt};
            if file.metadata().is_ok_and(|meta| meta.nlink() > 0) {
                let mut env_bytes = vec![0_u8; loc.envelope_len];
                file.read_exact_at(&mut env_bytes, loc.envelope_offset)
                    .map_err(|_| StoreRefusal::MalformedStoredObject)?;
                let envelope = self.decode_verified_envelope(&env_bytes, loc, identity)?;
                return Ok(StoredObjectHeader {
                    kind: envelope.object_kind(),
                    payload_length: loc.payload_len,
                });
            }
        }
        let mut file = open_regular_segment_file(&loc.segment_path)?;
        let envelope = self.read_envelope_at(&mut file, loc, identity)?;
        Ok(StoredObjectHeader {
            kind: envelope.object_kind(),
            payload_length: loc.payload_len,
        })
    }

    /// Opens a verified segment file positioned at the exact start of
    /// `identity`'s payload for bounded chunked verification in `LocalBlobStream`.
    pub(super) fn open_segment_payload_slice_at(
        &self,
        loc: &CompactedObjectLocation,
        identity: GitOid,
        maximum_payload_bytes: u64,
        expected_kind: Option<ObjectKind>,
    ) -> Result<(File, ObjectEnvelope, u64), StoreRefusal> {
        if expected_kind.is_some_and(|kind| loc.object_kind != kind) {
            return Err(StoreRefusal::NativeObjectIdentityMismatch);
        }
        if loc.payload_len > maximum_payload_bytes {
            return Err(StoreRefusal::StreamingBudgetExceeded {
                offered: loc.payload_len,
                maximum: maximum_payload_bytes,
            });
        }
        let mut file = open_regular_segment_file(&loc.segment_path)?;
        let envelope = self.read_envelope_at(&mut file, loc, identity)?;
        if expected_kind.is_some_and(|kind| envelope.object_kind() != kind) {
            return Err(StoreRefusal::NativeObjectIdentityMismatch);
        }
        file.seek(SeekFrom::Start(loc.payload_offset))
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        Ok((file, envelope, loc.payload_len))
    }

    /// Performs an independent fresh cryptographic readback of `identity`
    /// directly from the active published compacted `.seg` path on disk (never
    /// using the loose object file or any cached file descriptor), verifying
    /// both native Git OID and strong SHA-256 payload commitment.
    pub fn verify_compacted_object_readback(&self, identity: GitOid) -> Result<u64, StoreRefusal> {
        let loc = self
            .lookup_compacted_location(identity)?
            .ok_or(StoreRefusal::ObjectAbsent)?;
        let verified = self.load_segment_location_within_inner(&loc, identity, None, false)?;
        u64::try_from(verified.payload().len()).map_err(|_| StoreRefusal::LengthOverflow)
    }

    /// Safely unlinks a loose object file ONLY after verifying fresh
    /// cryptographic readback of `identity` directly from the active durable
    /// compacted `.seg` file. Never touches compacted segments or uncompacted
    /// loose files.
    pub fn reclaim_superseded_loose_object(
        &self,
        identity: GitOid,
    ) -> Result<(DeletionReceipt, u64), StoreRefusal> {
        // Fresh cryptographic readback directly from the active compacted
        // segment MUST succeed before the redundant loose copy may be unlinked.
        let _verified_len = self.verify_compacted_object_readback(identity)?;
        let path = self.object_path(identity);
        let parent = path.parent().ok_or(StoreRefusal::MalformedStoredObject)?;
        if !self.managed_directory_exists(parent, StorageOperation::RemoveBody)? {
            return Ok((DeletionReceipt::AlreadyAbsent, 0));
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok((DeletionReceipt::AlreadyAbsent, 0));
            }
            Err(err) => return Err(storage_error(StorageOperation::RemoveBody, err)),
        };
        if !meta.file_type().is_file() {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let loose_bytes = meta.len();
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_directory(parent)?;
                Ok((DeletionReceipt::Deleted, loose_bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok((DeletionReceipt::AlreadyAbsent, 0))
            }
            Err(err) => Err(storage_error(StorageOperation::RemoveBody, err)),
        }
    }

    fn read_envelope_at(
        &self,
        file: &mut File,
        loc: &CompactedObjectLocation,
        identity: GitOid,
    ) -> Result<ObjectEnvelope, StoreRefusal> {
        if loc.envelope_len > self.envelope_limits.max_envelope_bytes {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        file.seek(SeekFrom::Start(loc.envelope_offset))
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        let mut env_bytes = vec![0_u8; loc.envelope_len];
        file.read_exact(&mut env_bytes)
            .map_err(|_| StoreRefusal::MalformedStoredObject)?;
        self.decode_verified_envelope(&env_bytes, loc, identity)
    }

    fn decode_verified_envelope(
        &self,
        env_bytes: &[u8],
        loc: &CompactedObjectLocation,
        identity: GitOid,
    ) -> Result<ObjectEnvelope, StoreRefusal> {
        let envelope = ObjectEnvelope::decode(env_bytes, &self.envelope_limits)?;
        if envelope.namespace() != self.namespace {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        if envelope.object_identity() != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed: envelope.object_identity(),
            });
        }
        if envelope.declared_length() != loc.payload_len {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        Ok(envelope)
    }

    fn verify_and_index_manifests(
        &self,
        manifest_ids: &[SegmentManifestId],
    ) -> Result<IndexedManifests, StoreRefusal> {
        let seg_limits = compacted_segment_limits(&self.envelope_limits);
        let manifest_limits = ManifestLimits {
            max_namespace_bytes: self.envelope_limits.max_namespace_bytes,
            max_entries: COMPACTED_MAX_RECORDS,
            max_placements: 16,
        };
        let mut locations = BTreeMap::new();
        let mut active_seg_names = BTreeSet::new();
        let mut total_bytes = 0_u64;

        for &manifest_id in manifest_ids {
            let manifest = self
                .read_manifest_bounded(
                    manifest_id,
                    MAX_COMPACTED_DESCRIPTOR_BYTES,
                    &manifest_limits,
                )
                .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
            let seg_path = self.compacted_segment_path(manifest_id);
            let mut file = open_regular_segment_file(&seg_path)
                .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
            let index = MicrosegmentIndex::open_from_reader(&mut file, &CryptoDigest, &seg_limits)
                .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
            if index.namespace() != self.namespace.as_slice()
                || index.segment_digest() != manifest.segment_digest()
            {
                return Err(StoreRefusal::CompactionStateCorrupt);
            }
            total_bytes = total_bytes.saturating_add(index.file_len());
            if let Some(name) = seg_path.file_name().and_then(|n| n.to_str()) {
                active_seg_names.insert(name.to_owned());
            }
            let cached_file = if active_seg_names.len() <= MAX_CACHED_SEGMENT_HANDLES {
                Some(Arc::new(file))
            } else {
                None
            };
            for idx in 0..index.len() {
                let rec = index
                    .record_location(idx)
                    .ok_or(StoreRefusal::CompactionStateCorrupt)?;
                let loc = CompactedObjectLocation {
                    segment_path: seg_path.clone(),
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
                };
                if locations.insert(rec.identity, loc).is_some() {
                    return Err(StoreRefusal::CompactionStateCorrupt);
                }
            }
        }
        Ok((locations, active_seg_names, total_bytes))
    }

    fn acquire_compaction_activation_lock(&self) -> Result<ActivationLockGuard, StoreRefusal> {
        let comp_dir = self.compacted_dir();
        self.create_directory(&comp_dir)?;
        if !self.managed_directory_exists(&comp_dir, StorageOperation::PublishRetentionRoot)? {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        let lock_path = comp_dir.join(ACTIVATION_LOCK_FILE);
        let file = open_regular_lock_file(&lock_path)?;
        file.lock()
            .map_err(|err| storage_error(StorageOperation::PublishRetentionRoot, err))?;
        Ok(ActivationLockGuard { file })
    }

    fn read_hwm_checked(&self) -> Result<Option<ParsedHwm>, StoreRefusal> {
        read_optional_small_file(&self.compacted_hwm_path())?
            .as_deref()
            .map(parse_hwm)
            .transpose()
    }

    fn read_active_ptr_checked(&self) -> Result<Option<ParsedActivePtr>, StoreRefusal> {
        read_optional_small_file(&self.compacted_active_pointer_path())?
            .as_deref()
            .map(parse_active_ptr)
            .transpose()
    }
}

fn open_regular_lock_file(path: &Path) -> Result<File, StoreRefusal> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_file()
    {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    #[cfg(target_os = "linux")]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(linux_o_nofollow_cloexec())
            .open(path)
            .map_err(|err| storage_error(StorageOperation::PublishRetentionRoot, err))?
    };
    #[cfg(not(target_os = "linux"))]
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(path)
        .map_err(|err| storage_error(StorageOperation::PublishRetentionRoot, err))?;
    let opened = file
        .metadata()
        .map_err(|err| storage_error(StorageOperation::PublishRetentionRoot, err))?;
    if !opened.is_file() {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    Ok(file)
}

pub(super) fn open_regular_segment_file(path: &Path) -> Result<File, StoreRefusal> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            StoreRefusal::CompactionStateCorrupt
        } else {
            storage_error(StorageOperation::ReadBody, err)
        }
    })?;
    if !meta.file_type().is_file() {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(linux_o_nofollow_cloexec())
            .open(path)
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        let opened = file
            .metadata()
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        if !opened.is_file() {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        Ok(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        let opened = file
            .metadata()
            .map_err(|err| storage_error(StorageOperation::ReadBody, err))?;
        if !opened.is_file() {
            return Err(StoreRefusal::CompactionStateCorrupt);
        }
        Ok(file)
    }
}

#[cfg(target_os = "linux")]
fn linux_o_nofollow_cloexec() -> i32 {
    use rustix::fs::OFlags;
    (OFlags::NOFOLLOW | OFlags::CLOEXEC).bits() as i32
}

fn read_optional_small_file(path: &Path) -> Result<Option<Vec<u8>>, StoreRefusal> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(StoreRefusal::CompactionStateCorrupt);
            }
            let bytes = bounded_read::read(path, MAX_COMPACTED_PTR_BYTES)
                .map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
            Ok(Some(bytes))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(storage_error(StorageOperation::ReadBody, err)),
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> Result<(), StoreRefusal> {
    if slot.is_some() {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    *slot = Some(value);
    Ok(())
}

fn atomic_replace_synced(dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), StoreRefusal> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(StoreRefusal::MalformedStoredObject)?;
    let tmp = dir.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        super::NEXT_STAGE.fetch_add(1, super::Ordering::Relaxed)
    ));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|err| storage_error(StorageOperation::WriteStage, err))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|err| {
            let _ = fs::remove_file(&tmp);
            storage_error(StorageOperation::SyncStage, err)
        })?;
    drop(file);
    fs::rename(&tmp, path).map_err(|err| {
        let _ = fs::remove_file(&tmp);
        storage_error(StorageOperation::PublishRetentionRoot, err)
    })?;
    sync_directory(dir)
}

fn encode_generation_descriptor(
    sequence: u64,
    generation_id_hex: &str,
    link_hex: &str,
    head_hex: &str,
    authority_generation: u64,
    namespace_hex: &str,
    manifests: &[SegmentManifestId],
) -> (Vec<u8>, String) {
    let mut body = format!(
        "schema={GENERATION_SCHEMA}\n\
         sequence={sequence}\n\
         generation_id={generation_id_hex}\n\
         compaction_generation_link={link_hex}\n\
         authority_head={head_hex}\n\
         authority_generation={authority_generation}\n\
         namespace_hex={namespace_hex}\n\
         manifest_count={}\n",
        manifests.len()
    );
    for id in manifests {
        body.push_str("manifest=");
        body.push_str(&hex(id.as_internal_object_id().digest().as_bytes()));
        body.push('\n');
    }
    let sha = hex(&sha256_digest(body.as_bytes()));
    body.push_str("descriptor_sha256=");
    body.push_str(&sha);
    body.push('\n');
    (body.into_bytes(), sha)
}

fn parse_generation_descriptor(
    bytes: &[u8],
) -> Result<(ParsedGenerationDescriptor, String), StoreRefusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
    let (prefix, last_line) = split_trailing_checksum_line(text, "descriptor_sha256=")?;
    let expected_sha = hex(&sha256_digest(prefix.as_bytes()));
    if last_line != expected_sha {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let mut schema = None;
    let mut sequence = None;
    let mut generation_id_hex = None;
    let mut link_hex = None;
    let mut authority_head_hex = None;
    let mut authority_generation = None;
    let mut namespace_hex = None;
    let mut manifest_count = None;
    let mut manifest_ids = Vec::new();
    for line in prefix.lines() {
        let (k, v) = line
            .split_once('=')
            .ok_or(StoreRefusal::CompactionStateCorrupt)?;
        match k {
            "schema" => set_once(&mut schema, v)?,
            "sequence" => set_once(
                &mut sequence,
                v.parse::<u64>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "generation_id" => set_once(&mut generation_id_hex, check_hex_64(v)?)?,
            "compaction_generation_link" => set_once(&mut link_hex, check_hex_64(v)?)?,
            "authority_head" => set_once(&mut authority_head_hex, check_hex_64(v)?)?,
            "authority_generation" => set_once(
                &mut authority_generation,
                v.parse::<u64>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "namespace_hex" => set_once(&mut namespace_hex, v.to_owned())?,
            "manifest_count" => set_once(
                &mut manifest_count,
                v.parse::<usize>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "manifest" => {
                if manifest_ids.len() >= MAX_COMPACTED_MANIFESTS {
                    return Err(StoreRefusal::CompactionStateCorrupt);
                }
                manifest_ids.push(parse_manifest_id_hex_64(v)?);
            }
            _ => return Err(StoreRefusal::CompactionStateCorrupt),
        }
    }
    if schema != Some(GENERATION_SCHEMA)
        || manifest_count != Some(manifest_ids.len())
        || manifest_ids.is_empty()
    {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let sequence = sequence.ok_or(StoreRefusal::CompactionStateCorrupt)?;
    if sequence == 0 {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    Ok((
        ParsedGenerationDescriptor {
            sequence,
            generation_id_hex: generation_id_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
            compaction_generation_link_hex: link_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
            authority_head_hex: authority_head_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
            authority_generation: authority_generation
                .ok_or(StoreRefusal::CompactionStateCorrupt)?,
            namespace_hex: namespace_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
            manifest_ids,
        },
        expected_sha,
    ))
}

fn encode_active_ptr(
    sequence: u64,
    generation_id_hex: &str,
    head_hex: &str,
    authority_generation: u64,
    descriptor_file: &str,
    descriptor_sha256: &str,
) -> Vec<u8> {
    let mut body = format!(
        "schema={ACTIVE_PTR_SCHEMA}\n\
         sequence={sequence}\n\
         generation_id={generation_id_hex}\n\
         authority_head={head_hex}\n\
         authority_generation={authority_generation}\n\
         descriptor_file={descriptor_file}\n\
         descriptor_sha256={descriptor_sha256}\n"
    );
    let sha = hex(&sha256_digest(body.as_bytes()));
    body.push_str("ptr_sha256=");
    body.push_str(&sha);
    body.push('\n');
    body.into_bytes()
}

fn parse_active_ptr(bytes: &[u8]) -> Result<ParsedActivePtr, StoreRefusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
    let (prefix, last_line) = split_trailing_checksum_line(text, "ptr_sha256=")?;
    if last_line != hex(&sha256_digest(prefix.as_bytes())) {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let mut schema = None;
    let mut sequence = None;
    let mut generation_id_hex = None;
    let mut authority_head_hex = None;
    let mut authority_generation = None;
    let mut descriptor_file = None;
    let mut descriptor_sha256 = None;
    for line in prefix.lines() {
        let (k, v) = line
            .split_once('=')
            .ok_or(StoreRefusal::CompactionStateCorrupt)?;
        match k {
            "schema" => set_once(&mut schema, v)?,
            "sequence" => set_once(
                &mut sequence,
                v.parse::<u64>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "generation_id" => set_once(&mut generation_id_hex, check_hex_64(v)?)?,
            "authority_head" => set_once(&mut authority_head_hex, check_hex_64(v)?)?,
            "authority_generation" => set_once(
                &mut authority_generation,
                v.parse::<u64>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "descriptor_file" => set_once(&mut descriptor_file, v.to_owned())?,
            "descriptor_sha256" => set_once(&mut descriptor_sha256, check_hex_64(v)?)?,
            _ => return Err(StoreRefusal::CompactionStateCorrupt),
        }
    }
    if schema != Some(ACTIVE_PTR_SCHEMA) {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let sequence = sequence.ok_or(StoreRefusal::CompactionStateCorrupt)?;
    if sequence == 0 {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    Ok(ParsedActivePtr {
        sequence,
        generation_id_hex: generation_id_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
        authority_head_hex: authority_head_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
        authority_generation: authority_generation.ok_or(StoreRefusal::CompactionStateCorrupt)?,
        descriptor_file: descriptor_file.ok_or(StoreRefusal::CompactionStateCorrupt)?,
        descriptor_sha256: descriptor_sha256.ok_or(StoreRefusal::CompactionStateCorrupt)?,
    })
}

fn encode_hwm(sequence: u64, authority_generation: u64, generation_id_hex: &str) -> Vec<u8> {
    let mut body = format!(
        "schema={HWM_SCHEMA}\n\
         sequence={sequence}\n\
         authority_generation={authority_generation}\n\
         generation_id={generation_id_hex}\n"
    );
    let sha = hex(&sha256_digest(body.as_bytes()));
    body.push_str("hwm_sha256=");
    body.push_str(&sha);
    body.push('\n');
    body.into_bytes()
}

fn parse_hwm(bytes: &[u8]) -> Result<ParsedHwm, StoreRefusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
    let (prefix, last_line) = split_trailing_checksum_line(text, "hwm_sha256=")?;
    if last_line != hex(&sha256_digest(prefix.as_bytes())) {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let mut schema = None;
    let mut sequence = None;
    let mut authority_generation = None;
    let mut generation_id_hex = None;
    for line in prefix.lines() {
        let (k, v) = line
            .split_once('=')
            .ok_or(StoreRefusal::CompactionStateCorrupt)?;
        match k {
            "schema" => set_once(&mut schema, v)?,
            "sequence" => set_once(
                &mut sequence,
                v.parse::<u64>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "authority_generation" => set_once(
                &mut authority_generation,
                v.parse::<u64>()
                    .map_err(|_| StoreRefusal::CompactionStateCorrupt)?,
            )?,
            "generation_id" => set_once(&mut generation_id_hex, check_hex_64(v)?)?,
            _ => return Err(StoreRefusal::CompactionStateCorrupt),
        }
    }
    if schema != Some(HWM_SCHEMA) {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let sequence = sequence.ok_or(StoreRefusal::CompactionStateCorrupt)?;
    if sequence == 0 {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    Ok(ParsedHwm {
        sequence,
        authority_generation: authority_generation.ok_or(StoreRefusal::CompactionStateCorrupt)?,
        generation_id_hex: generation_id_hex.ok_or(StoreRefusal::CompactionStateCorrupt)?,
    })
}

fn split_trailing_checksum_line<'a>(
    text: &'a str,
    prefix_key: &str,
) -> Result<(&'a str, &'a str), StoreRefusal> {
    let trimmed = text
        .strip_suffix('\n')
        .ok_or(StoreRefusal::CompactionStateCorrupt)?;
    let (prefix_no_nl, last) = trimmed
        .rsplit_once('\n')
        .ok_or(StoreRefusal::CompactionStateCorrupt)?;
    let sha = last
        .strip_prefix(prefix_key)
        .ok_or(StoreRefusal::CompactionStateCorrupt)?;
    if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    let prefix_len = prefix_no_nl.len() + 1;
    Ok((&text[..prefix_len], sha))
}

fn check_hex_64(raw: &str) -> Result<String, StoreRefusal> {
    if raw.len() != 64 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(StoreRefusal::CompactionStateCorrupt);
    }
    Ok(raw.to_owned())
}

fn parse_manifest_id_hex_64(raw: &str) -> Result<SegmentManifestId, StoreRefusal> {
    check_hex_64(raw)?;
    let mut bytes = [0_u8; 32];
    for (idx, chunk) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = nibble(chunk[0]).ok_or(StoreRefusal::CompactionStateCorrupt)?;
        let lo = nibble(chunk[1]).ok_or(StoreRefusal::CompactionStateCorrupt)?;
        bytes[idx] = (hi << 4) | lo;
    }
    let alg = DigestAlgorithmId::try_new(2).map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
    let digest = DigestBytes::try_new(&bytes).map_err(|_| StoreRefusal::CompactionStateCorrupt)?;
    Ok(SegmentManifestId::from_digest(
        alg,
        CANONICAL_CODEC_VERSION,
        digest,
    ))
}

const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn is_simple_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.starts_with('.')
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use fgit_crypto::git_object_id;
    use fgit_types::{
        CANONICAL_CODEC_VERSION, Digest, DigestAlgorithmId, DigestBytes, GenerationId,
        GitHashAlgorithm,
    };

    use super::{
        CompactionActivationRequest, LocalFilesystemFabric, ObjectKind, StoreRefusal,
        VerifiedObject, compacted_segment_limits, encode_hwm, hex,
    };
    use crate::fabric::{ManifestLimits, SegmentManifest};
    use crate::local::LocalFilesystemConfig;
    use crate::{
        CryptoDigest, MicrosegmentBuilder, MicrosegmentReader, ObjectEnvelope, SegmentLimits,
        SegmentRecordInput,
    };
    use fgit_resource::OpaqueHandle;

    struct TempDirGuard {
        path: std::path::PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "fgit-local-compacted-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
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

    fn test_digest(seed: u8) -> Digest {
        let alg = DigestAlgorithmId::try_new(2).expect("sha256 alg");
        let bytes = DigestBytes::try_new(&[seed; 32]).expect("32-byte digest");
        Digest::new(alg, bytes)
    }

    fn test_generation_id(seed: u8) -> GenerationId {
        let alg = DigestAlgorithmId::try_new(2).expect("sha256 alg");
        let bytes = DigestBytes::try_new(&[seed; 32]).expect("32-byte digest");
        GenerationId::from_digest(alg, CANONICAL_CODEC_VERSION, bytes)
    }

    fn open_test_fabric(root: &std::path::Path) -> LocalFilesystemFabric {
        LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            root.to_path_buf(),
            b"compacted-test-ns".to_vec(),
            OpaqueHandle::new(b"rack-a").expect("rack"),
            OpaqueHandle::new(b"key-a").expect("key"),
            65_536,
            test_limits(),
        ))
        .expect("open test fabric")
    }

    fn stage_single_blob_segment(
        fabric: &LocalFilesystemFabric,
        payload: &[u8],
    ) -> (fgit_types::SegmentManifestId, fgit_types::GitOid) {
        let oid = git_object_id(
            GitHashAlgorithm::Sha1,
            fgit_crypto::GitObjectKind::Blob,
            payload,
        );
        let commitment = fgit_crypto::git_payload_commitment(
            fgit_crypto::GitObjectKind::Blob,
            payload,
            CANONICAL_CODEC_VERSION,
        );
        let mut commitment_bytes = [0_u8; 32];
        commitment_bytes.copy_from_slice(commitment.digest().as_bytes());
        let envelope = ObjectEnvelope::new(
            b"compacted-test-ns".to_vec(),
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
        let obj = VerifiedObject::new(envelope, payload.to_vec()).expect("verified object");
        let limits = compacted_segment_limits(&test_limits());
        let mut builder = MicrosegmentBuilder::new(&CryptoDigest, limits.clone());
        builder
            .push(SegmentRecordInput {
                envelope: obj.envelope().clone(),
                payload: obj.payload().to_vec(),
            })
            .expect("push record");
        let seg = builder.build().expect("build segment");
        let reader =
            MicrosegmentReader::open(seg.as_bytes(), &CryptoDigest, &limits).expect("open segment");
        let manifest = SegmentManifest::from_verified_segment(
            &reader,
            Vec::new(),
            &ManifestLimits {
                max_namespace_bytes: 64,
                max_entries: 64,
                max_placements: 8,
            },
        )
        .expect("build manifest");
        let (manifest_id, _) = fabric
            .stage_compacted_segment(&manifest, seg.as_bytes())
            .expect("stage compacted segment");
        (manifest_id, oid)
    }

    #[test]
    fn activate_compaction_generation_refuses_same_sequence_generation_id_tamper_and_accepts_permitted_twin()
     {
        // Permitted twin: untampered gen 1 -> gen 2 succeeds monotonically.
        let ok_dir = TempDirGuard::new("ok-twin");
        let ok_fabric = open_test_fabric(&ok_dir.path);
        let (manifest_id, oid) = stage_single_blob_segment(&ok_fabric, b"compacted-twin-payload");
        let info1 = ok_fabric
            .activate_compaction_generation(&CompactionActivationRequest {
                generation_id: test_generation_id(0x11),
                compaction_generation_link: test_digest(0x21),
                authority_head_digest: [0x31; 32],
                authority_generation: 5,
                manifest_ids: vec![manifest_id],
            })
            .expect("gen 1 activation must succeed");
        assert_eq!(info1.sequence, 1);

        let info2 = ok_fabric
            .activate_compaction_generation(&CompactionActivationRequest {
                generation_id: test_generation_id(0x12),
                compaction_generation_link: test_digest(0x22),
                authority_head_digest: [0x32; 32],
                authority_generation: 6,
                manifest_ids: vec![manifest_id],
            })
            .expect("permitted twin gen 2 activation must succeed");
        assert_eq!(info2.sequence, 2);
        assert_eq!(
            ok_fabric
                .load_object(oid)
                .expect("read from active compacted gen")
                .payload(),
            b"compacted-twin-payload"
        );

        // Refused twin: tamper hwm.seq with a valid checksum but mismatched
        // generation_id at sequence == 1; next activation MUST fail closed.
        let bad_dir = TempDirGuard::new("tamper-twin");
        let bad_fabric = open_test_fabric(&bad_dir.path);
        let (bad_manifest_id, _) =
            stage_single_blob_segment(&bad_fabric, b"compacted-twin-payload");
        let _ = bad_fabric
            .activate_compaction_generation(&CompactionActivationRequest {
                generation_id: test_generation_id(0x11),
                compaction_generation_link: test_digest(0x21),
                authority_head_digest: [0x31; 32],
                authority_generation: 5,
                manifest_ids: vec![bad_manifest_id],
            })
            .expect("initial activation must succeed");

        let tampered_hwm = encode_hwm(1, 5, &hex(&[0xEE; 32]));
        std::fs::write(bad_fabric.compacted_hwm_path(), tampered_hwm).expect("plant tampered hwm");

        let err = bad_fabric
            .activate_compaction_generation(&CompactionActivationRequest {
                generation_id: test_generation_id(0x12),
                compaction_generation_link: test_digest(0x22),
                authority_head_digest: [0x32; 32],
                authority_generation: 6,
                manifest_ids: vec![bad_manifest_id],
            })
            .expect_err("tampered same-sequence hwm must fail closed");
        assert_eq!(err, StoreRefusal::CompactionStateCorrupt);
    }

    #[test]
    fn concurrent_activations_and_reads_serialize_monotonically_without_false_rollback() {
        let dir = TempDirGuard::new("concurrent-activate");
        let fabric = Arc::new(open_test_fabric(&dir.path));
        let (manifest_id, oid) = stage_single_blob_segment(&fabric, b"concurrent-activation-blob");

        let done = Arc::new(AtomicBool::new(false));
        let reader_fabric = Arc::clone(&fabric);
        let reader_done = Arc::clone(&done);
        let reader = thread::spawn(move || {
            let mut max_seen = 0_u64;
            while !reader_done.load(Ordering::Acquire) {
                let info = reader_fabric
                    .active_compaction_info()
                    .expect("concurrent reader must never observe false rollback or corruption");
                if let Some(active) = info {
                    assert!(
                        active.sequence >= max_seen,
                        "observed non-monotonic sequence {} after {}",
                        active.sequence,
                        max_seen
                    );
                    max_seen = active.sequence;
                }
            }
        });

        let mut writers = Vec::new();
        for idx in 0_u8..4 {
            let f = Arc::clone(&fabric);
            writers.push(thread::spawn(move || {
                f.activate_compaction_generation(&CompactionActivationRequest {
                    generation_id: test_generation_id(0x40 + idx),
                    compaction_generation_link: test_digest(0x50 + idx),
                    authority_head_digest: [0x60 + idx; 32],
                    authority_generation: 10,
                    manifest_ids: vec![manifest_id],
                })
                .expect("serialized concurrent activation must succeed")
                .sequence
            }));
        }

        let mut sequences = BTreeSet::new();
        for w in writers {
            let seq = w.join().expect("writer thread joined");
            assert!(sequences.insert(seq), "duplicate sequence {seq} allocated");
        }
        done.store(true, Ordering::Release);
        reader.join().expect("reader thread joined");

        assert_eq!(sequences, BTreeSet::from([1, 2, 3, 4]));
        let final_info = fabric
            .active_compaction_info()
            .expect("final active info")
            .expect("active generation present");
        assert_eq!(final_info.sequence, 4);
        assert_eq!(
            fabric
                .load_object(oid)
                .expect("read compacted blob")
                .payload(),
            b"concurrent-activation-blob"
        );
    }

    #[test]
    fn verify_compacted_object_readback_fails_closed_after_in_process_unlink_or_replace() {
        let dir = TempDirGuard::new("fresh-readback-unlink");
        let fabric = open_test_fabric(&dir.path);
        let (manifest_id, oid) = stage_single_blob_segment(&fabric, b"fresh-readback-target");
        let _ = fabric
            .activate_compaction_generation(&CompactionActivationRequest {
                generation_id: test_generation_id(0x71),
                compaction_generation_link: test_digest(0x72),
                authority_head_digest: [0x73; 32],
                authority_generation: 1,
                manifest_ids: vec![manifest_id],
            })
            .expect("activate generation");

        // Warm the in-memory index (including cached segment FD).
        assert_eq!(
            fabric
                .verify_compacted_object_readback(oid)
                .expect("healthy compacted readback succeeds"),
            b"fresh-readback-target".len() as u64
        );

        let seg_paths: Vec<std::path::PathBuf> = std::fs::read_dir(fabric.compacted_segments_dir())
            .expect("list compacted segments")
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("seg"))
            .collect();
        assert_eq!(seg_paths.len(), 1);
        let seg_path = &seg_paths[0];

        // Unlinking the active compacted segment must fail closed even on the
        // same fabric handle (never serve from an unlinked cached inode).
        std::fs::remove_file(seg_path).expect("unlink compacted segment");
        assert!(
            fabric.verify_compacted_object_readback(oid).is_err(),
            "verify_compacted_object_readback must fail after segment unlink"
        );
        assert!(
            fabric.load_object(oid).is_err(),
            "load_object must fail after segment unlink"
        );

        // Replacing the unlinked path with a new corrupt inode must also fail
        // closed on fresh path readback.
        std::fs::write(seg_path, b"corrupted-replacement-segment").expect("write corrupt segment");
        assert!(
            fabric.verify_compacted_object_readback(oid).is_err(),
            "verify_compacted_object_readback must fail when replaced by corrupt inode"
        );
    }
}
