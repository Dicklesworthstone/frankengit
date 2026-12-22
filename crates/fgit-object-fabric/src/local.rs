//! Safe local-directory implementation of the immutable object-fabric traits.
//!
//! Object bodies are written to a unique staging file and synced before an
//! atomic hard-link publishes their exact-key body.  A retention-root body is
//! likewise durable before the immutable per-authority-head root file links to
//! it.  Directory scans never participate in recovery or authority.

#[path = "local_batch.rs"]
mod batch;
pub use batch::{StagedBatch, SyncedBatch};

#[path = "local_bounded_read.rs"]
pub(crate) mod bounded_read;

#[path = "local_bounded_compare.rs"]
mod bounded_compare;

#[path = "local_blob_stream.rs"]
mod blob_stream;
pub use blob_stream::{LocalBlobStream, VerifiedObjectIntegrity};

#[path = "local_blob_write.rs"]
mod blob_write;

#[path = "local_synced_blob.rs"]
mod synced_blob;
pub use synced_blob::SyncedBlob;

#[path = "local_staging.rs"]
mod staging;
pub use staging::{StagingSweepFailure, StagingSweepRefusal, StagingSweepReport};

#[path = "local_compacted.rs"]
mod compacted;
pub use compacted::{
    ActiveCompactionInfo, COMPACTED_MAX_OBJECT_PAYLOAD_BYTES, COMPACTED_MAX_RECORD_BYTES,
    COMPACTED_MAX_RECORDS, COMPACTED_MAX_SEGMENT_BYTES, CompactionActivationRequest,
    compacted_segment_limits,
};

#[path = "local_features.rs"]
mod features;
pub use features::{
    BASELINE_OLDEST_RELEASE, KnownStorageFeature, MAX_FEATURE_NAME_BYTES, MAX_RELEASE_NAME_BYTES,
    MAX_STORAGE_FEATURES, MAX_STORAGE_FEATURES_RECORD_BYTES, STORAGE_FEATURES_FILENAME,
    STORAGE_FEATURES_LOCK_FILENAME, STORAGE_FEATURES_MAGIC, STORAGE_FEATURES_VERSION,
    StorageFeatureEntry, StorageFeatureRecord, StorageFeaturesSummary,
    detect_on_disk_storage_features, inspect_storage_features_read_only,
    record_storage_features_atomic, storage_features_path, validate_storage_features_read_only,
};

#[path = "local_segments.rs"]
mod segments;
pub use segments::{
    BATCH_SEGMENT_MAX_OBJECT_PAYLOAD_BYTES, BATCH_SEGMENT_MAX_PAYLOAD_BYTES,
    BATCH_SEGMENT_MAX_RECORDS, SyncedSegment,
};

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use asupersync::runtime::JoinError;
use asupersync::{Cx, Outcome};
use fgit_resource::kinds::{
    AdmissionAbandoned, AdmissionAbortReason, AdmittedObject, ObjectAdmission,
    ObjectAdmissionPermit, ObjectClass, StructureVerdict,
};
use fgit_resource::{Grade, OpaqueHandle, ReservedObligation, ResourceVector};
use fgit_types::{
    CANONICAL_CODEC_VERSION, Digest, DigestBytes, GitOid, ObjectEnvelopeId, SegmentManifestId,
};

use crate::fabric::{
    AuthenticatedRetentionRegistry, DeletionReceipt, FabricCapabilities, FabricCapability,
    ImmutableObjectFabric, ObjectRange, PlacementAdmission, PlacementBackend, PlacementReceipt,
    PublicationState, PutIfAbsent, RetentionRootProposal, RuntimeImmutableObjectFabric,
    SegmentManifest, StorageOperation, StoreRefusal, VerifiedObject, VerifiedObjectStream,
    VerifiedRangeRead, VerifiedStreamBudget, WholeObjectRead, checkpoint_outcome,
};
use crate::{ENVELOPE_SCHEMA, ObjectEnvelope, ObjectKind, SegmentLimits};

const OBJECT_MAGIC: &[u8; 4] = b"FGOB";
const MAX_STAGE_ATTEMPTS: u64 = 1_024;
static NEXT_STAGE: AtomicU64 = AtomicU64::new(1);
static STAGE_PREFIX: OnceLock<String> = OnceLock::new();

/// Versioned custody protocol, process ID and start time for stage names.
///
/// The sequence restarts with every process, so bare sequence names collide
/// with a dead predecessor's files before bounded cleanup can reclaim them;
/// [`MAX_STAGE_ATTEMPTS`] of them in a row refused every placement of the
/// next process (frankengit-tz5z). The protocol prefix distinguishes stages
/// protected by a keeper from legacy files whose ownership is unknown.
fn stage_prefix() -> &'static str {
    STAGE_PREFIX.get_or_init(|| {
        let started = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        format!("leased-v1-{:08x}-{started:032x}", std::process::id())
    })
}

/// One locally-owned staging file, removed whenever its placement returns.
///
/// A physical crash cannot run [`Drop`], so recovery continues to treat any
/// residue as non-authoritative. Returned refusals, however, must not grow the
/// staging directory: they close the handle and remove this one known path.
struct StageFile {
    path: PathBuf,
    file: Option<File>,
    // Independent of the data descriptor: close() and the sync-worker handoff
    // must not make a live, unpublished placement look abandoned to cleanup.
    staging_lease: Arc<staging::StageLease>,
}

impl StageFile {
    const fn new(path: PathBuf, file: File, staging_lease: Arc<staging::StageLease>) -> Self {
        Self {
            path,
            file: Some(file),
            staging_lease,
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.file.as_mut().map_or_else(
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "staging file is already closed",
                ))
            },
            |file| file.write_all(bytes),
        )
    }

    fn sync_all(&self) -> std::io::Result<()> {
        self.file.as_ref().map_or_else(
            || {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "staging file is already closed",
                ))
            },
            File::sync_all,
        )
    }

    fn close(&mut self) {
        drop(self.file.take());
    }

    /// Hands the open handle to a sync worker. The path stays owned here, so
    /// dropping this stage still removes it.
    const fn take_file(&mut self) -> Option<File> {
        self.file.take()
    }
}

impl Drop for StageFile {
    fn drop(&mut self) {
        drop(self.file.take());
        let _cleanup = fs::remove_file(&self.path);
        let _ = Arc::as_ptr(&self.staging_lease);
    }
}

/// Configuration for one namespace-scoped local object fabric.
#[derive(Debug, Clone)]
pub struct LocalFilesystemConfig {
    root: PathBuf,
    namespace: Vec<u8>,
    failure_domain: OpaqueHandle,
    encryption_dependency: OpaqueHandle,
    max_stored_object_bytes: u64,
    envelope_limits: SegmentLimits,
    crash_point: Option<LocalCrashPoint>,
    dedup_pool: Option<Arc<crate::dedup_pool::AttachedDedupPool>>,
}

impl LocalFilesystemConfig {
    /// Creates a bounded filesystem profile rooted at an operator-selected directory.
    #[must_use]
    pub const fn new(
        root: PathBuf,
        namespace: Vec<u8>,
        failure_domain: OpaqueHandle,
        encryption_dependency: OpaqueHandle,
        max_stored_object_bytes: u64,
        envelope_limits: SegmentLimits,
    ) -> Self {
        Self {
            root,
            namespace,
            failure_domain,
            encryption_dependency,
            max_stored_object_bytes,
            envelope_limits,
            crash_point: None,
            dedup_pool: None,
        }
    }

    /// Opts this local fabric into one verified cross-repository deduplication
    /// pool backing (Plan §12.5). Defaults to `None` (`DedupPoolPolicy::Disabled`).
    #[must_use]
    pub fn with_dedup_pool(
        mut self,
        pool: Option<Arc<crate::dedup_pool::AttachedDedupPool>>,
    ) -> Self {
        self.dedup_pool = pool;
        self
    }

    /// Installs one deterministic interruption point for a fault drill.
    ///
    /// This is opt-in and defaults to no interruption. It exists so crash
    /// tests exercise the same publication code as a live local backend
    /// instead of a `cfg(test)` shadow path. An interrupted operation never
    /// reports placement success; a reopen may observe only absence or the
    /// exact immutable object body.
    #[must_use]
    pub const fn with_crash_injection(mut self, crash_point: LocalCrashPoint) -> Self {
        self.crash_point = Some(crash_point);
        self
    }
}

/// Exact interruption boundaries in the local body-first/root-last protocol.
///
/// These points are used by deterministic fault drills. They deliberately
/// span body write, body sync, immutable-root link, directory sync, and
/// cleanup so a test cannot claim a crash matrix from only one early write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalCrashPoint {
    BeforeStageWrite,
    AfterStageWrite,
    AfterStageSync,
    BeforeImmutablePublish,
    AfterImmutablePublish,
    AfterPublishDirectorySync,
    BeforeStageCleanup,
}

/// Lightweight metadata fingerprint of a canonical immutable backing file.
///
/// Used by process-local decode caches to confirm via one `lstat` that the
/// underlying loose object or segment file still exists unmodified on disk
/// before serving cached bytes, so parked, deleted, compacted, or replaced
/// storage files are never masked by stale in-memory hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackingFileStamp {
    path: PathBuf,
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

impl BackingFileStamp {
    pub(crate) fn from_path(path: PathBuf) -> Option<Self> {
        let meta = fs::symlink_metadata(&path).ok()?;
        if !meta.file_type().is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                path,
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                path,
                len: meta.len(),
                modified: meta.modified().ok(),
            })
        }
    }

    /// Returns `true` only when the backing path is still a regular file with
    /// identical size, timestamp, and Unix device/inode/ctime metadata.
    #[must_use]
    pub fn still_matches(&self) -> bool {
        let Ok(meta) = fs::symlink_metadata(&self.path) else {
            return false;
        };
        if !meta.file_type().is_file()
            || meta.len() != self.len
            || meta.modified().ok() != self.modified
        {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            meta.dev() == self.dev
                && meta.ino() == self.ino
                && meta.ctime() == self.ctime_sec
                && meta.ctime_nsec() == self.ctime_nsec
        }
        #[cfg(not(unix))]
        {
            true
        }
    }
}

/// Kind and exact payload length of one stored object, as its envelope
/// declares them. Unverified against the payload; see
/// [`LocalFilesystemFabric::read_header_bounded`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredObjectHeader {
    pub kind: ObjectKind,
    pub payload_length: u64,
}

/// A body-first, root-last local object-fabric backend.
#[derive(Debug, Clone)]
pub struct LocalFilesystemFabric {
    root: PathBuf,
    namespace: Vec<u8>,
    failure_domain: OpaqueHandle,
    encryption_dependency: OpaqueHandle,
    max_stored_object_bytes: u64,
    envelope_limits: SegmentLimits,
    crash_point: Option<LocalCrashPoint>,
    dedup_pool: Option<Arc<crate::dedup_pool::AttachedDedupPool>>,
    staging_leases: Arc<staging::StageLeases>,
    compacted_cache: Arc<std::sync::RwLock<compacted::CompactedIndexCache>>,
    segments_cache: Arc<std::sync::RwLock<segments::BatchSegmentsCache>>,
    recorded_features: Arc<std::sync::RwLock<BTreeSet<KnownStorageFeature>>>,
}

impl LocalFilesystemFabric {
    /// Opens a namespace-scoped local fabric, making no authority decision.
    pub fn open(config: LocalFilesystemConfig) -> Result<Self, StoreRefusal> {
        if config.namespace.is_empty() {
            return Err(StoreRefusal::EmptyNamespace);
        }
        if config.namespace.len() > config.envelope_limits.max_namespace_bytes {
            return Err(StoreRefusal::NamespaceTooLarge);
        }
        if config.max_stored_object_bytes == 0 {
            return Err(StoreRefusal::StoredObjectTooLarge {
                offered: 1,
                maximum: 0,
            });
        }
        // Validate any authenticated storage-features record BEFORE creating
        // directories or mutating any byte in `config.root`
        // (`frankengit-rollback-after-bulk-push-015yy`).
        let persisted_features = features::validate_storage_features_read_only(&config.root)?;
        let mut initial_features = persisted_features
            .as_ref()
            .map(|(_, known)| known.clone())
            .unwrap_or_default();

        let fabric = Self {
            root: config.root,
            namespace: config.namespace,
            failure_domain: config.failure_domain,
            encryption_dependency: config.encryption_dependency,
            max_stored_object_bytes: config.max_stored_object_bytes,
            envelope_limits: config.envelope_limits,
            crash_point: config.crash_point,
            dedup_pool: config.dedup_pool,
            staging_leases: Arc::default(),
            compacted_cache: Arc::new(Self::new_compacted_cache()),
            segments_cache: Arc::new(Self::new_batch_segments_cache()),
            recorded_features: Arc::new(std::sync::RwLock::new(BTreeSet::new())),
        };
        for directory in [
            fabric.root.clone(),
            fabric.staging_dir(),
            fabric.objects_dir(),
            fabric.manifests_dir(),
            fabric.retention_bodies_dir(),
            fabric.retention_roots_dir(),
        ] {
            fabric.create_directory(&directory)?;
        }
        // Legacy stores created before `storage-features.v1` existed: detect
        // any post-baseline storage features already present on disk once and
        // record them atomically (`frankengit-rollback-after-bulk-push-015yy`).
        if persisted_features.is_none() {
            let detected = features::detect_on_disk_storage_features(&fabric.root)?;
            if !detected.is_empty() {
                let list: Vec<KnownStorageFeature> = detected.iter().copied().collect();
                let (_, recorded) = features::record_storage_features_atomic(&fabric.root, &list)?;
                initial_features = recorded;
            }
        }
        if let Ok(mut guard) = fabric.recorded_features.write() {
            *guard = initial_features;
        }
        // Fail closed on open if a published compaction generation pointer or
        // high-water mark exists and is corrupt or rolled back (INV-012).
        fabric.ensure_compacted_index_fresh()?;
        Ok(fabric)
    }

    /// Ensures `feature` is durably recorded in `<root>/storage-features.v1`
    /// strictly before any file belonging to that feature becomes visible.
    pub(super) fn ensure_storage_feature_recorded(
        &self,
        feature: KnownStorageFeature,
    ) -> Result<(), StoreRefusal> {
        if let Ok(guard) = self.recorded_features.read()
            && guard.contains(&feature)
        {
            return Ok(());
        }
        let (_, recorded) = features::record_storage_features_atomic(&self.root, &[feature])?;
        if let Ok(mut guard) = self.recorded_features.write() {
            *guard = recorded;
        }
        Ok(())
    }

    /// Opens an existing namespace-scoped local fabric strictly read-only.
    ///
    /// Unlike [`Self::open`], this never creates or modifies any directory or
    /// file inside `config.root`, making it safe for read-only inspection tools
    /// and unwritable storage trees while still enforcing storage-feature
    /// compatibility, anti-rollback checks (`INV-012`), and verified object
    /// readback across loose, batch-segment, and compacted storage tiers.
    pub fn open_read_only(config: LocalFilesystemConfig) -> Result<Self, StoreRefusal> {
        if config.namespace.is_empty() {
            return Err(StoreRefusal::EmptyNamespace);
        }
        if config.namespace.len() > config.envelope_limits.max_namespace_bytes {
            return Err(StoreRefusal::NamespaceTooLarge);
        }
        if config.max_stored_object_bytes == 0 {
            return Err(StoreRefusal::StoredObjectTooLarge {
                offered: 1,
                maximum: 0,
            });
        }
        let root_meta = fs::symlink_metadata(&config.root)
            .map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
        if !root_meta.file_type().is_dir() {
            return Err(StoreRefusal::StorageIo {
                operation: StorageOperation::ReadBody,
                kind: std::io::ErrorKind::NotADirectory,
            });
        }
        let persisted_features = features::validate_storage_features_read_only(&config.root)?;
        let initial_features = persisted_features
            .map(|(_, known)| known)
            .unwrap_or_default();
        let fabric = Self {
            root: config.root,
            namespace: config.namespace,
            failure_domain: config.failure_domain,
            encryption_dependency: config.encryption_dependency,
            max_stored_object_bytes: config.max_stored_object_bytes,
            envelope_limits: config.envelope_limits,
            crash_point: config.crash_point,
            dedup_pool: config.dedup_pool,
            staging_leases: Arc::default(),
            compacted_cache: Arc::new(Self::new_compacted_cache()),
            segments_cache: Arc::new(Self::new_batch_segments_cache()),
            recorded_features: Arc::new(std::sync::RwLock::new(initial_features)),
        };
        fabric.ensure_compacted_index_fresh()?;
        Ok(fabric)
    }

    /// Opens an existing local fabric root strictly read-only for inspection
    /// tools that do not carry write-side failure-domain or encryption handles.
    pub fn open_read_only_for_inspection(
        root: PathBuf,
        namespace: Vec<u8>,
        max_stored_object_bytes: u64,
        envelope_limits: SegmentLimits,
    ) -> Result<Self, StoreRefusal> {
        let inspection = OpaqueHandle::new(b"read-only-inspection")?;
        Self::open_read_only(LocalFilesystemConfig::new(
            root,
            namespace,
            inspection,
            inspection,
            max_stored_object_bytes,
            envelope_limits,
        ))
    }

    /// Discovers physical storage namespaces present under `root` across
    /// loose (`objects/`), batch-segment (`segments/`), and compacted
    /// (`compacted/`) directories strictly read-only, without creating or
    /// modifying any path. Physical presence is never authority.
    pub fn discover_namespaces_read_only(
        root: &Path,
        max_namespaces: usize,
    ) -> Result<Vec<Vec<u8>>, StoreRefusal> {
        let root_meta = fs::symlink_metadata(root)
            .map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
        if !root_meta.file_type().is_dir() {
            return Err(StoreRefusal::StorageIo {
                operation: StorageOperation::ReadBody,
                kind: std::io::ErrorKind::NotADirectory,
            });
        }
        let max_hex_len = SegmentLimits::default()
            .max_namespace_bytes
            .saturating_mul(2);
        let mut found = BTreeSet::new();
        for tier in ["objects", "segments", "compacted"] {
            let dir = root.join(tier);
            let meta = match fs::symlink_metadata(&dir) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(storage_error(StorageOperation::ReadBody, error)),
            };
            if !meta.file_type().is_dir() {
                continue;
            }
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(storage_error(StorageOperation::ReadBody, error)),
            };
            for entry in entries {
                let entry =
                    entry.map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
                let child_meta = fs::symlink_metadata(entry.path())
                    .map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
                if !child_meta.file_type().is_dir() {
                    continue;
                }
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if name.is_empty() || name.len() > max_hex_len {
                    continue;
                }
                let Some(namespace) = decode_lowercase_hex(&name) else {
                    continue;
                };
                if found.insert(namespace) && found.len() > max_namespaces {
                    return Err(StoreRefusal::PhysicalInventoryLimitExceeded {
                        maximum: max_namespaces,
                    });
                }
            }
        }
        Ok(found.into_iter().collect())
    }

    /// Returns the configured filesystem root without using it as authority.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Canonical filesystem path of one stored object placement.
    ///
    /// Path computation grants no authority, visibility, or placement permission.
    #[must_use]
    pub fn object_file_path(&self, identity: GitOid) -> PathBuf {
        self.object_path(identity)
    }

    /// Returns the attached opt-in cross-repository dedup pool backing, if any.
    #[must_use]
    pub const fn attached_dedup_pool(&self) -> Option<&Arc<crate::dedup_pool::AttachedDedupPool>> {
        self.dedup_pool.as_ref()
    }

    /// Removes one repository-local loose object file ONLY after the caller has
    /// verified a durable copy in an attached cross-repository dedup pool,
    /// returning reclaimed physical bytes.
    pub fn delete_migrated_loose_object(&self, identity: GitOid) -> Result<u64, StoreRefusal> {
        let Some(pool) = &self.dedup_pool else {
            return Err(StoreRefusal::DeletionRetained);
        };
        // Require a verified copy to exist in the attached pool before removing
        // the repository-local loose duplicate.
        let _ = pool.load_object_within(
            identity,
            None,
            &self.namespace,
            self.max_stored_object_bytes,
            &self.envelope_limits,
        )?;
        let path = self.object_path(identity);
        let parent = path.parent().ok_or(StoreRefusal::MalformedStoredObject)?;
        if !self.managed_directory_exists(parent, StorageOperation::RemoveBody)? {
            return Ok(0);
        }
        let len = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => meta.len(),
            Ok(_) => return Err(StoreRefusal::MalformedStoredObject),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(storage_error(StorageOperation::RemoveBody, err)),
        };
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_directory(parent)?;
                Ok(len)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(0),
            Err(err) => Err(storage_error(StorageOperation::RemoveBody, err)),
        }
    }

    /// Lists untrusted physical object filenames currently present on disk for
    /// `format`, strictly sorted by `GitOid` and bounded to `max_entries`.
    ///
    /// Physical filenames are NEVER retention authority: callers must feed them
    /// through authenticated authority reachability and current-head revalidation
    /// before deciding any disposition.
    pub fn list_untrusted_physical_object_candidates(
        &self,
        format: fgit_types::GitHashAlgorithm,
        max_entries: usize,
    ) -> Result<Vec<(GitOid, u64)>, StoreRefusal> {
        let dir = self
            .objects_dir()
            .join(hex(&self.namespace))
            .join(hex(&format.code_point().to_be_bytes()));
        if !self.managed_directory_exists(&dir, StorageOperation::ReadBody)? {
            return Ok(Vec::new());
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(storage_error(StorageOperation::ReadBody, error)),
        };
        let mut found = Vec::new();
        for (visited, entry) in entries.enumerate() {
            let entry = entry.map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
            if visited >= max_entries {
                return Err(StoreRefusal::PhysicalInventoryLimitExceeded {
                    maximum: max_entries,
                });
            }
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(oid) = GitOid::from_hex(format, &name) else {
                continue;
            };
            let metadata = fs::symlink_metadata(entry.path())
                .map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
            if !metadata.file_type().is_file() {
                continue;
            }
            found.push((oid, metadata.len()));
        }
        found.sort_by_key(|(oid, _)| *oid);
        found.dedup_by_key(|(oid, _)| *oid);
        Ok(found)
    }

    /// Opens a streaming paginated reader over untrusted loose physical object
    /// filenames for `format`, yielding `GitOid`-sorted pages of at most
    /// `page_size.max(1)` entries with bounded per-page memory and no `65_536`
    /// total-inventory cliff (`frankengit-epic-zy8q.40`).
    pub fn stream_untrusted_physical_object_candidates(
        &self,
        format: fgit_types::GitHashAlgorithm,
        page_size: usize,
    ) -> Result<PhysicalObjectPageStream, StoreRefusal> {
        let page_cap = page_size.max(1);
        let dir = self
            .objects_dir()
            .join(hex(&self.namespace))
            .join(hex(&format.code_point().to_be_bytes()));
        if !self.managed_directory_exists(&dir, StorageOperation::ReadBody)? {
            return Ok(PhysicalObjectPageStream {
                entries: None,
                format,
                page_cap,
            });
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => Some(entries),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(storage_error(StorageOperation::ReadBody, error)),
        };
        Ok(PhysicalObjectPageStream {
            entries,
            format,
            page_cap,
        })
    }

    /// Streams untrusted physical object filenames currently present on disk for
    /// `format` in bounded chunks of at most `page_size.max(1)` entries, invoking
    /// `on_page` with each `GitOid`-sorted chunk.
    ///
    /// Unlike [`Self::list_untrusted_physical_object_candidates`], this removes
    /// any hard total-object scan cliff (such as `65_536`) while keeping
    /// per-page memory strictly bounded to `page_size` (`frankengit-epic-zy8q.40`).
    /// Physical filenames are NEVER retention authority.
    pub fn visit_untrusted_physical_object_candidates_paginated<F>(
        &self,
        format: fgit_types::GitHashAlgorithm,
        page_size: usize,
        mut on_page: F,
    ) -> Result<usize, StoreRefusal>
    where
        F: FnMut(Vec<(GitOid, u64)>) -> Result<(), StoreRefusal>,
    {
        let mut stream = self.stream_untrusted_physical_object_candidates(format, page_size)?;
        let mut pages = 0_usize;
        while let Some(page) = stream.next_page()? {
            on_page(page)?;
            pages = pages.saturating_add(1);
        }
        Ok(pages)
    }

    /// Reclaims every physical object, batch segment, compacted segment,
    /// manifest, and staging file belonging to this repository namespace after
    /// verifying an authenticated deletion retention root (`frankengit-epic-zy8q.40`).
    ///
    /// Every loose object and every batch-segment member is revalidated through
    /// `registry.permits_placement_deletion(oid)` and the overall purge through
    /// `registry.revalidate_root(proposal)` before any byte is unlinked.
    /// Paginates all physical scans by `page_size` so repositories with >65,536
    /// objects reclaim cleanly without hitting any scan ceiling.
    ///
    /// Returns `(items_removed, bytes_reclaimed, pages_scanned)`.
    pub fn purge_namespace_for_deleted_repository<R: AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        proposal: &RetentionRootProposal,
        page_size: usize,
        live: &mut impl FnMut() -> bool,
    ) -> Result<(u64, u64, usize), StoreRefusal> {
        if !live() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
        registry.revalidate_root(proposal)?;
        // Persist the authenticated deletion retention proposal body keyed by
        // its own SHA-256 root digest (never overwriting a prior GC retention
        // root pointer keyed by the same `authority_head`, since a closing
        // read-only repository commonly ran `fg gc --apply` at its final head).
        let deletion_body = proposal.canonical_bytes()?;
        let _ = self.write_immutable_bytes(
            &self.retention_body_path(proposal.retention_root()),
            &deletion_body,
            StorageOperation::PublishRetentionBody,
        )?;

        let mut items_removed = 0_u64;
        let mut bytes_reclaimed = 0_u64;
        let mut pages_scanned = 0_usize;
        let page_cap = page_size.max(1);

        // 1. Loose physical objects across both SHA-1 and SHA-256 (paginated).
        for format in [
            fgit_types::GitHashAlgorithm::Sha1,
            fgit_types::GitHashAlgorithm::Sha256,
        ] {
            let mut format_pages = 0_usize;
            self.visit_untrusted_physical_object_candidates_paginated(format, page_cap, |page| {
                if !live() {
                    return Err(StoreRefusal::RuntimeCheckpointRejected);
                }
                registry.revalidate_root(proposal)?;
                format_pages = format_pages.saturating_add(1);
                for (oid, len) in page {
                    if !live() {
                        return Err(StoreRefusal::RuntimeCheckpointRejected);
                    }
                    match self.delete_if_unretained(registry, oid)? {
                        DeletionReceipt::Deleted => {
                            items_removed = items_removed.saturating_add(1);
                            bytes_reclaimed = bytes_reclaimed.saturating_add(len);
                        }
                        DeletionReceipt::AlreadyAbsent => {}
                    }
                }
                Ok(())
            })?;
            pages_scanned = pages_scanned.saturating_add(format_pages);
        }

        // 2. Batch segments under `segments/<ns_hex>/` (paginated).
        let mut seg_pages = 0_usize;
        self.visit_batch_segment_candidates_paginated(page_cap, |page| {
            if !live() {
                return Err(StoreRefusal::RuntimeCheckpointRejected);
            }
            registry.revalidate_root(proposal)?;
            seg_pages = seg_pages.saturating_add(1);
            for (name, _path, len, oids) in page {
                if !live() {
                    return Err(StoreRefusal::RuntimeCheckpointRejected);
                }
                for oid in oids {
                    registry.permits_placement_deletion(oid)?;
                }
                match self.remove_superseded_batch_segment(&name)? {
                    DeletionReceipt::Deleted => {
                        items_removed = items_removed.saturating_add(1);
                        bytes_reclaimed = bytes_reclaimed.saturating_add(len);
                    }
                    DeletionReceipt::AlreadyAbsent => {}
                }
            }
            Ok(())
        })?;
        pages_scanned = pages_scanned.saturating_add(seg_pages);

        // 3. Compacted generations, manifests, staging, and prior retention records.
        registry.revalidate_root(proposal)?;
        let (compacted_files, compacted_bytes) =
            self.purge_compacted_namespace_for_deleted_repository(live)?;
        items_removed = items_removed.saturating_add(compacted_files);
        bytes_reclaimed = bytes_reclaimed.saturating_add(compacted_bytes);

        let ns_hex = hex(&self.namespace);
        for dir in [
            self.manifests_dir().join(&ns_hex),
            self.staging_dir(),
            self.retention_bodies_dir(),
            self.retention_roots_dir(),
            self.objects_dir().join(&ns_hex),
            self.batch_segments_dir(),
        ] {
            if !live() {
                return Err(StoreRefusal::RuntimeCheckpointRejected);
            }
            let (f, b) = purge_managed_dir_contents(&dir, live)?;
            items_removed = items_removed.saturating_add(f);
            bytes_reclaimed = bytes_reclaimed.saturating_add(b);
        }

        Ok((items_removed, bytes_reclaimed, pages_scanned))
    }

    /// Replaces a missing or corrupt object placement using body-first staging,
    /// fsync, atomic rename, and parent-directory fsync.
    ///
    /// Callers must have already verified original commitments in quarantine and
    /// revalidated current authority. If an existing placement already verifies
    /// cleanly with identical bytes this is an idempotent no-op; if it verifies
    /// cleanly with *different* bytes this refuses with identity collision.
    pub fn repair_corrupt_or_missing_object(
        &self,
        object: &VerifiedObject,
    ) -> Result<PublicationState, StoreRefusal> {
        if object.envelope().namespace() != self.namespace {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        let identity = object.identity();
        if let Ok(existing) = self.load_object(identity) {
            if existing == *object {
                return Ok(PublicationState::new(true, true, true));
            }
            return Err(StoreRefusal::StoredObjectIdentityCollision);
        }
        let final_path = self.object_path(identity);
        let parent = final_path
            .parent()
            .ok_or(StoreRefusal::MalformedStoredObject)?;
        self.create_directory(parent)?;
        let stage = self
            .write_object_stage(object)
            .map_err(|error| error.refusal)?;
        fs::rename(stage.path(), &final_path)
            .map_err(|error| storage_error(StorageOperation::PublishImmutableBody, error))?;
        sync_directory(parent)?;
        self.evict_batch_segment_object(identity);
        self.evict_compacted_object(identity);
        Ok(PublicationState::new(true, true, true))
    }

    fn staging_dir(&self) -> PathBuf {
        self.root.join("staging")
    }

    fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    fn manifests_dir(&self) -> PathBuf {
        self.root.join("manifests")
    }

    fn retention_bodies_dir(&self) -> PathBuf {
        self.root.join("retention").join("bodies")
    }

    fn retention_roots_dir(&self) -> PathBuf {
        self.root.join("retention").join("roots")
    }

    fn object_path(&self, identity: GitOid) -> PathBuf {
        self.objects_dir()
            .join(hex(&self.namespace))
            .join(hex(&identity.algorithm().code_point().to_be_bytes()))
            .join(hex(identity.as_bytes()))
    }

    fn manifest_path(&self, identity: SegmentManifestId) -> PathBuf {
        self.manifests_dir()
            .join(internal_key(identity.as_internal_object_id()))
    }

    fn retention_body_path(&self, root: Digest) -> PathBuf {
        self.retention_bodies_dir().join(digest_key(root))
    }

    fn retention_root_path(&self, proposal: &RetentionRootProposal) -> PathBuf {
        self.retention_roots_dir().join(internal_key(
            proposal.authority_head().as_internal_object_id(),
        ))
    }

    fn create_directory(&self, directory: &Path) -> Result<(), StoreRefusal> {
        self.create_directory_syncing(directory, true)
    }

    /// Rejects links and non-directories within the managed fabric tree.
    /// The root itself is the operator's selected path; aliases in that choice
    /// do not authorize links in the object/namespace/format directories below
    /// it. As with local placement, the operator must keep directories stable
    /// during an operation; this check is not a hostile-filesystem sandbox.
    fn managed_directory_exists(
        &self,
        directory: &Path,
        operation: StorageOperation,
    ) -> Result<bool, StoreRefusal> {
        for managed in directory_chain(&self.root, directory)?.iter().skip(1) {
            match fs::symlink_metadata(managed) {
                Ok(metadata) if metadata.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(storage_error(
                        operation,
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "unsafe managed object directory",
                        ),
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(storage_error(operation, error)),
            }
        }
        Ok(true)
    }

    /// [`Self::create_directory`] without the sync of a directory that already
    /// existed, for a batch that syncs its object directories after linking.
    pub(crate) fn create_directory_for_batch(&self, directory: &Path) -> Result<(), StoreRefusal> {
        self.create_directory_syncing(directory, false)
    }

    fn create_directory_syncing(
        &self,
        directory: &Path,
        sync_existing: bool,
    ) -> Result<(), StoreRefusal> {
        let directories = directory_chain(&self.root, directory)?;
        let root_was_directory = self.root.is_dir();
        fs::create_dir_all(&self.root)
            .map_err(|error| storage_error(StorageOperation::CreateDirectory, error))?;

        let mut created_directory = !root_was_directory;
        for child in directories.iter().skip(1) {
            match fs::create_dir(child) {
                Ok(()) => created_directory = true,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if !child.is_dir() {
                        return Err(storage_error(StorageOperation::CreateDirectory, error));
                    }
                }
                Err(error) => {
                    return Err(storage_error(StorageOperation::CreateDirectory, error));
                }
            }
        }

        if created_directory {
            for created_or_parent in directories.iter().rev() {
                sync_directory(created_or_parent)?;
            }
            Ok(())
        } else if sync_existing {
            sync_directory(directory)
        } else {
            Ok(())
        }
    }

    fn placement_for(&self, envelope: ObjectEnvelopeId) -> Result<PlacementReceipt, StoreRefusal> {
        let locator = OpaqueHandle::new(envelope.as_internal_object_id().digest().as_bytes())?;
        Ok(PlacementReceipt::new(
            PlacementBackend::LocalFilesystem,
            locator,
            self.failure_domain,
            self.encryption_dependency,
        ))
    }

    fn object_envelope_id(object: &VerifiedObject) -> Result<ObjectEnvelopeId, StoreRefusal> {
        let bytes = object.envelope().encode()?;
        let identity = fgit_crypto::internal_object_id(
            fgit_crypto::IdentityDomain::ObjectEnvelope,
            ENVELOPE_SCHEMA,
            CANONICAL_CODEC_VERSION,
            &bytes,
        );
        ObjectEnvelopeId::from_internal_object_id(identity).map_err(StoreRefusal::from)
    }

    fn load_object(&self, identity: GitOid) -> Result<VerifiedObject, StoreRefusal> {
        self.load_object_within(identity, None)
    }

    /// Checks whether `identity` already exists before placing a verified loose
    /// copy. If an unreadable batch segment prevents proving absence while the
    /// compacted-generation pointer and any existing placement for `identity`
    /// are healthy, returns `Ok(None)` so verified loose placement (pushes,
    /// restores, TreeFS) stays unblocked beside an unreadable `.seg`.
    pub(super) fn load_existing_for_loose_placement(
        &self,
        identity: GitOid,
    ) -> Result<Option<VerifiedObject>, StoreRefusal> {
        match self.load_object_within_policy(identity, None, false) {
            Ok(existing) => Ok(Some(existing)),
            Err(StoreRefusal::ObjectAbsent) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn load_object_within(
        &self,
        identity: GitOid,
        maximum_payload: Option<u64>,
    ) -> Result<VerifiedObject, StoreRefusal> {
        self.load_object_within_policy(identity, maximum_payload, true)
    }

    fn load_object_within_policy(
        &self,
        identity: GitOid,
        maximum_payload: Option<u64>,
        fail_closed_on_corrupt_batch_miss: bool,
    ) -> Result<VerifiedObject, StoreRefusal> {
        self.ensure_compacted_index_fresh()?;
        if let Some(loc) = self.lookup_compacted_location_cached(identity)? {
            match self.load_segment_location_within(&loc, identity, maximum_payload) {
                Ok(object) => return Ok(object),
                Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => return Err(error),
                Err(seg_err) => {
                    // Fall back to a verified loose copy (e.g. written by
                    // `repair_corrupt_or_missing_object` in this or another
                    // process) before failing closed with `seg_err`.
                    match self.load_object_path_within(
                        &self.object_path(identity),
                        identity,
                        maximum_payload,
                    ) {
                        Ok(repaired) => {
                            self.evict_compacted_object(identity);
                            return Ok(repaired);
                        }
                        Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => {
                            return Err(error);
                        }
                        Err(_) => return Err(seg_err),
                    }
                }
            }
        }
        match self.live_batch_segment_location_cached(identity)? {
            segments::BatchCacheLookup::Hit(loc) => {
                match self.load_segment_location_within(&loc, identity, maximum_payload) {
                    Ok(object) => return Ok(object),
                    Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => return Err(error),
                    Err(seg_err) => {
                        if matches!(
                            fs::symlink_metadata(&loc.segment_path),
                            Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound
                        ) {
                            // Cross-process GC deleted this batch segment:
                            // evict its stale index entries and re-check
                            // compacted storage before falling through.
                            self.evict_batch_segment_path(&loc.segment_path);
                            self.ensure_compacted_index_fresh()?;
                            if let Some(compacted_loc) =
                                self.lookup_compacted_location_cached(identity)?
                            {
                                return self.load_segment_location_within(
                                    &compacted_loc,
                                    identity,
                                    maximum_payload,
                                );
                            }
                        } else {
                            match self.load_object_path_within(
                                &self.object_path(identity),
                                identity,
                                maximum_payload,
                            ) {
                                Ok(repaired) => {
                                    self.evict_batch_segment_object(identity);
                                    return Ok(repaired);
                                }
                                Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => {
                                    return Err(error);
                                }
                                Err(_) => return Err(seg_err),
                            }
                        }
                    }
                }
            }
            segments::BatchCacheLookup::EvictedStale => {
                self.ensure_compacted_index_fresh()?;
                if let Some(compacted_loc) = self.lookup_compacted_location_cached(identity)? {
                    return self.load_segment_location_within(
                        &compacted_loc,
                        identity,
                        maximum_payload,
                    );
                }
            }
            segments::BatchCacheLookup::Miss => {}
        }
        match self.load_object_path_within(&self.object_path(identity), identity, maximum_payload) {
            Ok(object) => Ok(object),
            Err(StoreRefusal::ObjectAbsent) => match self.load_batch_segment_object_within(
                identity,
                maximum_payload,
                fail_closed_on_corrupt_batch_miss,
            ) {
                Ok(object) => Ok(object),
                Err(StoreRefusal::ObjectAbsent) => {
                    if let Some(pool) = &self.dedup_pool {
                        pool.load_object_within(
                            identity,
                            maximum_payload,
                            &self.namespace,
                            self.max_stored_object_bytes,
                            &self.envelope_limits,
                        )
                    } else {
                        Err(StoreRefusal::ObjectAbsent)
                    }
                }
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        }
    }

    // Only immutable names or a StageFile owned by this module may reach this
    // path-based verifier. It grants neither placement nor publication.
    fn load_object_path_within(
        &self,
        path: &Path,
        identity: GitOid,
        maximum_payload: Option<u64>,
    ) -> Result<VerifiedObject, StoreRefusal> {
        let bytes = match maximum_payload {
            Some(maximum) => bounded_read::read_object(
                path,
                self.max_stored_object_bytes,
                self.envelope_limits.max_envelope_bytes,
                maximum,
            )?,
            None => self.read_bounded(path)?,
        };
        if bytes.len() < 8 || bytes.get(..4) != Some(OBJECT_MAGIC.as_slice()) {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let envelope_len = u32::from_be_bytes(
            bytes[4..8]
                .try_into()
                .map_err(|_| StoreRefusal::MalformedStoredObject)?,
        );
        let envelope_len =
            usize::try_from(envelope_len).map_err(|_| StoreRefusal::LengthOverflow)?;
        let payload_start = 8usize
            .checked_add(envelope_len)
            .ok_or(StoreRefusal::LengthOverflow)?;
        if payload_start > bytes.len() {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        let envelope = ObjectEnvelope::decode(&bytes[8..payload_start], &self.envelope_limits)?;
        if envelope.namespace() != self.namespace {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        let offered =
            u64::try_from(bytes.len() - payload_start).map_err(|_| StoreRefusal::LengthOverflow)?;
        if let Some(maximum) = maximum_payload
            && offered > maximum
        {
            return Err(StoreRefusal::StreamingBudgetExceeded { offered, maximum });
        }
        let object = VerifiedObject::new(envelope, bytes[payload_start..].to_vec())?;
        let reconstructed = object.identity();
        if reconstructed != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed,
            });
        }
        Ok(object)
    }

    /// Advise the Linux page cache about the first page of one pending
    /// immutable key. Callers must establish read scope first. This reveals no
    /// bytes or presence and grants no work credit; a later verified read
    /// establishes all evidence independently.
    #[cfg(target_os = "linux")]
    pub fn advise_first_page(&self, identity: GitOid) {
        bounded_read::advise_first_page(&self.object_path(identity));
    }

    /// Read one verified whole object under the caller's payload budget. The
    /// immutable file's framing is checked before allocating its body; envelope
    /// bytes are independently bounded by the configured envelope profile.
    /// A zero budget accepts only an empty payload. No authority is inferred
    /// from existence, framing, or a size refusal.
    pub fn read_whole_bounded(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<WholeObjectRead, StoreRefusal> {
        let object = self.load_object_within(identity, Some(maximum_payload_bytes))?;
        let placement = self.placement_for(Self::object_envelope_id(&object)?)?;
        Ok(WholeObjectRead { object, placement })
    }

    /// Captures a lightweight metadata fingerprint (`lstat`) of the canonical
    /// backing file currently serving `identity` (compacted segment, live batch
    /// segment, or loose object file). Callers holding a process-local decode
    /// cache validate [`BackingFileStamp::still_matches`] before trusting a
    /// cached payload so missing, parked, compacted, or replaced canonical
    /// files are never masked by stale in-memory hints.
    #[must_use]
    pub fn backing_file_stamp(&self, identity: GitOid) -> Option<BackingFileStamp> {
        if let Ok(Some(loc)) = self.lookup_compacted_location_cached(identity)
            && let Some(stamp) = BackingFileStamp::from_path(loc.segment_path)
        {
            return Some(stamp);
        }
        if let Ok(segments::BatchCacheLookup::Hit(loc)) =
            self.live_batch_segment_location_cached(identity)
            && let Some(stamp) = BackingFileStamp::from_path(loc.segment_path)
        {
            return Some(stamp);
        }
        if let Some(stamp) = BackingFileStamp::from_path(self.object_path(identity)) {
            return Some(stamp);
        }
        self.dedup_pool
            .as_ref()
            .and_then(|pool| pool.backing_file_stamp(identity))
    }

    /// Read one stored object's kind and exact payload length from its
    /// envelope, without reading or hashing the payload (frankengit-8xyq).
    ///
    /// This is NOT a verified read. The envelope must decode under the
    /// configured profile, carry this fabric's namespace and exactly
    /// `identity`, and declare the payload length the file actually holds;
    /// all of that is checked. Whether the payload bytes still match
    /// `identity` is not. A caller that discloses or relies on payload bytes
    /// uses [`Self::read_whole_bounded`], which verifies them.
    pub fn read_header_bounded(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<StoredObjectHeader, StoreRefusal> {
        self.ensure_compacted_index_fresh()?;
        if let Some(loc) = self.lookup_compacted_location_cached(identity)? {
            match self.read_segment_header_at(&loc, identity, maximum_payload_bytes) {
                Ok(header) => return Ok(header),
                Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => return Err(error),
                Err(seg_err) => {
                    match self.read_loose_header_bounded(identity, maximum_payload_bytes) {
                        Ok(repaired) => {
                            self.evict_compacted_object(identity);
                            return Ok(repaired);
                        }
                        Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => {
                            return Err(error);
                        }
                        Err(_) => return Err(seg_err),
                    }
                }
            }
        }
        match self.live_batch_segment_location_cached(identity)? {
            segments::BatchCacheLookup::Hit(loc) => {
                match self.read_segment_header_at(&loc, identity, maximum_payload_bytes) {
                    Ok(header) => return Ok(header),
                    Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => return Err(error),
                    Err(seg_err) => {
                        if matches!(
                            fs::symlink_metadata(&loc.segment_path),
                            Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound
                        ) {
                            self.evict_batch_segment_path(&loc.segment_path);
                            self.ensure_compacted_index_fresh()?;
                            if let Some(compacted_loc) =
                                self.lookup_compacted_location_cached(identity)?
                            {
                                return self.read_segment_header_at(
                                    &compacted_loc,
                                    identity,
                                    maximum_payload_bytes,
                                );
                            }
                        } else {
                            match self.read_loose_header_bounded(identity, maximum_payload_bytes) {
                                Ok(repaired) => {
                                    self.evict_batch_segment_object(identity);
                                    return Ok(repaired);
                                }
                                Err(error @ StoreRefusal::StreamingBudgetExceeded { .. }) => {
                                    return Err(error);
                                }
                                Err(_) => return Err(seg_err),
                            }
                        }
                    }
                }
            }
            segments::BatchCacheLookup::EvictedStale => {
                self.ensure_compacted_index_fresh()?;
                if let Some(compacted_loc) = self.lookup_compacted_location_cached(identity)? {
                    return self.read_segment_header_at(
                        &compacted_loc,
                        identity,
                        maximum_payload_bytes,
                    );
                }
            }
            segments::BatchCacheLookup::Miss => {}
        }
        match self.read_loose_header_bounded(identity, maximum_payload_bytes) {
            Ok(header) => Ok(header),
            Err(StoreRefusal::ObjectAbsent) => {
                match self.read_batch_segment_header_bounded(identity, maximum_payload_bytes) {
                    Ok(header) => Ok(header),
                    Err(StoreRefusal::ObjectAbsent) => {
                        if let Some(pool) = &self.dedup_pool {
                            pool.read_header_bounded(
                                identity,
                                maximum_payload_bytes,
                                self.max_stored_object_bytes,
                                &self.envelope_limits,
                            )
                        } else {
                            Err(StoreRefusal::ObjectAbsent)
                        }
                    }
                    Err(error) => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    fn read_loose_header_bounded(
        &self,
        identity: GitOid,
        maximum_payload_bytes: u64,
    ) -> Result<StoredObjectHeader, StoreRefusal> {
        let (bytes, stored) = bounded_read::read_envelope(
            &self.object_path(identity),
            self.max_stored_object_bytes,
            self.envelope_limits.max_envelope_bytes,
        )?;
        let envelope = ObjectEnvelope::decode(&bytes, &self.envelope_limits)?;
        if envelope.namespace() != self.namespace {
            return Err(StoreRefusal::NamespaceMismatch);
        }
        if envelope.object_identity() != identity {
            return Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed: envelope.object_identity(),
            });
        }
        if envelope.declared_length() != stored {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        if stored > maximum_payload_bytes {
            return Err(StoreRefusal::StreamingBudgetExceeded {
                offered: stored,
                maximum: maximum_payload_bytes,
            });
        }
        Ok(StoredObjectHeader {
            kind: envelope.object_kind(),
            payload_length: stored,
        })
    }

    fn read_bounded(&self, path: &Path) -> Result<Vec<u8>, StoreRefusal> {
        bounded_read::read(path, self.max_stored_object_bytes)
    }

    /// Reads and authenticates a manifest under a caller's narrower byte and
    /// collection bounds. The byte limit is enforced before buffering the
    /// file; it cannot expand the fabric's own stored-object limit.
    pub fn read_manifest_bounded(
        &self,
        identity: SegmentManifestId,
        maximum_bytes: u64,
        limits: &crate::fabric::ManifestLimits,
    ) -> Result<SegmentManifest, StoreRefusal> {
        let bytes = bounded_read::read(
            &self.manifest_path(identity),
            maximum_bytes.min(self.max_stored_object_bytes),
        )?;
        let fabric_limits = self.envelope_limits_to_manifest_limits();
        let limits = crate::fabric::ManifestLimits {
            max_namespace_bytes: limits
                .max_namespace_bytes
                .min(fabric_limits.max_namespace_bytes),
            max_entries: limits.max_entries.min(fabric_limits.max_entries),
            max_placements: limits.max_placements.min(fabric_limits.max_placements),
        };
        SegmentManifest::decode_verified(&bytes, identity, &limits)
    }

    fn fresh_stage(&self) -> Result<StageFile, StoreRefusal> {
        let directory = self.staging_dir();
        self.create_directory(&directory)?;
        self.fresh_stage_prepared()
    }

    fn fresh_stage_prepared(&self) -> Result<StageFile, StoreRefusal> {
        let directory = self.staging_dir();
        // Acquire custody before publishing even an empty stage name. The
        // sweeper takes the exclusive side of this same persistent gate.
        let staging_lease = self.staging_leases.acquire(&self.root, &directory)?;
        for _ in 0..MAX_STAGE_ATTEMPTS {
            let sequence = NEXT_STAGE.fetch_add(1, Ordering::Relaxed);
            let path = directory.join(format!("{}-{sequence:016x}.stage", stage_prefix()));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok(StageFile::new(path, file, staging_lease)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(storage_error(StorageOperation::WriteStage, error)),
            }
        }
        Err(StoreRefusal::StorageIo {
            operation: StorageOperation::WriteStage,
            kind: std::io::ErrorKind::AlreadyExists,
        })
    }

    fn write_object_stage(
        &self,
        object: &VerifiedObject,
    ) -> Result<StageFile, PlacementAttemptError> {
        self.write_object_stage_in(object, false)
    }

    fn write_object_stage_in(
        &self,
        object: &VerifiedObject,
        directories_prepared: bool,
    ) -> Result<StageFile, PlacementAttemptError> {
        let mut stage = self.write_object_stage_unsynced(object, directories_prepared)?;
        stage.sync_all().map_err(|error| {
            PlacementAttemptError::after_write(storage_error(StorageOperation::SyncStage, error))
        })?;
        self.crash_if(LocalCrashPoint::AfterStageSync)
            .map_err(PlacementAttemptError::after_write)?;
        stage.close();
        Ok(stage)
    }

    /// Writes one object's complete staged file and leaves it open and NOT
    /// yet synced. The caller must sync it before linking its immutable name;
    /// a batch uses this to sync many staged files concurrently.
    fn write_object_stage_unsynced(
        &self,
        object: &VerifiedObject,
        directories_prepared: bool,
    ) -> Result<StageFile, PlacementAttemptError> {
        let envelope = object
            .envelope()
            .encode()
            .map_err(|error| PlacementAttemptError::before_write(StoreRefusal::from(error)))?;
        let payload_len = u64::try_from(object.payload().len())
            .map_err(|_| PlacementAttemptError::before_write(StoreRefusal::LengthOverflow))?;
        let total_len =
            8_u64
                .checked_add(u64::try_from(envelope.len()).map_err(|_| {
                    PlacementAttemptError::before_write(StoreRefusal::LengthOverflow)
                })?)
                .and_then(|value| value.checked_add(payload_len))
                .ok_or_else(|| PlacementAttemptError::before_write(StoreRefusal::LengthOverflow))?;
        if total_len > self.max_stored_object_bytes {
            return Err(PlacementAttemptError::before_write(
                StoreRefusal::StoredObjectTooLarge {
                    offered: total_len,
                    maximum: self.max_stored_object_bytes,
                },
            ));
        }
        let envelope_len = u32::try_from(envelope.len())
            .map_err(|_| PlacementAttemptError::before_write(StoreRefusal::LengthOverflow))?;
        let mut stage = if directories_prepared {
            self.fresh_stage_prepared()
        } else {
            self.fresh_stage()
        }
        .map_err(PlacementAttemptError::before_write)?;
        self.crash_if(LocalCrashPoint::BeforeStageWrite)
            .map_err(PlacementAttemptError::before_write)?;
        stage
            .write_all(OBJECT_MAGIC)
            .and_then(|()| stage.write_all(&envelope_len.to_be_bytes()))
            .and_then(|()| stage.write_all(&envelope))
            .and_then(|()| stage.write_all(object.payload()))
            .map_err(|error| {
                PlacementAttemptError::after_write(storage_error(
                    StorageOperation::WriteStage,
                    error,
                ))
            })?;
        self.crash_if(LocalCrashPoint::AfterStageWrite)
            .map_err(PlacementAttemptError::after_write)?;
        Ok(stage)
    }

    fn publish_object_stage(
        &self,
        stage: StageFile,
        object: &VerifiedObject,
    ) -> Result<ImmutableWrite, StoreRefusal> {
        let final_path = self.object_path(object.identity());
        let parent = final_path
            .parent()
            .ok_or(StoreRefusal::MalformedStoredObject)?;
        self.create_directory(parent)?;
        let result = self.link_object_stage(&stage, object)?;
        // A competing batch can link this name before its directory fence.
        // Existing bytes do not prove that the name is durable yet.
        sync_directory(parent)?;
        self.crash_if(LocalCrashPoint::AfterPublishDirectorySync)?;
        self.crash_if(LocalCrashPoint::BeforeStageCleanup)?;
        Ok(result)
    }

    fn link_object_stage(
        &self,
        stage: &StageFile,
        object: &VerifiedObject,
    ) -> Result<ImmutableWrite, StoreRefusal> {
        self.crash_if(LocalCrashPoint::BeforeImmutablePublish)?;
        match fs::hard_link(stage.path(), self.object_path(object.identity())) {
            Ok(()) => {
                self.crash_if(LocalCrashPoint::AfterImmutablePublish)?;
                Ok(ImmutableWrite::Created)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let stored = self.load_object(object.identity())?;
                if stored != *object {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                Ok(ImmutableWrite::AlreadyPresent)
            }
            Err(error) => Err(storage_error(StorageOperation::PublishImmutableBody, error)),
        }
    }

    /// [`Self::link_object_stage`] for a synced stage whose payload is no
    /// longer held: a name that already exists must hold exactly the staged
    /// bytes, which the deterministic envelope encoding makes equivalent to
    /// object equality (frankengit-tz5z).
    fn link_synced_stage(
        &self,
        stage: &StageFile,
        identity: GitOid,
    ) -> Result<ImmutableWrite, StoreRefusal> {
        self.crash_if(LocalCrashPoint::BeforeImmutablePublish)?;
        let final_path = self.object_path(identity);
        match fs::hard_link(stage.path(), &final_path) {
            Ok(()) => {
                self.crash_if(LocalCrashPoint::AfterImmutablePublish)?;
                Ok(ImmutableWrite::Created)
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if !bounded_compare::equal(stage.path(), &final_path, self.max_stored_object_bytes)?
                {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                Ok(ImmutableWrite::AlreadyPresent)
            }
            Err(error) => Err(storage_error(StorageOperation::PublishImmutableBody, error)),
        }
    }

    fn write_immutable_bytes(
        &self,
        final_path: &Path,
        body: &[u8],
        operation: StorageOperation,
    ) -> Result<ImmutableWrite, StoreRefusal> {
        let offered = u64::try_from(body.len()).map_err(|_| StoreRefusal::LengthOverflow)?;
        if offered > self.max_stored_object_bytes {
            return Err(StoreRefusal::StoredObjectTooLarge {
                offered,
                maximum: self.max_stored_object_bytes,
            });
        }
        let parent = final_path
            .parent()
            .ok_or(StoreRefusal::MalformedStoredObject)?;
        self.create_directory(parent)?;
        let mut stage = self.fresh_stage()?;
        self.crash_if(LocalCrashPoint::BeforeStageWrite)?;
        stage
            .write_all(body)
            .map_err(|error| storage_error(StorageOperation::WriteStage, error))?;
        self.crash_if(LocalCrashPoint::AfterStageWrite)?;
        stage
            .sync_all()
            .map_err(|error| storage_error(StorageOperation::SyncStage, error))?;
        self.crash_if(LocalCrashPoint::AfterStageSync)?;
        self.crash_if(LocalCrashPoint::BeforeImmutablePublish)?;
        stage.close();
        let result = match fs::hard_link(stage.path(), final_path) {
            Ok(()) => {
                self.crash_if(LocalCrashPoint::AfterImmutablePublish)?;
                ImmutableWrite::Created
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = self.read_bounded(final_path)?;
                if existing != body {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                ImmutableWrite::AlreadyPresent
            }
            Err(error) => return Err(storage_error(operation, error)),
        };
        // A competing writer can link after create_directory's initial sync
        // and fail before its own fence. Exact bytes alone do not establish
        // durability: manifest and retention retries must sync that name too.
        sync_directory(parent)?;
        self.crash_if(LocalCrashPoint::AfterPublishDirectorySync)?;
        self.crash_if(LocalCrashPoint::BeforeStageCleanup)?;
        Ok(result)
    }

    fn crash_if(&self, point: LocalCrashPoint) -> Result<(), StoreRefusal> {
        if self.crash_point == Some(point) {
            let operation = match point {
                LocalCrashPoint::BeforeStageWrite | LocalCrashPoint::AfterStageWrite => {
                    StorageOperation::WriteStage
                }
                LocalCrashPoint::AfterStageSync => StorageOperation::SyncStage,
                LocalCrashPoint::BeforeImmutablePublish
                | LocalCrashPoint::AfterImmutablePublish => StorageOperation::PublishImmutableBody,
                LocalCrashPoint::AfterPublishDirectorySync => StorageOperation::SyncDirectory,
                LocalCrashPoint::BeforeStageCleanup => StorageOperation::RemoveBody,
            };
            return Err(StoreRefusal::StorageIo {
                operation,
                kind: std::io::ErrorKind::Interrupted,
            });
        }
        Ok(())
    }
}

impl ImmutableObjectFabric for LocalFilesystemFabric {
    fn capabilities(&self) -> FabricCapabilities {
        FabricCapabilities::new(&[
            FabricCapability::ConditionalPutIfAbsent,
            FabricCapability::VerifiedWholeReads,
            FabricCapability::ConditionalDeletion,
        ])
    }

    fn put_if_absent(
        &self,
        object: VerifiedObject,
        admission: PlacementAdmission<'_>,
    ) -> Result<PutIfAbsent, StoreRefusal> {
        // Take custody before any validation that can refuse.  A caller has
        // already carved this grant from its region; returning it explicitly
        // on every pre-reservation refusal keeps an invalid placement request
        // from becoming a resource-accounting leak.
        let (ledger, budget) = admission.into_parts();
        if object.envelope().namespace() != self.namespace {
            let _released = budget.release();
            return Err(StoreRefusal::NamespaceMismatch);
        }
        let placement_identity = match Self::object_envelope_id(&object) {
            Ok(identity) => identity,
            Err(error) => {
                let _released = budget.release();
                return Err(error);
            }
        };
        let placement = match self.placement_for(placement_identity) {
            Ok(placement) => placement,
            Err(error) => {
                let _released = budget.release();
                return Err(error);
            }
        };
        match self.load_existing_for_loose_placement(object.identity()) {
            Ok(Some(existing)) => {
                let _released = budget.release();
                if existing != object {
                    return Err(StoreRefusal::StoredObjectIdentityCollision);
                }
                // Establish our own fence: another writer may have linked a
                // verified loose file, compacted segment, or batch segment
                // whose parent directory still needs a durability fence.
                let path = self.object_path(object.identity());
                if fs::symlink_metadata(&path).is_ok() {
                    sync_directory(path.parent().ok_or(StoreRefusal::MalformedStoredObject)?)?;
                } else if self.lookup_compacted_location(object.identity())?.is_some() {
                    sync_directory(&self.compacted_segments_dir())?;
                } else {
                    sync_directory(&self.batch_segments_dir())?;
                }
                self.crash_if(LocalCrashPoint::AfterPublishDirectorySync)?;
                return Ok(PutIfAbsent::AlreadyPresent {
                    placement,
                    epochs: PublicationState::new(true, false, true),
                });
            }
            Ok(None) => {}
            Err(error) => {
                let _released = budget.release();
                return Err(error);
            }
        }
        let declared_len = match u64::try_from(object.payload().len()) {
            Ok(length) => length,
            Err(_) => {
                let _released = budget.release();
                return Err(StoreRefusal::LengthOverflow);
            }
        };
        let actual =
            ResourceVector::from_grades(&[(Grade::Bytes, declared_len), (Grade::Objects, 1)]);
        if let Some(error) = budget.amount().first_deficit(&actual) {
            let _released = budget.release();
            return Err(StoreRefusal::Resource(error));
        }
        let reservation = ObjectAdmission {
            class: ObjectClass::GitObject,
            declared_len,
            staging: placement_identity,
        };
        let reserved = ledger.reserve::<ObjectAdmissionPermit>(reservation, budget)?;
        if let Err(error) = reserved.can_settle(&actual) {
            let _settled = reserved.abort_unused(AdmissionAbandoned {
                reason: AdmissionAbortReason::QuotaWithdrawn,
            });
            return Err(StoreRefusal::Settlement(error));
        }
        let stage = match self.write_object_stage(&object) {
            Ok(stage) => stage,
            Err(failure) => {
                let spent = if failure.body_write_started {
                    actual
                } else {
                    ResourceVector::ZERO
                };
                settle_admission_abort(
                    reserved,
                    AdmissionAbortReason::PlacementWriteFailed,
                    &spent,
                )?;
                return Err(failure.refusal);
            }
        };
        match self.publish_object_stage(stage, &object) {
            Ok(ImmutableWrite::AlreadyPresent) => {
                settle_admission_abort(reserved, AdmissionAbortReason::Superseded, &actual)?;
                Ok(PutIfAbsent::AlreadyPresent {
                    placement,
                    epochs: PublicationState::new(true, false, true),
                })
            }
            Err(error) => {
                settle_admission_abort(
                    reserved,
                    AdmissionAbortReason::PlacementWriteFailed,
                    &actual,
                )?;
                Err(error)
            }
            Ok(ImmutableWrite::Created) => {
                let strong_identity = payload_identity(&object)?;
                let receipt = AdmittedObject::verified(
                    &reservation,
                    object.identity(),
                    strong_identity,
                    declared_len,
                    StructureVerdict::Verified,
                )?;
                match reserved.commit_internal(receipt, &actual) {
                    Ok(_settled) => Ok(PutIfAbsent::Created {
                        placement,
                        epochs: PublicationState::new(true, false, true),
                    }),
                    Err(refused) => {
                        let error = refused.error();
                        let reservation = refused.into_obligation();
                        settle_admission_abort(
                            reservation,
                            AdmissionAbortReason::PlacementWriteFailed,
                            &actual,
                        )?;
                        Err(StoreRefusal::Settlement(error))
                    }
                }
            }
        }
    }

    fn read_whole(&self, identity: GitOid) -> Result<WholeObjectRead, StoreRefusal> {
        let object = self.load_object(identity)?;
        let placement = self.placement_for(Self::object_envelope_id(&object)?)?;
        Ok(WholeObjectRead { object, placement })
    }

    fn read_range_verified(
        &self,
        identity: GitOid,
        range: ObjectRange,
    ) -> Result<VerifiedRangeRead, StoreRefusal> {
        let whole = self.read_whole(identity)?;
        let full_len = u64::try_from(whole.object.payload().len())
            .map_err(|_| StoreRefusal::LengthOverflow)?;
        if range.offset() != 0 || range.length() != full_len {
            return Err(StoreRefusal::PartialRangeUnverified);
        }
        Ok(VerifiedRangeRead {
            object_identity: identity,
            range,
            bytes: whole.object.payload().to_vec(),
            placement: whole.placement,
        })
    }

    fn write_manifest(
        &self,
        manifest: &SegmentManifest,
    ) -> Result<SegmentManifestId, StoreRefusal> {
        let identity = manifest.identity()?;
        let body = manifest.encode()?;
        let _outcome = self.write_immutable_bytes(
            &self.manifest_path(identity),
            &body,
            StorageOperation::PublishImmutableBody,
        )?;
        Ok(identity)
    }

    fn read_manifest(&self, identity: SegmentManifestId) -> Result<SegmentManifest, StoreRefusal> {
        let bytes = self.read_bounded(&self.manifest_path(identity))?;
        SegmentManifest::decode_verified(
            &bytes,
            identity,
            &self.envelope_limits_to_manifest_limits(),
        )
    }

    fn publish_retention_root<R: AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        proposal: &RetentionRootProposal,
    ) -> Result<PublicationState, StoreRefusal> {
        registry.revalidate_root(proposal)?;
        let body = proposal.canonical_bytes()?;
        let _body = self.write_immutable_bytes(
            &self.retention_body_path(proposal.retention_root()),
            &body,
            StorageOperation::PublishRetentionBody,
        )?;
        let pointer = retention_pointer(proposal.retention_root());
        let _root = self.write_immutable_bytes(
            &self.retention_root_path(proposal),
            &pointer,
            StorageOperation::PublishRetentionRoot,
        )?;
        Ok(PublicationState::new(true, true, true))
    }

    fn delete_if_unretained<R: AuthenticatedRetentionRegistry>(
        &self,
        registry: &R,
        identity: GitOid,
    ) -> Result<DeletionReceipt, StoreRefusal> {
        registry.permits_placement_deletion(identity)?;
        let path = self.object_path(identity);
        let parent = path.parent().ok_or(StoreRefusal::MalformedStoredObject)?;
        // Recheck after authority callbacks, not just during inventory: a
        // substituted managed parent must not route the unlink outside this
        // fabric. Missing parents already establish an absent placement.
        if !self.managed_directory_exists(parent, StorageOperation::RemoveBody)? {
            return Ok(DeletionReceipt::AlreadyAbsent);
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(DeletionReceipt::Deleted),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(DeletionReceipt::AlreadyAbsent)
            }
            Err(error) => Err(storage_error(StorageOperation::RemoveBody, error)),
        }
    }
}

impl RuntimeImmutableObjectFabric for LocalFilesystemFabric {
    async fn open_verified_stream(
        &self,
        cx: &Cx,
        identity: GitOid,
        budget: VerifiedStreamBudget,
    ) -> Outcome<VerifiedObjectStream, StoreRefusal> {
        if let Some(outcome) = checkpoint_outcome(cx) {
            return outcome;
        }
        let fabric = self.clone();
        let mut task = match cx
            .spawn_blocking(move |child_cx| blocking_read_outcome(&child_cx, &fabric, identity))
        {
            Ok(task) => task,
            Err(_) => return Outcome::Err(StoreRefusal::RuntimeSpawnUnavailable),
        };
        match task.join(cx).await {
            Ok(Outcome::Ok(whole)) => {
                if let Some(outcome) = checkpoint_outcome(cx) {
                    return outcome;
                }
                match VerifiedObjectStream::new(whole, budget) {
                    Ok(stream) => Outcome::Ok(stream),
                    Err(error) => Outcome::Err(error),
                }
            }
            Ok(Outcome::Err(error)) => Outcome::Err(error),
            Ok(Outcome::Cancelled(reason)) | Err(JoinError::Cancelled(reason)) => {
                Outcome::Cancelled(reason)
            }
            Ok(Outcome::Panicked(payload)) | Err(JoinError::Panicked(payload)) => {
                Outcome::Panicked(payload)
            }
            Err(JoinError::PolledAfterCompletion) => {
                Outcome::Err(StoreRefusal::RuntimeJoinConsumed)
            }
        }
    }
}

/// Reads one object in the blocking region without collapsing runtime state.
///
/// A blocking child can observe cancellation before it starts storage work. It
/// must return that `Outcome::Cancelled` to the joiner; encoding it in a
/// `Result` would falsely describe cancellation as a `StoreRefusal`.
fn blocking_read_outcome<Caps>(
    cx: &Cx<Caps>,
    fabric: &LocalFilesystemFabric,
    identity: GitOid,
) -> Outcome<WholeObjectRead, StoreRefusal> {
    if let Some(outcome) = checkpoint_outcome(cx) {
        return outcome;
    }
    match fabric.read_whole(identity) {
        Ok(whole) => Outcome::Ok(whole),
        Err(error) => Outcome::Err(error),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ImmutableWrite {
    Created,
    AlreadyPresent,
}

#[derive(Debug)]
struct PlacementAttemptError {
    refusal: StoreRefusal,
    body_write_started: bool,
}

impl PlacementAttemptError {
    const fn before_write(refusal: StoreRefusal) -> Self {
        Self {
            refusal,
            body_write_started: false,
        }
    }

    const fn after_write(refusal: StoreRefusal) -> Self {
        Self {
            refusal,
            body_write_started: true,
        }
    }
}

/// Reuse only the commitment carried by an immutable, fully verified body.
/// `VerifiedObject::new` already checked this exact domain/codec commitment,
/// length and native OID. Its owned payload cannot change through its API.
/// This is not a disk read or a substitute for any source/custody verification.
fn payload_identity(object: &VerifiedObject) -> Result<Digest, StoreRefusal> {
    let algorithm = fgit_crypto::IdentityDomain::GitPayloadCommitment.algorithm();
    let bytes = DigestBytes::try_new(&object.envelope().payload_commitment())?;
    Digest::new_checked(algorithm.id(), bytes, algorithm.digest_len()).map_err(StoreRefusal::from)
}

fn settle_admission_abort(
    reserved: ReservedObligation<ObjectAdmissionPermit>,
    reason: AdmissionAbortReason,
    spent: &ResourceVector,
) -> Result<(), StoreRefusal> {
    match reserved.abort(AdmissionAbandoned { reason }, spent) {
        Ok(_settled) => Ok(()),
        Err(refused) => {
            let error = refused.error();
            let reservation = refused.into_obligation();
            let _settled = reservation.abort_unused(AdmissionAbandoned { reason });
            Err(StoreRefusal::Settlement(error))
        }
    }
}

fn retention_pointer(root: Digest) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(2 + root.bytes().len());
    bytes.extend_from_slice(&root.algorithm().code_point().to_be_bytes());
    bytes.extend_from_slice(root.bytes().as_bytes());
    bytes
}

fn digest_key(digest: Digest) -> String {
    let mut key = hex(&digest.algorithm().code_point().to_be_bytes());
    key.push_str(&hex(digest.bytes().as_bytes()));
    key
}

fn internal_key(identity: &fgit_types::InternalObjectId) -> String {
    let mut key = hex(&identity.algorithm().code_point().to_be_bytes());
    key.push('-');
    key.push_str(&hex(&identity.codec_version().major().to_be_bytes()));
    key.push('-');
    key.push_str(&hex(&identity.codec_version().minor().to_be_bytes()));
    key.push('-');
    key.push_str(&hex(identity.digest().as_bytes()));
    key
}

fn storage_error(operation: StorageOperation, error: std::io::Error) -> StoreRefusal {
    StoreRefusal::StorageIo {
        operation,
        kind: error.kind(),
    }
}

/// Lists the store-root-bounded directory chain that a new descendant must sync.
///
/// Callers sync this list in reverse so the leaf reaches stable storage before
/// every parent directory entry up to the configured store root.
fn directory_chain(root: &Path, directory: &Path) -> Result<Vec<PathBuf>, StoreRefusal> {
    let relative = directory
        .strip_prefix(root)
        .map_err(|_| StoreRefusal::MalformedStoredObject)?;
    let mut directories = Vec::with_capacity(relative.components().count().saturating_add(1));
    let mut current = root.to_path_buf();
    directories.push(current.clone());
    for component in relative.components() {
        match component {
            Component::Normal(segment) => {
                current.push(segment);
                directories.push(current.clone());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StoreRefusal::MalformedStoredObject);
            }
        }
    }
    Ok(directories)
}

/// Bounded streaming iterator over untrusted loose physical object files
/// under one fabric namespace (`frankengit-epic-zy8q.40`).
pub struct PhysicalObjectPageStream {
    entries: Option<fs::ReadDir>,
    format: fgit_types::GitHashAlgorithm,
    page_cap: usize,
}

impl PhysicalObjectPageStream {
    /// Returns the next `GitOid`-sorted chunk of up to `page_cap` loose objects,
    /// or `Ok(None)` once the directory has been completely scanned.
    pub fn next_page(&mut self) -> Result<Option<Vec<(GitOid, u64)>>, StoreRefusal> {
        let Some(entries) = self.entries.as_mut() else {
            return Ok(None);
        };
        let mut page = Vec::with_capacity(self.page_cap.min(4096));
        for entry in entries.by_ref() {
            let entry = entry.map_err(|error| storage_error(StorageOperation::ReadBody, error))?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(oid) = GitOid::from_hex(self.format, &name) else {
                continue;
            };
            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(storage_error(StorageOperation::ReadBody, error)),
            };
            if !metadata.file_type().is_file() {
                continue;
            }
            page.push((oid, metadata.len()));
            if page.len() >= self.page_cap {
                page.sort_by_key(|(oid, _)| *oid);
                page.dedup_by_key(|(oid, _)| *oid);
                return Ok(Some(page));
            }
        }
        self.entries = None;
        if page.is_empty() {
            Ok(None)
        } else {
            page.sort_by_key(|(oid, _)| *oid);
            page.dedup_by_key(|(oid, _)| *oid);
            Ok(Some(page))
        }
    }
}

pub(crate) fn sync_directory(directory: &Path) -> Result<(), StoreRefusal> {
    File::open(directory)
        .and_then(|file| file.sync_all())
        .map_err(|error| storage_error(StorageOperation::SyncDirectory, error))
}

/// Safely removes all files and empty subdirectories inside a fabric-managed
/// directory `dir` without following symlinks, returning `(files_removed, bytes_reclaimed)`.
pub(super) fn purge_managed_dir_contents(
    dir: &Path,
    live: &mut impl FnMut() -> bool,
) -> Result<(u64, u64), StoreRefusal> {
    purge_managed_dir_contents_depth(dir, 0, live)
}

fn purge_managed_dir_contents_depth(
    dir: &Path,
    depth: usize,
    live: &mut impl FnMut() -> bool,
) -> Result<(u64, u64), StoreRefusal> {
    const MAX_DEPTH: usize = 16;
    if depth > MAX_DEPTH {
        return Err(StoreRefusal::MalformedStoredObject);
    }
    if !live() {
        return Err(StoreRefusal::RuntimeCheckpointRejected);
    }
    let meta = match fs::symlink_metadata(dir) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(storage_error(StorageOperation::RemoveBody, error)),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(StoreRefusal::MalformedStoredObject);
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(storage_error(StorageOperation::RemoveBody, error)),
    };
    let mut files_removed = 0_u64;
    let mut bytes_reclaimed = 0_u64;
    for entry in entries {
        if !live() {
            return Err(StoreRefusal::RuntimeCheckpointRejected);
        }
        let entry = entry.map_err(|error| storage_error(StorageOperation::RemoveBody, error))?;
        let path = entry.path();
        let child_meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(storage_error(StorageOperation::RemoveBody, error)),
        };
        if child_meta.file_type().is_symlink() {
            return Err(StoreRefusal::MalformedStoredObject);
        }
        if child_meta.file_type().is_dir() {
            let (f, b) = purge_managed_dir_contents_depth(&path, depth + 1, live)?;
            files_removed = files_removed.saturating_add(f);
            bytes_reclaimed = bytes_reclaimed.saturating_add(b);
            match fs::remove_dir(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(storage_error(StorageOperation::RemoveBody, error)),
            }
        } else if child_meta.file_type().is_file() {
            let len = child_meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    files_removed = files_removed.saturating_add(1);
                    bytes_reclaimed = bytes_reclaimed.saturating_add(len);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(storage_error(StorageOperation::RemoveBody, error)),
            }
        }
    }
    sync_directory(dir)?;
    Ok((files_removed, bytes_reclaimed))
}

pub(crate) fn hex(source: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(source.len().saturating_mul(2));
    for byte in source {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn decode_lowercase_hex(encoded: &str) -> Option<Vec<u8>> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

impl LocalFilesystemFabric {
    const fn envelope_limits_to_manifest_limits(&self) -> crate::fabric::ManifestLimits {
        crate::fabric::ManifestLimits {
            max_namespace_bytes: self.envelope_limits.max_namespace_bytes,
            max_entries: self.envelope_limits.max_records,
            max_placements: self.envelope_limits.max_records,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use asupersync::runtime::RuntimeBuilder;
    use asupersync::{Budget, CancelKind, Cx, Outcome};
    use fgit_resource::{LeakDisposition, ObligationLedger, RegionCloseOutcome, RegionId};
    use fgit_types::{
        DigestAlgorithmId, DigestBytes, GitHashAlgorithm, PublicationEpoch,
        RepositoryAuthorityHeadId,
    };

    use super::*;

    static NEXT_TEST_ROOT: AtomicU64 = AtomicU64::new(1);

    struct TestRoot(PathBuf);

    impl TestRoot {
        fn new() -> Self {
            let sequence = NEXT_TEST_ROOT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "frankengit-object-fabric-local-{}-{sequence}",
                std::process::id()
            ));
            Self(path)
        }

        fn path(&self) -> PathBuf {
            self.0.clone()
        }
    }

    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _cleanup = fs::remove_dir_all(&self.0);
        }
    }

    struct AllowDeletion;

    impl AuthenticatedRetentionRegistry for AllowDeletion {
        fn revalidate_root(&self, _proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
            Ok(())
        }

        fn permits_placement_deletion(&self, _object: GitOid) -> Result<(), StoreRefusal> {
            Ok(())
        }
    }

    struct RejectRetention;

    impl AuthenticatedRetentionRegistry for RejectRetention {
        fn revalidate_root(&self, _proposal: &RetentionRootProposal) -> Result<(), StoreRefusal> {
            Err(StoreRefusal::RetentionRevalidationFailed)
        }

        fn permits_placement_deletion(&self, _object: GitOid) -> Result<(), StoreRefusal> {
            Err(StoreRefusal::DeletionRetained)
        }
    }

    fn limits() -> SegmentLimits {
        SegmentLimits {
            max_segment_bytes: 4096,
            max_records: 16,
            max_namespace_bytes: 16,
            max_object_identity_bytes: 32,
            max_envelope_bytes: 256,
            max_record_bytes: 512,
        }
    }

    fn fabric(root: PathBuf) -> LocalFilesystemFabric {
        LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            root,
            vec![b'n'],
            OpaqueHandle::new(b"rack-a").expect("test failure domain must fit"),
            OpaqueHandle::new(b"key-a").expect("test key dependency must fit"),
            4096,
            limits(),
        ))
        .expect("test fabric must open")
    }

    fn fabric_with_crash(root: PathBuf, point: LocalCrashPoint) -> LocalFilesystemFabric {
        LocalFilesystemFabric::open(
            LocalFilesystemConfig::new(
                root,
                vec![b'n'],
                OpaqueHandle::new(b"rack-a").expect("test failure domain must fit"),
                OpaqueHandle::new(b"key-a").expect("test key dependency must fit"),
                4096,
                limits(),
            )
            .with_crash_injection(point),
        )
        .expect("fault-injected test fabric must open")
    }

    fn assert_staging_is_empty(fabric: &LocalFilesystemFabric) {
        assert_eq!(
            fs::read_dir(fabric.staging_dir())
                .expect("local staging directory must remain readable")
                .count(),
            0,
            "a returned failure must release its staging file instead of growing the placement volume"
        );
    }

    #[test]
    fn newly_created_nested_directories_sync_a_chain_bounded_by_store_root() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let namespace = fabric.objects_dir().join("namespace");
        let leaf = namespace.join("algorithm");
        let expected_chain = vec![
            fabric.root().to_path_buf(),
            fabric.objects_dir(),
            namespace.clone(),
            leaf.clone(),
        ];
        assert_eq!(
            directory_chain(fabric.root(), &leaf)
                .expect("object descendants must stay beneath the store root"),
            expected_chain
        );

        fabric
            .create_directory(&leaf)
            .expect("new nested object directory must be made durable through the store root");
        assert!(namespace.is_dir());
        assert!(leaf.is_dir());
    }

    /// The batch form creates exactly what the general form creates. It only
    /// skips syncing a directory that already existed (frankengit-pc9g).
    #[test]
    fn batch_directory_creation_creates_missing_chains_and_accepts_existing_directories() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let leaf = fabric.objects_dir().join("namespace").join("algorithm");
        fabric
            .create_directory_for_batch(&leaf)
            .expect("a missing nested object directory is created");
        assert!(leaf.is_dir());
        fabric
            .create_directory_for_batch(&leaf)
            .expect("an existing object directory is accepted");
        fabric
            .create_directory_for_batch(&fabric.staging_dir())
            .expect("the staging directory created at open is accepted");
        let file = leaf.join("not-a-directory");
        fs::write(&file, b"x").expect("fixture file writes");
        assert!(matches!(
            fabric.create_directory_for_batch(&file),
            Err(StoreRefusal::StorageIo {
                operation: StorageOperation::CreateDirectory,
                kind: std::io::ErrorKind::AlreadyExists,
            })
        ));
    }

    #[test]
    fn directory_sync_chain_refuses_a_path_outside_the_store_root() {
        let root = TestRoot::new();
        let store_root = root.path().join("store");
        let outside = root.path().join("outside");
        assert_eq!(
            directory_chain(&store_root, &outside),
            Err(StoreRefusal::MalformedStoredObject)
        );
    }

    fn object(payload: &[u8]) -> VerifiedObject {
        object_in_namespace(b"n", payload)
    }

    fn object_in_namespace(namespace: &[u8], payload: &[u8]) -> VerifiedObject {
        let native = fgit_crypto::git_object_id(
            GitHashAlgorithm::Sha1,
            fgit_crypto::GitObjectKind::Blob,
            payload,
        );
        let commitment = fgit_crypto::git_payload_commitment(
            fgit_crypto::GitObjectKind::Blob,
            payload,
            CANONICAL_CODEC_VERSION,
        );
        let mut commitment_bytes = [0; 32];
        commitment_bytes.copy_from_slice(commitment.digest().as_bytes());
        let envelope = ObjectEnvelope::new(
            namespace.to_vec(),
            native,
            ObjectKind::Blob,
            u64::try_from(payload.len()).expect("test payload length must fit"),
            commitment_bytes,
            b"raw".to_vec(),
            [7; 32],
            None,
            &limits(),
        )
        .expect("test envelope must be valid");
        VerifiedObject::new(envelope, payload.to_vec()).expect("test object must verify")
    }

    // The former local admission calculation, kept as an independent rehash
    // oracle. The reference backend retains this same production calculation.
    fn legacy_payload_identity(kind: ObjectKind, payload: &[u8]) -> Digest {
        let kind = match kind {
            ObjectKind::Commit => fgit_crypto::GitObjectKind::Commit,
            ObjectKind::Tree => fgit_crypto::GitObjectKind::Tree,
            ObjectKind::Blob => fgit_crypto::GitObjectKind::Blob,
            ObjectKind::Tag => fgit_crypto::GitObjectKind::Tag,
            ObjectKind::Internal => panic!("not a native object kind"),
        };
        let identity = fgit_crypto::git_payload_commitment(kind, payload, CANONICAL_CODEC_VERSION);
        Digest::new(identity.algorithm(), *identity.digest())
    }

    fn native_kinds() -> [(ObjectKind, fgit_crypto::GitObjectKind); 4] {
        [
            (ObjectKind::Commit, fgit_crypto::GitObjectKind::Commit),
            (ObjectKind::Tree, fgit_crypto::GitObjectKind::Tree),
            (ObjectKind::Blob, fgit_crypto::GitObjectKind::Blob),
            (ObjectKind::Tag, fgit_crypto::GitObjectKind::Tag),
        ]
    }

    fn admission_envelope(
        identity: GitOid,
        kind: ObjectKind,
        length: u64,
        commitment: [u8; 32],
    ) -> ObjectEnvelope {
        ObjectEnvelope::new(
            b"n".to_vec(),
            identity,
            kind,
            length,
            commitment,
            b"raw".to_vec(),
            commitment,
            None,
            &SegmentLimits::default(),
        )
        .unwrap()
    }

    #[test]
    fn verified_commitment_reuse_preserves_full_algorithm_tagged_admission_evidence() {
        let mut random = 0x4f62_510a_7c93_a84d_u64;
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            for (kind, crypto_kind) in native_kinds() {
                for length in [0, 1, 55, 56, 63, 64, 65, 4096, 65_537] {
                    let payload: Vec<_> = (0..length)
                        .map(|_| {
                            random ^= random << 13;
                            random ^= random >> 7;
                            random ^= random << 17;
                            random as u8
                        })
                        .collect();
                    let native = fgit_crypto::git_object_id(format, crypto_kind, &payload);
                    let legacy = legacy_payload_identity(kind, &payload);
                    let commitment = legacy.bytes().as_bytes().try_into().unwrap();
                    let envelope = admission_envelope(native, kind, length as u64, commitment);
                    let object = VerifiedObject::new(envelope, payload).unwrap();
                    let reservation = ObjectAdmission {
                        class: ObjectClass::GitObject,
                        declared_len: length as u64,
                        staging: LocalFilesystemFabric::object_envelope_id(&object).unwrap(),
                    };
                    let expected = AdmittedObject::verified(
                        &reservation,
                        native,
                        legacy,
                        length as u64,
                        StructureVerdict::Verified,
                    )
                    .unwrap();
                    let actual = AdmittedObject::verified(
                        &reservation,
                        object.identity(),
                        payload_identity(&object).unwrap(),
                        object.payload().len() as u64,
                        StructureVerdict::Verified,
                    )
                    .unwrap();
                    assert_eq!(actual, expected, "{format:?}/{kind:?}/{length}");
                    assert_eq!(actual.strong_digest().algorithm(), legacy.algorithm());
                    assert_eq!(payload_identity(&object.clone()).unwrap(), legacy);
                    // These are fabric identity/receipt cases, not claims that
                    // arbitrary random commit/tree bodies form a valid graph.
                }
            }
        }
    }

    #[test]
    fn verified_commitment_producer_remains_byte_identical_to_the_current_v1_contract() {
        use crate::{CryptoDigest, DigestAlgorithm};
        assert_eq!(CANONICAL_CODEC_VERSION, fgit_types::CodecVersion::new(1, 0));
        for (kind, crypto_kind) in native_kinds() {
            for payload in [b"".as_slice(), b"payload\0with\xffexact bytes".as_slice()] {
                let original = fgit_crypto::git_payload_commitment(
                    crypto_kind,
                    payload,
                    fgit_types::CodecVersion::new(1, 0),
                );
                assert_eq!(
                    CryptoDigest
                        .payload_commitment(kind, payload)
                        .unwrap()
                        .as_slice(),
                    original.digest().as_bytes()
                );
            }
        }
    }

    #[test]
    fn verified_commitment_reuse_cannot_admit_unverified_payload_domain_native_or_length() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            for (kind, crypto_kind) in native_kinds() {
                let payload = b"same length untrusted bytes";
                let identity = fgit_crypto::git_object_id(format, crypto_kind, payload);
                let strong = legacy_payload_identity(kind, payload);
                let commitment = strong.bytes().as_bytes().try_into().unwrap();
                let valid = admission_envelope(identity, kind, payload.len() as u64, commitment);
                assert!(VerifiedObject::new(valid, payload.to_vec()).is_ok());

                let mut changed = payload.to_vec();
                changed[0] ^= 1;
                assert_eq!(
                    VerifiedObject::new(
                        admission_envelope(identity, kind, payload.len() as u64, commitment),
                        changed,
                    ),
                    Err(StoreRefusal::PayloadCommitmentMismatch)
                );
                let other_domain = fgit_crypto::internal_object_id(
                    fgit_crypto::IdentityDomain::ObjectEnvelope,
                    ENVELOPE_SCHEMA,
                    CANONICAL_CODEC_VERSION,
                    payload,
                );
                let other_commitment = other_domain.digest().as_bytes().try_into().unwrap();
                assert_eq!(
                    VerifiedObject::new(
                        admission_envelope(identity, kind, payload.len() as u64, other_commitment),
                        payload.to_vec(),
                    ),
                    Err(StoreRefusal::PayloadCommitmentMismatch)
                );
                let other_kind = if kind == ObjectKind::Blob {
                    ObjectKind::Tag
                } else {
                    ObjectKind::Blob
                };
                assert_eq!(
                    VerifiedObject::new(
                        admission_envelope(identity, other_kind, payload.len() as u64, commitment),
                        payload.to_vec(),
                    ),
                    Err(StoreRefusal::PayloadCommitmentMismatch)
                );
                let other_native = fgit_crypto::git_object_id(format, crypto_kind, b"another body");
                assert_eq!(
                    VerifiedObject::new(
                        admission_envelope(other_native, kind, payload.len() as u64, commitment),
                        payload.to_vec(),
                    ),
                    Err(StoreRefusal::NativeObjectIdentityMismatch)
                );
                assert_eq!(
                    VerifiedObject::new(
                        admission_envelope(identity, kind, payload.len() as u64 + 1, commitment),
                        payload.to_vec(),
                    ),
                    Err(StoreRefusal::PayloadCommitmentMismatch)
                );
            }
        }
    }

    #[test]
    fn verified_commitment_reuse_keeps_single_and_batch_framing_reopen_and_retry_identical() {
        for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
            let single_root = TestRoot::new();
            let batch_root = TestRoot::new();
            let single = fabric(single_root.path());
            let batch = fabric(batch_root.path());
            let mut objects: Vec<_> = native_kinds()
                .into_iter()
                .map(|(kind, crypto_kind)| {
                    let payload = format!("exact {kind:?} payload").into_bytes();
                    let identity = fgit_crypto::git_object_id(format, crypto_kind, &payload);
                    let strong = legacy_payload_identity(kind, &payload);
                    let commitment = strong.bytes().as_bytes().try_into().unwrap();
                    VerifiedObject::new(
                        admission_envelope(identity, kind, payload.len() as u64, commitment),
                        payload,
                    )
                    .unwrap()
                })
                .collect();
            objects.sort_by_key(VerifiedObject::identity);
            let singles = ledger();
            for object in &objects {
                assert!(matches!(
                    single
                        .put_if_absent(object.clone(), admission(&singles, object))
                        .unwrap(),
                    PutIfAbsent::Created { .. }
                ));
            }
            assert_quiescent(singles);
            let batches = ledger();
            let bytes = objects
                .iter()
                .map(|object| object.payload().len() as u64)
                .sum();
            let grant = batches
                .grant(ResourceVector::from_grades(&[
                    (Grade::Bytes, bytes),
                    (Grade::Objects, objects.len() as u64),
                ]))
                .unwrap();
            assert!(
                batch
                    .put_batch_if_absent(
                        &objects,
                        PlacementAdmission::new(&batches, grant),
                        &mut || true,
                    )
                    .unwrap()
                    .iter()
                    .all(|outcome| matches!(outcome, PutIfAbsent::Created { .. }))
            );
            assert_quiescent(batches);
            let reopened = fabric(batch_root.path());
            let retries = ledger();
            for object in &objects {
                // Original FGOB encoding, independent of either write path.
                let envelope = object.envelope().encode().unwrap();
                let mut expected = b"FGOB".to_vec();
                expected.extend_from_slice(&(envelope.len() as u32).to_be_bytes());
                expected.extend_from_slice(&envelope);
                expected.extend_from_slice(object.payload());
                assert_eq!(
                    fs::read(single.object_path(object.identity())).unwrap(),
                    expected
                );
                assert_eq!(
                    fs::read(batch.object_path(object.identity())).unwrap(),
                    expected
                );
                assert_eq!(
                    reopened.read_whole(object.identity()).unwrap().object,
                    *object
                );
                assert!(matches!(
                    reopened
                        .put_if_absent(object.clone(), admission(&retries, object))
                        .unwrap(),
                    PutIfAbsent::AlreadyPresent { .. }
                ));
                assert_eq!(
                    fs::read(reopened.object_path(object.identity())).unwrap(),
                    expected
                );
            }
            assert_quiescent(retries);
            assert_staging_is_empty(&single);
            assert_staging_is_empty(&reopened);
        }
    }

    fn ledger() -> ObligationLedger {
        ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            ResourceVector::from_grades(&[(Grade::Bytes, 4096), (Grade::Objects, 16)]),
        )
    }

    fn admission<'a>(
        ledger: &'a ObligationLedger,
        object: &VerifiedObject,
    ) -> PlacementAdmission<'a> {
        let grant = ledger
            .grant(ResourceVector::from_grades(&[
                (
                    Grade::Bytes,
                    u64::try_from(object.payload().len()).expect("test length must fit"),
                ),
                (Grade::Objects, 1),
            ]))
            .expect("test grant must succeed");
        PlacementAdmission::new(ledger, grant)
    }

    fn assert_quiescent(ledger: ObligationLedger) {
        assert!(matches!(ledger.close(), RegionCloseOutcome::Quiescent(_)));
    }

    /// A crashed process's stage files never refuse the next process's
    /// placements. The sequence restarts with every process and residue is
    /// never reclaimed; with bare sequence names, a predecessor that died with
    /// `MAX_STAGE_ATTEMPTS` or more files staged refused every placement after
    /// a restart (frankengit-tz5z). The residue here is what such a process
    /// left, under the sequences this process's counter hands out next.
    #[test]
    fn a_dead_process_staging_residue_does_not_refuse_placement() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        fabric.create_directory(&fabric.staging_dir()).unwrap();
        let residue = 2 * MAX_STAGE_ATTEMPTS;
        let next = NEXT_STAGE.load(Ordering::Relaxed);
        for sequence in next..next + residue {
            fs::write(
                fabric.staging_dir().join(format!("{sequence:016x}.stage")),
                b"residue",
            )
            .unwrap();
        }
        let object = object(b"placed after a crash");
        let ledger = ledger();
        let outcome = fabric
            .put_if_absent(object.clone(), admission(&ledger, &object))
            .unwrap();
        assert!(matches!(outcome, PutIfAbsent::Created { .. }));
        assert_quiescent(ledger);
        assert_eq!(fabric.read_whole(object.identity()).unwrap().object, object);
        // The residue stays: nothing here proves its writer is gone.
        assert_eq!(
            fs::read_dir(fabric.staging_dir()).unwrap().count(),
            usize::try_from(residue).unwrap()
        );
    }

    #[test]
    fn local_put_reads_whole_and_refuses_uncommitted_subranges() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object(b"payload");
        let ledger = ledger();
        let outcome = fabric
            .put_if_absent(object.clone(), admission(&ledger, &object))
            .expect("local placement must succeed");
        assert!(matches!(outcome, PutIfAbsent::Created { .. }));
        let whole = fabric
            .read_whole(object.identity())
            .expect("exact whole read must verify");
        assert_eq!(whole.object, object);
        let full = ObjectRange::new(
            0,
            u64::try_from(whole.object.payload().len()).expect("test length must fit"),
            u64::try_from(whole.object.payload().len()).expect("test length must fit"),
        )
        .expect("full range must be valid");
        assert_eq!(
            fabric
                .read_range_verified(whole.object.identity(), full)
                .expect("whole-object range is verified")
                .bytes,
            b"payload"
        );
        let partial = ObjectRange::new(1, 1, 7).expect("partial range bounds must be valid");
        assert_eq!(
            fabric.read_range_verified(whole.object.identity(), partial),
            Err(StoreRefusal::PartialRangeUnverified)
        );
        assert_quiescent(ledger);
    }

    #[test]
    fn header_read_reports_kind_and_exact_length_and_refuses_files_that_disagree() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let stored = object(b"payload");
        let other = object(b"another payload");
        let placements = ledger();
        for placed in [&stored, &other] {
            fabric
                .put_if_absent(placed.clone(), admission(&placements, placed))
                .expect("local placement must succeed");
        }
        assert_quiescent(placements);
        let identity = stored.identity();
        let path = fabric.object_path(identity);
        let original = fs::read(&path).expect("stored object reads");
        let header = StoredObjectHeader {
            kind: ObjectKind::Blob,
            payload_length: 7,
        };
        assert_eq!(fabric.read_header_bounded(identity, 7), Ok(header));
        assert_eq!(
            fabric.read_header_bounded(identity, 6),
            Err(StoreRefusal::StreamingBudgetExceeded {
                offered: 7,
                maximum: 6
            })
        );
        let absent = object(b"never stored").identity();
        assert_eq!(
            fabric.read_header_bounded(absent, 4096),
            Err(StoreRefusal::ObjectAbsent)
        );

        // The payload is neither read nor hashed: a flipped payload byte still
        // yields the envelope's header, and only the verified read refuses it.
        let mut flipped = original.clone();
        *flipped.last_mut().expect("stored object has a payload") ^= 0x01;
        fs::write(&path, &flipped).expect("payload flip writes");
        assert_eq!(fabric.read_header_bounded(identity, 7), Ok(header));
        assert!(fabric.read_whole_bounded(identity, 7).is_err());

        // A file whose length disagrees with its envelope is malformed.
        fs::write(&path, &original[..original.len() - 1]).expect("truncation writes");
        assert_eq!(
            fabric.read_header_bounded(identity, 4096),
            Err(StoreRefusal::MalformedStoredObject)
        );
        let mut grown = original.clone();
        grown.push(0);
        fs::write(&path, &grown).expect("growth writes");
        assert_eq!(
            fabric.read_header_bounded(identity, 4096),
            Err(StoreRefusal::MalformedStoredObject)
        );
        fs::write(&path, &original[..6]).expect("prefix truncation writes");
        assert_eq!(
            fabric.read_header_bounded(identity, 4096),
            Err(StoreRefusal::MalformedStoredObject)
        );

        // Another object's file under this name names the other identity.
        fs::copy(fabric.object_path(other.identity()), &path).expect("misplaced file copies");
        assert_eq!(
            fabric.read_header_bounded(identity, 4096),
            Err(StoreRefusal::StoredObjectReconstructionMismatch {
                requested: identity,
                reconstructed: other.identity(),
            })
        );

        // The same object stored under another namespace is not this fabric's.
        let foreign_root = TestRoot::new();
        let foreign = LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            foreign_root.path(),
            vec![b'm'],
            OpaqueHandle::new(b"rack-a").expect("test failure domain must fit"),
            OpaqueHandle::new(b"key-a").expect("test key dependency must fit"),
            4096,
            limits(),
        ))
        .expect("foreign test fabric must open");
        let foreign_object = object_in_namespace(b"m", b"payload");
        let foreign_placements = ledger();
        foreign
            .put_if_absent(
                foreign_object.clone(),
                admission(&foreign_placements, &foreign_object),
            )
            .expect("foreign placement must succeed");
        assert_quiescent(foreign_placements);
        fs::copy(foreign.object_path(identity), &path).expect("foreign file copies");
        assert_eq!(
            fabric.read_header_bounded(identity, 4096),
            Err(StoreRefusal::NamespaceMismatch)
        );

        fs::write(&path, &original).expect("original restores");
        assert_eq!(fabric.read_header_bounded(identity, 7), Ok(header));
    }

    #[test]
    fn verified_stream_emits_only_verified_chunks_and_preserves_cancellation() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object(b"payload");
        let ledger = ledger();
        fabric
            .put_if_absent(object.clone(), admission(&ledger, &object))
            .expect("local placement must succeed");
        let whole = fabric
            .read_whole(object.identity())
            .expect("whole body must verify before stream construction");
        let mut stream = VerifiedObjectStream::new(
            whole,
            VerifiedStreamBudget::new(7, 3).expect("finite stream budget must be valid"),
        )
        .expect("verified body within budget must open a stream");
        let active = Cx::detached_cancel_context();
        let first = stream.next_chunk(&active);
        assert!(matches!(
            first,
            Outcome::Ok(Some(chunk)) if chunk.bytes == b"pay" && chunk.offset == 0
        ));
        let cancelled = Cx::detached_cancel_context();
        cancelled.cancel_with(CancelKind::User, Some("fabric stream test"));
        assert!(matches!(
            stream.next_chunk(&cancelled),
            Outcome::Cancelled(_)
        ));
        assert_quiescent(ledger);
    }

    #[test]
    fn open_verified_stream_runs_runtime_blocking_read_then_emits_verified_chunks() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object(b"payload");
        let ledger = ledger();
        fabric
            .put_if_absent(object.clone(), admission(&ledger, &object))
            .expect("local placement must succeed");

        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .build()
            .expect("test runtime must build");
        let seed = runtime
            .request_cx_with_budget(Budget::new().with_poll_quota(1_024).with_cost_quota(1_024));
        let cx = runtime.request_cx_with_budget(seed.budget_for_timeout(Duration::from_secs(1)));
        let mut stream = match runtime.block_on(fabric.open_verified_stream(
            &cx,
            object.identity(),
            VerifiedStreamBudget::new(7, 3).expect("finite stream budget must be valid"),
        )) {
            Outcome::Ok(stream) => stream,
            outcome => {
                panic!("runtime-owned blocking read must open a verified stream: {outcome:?}")
            }
        };
        assert!(matches!(
            stream.next_chunk(&cx),
            Outcome::Ok(Some(chunk)) if chunk.bytes == b"pay" && chunk.offset == 0
        ));
        assert!(matches!(
            stream.next_chunk(&cx),
            Outcome::Ok(Some(chunk)) if chunk.bytes == b"loa" && chunk.offset == 3
        ));
        assert!(matches!(
            stream.next_chunk(&cx),
            Outcome::Ok(Some(chunk)) if chunk.bytes == b"d" && chunk.offset == 6
        ));
        assert!(matches!(stream.next_chunk(&cx), Outcome::Ok(None)));
        drop(cx);
        drop(seed);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
        assert_quiescent(ledger);
    }

    #[test]
    fn open_verified_stream_refuses_a_cancelled_runtime_request_before_spawn() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let runtime = RuntimeBuilder::current_thread()
            .blocking_threads(1, 1)
            .build()
            .expect("test runtime must build");
        let seed = runtime
            .request_cx_with_budget(Budget::new().with_poll_quota(1_024).with_cost_quota(1_024));
        let cx = runtime.request_cx_with_budget(seed.budget_for_timeout(Duration::from_secs(1)));
        cx.cancel_with(CancelKind::User, Some("cancel before local stream open"));
        assert!(matches!(
            runtime.block_on(fabric.open_verified_stream(
                &cx,
                object(b"payload").identity(),
                VerifiedStreamBudget::new(7, 3).expect("finite stream budget must be valid"),
            )),
            Outcome::Cancelled(_)
        ));
        drop(cx);
        drop(seed);
        assert!(runtime.shutdown_timeout(Duration::from_secs(1)));
    }

    #[test]
    fn blocking_read_preserves_child_cancellation_instead_of_a_store_refusal() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object(b"payload");
        let ledger = ledger();
        fabric
            .put_if_absent(object.clone(), admission(&ledger, &object))
            .expect("local placement must succeed");

        let active = Cx::detached_cancel_context();
        assert!(matches!(
            blocking_read_outcome(&active, &fabric, object.identity()),
            Outcome::Ok(_)
        ));

        let cancelled = Cx::detached_cancel_context();
        cancelled.cancel_with(CancelKind::User, Some("cancel inside local blocking read"));
        assert!(matches!(
            blocking_read_outcome(&cancelled, &fabric, object.identity()),
            Outcome::Cancelled(_)
        ));
        assert_quiescent(ledger);
    }

    #[test]
    fn full_crash_matrix_leaves_only_absent_or_complete_immutable_objects() {
        for point in [
            LocalCrashPoint::BeforeStageWrite,
            LocalCrashPoint::AfterStageWrite,
            LocalCrashPoint::AfterStageSync,
            LocalCrashPoint::BeforeImmutablePublish,
            LocalCrashPoint::AfterImmutablePublish,
            LocalCrashPoint::AfterPublishDirectorySync,
            LocalCrashPoint::BeforeStageCleanup,
        ] {
            let root = TestRoot::new();
            let object = object(b"payload");
            let crashing = fabric_with_crash(root.path(), point);
            let ledger = ledger();
            match crashing.put_if_absent(object.clone(), admission(&ledger, &object)) {
                Err(StoreRefusal::StorageIo { operation, kind }) => {
                    assert_eq!(kind, std::io::ErrorKind::Interrupted);
                    if point == LocalCrashPoint::BeforeStageCleanup {
                        assert_eq!(
                            operation,
                            StorageOperation::RemoveBody,
                            "cleanup follows a durable publish and must never report publication failure"
                        );
                    }
                }
                other => panic!(
                    "crash point {point:?} must return an interrupted storage error, got {other:?}"
                ),
            }
            assert_quiescent(ledger);
            let reopened = fabric(root.path());
            match reopened.read_whole(object.identity()) {
                Err(StoreRefusal::ObjectAbsent) => {}
                Ok(whole) => assert_eq!(whole.object, object),
                Err(error) => panic!(
                    "crash point {point:?} exposed neither absence nor the exact immutable body: {error}"
                ),
            }
            assert_staging_is_empty(&reopened);
        }
    }

    #[test]
    fn returned_immutable_body_failure_releases_its_stage_file() {
        let root = TestRoot::new();
        let crashing = fabric_with_crash(root.path(), LocalCrashPoint::BeforeImmutablePublish);
        let final_path = crashing.root().join("test").join("body");

        assert_eq!(
            crashing.write_immutable_bytes(
                &final_path,
                b"body",
                StorageOperation::PublishImmutableBody,
            ),
            Err(StoreRefusal::StorageIo {
                operation: StorageOperation::PublishImmutableBody,
                kind: std::io::ErrorKind::Interrupted,
            })
        );
        assert_staging_is_empty(&crashing);
        assert!(
            !final_path.exists(),
            "the pre-publish interruption must not expose an immutable body"
        );
    }

    #[test]
    fn local_deletion_revalidates_then_is_idempotent() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object(b"payload");
        let ledger = ledger();
        fabric
            .put_if_absent(object.clone(), admission(&ledger, &object))
            .expect("local placement must succeed");
        let registry = AllowDeletion;
        assert_eq!(
            fabric
                .delete_if_unretained(&registry, object.identity())
                .expect("unretained body must delete"),
            DeletionReceipt::Deleted
        );
        assert_eq!(
            fabric
                .delete_if_unretained(&registry, object.identity())
                .expect("second delete must be a no-op"),
            DeletionReceipt::AlreadyAbsent
        );
        assert_quiescent(ledger);
    }

    #[test]
    fn configured_namespace_rejects_a_near_identical_object() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object_in_namespace(b"x", b"payload");
        let ledger = ledger();
        let grant = ledger
            .grant(ResourceVector::from_grades(&[
                (Grade::Bytes, 7),
                (Grade::Objects, 1),
            ]))
            .expect("test grant must succeed");
        assert_eq!(
            fabric.put_if_absent(object, PlacementAdmission::new(&ledger, grant)),
            Err(StoreRefusal::NamespaceMismatch)
        );
        assert_quiescent(ledger);
    }

    #[test]
    fn local_manifest_store_verifies_its_typed_identity_on_every_read() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let object = object(b"payload");
        let digest = crate::CryptoDigest;
        let mut builder = crate::MicrosegmentBuilder::new(&digest, limits());
        builder
            .push(crate::SegmentRecordInput {
                envelope: object.envelope().clone(),
                payload: object.payload().to_vec(),
            })
            .expect("test segment record must be accepted");
        let segment = builder.build().expect("test segment must build");
        let reader = crate::MicrosegmentReader::open(segment.as_bytes(), &digest, &limits())
            .expect("test segment must read");
        let manifest = SegmentManifest::from_verified_segment(
            &reader,
            Vec::new(),
            &crate::fabric::ManifestLimits {
                max_namespace_bytes: 16,
                max_entries: 8,
                max_placements: 8,
            },
        )
        .expect("verified segment must form a manifest");
        let identity = fabric
            .write_manifest(&manifest)
            .expect("manifest write must succeed");
        assert_eq!(
            fabric
                .read_manifest(identity)
                .expect("manifest identity must verify"),
            manifest
        );
        let encoded_length = manifest.encode().unwrap().len() as u64;
        let tight = crate::fabric::ManifestLimits {
            max_namespace_bytes: manifest.namespace().len(),
            max_entries: 1,
            max_placements: 0,
        };
        assert_eq!(
            fabric
                .read_manifest_bounded(identity, encoded_length, &tight)
                .unwrap(),
            manifest
        );
        assert_eq!(
            fabric.read_manifest_bounded(identity, encoded_length - 1, &tight),
            Err(StoreRefusal::StoredObjectTooLarge {
                offered: encoded_length,
                maximum: encoded_length - 1,
            })
        );
        assert_eq!(
            fabric.read_manifest_bounded(
                identity,
                encoded_length,
                &crate::fabric::ManifestLimits {
                    max_entries: 0,
                    ..tight
                }
            ),
            Err(StoreRefusal::TooManyEntries)
        );
        assert_eq!(
            fabric.read_manifest_bounded(
                identity,
                encoded_length,
                &crate::fabric::ManifestLimits {
                    max_namespace_bytes: 0,
                    ..tight
                }
            ),
            Err(StoreRefusal::NamespaceTooLarge)
        );
        let path = fabric.manifest_path(identity);
        let mut corrupt = fs::read(&path).expect("stored manifest must be readable in test");
        corrupt[0] ^= 1;
        fs::write(&path, corrupt).expect("test corruption write must succeed");
        assert!(matches!(
            fabric.read_manifest(identity),
            Err(StoreRefusal::InvalidMagic | StoreRefusal::ManifestIdentityMismatch)
        ));
        assert!(matches!(
            fabric.read_manifest_bounded(identity, encoded_length, &tight),
            Err(StoreRefusal::InvalidMagic | StoreRefusal::ManifestIdentityMismatch)
        ));
        // A caller cannot widen the fabric's configured 4 KiB ceiling. The
        // sparse file is rejected by metadata before its body is allocated.
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(4097)
            .unwrap();
        assert_eq!(
            fabric.read_manifest_bounded(identity, u64::MAX, &tight),
            Err(StoreRefusal::StoredObjectTooLarge {
                offered: 4097,
                maximum: 4096
            })
        );
    }

    #[test]
    fn retention_root_is_revalidated_before_any_local_root_is_published() {
        let root = TestRoot::new();
        let fabric = fabric(root.path());
        let algorithm = DigestAlgorithmId::try_new(2).expect("sha-256 code point is valid");
        let head = RepositoryAuthorityHeadId::from_digest(
            algorithm,
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&[3; 32]).expect("test digest must fit"),
        );
        let proposal = RetentionRootProposal::new(
            head,
            Digest::new(
                algorithm,
                DigestBytes::try_new(&[4; 32]).expect("test digest must fit"),
            ),
            Vec::new(),
        )
        .expect("test proposal must be canonical");
        assert_eq!(
            fabric.publish_retention_root(&RejectRetention, &proposal),
            Err(StoreRefusal::RetentionRevalidationFailed)
        );
        assert!(!fabric.retention_root_path(&proposal).exists());
        let publication = fabric
            .publish_retention_root(&AllowDeletion, &proposal)
            .expect("revalidated retention root must publish body before root");
        assert!(publication.contains(PublicationEpoch::Staged));
        assert!(publication.contains(PublicationEpoch::Durable));
        assert!(publication.contains(PublicationEpoch::Visible));
        assert!(
            fabric
                .retention_body_path(proposal.retention_root())
                .exists()
        );
        assert!(fabric.retention_root_path(&proposal).exists());
    }

    #[test]
    fn open_read_only_and_discover_namespaces_read_batch_segments_without_mutation() {
        let root = TestRoot::new();
        let writer = LocalFilesystemFabric::open(LocalFilesystemConfig::new(
            root.path(),
            b"seg-ro-ns".to_vec(),
            OpaqueHandle::new(b"rack-a").expect("rack"),
            OpaqueHandle::new(b"key-a").expect("key"),
            1024 * 1024,
            SegmentLimits::default(),
        ))
        .expect("writer fabric opens");

        let mut objs = Vec::new();
        for idx in 0..4usize {
            let payload = format!("read-only-batch-seg-{idx}\n").into_bytes();
            let oid = fgit_crypto::git_object_id(
                GitHashAlgorithm::Sha1,
                fgit_crypto::GitObjectKind::Blob,
                &payload,
            );
            let commitment = fgit_crypto::git_payload_commitment(
                fgit_crypto::GitObjectKind::Blob,
                &payload,
                CANONICAL_CODEC_VERSION,
            );
            let mut commit_bytes = [0u8; 32];
            commit_bytes.copy_from_slice(commitment.digest().as_bytes());
            let env = ObjectEnvelope::new(
                b"seg-ro-ns".to_vec(),
                oid,
                ObjectKind::Blob,
                u64::try_from(payload.len()).expect("len"),
                commit_bytes,
                b"raw".to_vec(),
                commit_bytes,
                None,
                &SegmentLimits::default(),
            )
            .expect("envelope");
            objs.push(VerifiedObject::new(env, payload).expect("verified"));
        }
        objs.sort_by_key(VerifiedObject::identity);
        let total_bytes: u64 = objs
            .iter()
            .map(|obj| (obj.payload().len() as u64).max(1))
            .sum();
        let resources = ResourceVector::from_grades(&[
            (Grade::Bytes, total_bytes),
            (Grade::Objects, objs.len() as u64),
        ]);
        let batch_ledger = ObligationLedger::root(
            RegionId::new(1),
            LeakDisposition::RecordAndContinue,
            resources,
        );
        let grant = batch_ledger.grant(resources).expect("grant resources");
        writer
            .put_segment_batch_if_absent(
                &objs,
                PlacementAdmission::new(&batch_ledger, grant),
                &mut || true,
            )
            .expect("publish batch microsegment");
        assert_quiescent(batch_ledger);

        // Remove empty mutable/loose dirs to prove open_read_only neither needs nor recreates them.
        for empty_dir in ["objects", "staging", "manifests", "retention"] {
            let path = root.path().join(empty_dir);
            if path.exists() {
                fs::remove_dir_all(&path).expect("remove empty non-segment dir");
            }
            assert!(!path.exists());
        }

        let discovered = LocalFilesystemFabric::discover_namespaces_read_only(&root.path(), 16)
            .expect("discover");
        assert_eq!(discovered, vec![b"seg-ro-ns".to_vec()]);

        let reader = LocalFilesystemFabric::open_read_only_for_inspection(
            root.path(),
            b"seg-ro-ns".to_vec(),
            1024 * 1024,
            SegmentLimits::default(),
        )
        .expect("open_read_only succeeds without objects/staging/manifests/retention");
        for absent_dir in ["objects", "staging", "manifests", "retention"] {
            assert!(
                !root.path().join(absent_dir).exists(),
                "open_read_only must never create directory {absent_dir}"
            );
        }

        let segs = reader
            .list_batch_segment_candidates(64)
            .expect("list batch segments");
        assert_eq!(segs.len(), 1);
        assert_eq!(segs[0].3.len(), 4);
        for obj in &objs {
            let hdr = reader
                .read_header_bounded(obj.identity(), 1024 * 1024)
                .expect("read header from batch segment");
            assert_eq!(hdr.kind, ObjectKind::Blob);
            assert_eq!(hdr.payload_length, obj.payload().len() as u64);
            let whole = reader
                .read_whole_bounded(obj.identity(), 1024 * 1024)
                .expect("read whole verified object from batch segment");
            assert_eq!(whole.object.payload(), obj.payload());
        }
    }
}
