//! Systematic `(k, m)` multi-domain `RaptorQ` striping (`DUR-002-STRIPED-V2`)
//! and Merkle-bound 4 MiB chunked large-object protection, repair, and atomic
//! `DUR-002 -> DUR-002-STRIPED-V2` migration on `OneNode` (`frankengit-738g`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use fgit_raptorq::{
    CHUNK_BLOCK_BYTES, ChunkedRaptorQManifest, DomainShardBundle, ProtectedKeyMetadata,
    RaptorRefusal, STRIPED_DURABLE_CLASS, STRIPED_PROFILE_ID, StreamingObjectVerifier,
    StripeGeometry, encode_chunk_striped, reconstruct_object_chunked_striped,
};
use fgit_types::cell::{ReadMode, admits_read};
use fgit_types::{GitOid, RepositoryAuthorityHeadId};

use super::super::{
    StorageMaintenanceRefusal, atomic_write_synced, hex_encode, native_object_type,
};
use super::{
    RaptorKeyRing, UnprotectedObject, check_distinct_device, ensure_live, paths_overlap,
    resolve_store_path_without_creating,
};
use crate::{NodeRequestContext, OneNode};

const LOGICAL_DOMAIN_NON_CLAIM: &str = "logical_domain_test_only";
const ACTIVE_PROFILE_FILE: &str = "striped_profile.active";
/// Largest object that gets striped repair data. Protecting and repairing hold a
/// whole object and its pieces in memory, so larger objects are named instead.
pub const MAX_STRIPED_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;
static PENDING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Parameters for `OneNode::protect_raptorq_striped_in` (`DUR-002-STRIPED-V2`).
#[derive(Clone, Debug)]
pub struct StripedProtectOptions {
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// Strictly `geometry.total_shards()` (`k + m`) distinct failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Systematic `(k, m)` stripe geometry (default `(6, 2)` across 8 domains).
    pub geometry: StripeGeometry,
    /// Must stay `false` in production: same-`st_dev` directories fail closed unless
    /// explicitly opted into logical test simulation (which emits
    /// `non_claim = Some("logical_domain_test_only")`).
    pub allow_logical_domain_test_only: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
    /// Atomic opt-in migration from legacy unstriped `DUR-002` to `DUR-002-STRIPED-V2`:
    /// verifies readback across all domains before activating `striped_profile.active`
    /// root-last, leaving legacy unstriped custody intact if interrupted.
    pub migrate_from_unstriped: bool,
}

impl Default for StripedProtectOptions {
    fn default() -> Self {
        Self {
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: StripeGeometry::preset_6_2(),
            allow_logical_domain_test_only: false,
            key_file: None,
            key_ring: None,
            migrate_from_unstriped: false,
        }
    }
}

/// Receipt and honest storage-amplification measurements from `DUR-002-STRIPED-V2` protection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripedProtectReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub stripe_k: u16,
    pub stripe_m: u16,
    pub domain_count: usize,
    pub key_epoch: u32,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub objects_in_closure: usize,
    pub objects_protected: usize,
    /// Every object of the closure that got no repair data, in ID order.
    pub unprotected: Vec<UnprotectedObject>,
    pub chunked_large_objects_protected: usize,
    pub chunks_created: usize,
    pub raw_object_bytes: u64,
    pub total_striped_shard_bytes: u64,
    pub total_manifest_bytes: u64,
    pub total_striped_stored_bytes: u64,
    /// Files that were not there yet with the same bytes. A repeated run of a
    /// complete protection writes none.
    pub files_written: usize,
    /// Total persisted bytes across all `k + m` domains (shards + manifests) vs
    /// raw object bytes, in per-mille (`< 1500` for `(6, 2)`).
    pub total_storage_amplification_per_mille: u64,
    pub migration_activated: bool,
    pub legacy_unstriped_retained: bool,
}

/// Parameters for `OneNode::repair_raptorq_striped_in` (`DUR-002-STRIPED-V2`).
#[derive(Clone, Debug)]
pub struct StripedRepairOptions {
    /// Dry-run by default (`false`). When `true`, publishes verified repairs
    /// after quarantine decode, key/commitment checks, and live head revalidation.
    pub apply: bool,
    /// Optional expected head pin; refuses with `StaleAuthorityBasis` if moved.
    pub expected_head: Option<RepositoryAuthorityHeadId>,
    /// The `geometry.total_shards()` (`k + m`) failure-domain directories.
    pub domain_stores: Vec<PathBuf>,
    /// Systematic `(k, m)` stripe geometry matching the protected profile.
    pub geometry: StripeGeometry,
    /// Must stay `false` in production unless explicitly simulating logical domains.
    pub allow_logical_domain_test_only: bool,
    /// When `apply == true`, also regenerate missing/corrupt shards on re-provisioned
    /// domain directories once verified bytes are reconstructed.
    pub heal_missing_domains: bool,
    /// Optional operator-managed private (`0600`) key ring file.
    pub key_file: Option<PathBuf>,
    /// Optional in-memory key ring (takes precedence over `key_file`).
    pub key_ring: Option<RaptorKeyRing>,
}

impl Default for StripedRepairOptions {
    fn default() -> Self {
        Self {
            apply: false,
            expected_head: None,
            domain_stores: Vec::new(),
            geometry: StripeGeometry::preset_6_2(),
            allow_logical_domain_test_only: false,
            heal_missing_domains: true,
            key_file: None,
            key_ring: None,
        }
    }
}

/// An object that a repair run could not restore, or whose lost pieces it could
/// not write again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnrepairedObject {
    pub oid: GitOid,
    pub reason: String,
}

/// Typed receipt emitted after one `DUR-002-STRIPED-V2` scrub/repair pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripedRepairReport {
    pub authority_head: RepositoryAuthorityHeadId,
    pub generation: u64,
    pub apply: bool,
    pub durable_class: &'static str,
    pub coding_profile: &'static str,
    pub stripe_k: u16,
    pub stripe_m: u16,
    pub all_distinct_devices: bool,
    pub non_claim: Option<&'static str>,
    pub key_epochs_verified: Vec<u32>,
    pub objects_checked: usize,
    pub objects_missing_or_corrupt: usize,
    pub objects_repaired: usize,
    pub chunked_large_objects_repaired: usize,
    pub domain_shards_healed: usize,
    pub dry_run_repairable_objects: usize,
    pub repairs_refused: usize,
    /// The objects counted by `repairs_refused`, in ID order.
    pub unrepaired: Vec<UnrepairedObject>,
    /// Intact objects without repair data, in ID order: they were added after
    /// the last protection run, or are larger than the profile takes.
    pub without_repair_data: Vec<GitOid>,
    pub surviving_domains_min: usize,
}

#[derive(Debug)]
struct ValidatedDomains {
    roots: Vec<PathBuf>,
    all_distinct_devices: bool,
    non_claim: Option<&'static str>,
}

/// RAII staging guard guaranteeing zero orphaned `.pending` temp files on
/// cooperative Asupersync cancellation or I/O failure.
struct PendingFileGuard {
    path: PathBuf,
    armed: bool,
}

impl PendingFileGuard {
    const fn armed(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    const fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for PendingFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn validate_domain_stores(
    storage_root: &Path,
    domain_stores: &[PathBuf],
    geometry: StripeGeometry,
    allow_logical_domain_test_only: bool,
    create_dirs: bool,
) -> Result<ValidatedDomains, StorageMaintenanceRefusal> {
    let expected = usize::from(geometry.total_shards());
    if domain_stores.len() != expected {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "striped domain_stores count must equal k + m",
        ));
    }
    let canon_storage =
        fs::canonicalize(storage_root).map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "canonicalize_storage_root",
            detail: error.to_string(),
        })?;

    let mut resolved: Vec<PathBuf> = Vec::with_capacity(expected);
    let mut ancestors: Vec<PathBuf> = Vec::with_capacity(expected);
    for raw in domain_stores {
        if raw.as_os_str().is_empty() {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "domain store path must not be empty",
            ));
        }
        let (path, ancestor) = resolve_store_path_without_creating(raw)?;
        if paths_overlap(&canon_storage, &path) {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "striped failure-domain store must reside outside primary storage_root",
            ));
        }
        for prior in &resolved {
            if paths_overlap(prior, &path) {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "striped failure-domain stores must have strictly non-overlapping paths",
                ));
            }
        }
        resolved.push(path);
        ancestors.push(ancestor);
    }

    // Check OS device independence (st_dev) across storage_root and every pair of domains.
    let mut all_distinct_devices = true;
    for ancestor in &ancestors {
        if !check_distinct_device(&canon_storage, ancestor)? {
            all_distinct_devices = false;
        }
    }
    if all_distinct_devices {
        'outer: for i in 0..ancestors.len() {
            for j in (i + 1)..ancestors.len() {
                if !check_distinct_device(&ancestors[i], &ancestors[j])? {
                    all_distinct_devices = false;
                    break 'outer;
                }
            }
        }
    }

    if !all_distinct_devices && !allow_logical_domain_test_only {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "two or more striped failure domains share the same OS filesystem device (st_dev); \
             mount distinct devices or pass explicit test-only logical-domain opt-in",
        ));
    }

    if create_dirs {
        for root in &resolved {
            ensure_striped_domain_dirs(root)?;
        }
    }

    let non_claim = (!all_distinct_devices).then_some(LOGICAL_DOMAIN_NON_CLAIM);
    Ok(ValidatedDomains {
        roots: resolved,
        all_distinct_devices,
        non_claim,
    })
}

fn ensure_striped_domain_dirs(root: &Path) -> Result<(), StorageMaintenanceRefusal> {
    let base = root.join("striped_v2");
    for dir in [root, &base, &base.join("manifests"), &base.join("shards")] {
        fs::create_dir_all(dir).map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "create_striped_domain_dir",
            detail: error.to_string(),
        })?;
    }
    // The new names themselves must survive a power cut as well.
    sync_striped_dir(&base)?;
    sync_striped_dir(root)
}

/// A group of new files is written when a folder has this many of them, or when
/// all of them together have [`GROUP_BYTES`].
const GROUP_FILES: usize = 64;
const GROUP_BYTES: usize = 64 * 1024 * 1024;

/// Repair data of several objects that becomes durable together.
///
/// All folders work at the same time, and each syncs its directory once per group
/// instead of once per file. The descriptions are written after every piece of the
/// group is durable, so a description never names a piece that a power cut lost.
struct PieceGroup<'a> {
    roots: &'a [PathBuf],
    pieces: Vec<Vec<(PathBuf, Vec<u8>)>>,
    descriptions: Vec<Vec<(PathBuf, Vec<u8>)>>,
    bytes: usize,
    files_written: usize,
}

impl<'a> PieceGroup<'a> {
    fn new(roots: &'a [PathBuf]) -> Self {
        Self {
            roots,
            pieces: vec![Vec::new(); roots.len()],
            descriptions: vec![Vec::new(); roots.len()],
            bytes: 0,
            files_written: 0,
        }
    }

    fn add_piece(&mut self, folder: usize, dest: PathBuf, bytes: Vec<u8>) {
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.pieces[folder].push((dest, bytes));
    }

    fn add_description(&mut self, folder: usize, dest: PathBuf, bytes: Vec<u8>) {
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.descriptions[folder].push((dest, bytes));
    }

    fn is_full(&self) -> bool {
        self.bytes >= GROUP_BYTES || self.pieces.iter().any(|files| files.len() >= GROUP_FILES)
    }

    fn write(
        &mut self,
        request: &NodeRequestContext,
        caller_live: &mut impl FnMut() -> bool,
    ) -> Result<(), StorageMaintenanceRefusal> {
        for (below, files) in [
            ("shards", &mut self.pieces),
            ("manifests", &mut self.descriptions),
        ] {
            ensure_live(request, caller_live)?;
            self.files_written = self.files_written.saturating_add(write_in_every_folder(
                self.roots,
                below,
                files,
                request,
                caller_live,
            )?);
            files.iter_mut().for_each(Vec::clear);
        }
        self.bytes = 0;
        ensure_live(request, caller_live)
    }
}

/// Writes the files of each folder on a thread of its own and says how many were
/// new. This thread waits and passes a cancellation on.
fn write_in_every_folder(
    roots: &[PathBuf],
    below: &str,
    files: &[Vec<(PathBuf, Vec<u8>)>],
    request: &NodeRequestContext,
    caller_live: &mut impl FnMut() -> bool,
) -> Result<usize, StorageMaintenanceRefusal> {
    let stop = AtomicBool::new(false);
    let write = |folder: usize| -> Result<usize, StorageMaintenanceRefusal> {
        let dir = roots[folder].join("striped_v2").join(below);
        let mut written = 0_usize;
        for (dest, bytes) in &files[folder] {
            if stop.load(Ordering::Relaxed) {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            written += usize::from(place_file(&dir, dest, bytes)?);
        }
        if !files[folder].is_empty() {
            // Also when nothing was new: an earlier run may have been killed
            // between its last rename and this step.
            sync_striped_dir(&dir)?;
        }
        Ok(written)
    };
    std::thread::scope(|scope| {
        let (done, finished) = mpsc::channel();
        for folder in 0..roots.len() {
            let (write, report) = (&write, done.clone());
            let started = std::thread::Builder::new()
                .name("fgit-repair-data".to_owned())
                .spawn_scoped(scope, move || {
                    let _ = report.send(write(folder));
                });
            if started.is_err() {
                let _ = done.send(write(folder));
            }
        }
        drop(done);
        let mut result = Ok(0_usize);
        loop {
            match finished.recv_timeout(Duration::from_millis(50)) {
                Ok(Ok(written)) => result = result.map(|sum| sum + written),
                Ok(Err(refusal)) => {
                    stop.store(true, Ordering::Relaxed);
                    result = result.and(Err(refusal));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if ensure_live(request, caller_live).is_err() {
                        stop.store(true, Ordering::Relaxed);
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return result,
            }
        }
    })
}

/// Puts one file in its place unless it is there already with the same bytes, and
/// says whether it was new. The caller syncs the directory.
fn place_file(dir: &Path, dest: &Path, bytes: &[u8]) -> Result<bool, StorageMaintenanceRefusal> {
    let same_size = fs::symlink_metadata(dest)
        .is_ok_and(|found| found.is_file() && found.len() == bytes.len() as u64);
    if same_size && fs::read(dest).is_ok_and(|found| found == bytes) {
        return Ok(false);
    }
    let mut staged = stage_file(dir, bytes, &mut || Ok(()))?;
    fs::rename(staged.path(), dest).map_err(|error| StorageMaintenanceRefusal::Io {
        operation: "rename_striped_file",
        detail: error.to_string(),
    })?;
    staged.disarm();
    Ok(true)
}

fn sync_striped_dir(dir: &Path) -> Result<(), StorageMaintenanceRefusal> {
    crate::durable_fs::sync_dir_strict(dir, "sync_striped_folder", "raptorq_repair_striped")
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "sync_striped_folder",
            detail: error.to_string(),
        })
}

/// Writes and syncs a new file under a temporary name in `dir`.
fn stage_file(
    dir: &Path,
    bytes: &[u8],
    live: &mut impl FnMut() -> Result<(), StorageMaintenanceRefusal>,
) -> Result<PendingFileGuard, StorageMaintenanceRefusal> {
    live()?;
    let seq = PENDING_SEQ.fetch_add(1, Ordering::Relaxed);
    let pending = dir.join(format!(".striped.{}.{seq}.pending", std::process::id()));
    let guard = PendingFileGuard::armed(pending);

    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    let mut file = open
        .open(guard.path())
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "create_striped_pending",
            detail: error.to_string(),
        })?;
    for chunk in bytes.chunks(256 * 1024) {
        live()?;
        file.write_all(chunk)
            .map_err(|error| StorageMaintenanceRefusal::Io {
                operation: "write_striped_pending",
                detail: error.to_string(),
            })?;
    }
    live()?;
    file.sync_all()
        .map_err(|error| StorageMaintenanceRefusal::Io {
            operation: "sync_striped_pending",
            detail: error.to_string(),
        })?;
    Ok(guard)
}

fn write_file_atomic_cancellable(
    dir: &Path,
    dest: &Path,
    bytes: &[u8],
    request: &NodeRequestContext,
    caller_live: &mut impl FnMut() -> bool,
) -> Result<(), StorageMaintenanceRefusal> {
    let mut staged = stage_file(dir, bytes, &mut || ensure_live(request, caller_live))?;
    ensure_live(request, caller_live)?;
    crate::durable_fs::rename_and_sync_dir(
        staged.path(),
        dest,
        "rename_striped_file",
        "raptorq_repair_striped",
    )
    .map_err(|error| StorageMaintenanceRefusal::Io {
        operation: "rename_striped_file",
        detail: error.to_string(),
    })?;
    staged.disarm();
    Ok(())
}

fn manifest_file_path(domain_root: &Path, oid: GitOid) -> PathBuf {
    domain_root
        .join("striped_v2")
        .join("manifests")
        .join(format!("{oid}.fgcm"))
}

fn shard_file_path(
    domain_root: &Path,
    oid: GitOid,
    chunk_index: u32,
    domain_index: u16,
) -> PathBuf {
    domain_root
        .join("striped_v2")
        .join("shards")
        .join(format!("{oid}.c{chunk_index:04}.d{domain_index:02}.fgrs"))
}

impl OneNode {
    /// Protects every admitted object in the repository closure (including
    /// `> 4.125 MiB` large blobs via 4 MiB Merkle-bound [`ChunkedRaptorQManifest`]s)
    /// using systematic `(k, m)` failure-domain striping (`DUR-002-STRIPED-V2`).
    pub async fn protect_raptorq_striped_in(
        &self,
        request: &NodeRequestContext,
        options: StripedProtectOptions,
    ) -> Result<StripedProtectReport, StorageMaintenanceRefusal> {
        Box::pin(self.protect_raptorq_striped_controlled_in(request, options, &mut || true)).await
    }

    /// Controlled variant of [`Self::protect_raptorq_striped_in`] with explicit
    /// cooperative cancellation predicate `caller_live`. Interrupting mid-stripe
    /// or mid-chunk leaves zero `.pending` files and never activates
    /// `striped_profile.active` prematurely.
    pub async fn protect_raptorq_striped_controlled_in<F: FnMut() -> bool>(
        &self,
        request: &NodeRequestContext,
        options: StripedProtectOptions,
        caller_live: &mut F,
    ) -> Result<StripedProtectReport, StorageMaintenanceRefusal> {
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

        let validated = validate_domain_stores(
            &self.storage_root,
            &options.domain_stores,
            options.geometry,
            options.allow_logical_domain_test_only,
            true,
        )?;
        let key_ring = if let Some(ring) = &options.key_ring {
            ring.clone()
        } else if let Some(key_path) = &options.key_file {
            RaptorKeyRing::load_private_file(key_path)?
        } else {
            RaptorKeyRing::load_or_init_node_managed(&self.maintenance_root(), true)?
        };
        let (key_meta, security) = key_ring.issuing_context(
            self.tenant_id,
            self.repository_id,
            self.repository_incarnation_id,
        )?;

        let closure_ids = materialized.selected_closure().closure().objects();
        let manifest_replicas = usize::from(options.geometry.m)
            .saturating_add(1)
            .min(validated.roots.len());

        let mut objects_protected = 0_usize;
        let mut unprotected: Vec<UnprotectedObject> = Vec::new();
        let mut chunked_large_objects_protected = 0_usize;
        let mut chunks_created = 0_usize;
        let mut raw_object_bytes = 0_u64;
        let mut total_striped_shard_bytes = 0_u64;
        let mut total_manifest_bytes = 0_u64;
        let mut written_manifests: Vec<(GitOid, Vec<u8>)> = Vec::with_capacity(closure_ids.len());
        let mut group = PieceGroup::new(&validated.roots);

        let object_limit = MAX_STRIPED_OBJECT_BYTES.min(self.max_object_bytes);
        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            let header = self.fabric.read_header_bounded(*oid, u64::MAX)?;
            if header.payload_length > object_limit {
                unprotected.push(UnprotectedObject {
                    oid: *oid,
                    bytes: header.payload_length,
                });
                continue;
            }
            let whole = self.fabric.read_whole_bounded(*oid, object_limit)?;
            ensure_live(request, caller_live)?;
            let payload = whole.object.payload();
            let kind = whole.object.envelope().object_kind();
            let format = oid.algorithm();

            let mut verifier = StreamingObjectVerifier::new(format, kind, payload.len() as u64);
            verifier.update(payload);
            let (native_oid, payload_commitment) = verifier.finish()?;
            if native_oid != *oid {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::CandidateCommitmentMismatch,
                ));
            }

            // One chunk at a time, so that a large object never has all of its
            // pieces in memory. An empty object is one empty chunk.
            let mut descriptors = Vec::with_capacity(payload.len().div_ceil(CHUNK_BLOCK_BYTES));
            for start in (0..payload.len().max(1)).step_by(CHUNK_BLOCK_BYTES) {
                let chunk = &payload[start..payload.len().min(start + CHUNK_BLOCK_BYTES)];
                let chunk_index = u32::try_from(descriptors.len())
                    .map_err(|_| RaptorRefusal::SourceSegmentInvalid)?;
                let mut encode_live = || caller_live() && request.is_live();
                let (descriptor, shards) = encode_chunk_striped(
                    native_oid,
                    chunk_index,
                    start as u64,
                    chunk,
                    options.geometry,
                    key_meta,
                    &security,
                    &mut encode_live,
                )
                .map_err(|err| {
                    if !request.is_live() || !caller_live() {
                        StorageMaintenanceRefusal::Cancelled
                    } else {
                        StorageMaintenanceRefusal::Raptor(err)
                    }
                })?;
                for (domain_idx, shard) in shards.iter().enumerate() {
                    let wire = shard.encode();
                    total_striped_shard_bytes =
                        total_striped_shard_bytes.saturating_add(wire.len() as u64);
                    let dest = shard_file_path(
                        &validated.roots[domain_idx],
                        *oid,
                        chunk_index,
                        domain_idx as u16,
                    );
                    group.add_piece(domain_idx, dest, wire);
                }
                descriptors.push(descriptor);
                if group.is_full() {
                    group.write(request, caller_live)?;
                }
            }

            // The self-verifying description goes to m + 1 folders, so that any m
            // lost folders still leave one.
            let manifest = ChunkedRaptorQManifest::build(
                format,
                native_oid,
                kind,
                payload.len() as u64,
                payload_commitment,
                CHUNK_BLOCK_BYTES as u32,
                options.geometry,
                key_meta,
                descriptors,
            )?;
            let manifest_wire = manifest.encode();
            for (folder, root) in validated.roots.iter().enumerate().take(manifest_replicas) {
                total_manifest_bytes =
                    total_manifest_bytes.saturating_add(manifest_wire.len() as u64);
                group.add_description(
                    folder,
                    manifest_file_path(root, *oid),
                    manifest_wire.clone(),
                );
            }

            raw_object_bytes = raw_object_bytes.saturating_add(payload.len() as u64);
            objects_protected = objects_protected.saturating_add(1);
            chunks_created = chunks_created.saturating_add(manifest.chunks.len());
            if payload.len() > CHUNK_BLOCK_BYTES {
                chunked_large_objects_protected = chunked_large_objects_protected.saturating_add(1);
            }
            if options.migrate_from_unstriped {
                written_manifests.push((*oid, manifest_wire));
            }
        }

        group.write(request, caller_live)?;

        // Atomic opt-in DUR-002 -> DUR-002-STRIPED-V2 activation: verify readback
        // of every manifest and shard digest across all domains BEFORE writing the
        // root-last `striped_profile.active` marker; legacy unstriped custody stays
        // completely intact on disk if cancelled or failed before activation.
        let mut migration_activated = false;
        let legacy_unstriped_retained = self
            .maintenance_root()
            .join("raptorq")
            .read_dir()
            .ok()
            .is_some_and(|mut iter| {
                iter.any(|e| {
                    e.ok()
                        .is_some_and(|entry| entry.file_name().to_string_lossy().ends_with(".rq"))
                })
            });

        if options.migrate_from_unstriped {
            for (oid, expected_wire) in &written_manifests {
                ensure_live(request, caller_live)?;
                let manifest = ChunkedRaptorQManifest::decode_verified(expected_wire)?;
                for chunk in &manifest.chunks {
                    for (domain_idx, expected_shard_digest) in
                        chunk.shard_digests.iter().enumerate()
                    {
                        ensure_live(request, caller_live)?;
                        let sp = shard_file_path(
                            &validated.roots[domain_idx],
                            *oid,
                            chunk.chunk_index,
                            domain_idx as u16,
                        );
                        let bytes =
                            fs::read(&sp).map_err(|error| StorageMaintenanceRefusal::Io {
                                operation: "verify_migrated_striped_shard",
                                detail: error.to_string(),
                            })?;
                        if fgit_crypto::sha256_digest(&bytes) != *expected_shard_digest {
                            return Err(StorageMaintenanceRefusal::Raptor(
                                RaptorRefusal::CandidateCommitmentMismatch,
                            ));
                        }
                    }
                }
            }
            ensure_live(request, caller_live)?;
            let marker = format!(
                "{{\"schema\":\"frankengit.raptorq.striped_active.v1\",\"durable_class\":\"{STRIPED_DURABLE_CLASS}\",\"coding_profile\":\"{STRIPED_PROFILE_ID}\",\"authority_head\":\"{authority_head}\",\"stripe_k\":{},\"stripe_m\":{},\"key_epoch\":{},\"objects_protected\":{},\"non_claim\":{}}}\n",
                options.geometry.k,
                options.geometry.m,
                key_meta.key_epoch,
                objects_protected,
                validated
                    .non_claim
                    .map_or_else(|| "null".to_owned(), |s| format!("\"{s}\"")),
            );
            let active_path = self
                .maintenance_root()
                .join("raptorq")
                .join(ACTIVE_PROFILE_FILE);
            atomic_write_synced(
                &self.storage_root,
                &active_path,
                marker.as_bytes(),
                &mut || caller_live() && request.is_live(),
            )?;
            migration_activated = true;
        }

        let total_striped_stored_bytes =
            total_striped_shard_bytes.saturating_add(total_manifest_bytes);
        let total_storage_amplification_per_mille = if raw_object_bytes == 0 {
            0
        } else {
            total_striped_stored_bytes
                .saturating_mul(1_000)
                .checked_div(raw_object_bytes)
                .unwrap_or(0)
        };

        Ok(StripedProtectReport {
            authority_head,
            durable_class: STRIPED_DURABLE_CLASS,
            coding_profile: STRIPED_PROFILE_ID,
            stripe_k: options.geometry.k,
            stripe_m: options.geometry.m,
            domain_count: validated.roots.len(),
            key_epoch: key_meta.key_epoch,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            objects_in_closure: closure_ids.len(),
            objects_protected,
            unprotected,
            chunked_large_objects_protected,
            chunks_created,
            raw_object_bytes,
            total_striped_shard_bytes,
            total_manifest_bytes,
            total_striped_stored_bytes,
            files_written: group.files_written,
            total_storage_amplification_per_mille,
            migration_activated,
            legacy_unstriped_retained,
        })
    }

    /// Scrubs and repairs primary objects (including `> 4.125 MiB` large blobs)
    /// and optionally heals wiped domain shards from any surviving `>= k` of
    /// `k + m` failure domains under `DUR-002-STRIPED-V2`.
    pub async fn repair_raptorq_striped_in(
        &self,
        request: &NodeRequestContext,
        options: StripedRepairOptions,
    ) -> Result<StripedRepairReport, StorageMaintenanceRefusal> {
        Box::pin(self.repair_raptorq_striped_controlled_in(request, options, &mut || true, || {}))
            .await
    }

    /// Controlled variant of [`Self::repair_raptorq_striped_in`] with cooperative
    /// cancellation and a deterministic `before_revalidate` fault-drill hook.
    pub async fn repair_raptorq_striped_controlled_in<L: FnMut() -> bool, H: FnMut()>(
        &self,
        request: &NodeRequestContext,
        options: StripedRepairOptions,
        caller_live: &mut L,
        mut before_revalidate: H,
    ) -> Result<StripedRepairReport, StorageMaintenanceRefusal> {
        admits_read(self.cell_state(), ReadMode::Current)
            .map_err(StorageMaintenanceRefusal::Cell)?;
        ensure_live(request, caller_live)?;
        let materialized = self
            .materialize_admission_in(request)
            .await
            .map_err(|e| StorageMaintenanceRefusal::Authority(Box::new(e)))?;
        ensure_live(request, caller_live)?;
        let authority_head = materialized.basis().id();
        let generation = materialized.basis().generation().get();
        if let Some(expected) = options.expected_head
            && expected != authority_head
        {
            return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                expected,
                current: authority_head,
            });
        }

        let validated = validate_domain_stores(
            &self.storage_root,
            &options.domain_stores,
            options.geometry,
            options.allow_logical_domain_test_only,
            false,
        )?;
        let key_ring = if let Some(ring) = &options.key_ring {
            ring.clone()
        } else if let Some(key_path) = &options.key_file {
            RaptorKeyRing::load_private_file(key_path)?
        } else {
            RaptorKeyRing::load_or_init_node_managed(&self.maintenance_root(), false)?
        };

        if !validated
            .roots
            .iter()
            .any(|root| root.join("striped_v2").join("manifests").is_dir())
        {
            return Err(StorageMaintenanceRefusal::InvalidQuery(
                "none of the given folders holds striped repair data; check that all of them are mounted",
            ));
        }

        let closure_ids = materialized.selected_closure().closure().objects();
        let manifest_replicas = usize::from(options.geometry.m)
            .saturating_add(1)
            .min(validated.roots.len());
        let retained: BTreeSet<GitOid> = closure_ids.iter().copied().collect();
        let mut verified_epochs: BTreeSet<u32> = BTreeSet::new();
        let mut objects_checked = 0_usize;
        let mut objects_missing_or_corrupt = 0_usize;
        let mut objects_repaired = 0_usize;
        let mut chunked_large_objects_repaired = 0_usize;
        let mut domain_shards_healed = 0_usize;
        let mut dry_run_repairable_objects = 0_usize;
        let mut unrepaired: Vec<UnrepairedObject> = Vec::new();
        let mut without_repair_data: Vec<GitOid> = Vec::new();
        let mut surviving_domains_min = validated.roots.len();
        let mut first_hook = Some(&mut before_revalidate);

        // Cache verifying contexts per ProtectedKeyMetadata (enforcing KeyLifecycle
        // rotation/revocation/erasure before decoding any symbol!).
        let mut verifying_contexts: BTreeMap<
            (u32, [u8; 32]),
            asupersync::security::SecurityContext,
        > = BTreeMap::new();

        for oid in closure_ids {
            ensure_live(request, caller_live)?;
            objects_checked = objects_checked.saturating_add(1);

            // Load verified ChunkedRaptorQManifest from any surviving domain replica.
            // An object without one says nothing about the others, so it is named
            // and the run goes on.
            let manifest = match load_verified_manifest(&validated.roots, *oid) {
                Ok(manifest) => manifest,
                Err(reason) => {
                    if self.primary_object_intact(*oid) {
                        without_repair_data.push(*oid);
                    } else {
                        objects_missing_or_corrupt = objects_missing_or_corrupt.saturating_add(1);
                        unrepaired.push(UnrepairedObject {
                            oid: *oid,
                            reason: reason.to_owned(),
                        });
                    }
                    continue;
                }
            };
            if manifest.geometry != options.geometry {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "the repair data in these folders was written with other --stripe-k and --stripe-m values",
                ));
            }

            // Enforce KeyLifecycle (refuses revoked, erased, or foreign keys immediately!).
            let meta = manifest.key_metadata;
            let key_cache_id = (meta.key_epoch, meta.key_commitment);
            if !verifying_contexts.contains_key(&key_cache_id) {
                let ctx = key_ring.verifying_context(
                    self.tenant_id,
                    self.repository_id,
                    self.repository_incarnation_id,
                    meta,
                )?;
                verifying_contexts.insert(key_cache_id, ctx);
            }
            let verify_security = verifying_contexts
                .get(&key_cache_id)
                .expect("inserted above")
                .clone();
            verified_epochs.insert(meta.key_epoch);

            // Inspect primary object health AND missing domain shards.
            let primary_healthy = self.check_primary_object_healthy(*oid, &manifest);
            let mut missing_domains_per_chunk: Vec<Vec<usize>> =
                Vec::with_capacity(manifest.chunks.len());
            let manifest_wire = manifest.encode();
            let damaged_manifests: Vec<usize> = (0..manifest_replicas)
                .filter(|&d_idx| {
                    fs::read(manifest_file_path(&validated.roots[d_idx], *oid))
                        .map_or(true, |bytes| bytes != manifest_wire)
                })
                .collect();
            let mut any_domain_missing = !damaged_manifests.is_empty();
            for chunk in &manifest.chunks {
                let mut missing = Vec::new();
                let mut present = 0_usize;
                for (d_idx, root) in validated.roots.iter().enumerate() {
                    let sp = shard_file_path(root, *oid, chunk.chunk_index, d_idx as u16);
                    let healthy = fs::read(&sp).ok().is_some_and(|bytes| {
                        fgit_crypto::sha256_digest(&bytes) == chunk.shard_digests[d_idx]
                    });
                    if healthy {
                        present = present.saturating_add(1);
                    } else {
                        missing.push(d_idx);
                    }
                }
                surviving_domains_min = surviving_domains_min.min(present);
                if !missing.is_empty() {
                    any_domain_missing = true;
                }
                missing_domains_per_chunk.push(missing);
            }

            if !primary_healthy {
                objects_missing_or_corrupt = objects_missing_or_corrupt.saturating_add(1);
            }
            if primary_healthy
                && !(options.apply && options.heal_missing_domains && any_domain_missing)
            {
                continue;
            }

            // Quarantine streaming chunk-by-chunk reconstruction under <= 16 MiB scratch!
            let total_len = usize::try_from(manifest.total_payload_bytes).map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::CandidateLengthMismatch)
            })?;
            if manifest.total_payload_bytes > self.max_object_bytes {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::SourceTooLarge {
                        offered: manifest.total_payload_bytes,
                        maximum: self.max_object_bytes,
                    },
                ));
            }
            let mut reconstructed_chunks: Vec<Vec<u8>> = Vec::with_capacity(manifest.chunks.len());
            let mut full_body: Vec<u8> = if !primary_healthy {
                Vec::with_capacity(total_len)
            } else {
                Vec::new()
            };

            let mut decode_live = || caller_live() && request.is_live();
            let reconstruct_res = reconstruct_object_chunked_striped(
                &manifest,
                &verify_security,
                |chunk_idx| load_surviving_shards(&validated.roots, &manifest, chunk_idx),
                |_chunk_idx, chunk_bytes| {
                    if !primary_healthy {
                        full_body.extend_from_slice(chunk_bytes);
                    }
                    if options.apply && options.heal_missing_domains && any_domain_missing {
                        reconstructed_chunks.push(chunk_bytes.to_vec());
                    }
                    Ok(())
                },
                &mut decode_live,
            );
            if let Err(raptor_err) = reconstruct_res {
                if !request.is_live() || !caller_live() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                // Too few intact pieces are left for this object. The others may still
                // have enough.
                unrepaired.push(UnrepairedObject {
                    oid: *oid,
                    reason: if primary_healthy {
                        "the object is intact, but too few of its pieces are left to write the lost ones again; run fg repair protect".to_owned()
                    } else {
                        raptor_err.to_string()
                    },
                });
                continue;
            }

            // Invoke optional drill hook before final live authority revalidation.
            if let Some(hook) = first_hook.take() {
                hook();
            }

            // Acquire exclusive GC/publication lease and revalidate live authority head
            // + retention membership immediately before touching primary or domain storage!
            let _lease = self.try_object_gc_lease().map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::PlacementPublicationRefused)
            })?;
            ensure_live(request, caller_live)?;
            let current_auth =
                self.authenticate_authority_head_in(request)
                    .await
                    .map_err(|_| {
                        StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved)
                    })?;
            let current_body = current_auth.body().map_err(|_| {
                StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved)
            })?;
            let current_head =
                fgit_authority::authority_head_identity(&current_body).map_err(|_| {
                    StorageMaintenanceRefusal::Raptor(RaptorRefusal::AuthorityHeadMoved)
                })?;
            if current_head != authority_head {
                return Err(StorageMaintenanceRefusal::StaleAuthorityBasis {
                    expected: authority_head,
                    current: current_head,
                });
            }
            if !retained.contains(oid) {
                return Err(StorageMaintenanceRefusal::Raptor(
                    RaptorRefusal::RetentionExpired,
                ));
            }

            if !options.apply {
                dry_run_repairable_objects = dry_run_repairable_objects.saturating_add(1);
                continue;
            }

            // Publish verified repaired primary object!
            if !primary_healthy {
                let kind = native_object_type(manifest.object_kind)?;
                let rebuilt = self.verified_git_object(kind, full_body).map_err(|_| {
                    StorageMaintenanceRefusal::Raptor(RaptorRefusal::CandidateCommitmentMismatch)
                })?;
                if rebuilt.identity() != *oid {
                    return Err(StorageMaintenanceRefusal::Raptor(
                        RaptorRefusal::CandidateCommitmentMismatch,
                    ));
                }
                self.fabric.repair_corrupt_or_missing_object(&rebuilt)?;
                objects_repaired = objects_repaired.saturating_add(1);
                if manifest.total_payload_bytes > CHUNK_BLOCK_BYTES as u64 {
                    chunked_large_objects_repaired =
                        chunked_large_objects_repaired.saturating_add(1);
                }
            }

            // Heal any missing/wiped domain shards + manifests using the verified
            // chunks and the manifest's verified key context so full k + m
            // redundancy is restored cleanly!
            if options.heal_missing_domains && any_domain_missing {
                for domain_root in &validated.roots {
                    ensure_striped_domain_dirs(domain_root)?;
                }
                for &d_idx in &damaged_manifests {
                    let domain_root = &validated.roots[d_idx];
                    write_file_atomic_cancellable(
                        &domain_root.join("striped_v2").join("manifests"),
                        &manifest_file_path(domain_root, *oid),
                        &manifest_wire,
                        request,
                        caller_live,
                    )?;
                }
                for (chunk_idx, missing_domains) in missing_domains_per_chunk.iter().enumerate() {
                    if missing_domains.is_empty() {
                        continue;
                    }
                    let chunk_bytes = &reconstructed_chunks[chunk_idx];
                    let byte_offset = manifest.chunks[chunk_idx].byte_offset;
                    let mut enc_live = || caller_live() && request.is_live();
                    let (_desc, regenerated_shards) = encode_chunk_striped(
                        *oid,
                        chunk_idx as u32,
                        byte_offset,
                        chunk_bytes,
                        options.geometry,
                        manifest.key_metadata,
                        &verify_security,
                        &mut enc_live,
                    )?;
                    for &d_idx in missing_domains {
                        let wire = regenerated_shards[d_idx].encode();
                        let shards_dir = validated.roots[d_idx].join("striped_v2").join("shards");
                        let dest = shard_file_path(
                            &validated.roots[d_idx],
                            *oid,
                            chunk_idx as u32,
                            d_idx as u16,
                        );
                        write_file_atomic_cancellable(
                            &shards_dir,
                            &dest,
                            &wire,
                            request,
                            caller_live,
                        )?;
                        domain_shards_healed = domain_shards_healed.saturating_add(1);
                    }
                }
            }
        }

        Ok(StripedRepairReport {
            authority_head,
            generation,
            apply: options.apply,
            durable_class: STRIPED_DURABLE_CLASS,
            coding_profile: STRIPED_PROFILE_ID,
            stripe_k: options.geometry.k,
            stripe_m: options.geometry.m,
            all_distinct_devices: validated.all_distinct_devices,
            non_claim: validated.non_claim,
            key_epochs_verified: verified_epochs.into_iter().collect(),
            objects_checked,
            objects_missing_or_corrupt,
            objects_repaired,
            chunked_large_objects_repaired,
            domain_shards_healed,
            dry_run_repairable_objects,
            repairs_refused: unrepaired.len(),
            unrepaired,
            without_repair_data,
            surviving_domains_min,
        })
    }

    /// Whether the stored object still has the bytes its ID names. An object too
    /// large for this profile is not read; only its envelope is checked.
    fn primary_object_intact(&self, oid: GitOid) -> bool {
        let Ok(header) = self.fabric.read_header_bounded(oid, u64::MAX) else {
            return false;
        };
        if header.payload_length > MAX_STRIPED_OBJECT_BYTES.min(self.max_object_bytes) {
            return true;
        }
        let Ok(whole) = self.fabric.read_whole_bounded(oid, header.payload_length) else {
            return false;
        };
        native_object_type(whole.object.envelope().object_kind())
            .ok()
            .and_then(|kind| {
                self.verified_git_object(kind, whole.object.payload().to_vec())
                    .ok()
            })
            .is_some_and(|object| object.identity() == oid)
    }

    fn check_primary_object_healthy(&self, oid: GitOid, manifest: &ChunkedRaptorQManifest) -> bool {
        let limit = self.max_object_bytes.min(manifest.total_payload_bytes);
        let Ok(whole) = self.fabric.read_whole_bounded(oid, limit) else {
            return false;
        };
        if whole.object.envelope().object_kind() != manifest.object_kind
            || whole.object.payload().len() as u64 != manifest.total_payload_bytes
        {
            return false;
        }
        let Ok(kind) = native_object_type(whole.object.envelope().object_kind()) else {
            return false;
        };
        let Ok(rechecked) = self.verified_git_object(kind, whole.object.payload().to_vec()) else {
            return false;
        };
        rechecked.identity() == oid
    }
}

/// Reads one object's manifest from the first folder that has it intact, or says
/// why there is none.
fn load_verified_manifest(
    domain_roots: &[PathBuf],
    oid: GitOid,
) -> Result<ChunkedRaptorQManifest, &'static str> {
    let mut saw_corrupt = false;
    for root in domain_roots {
        let mp = manifest_file_path(root, oid);
        match fs::read(&mp) {
            Ok(bytes) => match ChunkedRaptorQManifest::decode_verified(&bytes) {
                Ok(manifest) if manifest.native_oid == oid => return Ok(manifest),
                Ok(_) | Err(_) => saw_corrupt = true,
            },
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => saw_corrupt = true,
        }
    }
    Err(if saw_corrupt {
        "the description of its pieces is damaged in every folder"
    } else {
        "no repair data; it was added after the last protection run"
    })
}

fn load_surviving_shards(
    domain_roots: &[PathBuf],
    manifest: &ChunkedRaptorQManifest,
    chunk_index: u32,
) -> Result<Vec<DomainShardBundle>, RaptorRefusal> {
    let chunk = manifest
        .chunks
        .get(chunk_index as usize)
        .ok_or(RaptorRefusal::SourceSegmentInvalid)?;
    let mut out = Vec::with_capacity(domain_roots.len());
    let mut saw_tampered = false;
    for (d_idx, root) in domain_roots.iter().enumerate() {
        let sp = shard_file_path(root, manifest.native_oid, chunk_index, d_idx as u16);
        let Ok(bytes) = fs::read(&sp) else {
            continue;
        };
        // Check manifest's expected shard digest AND bundle internal checksum!
        if fgit_crypto::sha256_digest(&bytes) != chunk.shard_digests[d_idx] {
            saw_tampered = true;
            continue;
        }
        match DomainShardBundle::decode_verified(
            &bytes,
            manifest.native_oid,
            chunk_index,
            d_idx as u16,
        ) {
            Ok(bundle) => out.push(bundle),
            Err(_) => saw_tampered = true,
        }
    }
    if out.len() < usize::from(manifest.geometry.k) && saw_tampered {
        return Err(RaptorRefusal::AuthenticationRejected);
    }
    Ok(out)
}

/// Checks whether a repository has activated `DUR-002-STRIPED-V2` via
/// `striped_profile.active`.
#[must_use]
pub fn striped_profile_active_path(storage_root: &Path) -> PathBuf {
    storage_root
        .join("maintenance")
        .join("raptorq")
        .join(ACTIVE_PROFILE_FILE)
}

/// Formats a `ProtectedKeyMetadata` commitment as lowercase hex for diagnostics.
#[must_use]
pub fn key_commitment_hex(meta: ProtectedKeyMetadata) -> String {
    hex_encode(&meta.key_commitment)
}

#[cfg(test)]
mod durability_tests {
    use super::*;

    #[test]
    fn striped_atomic_write_refuses_dir_sync_failure_and_succeeds_on_retry() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fg-striped-dirsync-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        let (node, _) = crate::OneNode::init(crate::NodeConfig::new(
            root.join("repo"),
            fgit_types::TenantId::from_bytes([0x11; 16]),
            fgit_types::RepositoryId::from_bytes([0x22; 16]),
        ))
        .unwrap();
        let req = node.request_context();
        let dest = work.join("shard.bin");
        let mut live = || true;

        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let err =
                write_file_atomic_cancellable(&work, &dest, b"striped-payload", &req, &mut live)
                    .expect_err("injected folder sync failure must refuse striped write");
            assert!(matches!(err, StorageMaintenanceRefusal::Io { .. }));
        }
        write_file_atomic_cancellable(&work, &dest, b"striped-payload", &req, &mut live)
            .expect("permitted twin must succeed");
        assert_eq!(fs::read(&dest).unwrap(), b"striped-payload");
        assert_eq!(
            fs::read_dir(&work).unwrap().filter_map(Result::ok).count(),
            1
        );
        let _ = node.shutdown();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_group_is_complete_in_every_folder_or_leaves_no_description() {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let top = std::env::temp_dir().join(format!(
            "fg-striped-group-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let (node, _) = crate::OneNode::init(crate::NodeConfig::new(
            top.join("repo"),
            fgit_types::TenantId::from_bytes([0x11; 16]),
            fgit_types::RepositoryId::from_bytes([0x22; 16]),
        ))
        .unwrap();
        let request = node.request_context();
        let folders: Vec<PathBuf> = (0..3).map(|n| top.join(format!("d{n}"))).collect();
        for folder in &folders {
            ensure_striped_domain_dirs(folder).unwrap();
        }
        let names = |below: &str| -> usize {
            folders
                .iter()
                .map(|folder| {
                    fs::read_dir(folder.join("striped_v2").join(below))
                        .unwrap()
                        .count()
                })
                .sum()
        };
        let write = |live: &mut dyn FnMut() -> bool| {
            let mut group = PieceGroup::new(&folders);
            for (number, folder) in folders.iter().enumerate() {
                for piece in 0..4 {
                    let dest = folder.join(format!("striped_v2/shards/{piece}"));
                    group.add_piece(number, dest, vec![piece; 1000]);
                }
                let dest = folder.join("striped_v2/manifests/m");
                group.add_description(number, dest, b"description".to_vec());
            }
            group
                .write(&request, &mut || live())
                .map(|()| group.files_written)
        };

        // The pieces of one folder are not durable: no folder gets a description.
        {
            let _fail = crate::durable_fs::ScopedDirSyncFailure::fail_next(1);
            let refusal = write(&mut || true).expect_err("a failed folder sync is an error");
            assert!(matches!(refusal, StorageMaintenanceRefusal::Io { .. }));
        }
        assert_eq!(names("manifests"), 0);

        // Stopped after the pieces: the same.
        let mut asked = 0;
        let stopped = write(&mut || {
            asked += 1;
            asked < 2
        });
        assert!(matches!(stopped, Err(StorageMaintenanceRefusal::Cancelled)));
        assert_eq!((names("shards"), names("manifests")), (12, 0));

        // The next run adds what is missing, and one more adds nothing.
        assert_eq!(write(&mut || true).unwrap(), 3);
        assert_eq!(write(&mut || true).unwrap(), 0);
        let damaged = folders[1].join("striped_v2/shards/2");
        fs::write(&damaged, vec![9; 1000]).unwrap();
        assert_eq!(write(&mut || true).unwrap(), 1);
        assert_eq!(fs::read(&damaged).unwrap(), vec![2; 1000]);
        assert_eq!(
            (names("shards"), names("manifests")),
            (12, 3),
            "no temporary file is left"
        );
        let _ = node.shutdown();
        let _ = fs::remove_dir_all(&top);
    }
}
