//! Content-addressed derived index payload store, active-read pinning, and
//! retention-root garbage collection for lexical and symbol indexes.
//!
//! `authority.sqlite` (`FsqliteAuthorityStore`) is strictly append-only for
//! canonical authority state (`fgit_immutable_body` has no `DELETE FROM`).
//! Heavy, reclaimable derived index payloads (`fgit-lexical/v1/...` and
//! `fgit-symbol-index/v1/...`) therefore live as content-addressed,
//! checksum-framed files under `<storage_root>/derived-index-store/bodies/`,
//! while authenticated `GenerationAuthority` heads and lightweight generation
//! descriptors stay in `authority.sqlite`.
//!
//! Reads fall back to `authority.sqlite` only when a payload file is absent on
//! disk, preserving seamless compatibility with pre-existing nodes.
//!
//! A build writes thousands of small payloads, and nobody can see any of them
//! before the generation that names them is activated. They are therefore made
//! durable together: each one keeps a temporary name until its bytes are on
//! disk, gets its final name afterwards, and every touched folder is synced
//! once. All of that ends before the store passes on any authority write, so
//! an active generation never names a payload that a power cut can take away,
//! and a torn payload never has a final name.
//!
//! GC derives
//! retention roots exclusively from fresh authenticated reads of live index
//! head slots plus active in-process and cross-process (`flock`) generation
//! pins, revalidates immediately before unlinking any superseded payload
//! (Invariant 21), and never touches canonical authority state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fgit_authority::{
    AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityRefusal,
    AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness, HeadInit, HeadKey, HeadRead,
    HeadReadReceipt, ImmutableKey, ImmutableRead, PutOutcome, StoreInstanceId,
};
use fgit_authority_fsqlite::{FsqliteAuthorityStore, MultiHeadLimits};
use fgit_codec::{DecodeLimits, decode_body};
use fgit_crypto::sha256_digest;
use fgit_forge::source_symbols::index as symbol_data;
use fgit_graph::lexical::{LexicalNamespace, manifest_key, manifest_payload_keys};
use fgit_graph::{GraphGenerationBody, GraphGenerationId};
use fgit_types::hash::{DigestAlgorithmId, DigestBytes};
use fgit_types::{CANONICAL_CODEC_VERSION, HeadGeneration, InternalObjectId};

use super::{StorageMaintenanceRefusal, hex_encode};
use crate::{NodeRequestContext, OneNode};

const STORE_DIR_NAME: &str = "derived-index-store";
const BODIES_DIR_NAME: &str = "bodies";
const PINS_DIR_NAME: &str = "pins";
const BUILD_LOCK_FILE: &str = ".build.lock";
const FRAME_MAGIC: &[u8; 8] = b"FGIDX01\0";
const MAX_DERIVED_BODY_SCAN: usize = 131_072;
const MAX_KEY_BYTES: usize = 4096;
/// Written payload files that stay open until they are synced together. It
/// bounds the descriptors and the unsynced bytes of one build. The files stay
/// open because a failed write-back is reported reliably only to a descriptor
/// that was open when it happened.
const SYNC_GROUP: usize = 64;
/// Syncs that run at the same time. The file system can then combine them.
const PARALLEL_SYNCS: usize = 16;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns true iff `key` names a reclaimable derived lexical or symbol index
/// payload (never canonical repository authority or generation descriptors).
#[must_use]
pub fn is_derived_index_payload_key(key: &ImmutableKey) -> bool {
    let bytes = key.as_bytes();
    bytes.starts_with(b"fgit-lexical/v1/") || bytes.starts_with(b"fgit-symbol-index/v1/")
}

fn is_derived_index_head_key(key: &HeadKey) -> bool {
    let bytes = key.as_bytes();
    bytes.starts_with(b"fgit-lexical/v1/") || bytes.starts_with(b"fgit-symbol-index/v1/")
}

#[must_use]
pub(crate) fn derived_index_store_root(storage_root: &Path) -> PathBuf {
    storage_root.join(STORE_DIR_NAME)
}

fn bodies_dir(store_root: &Path) -> PathBuf {
    store_root.join(BODIES_DIR_NAME)
}

fn pins_dir(store_root: &Path) -> PathBuf {
    store_root.join(PINS_DIR_NAME)
}

fn build_lock_path(store_root: &Path) -> PathBuf {
    store_root.join(BUILD_LOCK_FILE)
}

fn same_file_identity(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.file_type().is_file() && b.file_type().is_file() && a.len() == b.len()
    }
}

fn open_regular_lock_file(path: &Path) -> Result<File, StorageMaintenanceRefusal> {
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
                        "derived index lock path must be a regular file",
                    ));
                }
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "open_derived_index_lock",
                        detail: err.to_string(),
                    });
                }
            }
        }
        #[cfg(not(unix))]
        {
            match fs::symlink_metadata(path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "derived index lock path must be a regular file",
                    ));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "stat_derived_index_lock",
                        detail: err.to_string(),
                    });
                }
            }
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(path)
                .map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "open_derived_index_lock",
                    detail: err.to_string(),
                })?
        }
    };
    let meta = file
        .metadata()
        .map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "fstat_derived_index_lock",
            detail: err.to_string(),
        })?;
    if !meta.file_type().is_file() {
        return Err(StorageMaintenanceRefusal::InvalidQuery(
            "derived index lock path is not a regular file",
        ));
    }
    Ok(file)
}

enum ReadonlyOpen {
    File(File),
    NotFound,
    NotRegular,
    Io(String),
}

fn open_regular_readonly(path: &Path) -> ReadonlyOpen {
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
            Err(Errno::NOENT) => return ReadonlyOpen::NotFound,
            Err(Errno::LOOP | Errno::ISDIR | Errno::NXIO) => return ReadonlyOpen::NotRegular,
            Err(err) => return ReadonlyOpen::Io(err.to_string()),
        };
        match file.metadata() {
            Ok(meta) if meta.file_type().is_file() => ReadonlyOpen::File(file),
            Ok(_) => ReadonlyOpen::NotRegular,
            Err(err) => ReadonlyOpen::Io(err.to_string()),
        }
    }
    #[cfg(not(unix))]
    {
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.file_type().is_file() => return ReadonlyOpen::NotRegular,
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return ReadonlyOpen::NotFound;
            }
            Err(err) => return ReadonlyOpen::Io(err.to_string()),
        }
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return ReadonlyOpen::NotFound;
            }
            Err(err) => return ReadonlyOpen::Io(err.to_string()),
        };
        match file.metadata() {
            Ok(meta) if meta.file_type().is_file() => ReadonlyOpen::File(file),
            Ok(_) => ReadonlyOpen::NotRegular,
            Err(err) => ReadonlyOpen::Io(err.to_string()),
        }
    }
}

fn generation_pin_filename(generation: GraphGenerationId) -> String {
    let internal = generation.as_internal_object_id();
    format!(
        "{}-{}.pin",
        internal.algorithm().code_point(),
        hex_encode(internal.digest().as_bytes())
    )
}

fn parse_generation_pin_filename(name: &str) -> Option<GraphGenerationId> {
    let stem = name.strip_suffix(".pin")?;
    let (alg_str, hex_str) = stem.split_once('-')?;
    let alg_code: u16 = alg_str.parse().ok()?;
    let alg = DigestAlgorithmId::try_new(alg_code).ok()?;
    if hex_str.len() != 64 || !hex_str.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0u8; 32];
    for (idx, chunk) in hex_str.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        digest[idx] = (hi << 4) | lo;
    }
    let digest_bytes = DigestBytes::try_new(&digest).ok()?;
    let internal = InternalObjectId::new(
        alg,
        GraphGenerationId::DOMAIN_TAG,
        CANONICAL_CODEC_VERSION,
        digest_bytes,
    );
    GraphGenerationId::from_internal_object_id(internal).ok()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Process-local + cross-process (`flock`) active generation pin tracker.
///
/// Readers acquire a shared pin on a generation before reading its payloads;
/// GC inspects both the in-process refcount map and OS shared locks under
/// `<storage_root>/derived-index-store/pins/` so concurrent pinned reads of
/// active or recently-superseded generations never lose backing payloads.
#[derive(Debug)]
pub struct ActiveIndexPins {
    store_root: PathBuf,
    in_process: Mutex<BTreeMap<GraphGenerationId, usize>>,
}

/// RAII guard pinning one derived index generation against concurrent GC.
#[derive(Debug)]
pub struct IndexGenerationPin {
    pins: Arc<ActiveIndexPins>,
    generation: GraphGenerationId,
    lock_file: File,
}

impl IndexGenerationPin {
    /// Generation protected by this pin guard.
    #[must_use]
    pub const fn generation(&self) -> GraphGenerationId {
        self.generation
    }
}

impl Drop for IndexGenerationPin {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pins.in_process.lock()
            && let Some(count) = map.get_mut(&self.generation)
        {
            if *count <= 1 {
                map.remove(&self.generation);
            } else {
                *count -= 1;
            }
        }
        // Explicit `LOCK_UN` releases the shared flock immediately even across
        // concurrent `fork()`..`execve()` windows before `lock_file` closes.
        let _ = self.lock_file.unlock();
    }
}

impl ActiveIndexPins {
    #[must_use]
    pub(crate) fn new(storage_root: &Path) -> Arc<Self> {
        Arc::new(Self {
            store_root: derived_index_store_root(storage_root),
            in_process: Mutex::new(BTreeMap::new()),
        })
    }

    /// Pin `generation` against concurrent GC both in-process and cross-process.
    pub fn pin(
        self: &Arc<Self>,
        generation: GraphGenerationId,
    ) -> Result<IndexGenerationPin, StorageMaintenanceRefusal> {
        let dir = pins_dir(&self.store_root);
        fs::create_dir_all(&dir).map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "create_index_pins_dir",
            detail: err.to_string(),
        })?;
        let path = dir.join(generation_pin_filename(generation));
        let mut locked_file = None;
        for _ in 0..8 {
            let file = open_regular_lock_file(&path)?;
            file.lock_shared()
                .map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "lock_shared_index_pin",
                    detail: err.to_string(),
                })?;
            // Confirm `path` still resolves to the exact inode we locked so a
            // concurrent `sweep_stale_pin_files` cannot leave us holding a
            // shared lock on an unlinked inode invisible to later GC scans.
            let fd_meta = file
                .metadata()
                .map_err(|err| StorageMaintenanceRefusal::Io {
                    operation: "fstat_index_pin",
                    detail: err.to_string(),
                })?;
            if let Ok(path_meta) = fs::symlink_metadata(&path)
                && same_file_identity(&fd_meta, &path_meta)
            {
                locked_file = Some(file);
                break;
            }
            let _ = file.unlock();
            drop(file);
        }
        let file = locked_file.ok_or(StorageMaintenanceRefusal::InvalidQuery(
            "derived index pin file replaced continuously while locking",
        ))?;
        let mut map = self
            .in_process
            .lock()
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("index pin lock poisoned"))?;
        *map.entry(generation).or_insert(0) += 1;
        drop(map);
        Ok(IndexGenerationPin {
            pins: Arc::clone(self),
            generation,
            lock_file: file,
        })
    }

    /// Collect every generation currently pinned by this process or any live
    /// peer process holding a shared `flock` on its pin file.
    pub fn active_pinned_generations(
        &self,
    ) -> Result<BTreeSet<GraphGenerationId>, StorageMaintenanceRefusal> {
        let mut pinned = BTreeSet::new();
        {
            let map = self
                .in_process
                .lock()
                .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("index pin lock poisoned"))?;
            for (&gen_id, &count) in map.iter() {
                if count > 0 {
                    pinned.insert(gen_id);
                }
            }
        }
        let dir = pins_dir(&self.store_root);
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(pinned);
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(gen_id) = parse_generation_pin_filename(&name) else {
                continue;
            };
            if pinned.contains(&gen_id) {
                continue;
            }
            let path = entry.path();
            let Ok(file) = open_regular_lock_file(&path) else {
                continue;
            };
            match file.try_lock() {
                Ok(()) => {
                    // Exclusive lock succeeded: no active reader holds a shared lock.
                    let _ = file.unlock();
                }
                Err(TryLockError::WouldBlock) => {
                    pinned.insert(gen_id);
                }
                Err(TryLockError::Error(_)) => {
                    // Fail closed by retaining if OS lock probe failed unexpectedly.
                    pinned.insert(gen_id);
                }
            }
        }
        Ok(pinned)
    }

    fn sweep_stale_pin_files(&self, retained: &BTreeSet<GraphGenerationId>) {
        let dir = pins_dir(&self.store_root);
        let Ok(entries) = fs::read_dir(&dir) else {
            return;
        };
        let local_pinned: BTreeSet<GraphGenerationId> = self
            .in_process
            .lock()
            .map(|map| {
                map.iter()
                    .filter_map(|(&g, &count)| (count > 0).then_some(g))
                    .collect()
            })
            .unwrap_or_default();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(gen_id) = parse_generation_pin_filename(&name) else {
                continue;
            };
            if retained.contains(&gen_id) || local_pinned.contains(&gen_id) {
                continue;
            }
            let path = entry.path();
            if let Ok(file) = open_regular_lock_file(&path)
                && file.try_lock().is_ok()
            {
                if let (Ok(fd_meta), Ok(path_meta)) = (file.metadata(), fs::symlink_metadata(&path))
                    && same_file_identity(&fd_meta, &path_meta)
                {
                    let _ = fs::remove_file(&path);
                }
                let _ = file.unlock();
            }
        }
    }
}

/// Coordinates index-publication staging (shared lock) against GC `--apply`
/// deletion (exclusive lock). Readers never acquire this fence.
#[derive(Debug)]
pub(crate) struct IndexBuildFence {
    lock_file: File,
}

impl Drop for IndexBuildFence {
    fn drop(&mut self) {
        let _ = self.lock_file.unlock();
    }
}

impl IndexBuildFence {
    pub(crate) fn acquire_build_shared(
        storage_root: &Path,
    ) -> Result<Self, StorageMaintenanceRefusal> {
        let store_root = derived_index_store_root(storage_root);
        fs::create_dir_all(&store_root).map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "create_derived_index_store_dir",
            detail: err.to_string(),
        })?;
        let file = open_regular_lock_file(&build_lock_path(&store_root))?;
        file.lock_shared()
            .map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "lock_shared_index_build_fence",
                detail: err.to_string(),
            })?;
        Ok(Self { lock_file: file })
    }

    pub(crate) fn acquire_gc_exclusive_in(
        storage_root: &Path,
        request: &NodeRequestContext,
    ) -> Result<Self, StorageMaintenanceRefusal> {
        let store_root = derived_index_store_root(storage_root);
        fs::create_dir_all(&store_root).map_err(|err| StorageMaintenanceRefusal::Io {
            operation: "create_derived_index_store_dir",
            detail: err.to_string(),
        })?;
        let file = open_regular_lock_file(&build_lock_path(&store_root))?;
        loop {
            if request.authority().checkpoint().is_err() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            match file.try_lock() {
                Ok(()) => return Ok(Self { lock_file: file }),
                Err(TryLockError::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(TryLockError::Error(err)) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "lock_exclusive_index_build_fence",
                        detail: err.to_string(),
                    });
                }
            }
        }
    }
}

/// Hybrid `AsyncAuthorityStore` routing heavy reclaimable derived index
/// payloads to `<storage_root>/derived-index-store/bodies/` while delegating
/// all head slots, CAS, and generation descriptors to `FsqliteAuthorityStore`.
///
/// When constructed with `active_pins`, every derived-index head read
/// automatically pins the exact returned generation (with head-recheck retry)
/// for the lifetime of this store handle so concurrent GC cannot delete a
/// generation that moved immediately after head selection.
///
/// Payloads written through this handle become visible to others, and durable,
/// with the next authority write through the same handle. A handle that is
/// dropped before that takes its unpublished files with it.
pub struct DerivedIndexStore<'a> {
    authority: &'a FsqliteAuthorityStore,
    store_root: PathBuf,
    active_pins: Option<&'a Arc<ActiveIndexPins>>,
    held_pins: Mutex<Vec<IndexGenerationPin>>,
    staging: Mutex<Staging>,
}

/// Payloads of one build that no authority write depends on yet.
#[derive(Default)]
struct Staging {
    /// Written files whose bytes may not be on disk yet.
    unsynced: Vec<File>,
    /// Payload key to its temporary and its final path.
    payloads: BTreeMap<Vec<u8>, (PathBuf, PathBuf)>,
    /// Folders whose entries the next authority write depends on.
    folders: BTreeSet<PathBuf>,
    /// A sync failed. The operating system may report the next one as
    /// successful although the bytes are lost, so this handle stays unusable.
    failed: bool,
}

const UNAVAILABLE: AuthorityFailure = AuthorityFailure::Refused(AuthorityRefusal::Unavailable);

/// Sync every file or folder, several at a time. True only if all succeeded.
fn sync_together(files: &[File]) -> bool {
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let work = || {
        while !failed.load(Ordering::Relaxed)
            && let Some(file) = files.get(next.fetch_add(1, Ordering::Relaxed))
        {
            if file.sync_all().is_err() {
                failed.store(true, Ordering::Relaxed);
            }
        }
    };
    std::thread::scope(|scope| {
        for _ in 1..PARALLEL_SYNCS.min(files.len()) {
            let helper = std::thread::Builder::new()
                .name("fg-index-sync".into())
                .spawn_scoped(scope, work);
            if helper.is_err() {
                break; // Fewer threads only make it slower.
            }
        }
        work();
    });
    !failed.load(Ordering::Relaxed)
}

impl Staging {
    fn sync_files(&mut self) -> Result<(), AuthorityFailure> {
        if !sync_together(&self.unsynced) {
            self.failed = true;
            return Err(UNAVAILABLE);
        }
        self.unsynced.clear();
        Ok(())
    }

    /// Give every staged payload its final name and make all of it durable.
    fn publish(
        &mut self,
        max_body: usize,
        live: &mut dyn FnMut() -> bool,
    ) -> Result<(), AuthorityFailure> {
        let mut check = || {
            if live() {
                Ok(())
            } else {
                Err(AuthorityFailure::Ambiguous(
                    fgit_authority::AmbiguityReason::Cancelled,
                ))
            }
        };
        if self.failed {
            return Err(UNAVAILABLE);
        }
        if self.payloads.is_empty() && self.folders.is_empty() {
            return Ok(());
        }
        check()?;
        self.sync_files()?;
        while let Some(entry) = self.payloads.first_entry() {
            check()?;
            let (staged, final_path) = entry.get();
            match fs::hard_link(staged, final_path) {
                Ok(()) => {}
                // Another build published the same payload in the meantime.
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let ours = DerivedIndexStore::read_framed_body(staged, entry.key(), max_body)?;
                    let theirs =
                        DerivedIndexStore::read_framed_body(final_path, entry.key(), max_body)?;
                    if ours.is_none() || ours != theirs {
                        return Err(UNAVAILABLE);
                    }
                }
                Err(_) => return Err(UNAVAILABLE),
            }
            let _ = fs::remove_file(staged);
            entry.remove();
        }
        let folders: Vec<_> = self.folders.iter().collect();
        for group in folders.chunks(SYNC_GROUP) {
            check()?;
            let opened: std::io::Result<Vec<_>> = group.iter().map(File::open).collect();
            if !opened.is_ok_and(|folders| sync_together(&folders)) {
                self.failed = true;
                return Err(UNAVAILABLE);
            }
        }
        self.folders.clear();
        Ok(())
    }
}

impl Drop for DerivedIndexStore<'_> {
    fn drop(&mut self) {
        // Only this handle's own temporary files. Nothing refers to them.
        let staging = self
            .staging
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (staged, _) in staging.payloads.values() {
            let _ = fs::remove_file(staged);
        }
    }
}

impl<'a> DerivedIndexStore<'a> {
    #[must_use]
    pub fn new(authority: &'a FsqliteAuthorityStore, storage_root: &Path) -> Self {
        Self {
            authority,
            store_root: derived_index_store_root(storage_root),
            active_pins: None,
            held_pins: Mutex::new(Vec::new()),
            staging: Mutex::default(),
        }
    }

    #[must_use]
    pub(crate) fn with_pins(
        authority: &'a FsqliteAuthorityStore,
        storage_root: &Path,
        active_pins: &'a Arc<ActiveIndexPins>,
    ) -> Self {
        Self {
            authority,
            store_root: derived_index_store_root(storage_root),
            active_pins: Some(active_pins),
            held_pins: Mutex::new(Vec::new()),
            staging: Mutex::default(),
        }
    }

    fn payload_path(&self, key: &ImmutableKey) -> (PathBuf, PathBuf, String) {
        let digest = sha256_digest(key.as_bytes());
        let hex = hex_encode(&digest);
        let shard = bodies_dir(&self.store_root).join(&hex[..2]);
        let path = shard.join(format!("{hex}.fgitidx"));
        (shard, path, hex)
    }

    fn read_framed_body(
        path: &Path,
        expected_key: &[u8],
        max_body_bytes: usize,
    ) -> Result<Option<Vec<u8>>, AuthorityFailure> {
        let file = match open_regular_readonly(path) {
            ReadonlyOpen::File(file) => file,
            ReadonlyOpen::NotFound => return Ok(None),
            ReadonlyOpen::NotRegular | ReadonlyOpen::Io(_) => {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
            }
        };
        let meta = file
            .metadata()
            .map_err(|_| AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?;
        let max_frame = FRAME_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(expected_key.len())
            .saturating_add(4)
            .saturating_add(max_body_bytes)
            .saturating_add(32);
        if meta.len() > max_frame as u64 {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
        }
        let mut raw = Vec::new();
        let cap = (max_frame as u64).saturating_add(1);
        file.take(cap)
            .read_to_end(&mut raw)
            .map_err(|_| AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?;
        if raw.len() > max_frame {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
        }
        let (key_bytes, body_bytes) = decode_frame(&raw, max_body_bytes)
            .ok_or(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?;
        if key_bytes != expected_key {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
        }
        Ok(Some(body_bytes.to_vec()))
    }

    /// Write one payload under a temporary name. `Created` means that the
    /// next authority write through this handle publishes it durably or fails.
    fn write_framed_if_absent(
        &self,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        let max_body = self.authority.limits().body_bytes;
        if body.len() > max_body {
            return Err(AuthorityFailure::Refused(AuthorityRefusal::BodyTooLarge {
                len: body.len(),
                limit: max_body,
            }));
        }
        let key_bytes = key.as_bytes();
        let key_len = u32::try_from(key_bytes.len()).map_err(|_| UNAVAILABLE)?;
        let body_len = u32::try_from(body.len()).map_err(|_| UNAVAILABLE)?;
        let (shard, final_path, hex) = self.payload_path(key);
        let mut staging = self.staging.lock().map_err(|_| UNAVAILABLE)?;
        if staging.failed {
            return Err(UNAVAILABLE);
        }
        let existing = match staging.payloads.get(key_bytes) {
            Some((staged, _)) => Self::read_framed_body(staged, key_bytes, max_body)?,
            None => {
                let published = Self::read_framed_body(&final_path, key_bytes, max_body)?;
                if published.is_some() {
                    // Another build may have named it without syncing the folder yet.
                    staging.folders.insert(shard.clone());
                }
                published
            }
        };
        if let Some(existing) = existing {
            return Ok(if existing == body {
                PutOutcome::IdenticalRetry
            } else {
                PutOutcome::Conflict
            });
        }
        if !shard.is_dir() {
            fs::create_dir_all(&shard).map_err(|_| UNAVAILABLE)?;
            // The new folder's own entry, and those of its parents, count too.
            let parents = shard.ancestors().skip(1).take(3);
            staging.folders.extend(parents.map(Path::to_path_buf));
        }

        let frame_prefix_len = FRAME_MAGIC.len() + 4 + key_bytes.len() + 4 + body.len();
        let mut frame = Vec::with_capacity(frame_prefix_len + 32);
        frame.extend_from_slice(FRAME_MAGIC);
        frame.extend_from_slice(&key_len.to_be_bytes());
        frame.extend_from_slice(key_bytes);
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.extend_from_slice(body);
        let checksum = sha256_digest(&frame);
        frame.extend_from_slice(&checksum);

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let staged = shard.join(format!(".tmp-{}-{seq}-{hex}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)
            .map_err(|_| UNAVAILABLE)?;
        if file.write_all(&frame).is_err() {
            drop(file);
            let _ = fs::remove_file(&staged);
            return Err(UNAVAILABLE);
        }
        staging.unsynced.push(file);
        staging.folders.insert(shard);
        staging
            .payloads
            .insert(key_bytes.to_vec(), (staged, final_path));
        if staging.unsynced.len() >= SYNC_GROUP {
            staging.sync_files()?;
        }
        Ok(PutOutcome::Created)
    }

    /// Everything written through this handle is durable and has its final
    /// name before any authority write that could refer to it.
    fn publish_staged(
        &self,
        cx: &<FsqliteAuthorityStore as AsyncAuthorityStore>::Context,
    ) -> Result<(), AuthorityFailure> {
        self.staging
            .lock()
            .map_err(|_| UNAVAILABLE)?
            .publish(self.authority.limits().body_bytes, &mut || {
                cx.checkpoint().is_ok()
            })
    }
}

fn decode_frame(raw: &[u8], max_body_bytes: usize) -> Option<(&[u8], &[u8])> {
    if raw.len() < FRAME_MAGIC.len() + 4 + 4 + 32 {
        return None;
    }
    if &raw[..FRAME_MAGIC.len()] != FRAME_MAGIC {
        return None;
    }
    let payload_end = raw.len() - 32;
    let expected_checksum = sha256_digest(&raw[..payload_end]);
    if raw[payload_end..] != expected_checksum {
        return None;
    }
    let mut cursor = FRAME_MAGIC.len();
    let key_len = u32::from_be_bytes(raw[cursor..cursor + 4].try_into().ok()?) as usize;
    cursor += 4;
    if key_len == 0 || key_len > MAX_KEY_BYTES || cursor.checked_add(key_len + 4)? > payload_end {
        return None;
    }
    let key = &raw[cursor..cursor + key_len];
    cursor += key_len;
    let body_len = u32::from_be_bytes(raw[cursor..cursor + 4].try_into().ok()?) as usize;
    cursor += 4;
    if body_len > max_body_bytes || cursor.checked_add(body_len)? != payload_end {
        return None;
    }
    let body = &raw[cursor..payload_end];
    Some((key, body))
}

fn read_frame_key_only(path: &Path) -> Result<Option<Vec<u8>>, StorageMaintenanceRefusal> {
    let mut file = match open_regular_readonly(path) {
        ReadonlyOpen::File(file) => file,
        ReadonlyOpen::NotFound | ReadonlyOpen::NotRegular => return Ok(None),
        ReadonlyOpen::Io(detail) => {
            return Err(StorageMaintenanceRefusal::Io {
                operation: "open_derived_index_body",
                detail,
            });
        }
    };
    let mut header = [0u8; 12];
    if file.read_exact(&mut header).is_err() {
        return Ok(None);
    }
    if &header[..8] != FRAME_MAGIC {
        return Ok(None);
    }
    let key_len = u32::from_be_bytes(header[8..12].try_into().unwrap_or([0; 4])) as usize;
    if key_len == 0 || key_len > MAX_KEY_BYTES {
        return Ok(None);
    }
    let mut key = vec![0u8; key_len];
    if file.read_exact(&mut key).is_err() {
        return Ok(None);
    }
    Ok(Some(key))
}

impl AsyncAuthorityStore for DerivedIndexStore<'_> {
    type Context = <FsqliteAuthorityStore as AsyncAuthorityStore>::Context;

    fn instance_id(&self) -> StoreInstanceId {
        self.authority.instance_id()
    }

    fn limits(&self) -> AuthorityLimits {
        self.authority.limits()
    }

    async fn put_if_absent(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        if cx.checkpoint().is_err() {
            return Err(AuthorityFailure::Ambiguous(
                fgit_authority::AmbiguityReason::Cancelled,
            ));
        }
        if is_derived_index_payload_key(key) {
            self.write_framed_if_absent(key, body)
        } else {
            self.publish_staged(cx)?;
            <FsqliteAuthorityStore as AsyncAuthorityStore>::put_if_absent(
                self.authority,
                cx,
                key,
                body,
            )
            .await
        }
    }

    async fn read_immutable(
        &self,
        cx: &Self::Context,
        key: &ImmutableKey,
    ) -> Result<ImmutableRead, AuthorityFailure> {
        if cx.checkpoint().is_err() {
            return Err(AuthorityFailure::Ambiguous(
                fgit_authority::AmbiguityReason::Cancelled,
            ));
        }
        if is_derived_index_payload_key(key) {
            let staged = self
                .staging
                .lock()
                .map_err(|_| UNAVAILABLE)?
                .payloads
                .get(key.as_bytes())
                .map(|(staged, _)| staged.clone());
            let path = staged.unwrap_or_else(|| self.payload_path(key).1);
            if let Some(bytes) =
                Self::read_framed_body(&path, key.as_bytes(), self.authority.limits().body_bytes)?
            {
                return Ok(ImmutableRead::Present(bytes));
            }
            // Seamless compatibility for legacy nodes whose payloads were written
            // into `authority.sqlite` before derived-index payload separation.
        }
        <FsqliteAuthorityStore as AsyncAuthorityStore>::read_immutable(self.authority, cx, key)
            .await
    }

    async fn initialize_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        self.publish_staged(cx)?;
        <FsqliteAuthorityStore as AsyncAuthorityStore>::initialize_head(
            self.authority,
            cx,
            key,
            generation,
            body,
        )
        .await
    }

    async fn read_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
    ) -> Result<HeadRead, AuthorityFailure> {
        let Some(pins) = self.active_pins else {
            return <FsqliteAuthorityStore as AsyncAuthorityStore>::read_head(
                self.authority,
                cx,
                key,
            )
            .await;
        };
        if !is_derived_index_head_key(key) {
            return <FsqliteAuthorityStore as AsyncAuthorityStore>::read_head(
                self.authority,
                cx,
                key,
            )
            .await;
        }
        for _ in 0..8 {
            if cx.checkpoint().is_err() {
                return Err(AuthorityFailure::Ambiguous(
                    fgit_authority::AmbiguityReason::Cancelled,
                ));
            }
            let read =
                <FsqliteAuthorityStore as AsyncAuthorityStore>::read_head(self.authority, cx, key)
                    .await?;
            let HeadRead::Present(receipt) = read else {
                return Ok(read);
            };
            let Ok(body) =
                decode_body::<GraphGenerationBody>(receipt.body(), DecodeLimits::default())
            else {
                return Ok(HeadRead::Present(receipt));
            };
            let Ok(gen_id) = body.generation_id() else {
                return Ok(HeadRead::Present(receipt));
            };
            let pin = pins
                .pin(gen_id)
                .map_err(|_| AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?;
            let confirm =
                <FsqliteAuthorityStore as AsyncAuthorityStore>::read_head(self.authority, cx, key)
                    .await?;
            let HeadRead::Present(confirm_receipt) = confirm else {
                return Ok(confirm);
            };
            if confirm_receipt.body() == receipt.body() {
                self.held_pins
                    .lock()
                    .map_err(|_| AuthorityFailure::Refused(AuthorityRefusal::Unavailable))?
                    .push(pin);
                return Ok(HeadRead::Present(receipt));
            }
            drop(pin);
        }
        Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable))
    }

    async fn compare_exchange_head(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.publish_staged(cx)?;
        <FsqliteAuthorityStore as AsyncAuthorityStore>::compare_exchange_head(
            self.authority,
            cx,
            key,
            expected,
            new_generation,
            new_body,
        )
        .await
    }

    async fn publish_head_with_outcomes(
        &self,
        cx: &Self::Context,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.publish_staged(cx)?;
        <FsqliteAuthorityStore as AsyncAuthorityStore>::publish_head_with_outcomes(
            self.authority,
            cx,
            key,
            expected,
            new_generation,
            new_body,
            outcomes,
            witness,
        )
        .await
    }

    async fn authenticate_head_receipt(
        &self,
        cx: &Self::Context,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, AuthorityFailure> {
        <FsqliteAuthorityStore as AsyncAuthorityStore>::authenticate_head_receipt(
            self.authority,
            cx,
            receipt,
        )
        .await
    }
}

/// Summary of derived lexical/symbol index GC sweep.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct DerivedIndexGcSummary {
    pub superseded_index_bodies: usize,
    pub deleted_index_bodies: usize,
    pub reclaimable_index_bytes: u64,
    pub freed_index_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IndexFamily {
    Lexical,
    Symbols,
}

fn immutable_generation_descriptor_key(
    generation_id: GraphGenerationId,
) -> Result<ImmutableKey, StorageMaintenanceRefusal> {
    let mut key = b"fgit-graph/generation/".to_vec();
    key.extend_from_slice(generation_id.as_internal_object_id().digest().as_bytes());
    ImmutableKey::new(key)
        .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("invalid graph generation key"))
}

impl OneNode {
    /// Returns the derived index store backing lexical and symbol payloads,
    /// automatically pinning any derived-index head read for its lifetime.
    #[must_use]
    pub(crate) fn derived_index_store(&self) -> DerivedIndexStore<'_> {
        DerivedIndexStore::with_pins(&self.authority, &self.storage_root, &self.index_pins)
    }

    #[must_use]
    fn derived_index_store_unpinned(&self) -> DerivedIndexStore<'_> {
        DerivedIndexStore::new(&self.authority, &self.storage_root)
    }

    /// Pin one derived index generation against concurrent GC until the
    /// returned guard is dropped. Works both in-process and across processes.
    pub fn pin_index_generation(
        &self,
        generation: GraphGenerationId,
    ) -> Result<IndexGenerationPin, StorageMaintenanceRefusal> {
        self.index_pins.pin(generation)
    }

    pub(crate) fn acquire_index_build_fence(
        &self,
    ) -> Result<IndexBuildFence, StorageMaintenanceRefusal> {
        IndexBuildFence::acquire_build_shared(&self.storage_root)
    }

    /// Pin the currently active generation at `head_key` without a TOCTOU
    /// window against concurrent GC: reads the head slot, acquires the shared
    /// generation pin, and re-verifies the head still names that exact
    /// generation before returning.
    pub(crate) async fn pin_active_index_head_in(
        &self,
        request: &NodeRequestContext,
        head_key: &HeadKey,
    ) -> Result<Option<IndexGenerationPin>, StorageMaintenanceRefusal> {
        for _ in 0..8 {
            if request.authority().checkpoint().is_err() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            let HeadRead::Present(receipt) =
                AsyncAuthorityStore::read_head(&self.authority, request.authority(), head_key)
                    .await
                    .map_err(|err| StorageMaintenanceRefusal::Io {
                        operation: "read_active_index_head_for_pin",
                        detail: err.to_string(),
                    })?
            else {
                return Ok(None);
            };
            let Ok(body) =
                decode_body::<GraphGenerationBody>(receipt.body(), DecodeLimits::default())
            else {
                // Corrupt head body will be refused by GenerationAuthority.
                return Ok(None);
            };
            let Ok(gen_id) = body.generation_id() else {
                return Ok(None);
            };
            let pin = self.pin_index_generation(gen_id)?;
            let HeadRead::Present(confirm) =
                AsyncAuthorityStore::read_head(&self.authority, request.authority(), head_key)
                    .await
                    .map_err(|err| StorageMaintenanceRefusal::Io {
                        operation: "confirm_active_index_head_pin",
                        detail: err.to_string(),
                    })?
            else {
                return Ok(None);
            };
            if confirm.body() == receipt.body() {
                return Ok(Some(pin));
            }
            drop(pin);
        }
        Err(StorageMaintenanceRefusal::InvalidQuery(
            "active index head moved continuously while pinning",
        ))
    }

    pub(crate) fn lexical_head_key_for(&self, reference: &fgit_types::RefName) -> Option<HeadKey> {
        let mut key = fgit_graph::lexical::namespace_key_prefix(LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        });
        key.extend_from_slice(b"head/");
        key.extend_from_slice(&sha256_digest(reference.as_bytes()));
        HeadKey::new(key).ok()
    }

    pub(crate) fn scoped_lexical_head_key_for(
        &self,
        reference: &fgit_types::RefName,
        scope: &fgit_graph::lexical::scoped::LexicalScope,
    ) -> Option<HeadKey> {
        let mut key = fgit_graph::lexical::namespace_key_prefix(LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        });
        key.extend_from_slice(b"scoped-head/");
        key.extend_from_slice(&sha256_digest(reference.as_bytes()));
        key.extend_from_slice(scope.digest());
        HeadKey::new(key).ok()
    }

    fn symbol_namespace_prefix(&self) -> Vec<u8> {
        let mut key = b"fgit-symbol-index/v1/".to_vec();
        key.extend_from_slice(self.tenant_id.as_bytes());
        key.extend_from_slice(self.repository_id.as_bytes());
        key.extend_from_slice(self.repository_incarnation_id().as_bytes());
        key.push(match self.object_format {
            fgit_types::GitHashAlgorithm::Sha1 => 1,
            fgit_types::GitHashAlgorithm::Sha256 => 2,
        });
        key
    }

    fn symbol_payload_key_bytes(
        &self,
        root: fgit_types::Digest,
    ) -> Result<ImmutableKey, StorageMaintenanceRefusal> {
        let mut key = self.symbol_namespace_prefix();
        key.extend_from_slice(b"payload/");
        key.extend_from_slice(&root.algorithm().code_point().to_be_bytes());
        key.extend_from_slice(root.bytes().as_bytes());
        ImmutableKey::new(key)
            .map_err(|_| StorageMaintenanceRefusal::InvalidQuery("invalid symbol payload key"))
    }

    async fn collect_retained_derived_index_keys_in(
        &self,
        request: &NodeRequestContext,
        extra_pins: &BTreeSet<GraphGenerationId>,
    ) -> Result<(BTreeSet<Vec<u8>>, BTreeSet<GraphGenerationId>), StorageMaintenanceRefusal> {
        let heads = self
            .authority
            .list_heads_snapshot(request.authority(), MultiHeadLimits::default())
            .await
            .map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "list_derived_index_heads",
                detail: err.to_string(),
            })?;
        let lexical_ns = LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        };
        let lexical_prefix = fgit_graph::lexical::namespace_key_prefix(lexical_ns);
        let symbol_prefix = self.symbol_namespace_prefix();

        let mut live_generations: BTreeMap<GraphGenerationId, (IndexFamily, GraphGenerationBody)> =
            BTreeMap::new();

        for head in &heads {
            let family = if let Some(rest) = head.key.strip_prefix(lexical_prefix.as_slice()) {
                if rest.starts_with(b"head/") || rest.starts_with(b"scoped-head/") {
                    Some(IndexFamily::Lexical)
                } else {
                    None
                }
            } else if let Some(rest) = head.key.strip_prefix(symbol_prefix.as_slice()) {
                if rest.starts_with(b"head/") {
                    Some(IndexFamily::Symbols)
                } else {
                    None
                }
            } else {
                None
            };
            let Some(family) = family else {
                continue;
            };
            let body = decode_body::<GraphGenerationBody>(&head.body, DecodeLimits::default())
                .map_err(|_| {
                    StorageMaintenanceRefusal::InvalidQuery("corrupt live index generation head")
                })?;
            let gen_id = body.generation_id().map_err(|_| {
                StorageMaintenanceRefusal::InvalidQuery("invalid live index generation identity")
            })?;
            live_generations.insert(gen_id, (family, body));
        }

        let mut pinned = self.index_pins.active_pinned_generations()?;
        pinned.extend(extra_pins.iter().copied());
        for gen_id in pinned {
            if live_generations.contains_key(&gen_id) {
                continue;
            }
            let desc_key = immutable_generation_descriptor_key(gen_id)?;
            let read = AsyncAuthorityStore::read_immutable(
                &self.authority,
                request.authority(),
                &desc_key,
            )
            .await
            .map_err(|err| StorageMaintenanceRefusal::Io {
                operation: "read_pinned_generation_descriptor",
                detail: err.to_string(),
            })?;
            let ImmutableRead::Present(raw) = read else {
                // Fail closed: an actively pinned generation whose descriptor cannot be
                // loaded refuses GC rather than risking deletion of live payloads.
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "pinned derived index generation descriptor missing",
                ));
            };
            let body = decode_body::<GraphGenerationBody>(&raw, DecodeLimits::default()).map_err(
                |_| {
                    StorageMaintenanceRefusal::InvalidQuery(
                        "corrupt pinned derived index generation descriptor",
                    )
                },
            )?;
            if body.generation_id().ok() != Some(gen_id) {
                return Err(StorageMaintenanceRefusal::InvalidQuery(
                    "pinned derived index generation identity mismatch",
                ));
            }
            let view = body.graph_view_id();
            let view_bytes = view.as_bytes();
            let family = if view_bytes == b"source-rust-symbols" {
                Some(IndexFamily::Symbols)
            } else if view_bytes == b"source-lexical-index"
                || view_bytes.starts_with(b"source-lexical")
                || view_bytes.starts_with(b"lx-")
            {
                Some(IndexFamily::Lexical)
            } else {
                None
            };
            if let Some(family) = family {
                live_generations.insert(gen_id, (family, body));
            }
        }

        let store = self.derived_index_store_unpinned();
        let mut retained_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut retained_gens: BTreeSet<GraphGenerationId> = BTreeSet::new();

        for (gen_id, (family, body)) in &live_generations {
            retained_gens.insert(*gen_id);
            match family {
                IndexFamily::Lexical => {
                    let m_key =
                        manifest_key(lexical_ns, *body.index_manifest_root()).map_err(|_| {
                            StorageMaintenanceRefusal::InvalidQuery("invalid lexical manifest key")
                        })?;
                    let ImmutableRead::Present(raw) =
                        AsyncAuthorityStore::read_immutable(&store, request.authority(), &m_key)
                            .await
                            .map_err(|err| StorageMaintenanceRefusal::Io {
                                operation: "read_retained_lexical_manifest",
                                detail: err.to_string(),
                            })?
                    else {
                        return Err(StorageMaintenanceRefusal::InvalidQuery(
                            "retained lexical index manifest missing",
                        ));
                    };
                    let keys = manifest_payload_keys(lexical_ns, body, &raw, &mut || {
                        request.authority().checkpoint().is_ok()
                    })
                    .map_err(|_| {
                        StorageMaintenanceRefusal::InvalidQuery(
                            "retained lexical index manifest failed verification",
                        )
                    })?;
                    for key in keys {
                        retained_keys.insert(key.as_bytes().to_vec());
                    }
                }
                IndexFamily::Symbols => {
                    let manifest_root = *body.index_manifest_root();
                    let m_key = self.symbol_payload_key_bytes(manifest_root)?;
                    retained_keys.insert(m_key.as_bytes().to_vec());
                    if *body.edges_root() != manifest_root {
                        let d_key = self.symbol_payload_key_bytes(*body.edges_root())?;
                        retained_keys.insert(d_key.as_bytes().to_vec());
                    }
                    let ImmutableRead::Present(raw) =
                        AsyncAuthorityStore::read_immutable(&store, request.authority(), &m_key)
                            .await
                            .map_err(|err| StorageMaintenanceRefusal::Io {
                                operation: "read_retained_symbol_manifest",
                                detail: err.to_string(),
                            })?
                    else {
                        return Err(StorageMaintenanceRefusal::InvalidQuery(
                            "retained symbol index manifest missing",
                        ));
                    };
                    let manifest = symbol_data::Manifest::decode(&raw, manifest_root, &|| {
                        request.authority().checkpoint().is_err()
                    })
                    .map_err(|_| {
                        StorageMaintenanceRefusal::InvalidQuery(
                            "retained symbol index manifest failed verification",
                        )
                    })?;
                    let src = manifest.source();
                    if src.tenant != self.tenant_id
                        || src.repository != self.repository_id
                        || src.incarnation != self.repository_incarnation_id()
                        || src.format != self.object_format
                    {
                        return Err(StorageMaintenanceRefusal::InvalidQuery(
                            "retained symbol manifest namespace mismatch",
                        ));
                    }
                    for doc in manifest.documents() {
                        let t_key = self.symbol_payload_key_bytes(doc.root)?;
                        retained_keys.insert(t_key.as_bytes().to_vec());
                    }
                }
            }
        }

        Ok((retained_keys, retained_gens))
    }

    /// Authenticated mark-revalidate-sweep GC over superseded lexical and
    /// symbol index payload files in `<storage_root>/derived-index-store/bodies/`.
    pub(crate) async fn sweep_superseded_derived_indexes_in(
        &self,
        request: &NodeRequestContext,
        extra_pins: &BTreeSet<GraphGenerationId>,
        apply: bool,
    ) -> Result<DerivedIndexGcSummary, StorageMaintenanceRefusal> {
        let store_root = derived_index_store_root(&self.storage_root);
        let dir = bodies_dir(&store_root);
        if !dir.exists() {
            return Ok(DerivedIndexGcSummary::default());
        }

        let lexical_ns = LexicalNamespace {
            tenant: self.tenant_id,
            repository: self.repository_id,
            incarnation: self.repository_incarnation_id(),
            object_format: self.object_format,
        };
        let lexical_prefix = fgit_graph::lexical::namespace_key_prefix(lexical_ns);
        let symbol_prefix = self.symbol_namespace_prefix();

        let (initial_retained, _) = self
            .collect_retained_derived_index_keys_in(request, extra_pins)
            .await?;

        let mut candidates: Vec<(PathBuf, Vec<u8>, u64)> = Vec::new();
        let mut scanned = 0usize;
        let Ok(shards) = fs::read_dir(&dir) else {
            return Ok(DerivedIndexGcSummary::default());
        };
        for shard in shards.flatten() {
            let shard_path = shard.path();
            if !fs::symlink_metadata(&shard_path).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let Ok(files) = fs::read_dir(&shard_path) else {
                continue;
            };
            for file_entry in files.flatten() {
                if request.authority().checkpoint().is_err() {
                    return Err(StorageMaintenanceRefusal::Cancelled);
                }
                let path = file_entry.path();
                let name = file_entry.file_name().to_string_lossy().into_owned();
                if !name.ends_with(".fgitidx") {
                    continue;
                }
                scanned += 1;
                if scanned > MAX_DERIVED_BODY_SCAN {
                    return Err(StorageMaintenanceRefusal::InvalidQuery(
                        "derived index body scan limit exceeded",
                    ));
                }
                let Some(key_bytes) = read_frame_key_only(&path)? else {
                    continue;
                };
                // Scope strictly to THIS repository's exact tenant/repo/incarnation/format.
                if !key_bytes.starts_with(&lexical_prefix) && !key_bytes.starts_with(&symbol_prefix)
                {
                    continue;
                }
                if !initial_retained.contains(&key_bytes) {
                    let size = fs::symlink_metadata(&path).map_or(0, |m| m.len());
                    candidates.push((path, key_bytes, size));
                }
            }
        }

        let mut superseded_index_bodies = candidates.len();
        let mut reclaimable_index_bytes: u64 = candidates
            .iter()
            .fold(0u64, |acc, (_, _, sz)| acc.saturating_add(*sz));

        if !apply {
            return Ok(DerivedIndexGcSummary {
                superseded_index_bodies,
                deleted_index_bodies: 0,
                reclaimable_index_bytes,
                freed_index_bytes: 0,
            });
        }

        // Acquire exclusive build fence (polling so cancellation drains
        // promptly; blocks until any in-flight build stages & CASes its head,
        // never blocks concurrent readers!), then REVALIDATE live heads +
        // active pins before unlinking a single byte (Invariant 21).
        let _fence = IndexBuildFence::acquire_gc_exclusive_in(&self.storage_root, request)?;
        let (revalidated_retained, revalidated_gens) = self
            .collect_retained_derived_index_keys_in(request, extra_pins)
            .await?;

        let mut deleted_index_bodies = 0usize;
        let mut freed_index_bytes = 0u64;
        for (path, key_bytes, size) in &candidates {
            if request.authority().checkpoint().is_err() {
                return Err(StorageMaintenanceRefusal::Cancelled);
            }
            if revalidated_retained.contains(key_bytes) {
                continue;
            }
            match fs::remove_file(path) {
                Ok(()) => {
                    deleted_index_bodies = deleted_index_bodies.saturating_add(1);
                    freed_index_bytes = freed_index_bytes.saturating_add(*size);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(StorageMaintenanceRefusal::Io {
                        operation: "remove_superseded_index_body",
                        detail: err.to_string(),
                    });
                }
            }
        }

        // With the exclusive build fence held, no builder is staging payloads,
        // so any leftover `.tmp-*` file inside `<store_root>/bodies/<shard>/`
        // is guaranteed crash residue and can be reclaimed safely.
        if let Ok(shards) = fs::read_dir(&dir) {
            for shard in shards.flatten() {
                let shard_path = shard.path();
                if !fs::symlink_metadata(&shard_path).is_ok_and(|m| m.file_type().is_dir()) {
                    continue;
                }
                let Ok(files) = fs::read_dir(&shard_path) else {
                    continue;
                };
                for entry in files.flatten() {
                    if request.authority().checkpoint().is_err() {
                        return Err(StorageMaintenanceRefusal::Cancelled);
                    }
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if !name.starts_with(".tmp-") {
                        continue;
                    }
                    let tmp_path = entry.path();
                    let Ok(meta) = fs::symlink_metadata(&tmp_path) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let sz = meta.len();
                    if fs::remove_file(&tmp_path).is_ok() {
                        superseded_index_bodies = superseded_index_bodies.saturating_add(1);
                        reclaimable_index_bytes = reclaimable_index_bytes.saturating_add(sz);
                        deleted_index_bodies = deleted_index_bodies.saturating_add(1);
                        freed_index_bytes = freed_index_bytes.saturating_add(sz);
                    }
                }
            }
        }

        self.index_pins.sweep_stale_pin_files(&revalidated_gens);

        Ok(DerivedIndexGcSummary {
            superseded_index_bodies,
            deleted_index_bodies,
            reclaimable_index_bytes,
            freed_index_bytes,
        })
    }
}

#[cfg(test)]
mod tests;
