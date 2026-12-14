//! Bounded, invocation-owned immutable source custody for sparse workspaces.
//!
//! Two host sharing backends share the same scope-bound reservation model:
//! - `PreferReflink` / `RequireReflink`: anonymous `O_TMPFILE` descriptors with
//!   no surviving directory entry (bounded to 128 descriptors).
//! - `ReflinkOrHardlink` / `RequireHardlink`: a private, broker-owned `0700`
//!   content-addressed cache directory under the broker parent (`O(1)` open file
//!   descriptors). Files are sealed read-only (`0400`/`0500`), keyed by mode and
//!   SHA-256 content digest, cloned via `FICLONE` where supported, or linked via
//!   read-only hardlinks with copy-up on first write.
//!
//! Cache bytes are derived from an authorized manifest, never authority or
//! retention roots, and no cache path survives `SharedInputCache::close`.
use super::{
    AtFlags, BTreeMap, BTreeSet, File, FileMode, FileType, GitHashAlgorithm, Grade, HostEpoch,
    HostRefusal, InternalEffect, Mode, OFlags, ObligationClass, ObligationKind, ObservationMode,
    RESOLVE, RenameFlags, ReservedObligation, ResourceVector, SettledObligation, SparseEntryKind,
    SparseWorkspacePlan, TreePath, TrivialAck, WorkspaceManifest, Write, fs, io_error, open,
    open_parent, os, reap, sync, validate_parent, write_new,
};
use fgit_crypto::{DigestHasher, NativeObjectIdentity, Sha256Hasher};
use fgit_types::InternalObjectId;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering};

const SCOPE_DOMAIN: &[u8] = b"frankengit/shared-workspace-source/v1\0";
const CONTENT_DOMAIN: &[u8] = b"frankengit/shared-workspace-content/v1\0";
const CAS_CONTENT_DOMAIN: &[u8] = b"frankengit/shared-workspace-cas-content/v1\0";
const CHUNK: usize = 8192;
const MAX_CACHED_INPUTS: u64 = 128;
const MAX_CAS_CACHED_INPUTS: u64 = 100_000;
const CAS_DESCRIPTOR_BUDGET: u64 = 6;
static NEXT_CAS_DIR: AtomicU64 = AtomicU64::new(0);

/// Sharing is an explicit host-materialization policy, never a Git codec.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedInputPolicy {
    /// A recognized unsupported operation or full cache copies private bytes.
    PreferReflink,
    /// A source file that cannot be shared refuses instead of claiming sharing.
    RequireReflink,
    /// Share immutable bytes via `FICLONE` reflink where supported, otherwise
    /// via read-only hardlinks into an invocation-owned content-addressed cache
    /// with copy-up on first write.
    ReflinkOrHardlink,
    /// Share immutable bytes strictly via read-only hardlinks into an
    /// invocation-owned content-addressed cache with copy-up on first write.
    RequireHardlink,
}

impl SharedInputPolicy {
    #[must_use]
    pub const fn uses_cas_directory(self) -> bool {
        matches!(self, Self::ReflinkOrHardlink | Self::RequireHardlink)
    }

    #[must_use]
    pub const fn allows_hardlink(self) -> bool {
        matches!(self, Self::ReflinkOrHardlink | Self::RequireHardlink)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreferReflink => "prefer-reflink",
            Self::RequireReflink => "require-reflink",
            Self::ReflinkOrHardlink => "reflink-or-hardlink",
            Self::RequireHardlink => "require-hardlink",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SharedInputFallback {
    UnsupportedFilesystem,
    Capacity,
}

/// Independent source-cache custody and lifetime seeding budget. Two anonymous
/// probe descriptors are funded in addition to the bounded source-file slots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedInputCacheReservation {
    pub scope: [u8; 32],
    pub max_bytes: u64,
    pub max_entries: u64,
    pub policy: SharedInputPolicy,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedInputCachePlan {
    reservation: SharedInputCacheReservation,
}

impl SharedInputCachePlan {
    /// Bind the exact source inventory, repository and canonical/candidate
    /// provenance. Workspace IDs, writable outputs and supplemental job inputs
    /// are deliberately absent; each materialization authorizes those itself.
    #[must_use]
    pub fn for_workspace<A: GitHashAlgorithm>(
        plan: &SparseWorkspacePlan<A>,
        policy: SharedInputPolicy,
    ) -> Self {
        let mut hash = Sha256Hasher::new();
        hash.update(SCOPE_DOMAIN);
        let identity = plan.manifest.receipt();
        frame(&mut hash, identity.repository_id().as_bytes());
        frame_internal_id(&mut hash, identity.source_rcr_id().as_internal_object_id());
        frame(&mut hash, identity.source_commit_oid().digest_bytes());
        frame(&mut hash, identity.source_tree_oid().digest_bytes());
        match &plan.manifest {
            WorkspaceManifest::Canonical(_) => hash.update(&[0]),
            WorkspaceManifest::Candidate(manifest) => {
                hash.update(&[1]);
                frame(&mut hash, manifest.candidate_commit_oid().digest_bytes());
                frame(&mut hash, manifest.candidate_tree_oid().digest_bytes());
            }
        }
        hash.update(&(plan.manifest.entries().len() as u64).to_be_bytes());
        let mut max_bytes = 0;
        let mut max_entries = 2;
        for entry in plan.manifest.entries() {
            frame(&mut hash, entry.path().as_bytes());
            frame(&mut hash, entry.source_oid().digest_bytes());
            match entry.kind() {
                SparseEntryKind::Directory => hash.update(&[0]),
                SparseEntryKind::File { mode, body } => {
                    hash.update(&[match mode {
                        fgit_treefs::FileMode::Regular => 1,
                        fgit_treefs::FileMode::Executable => 2,
                    }]);
                    hash.update(&(body.len() as u64).to_be_bytes());
                    max_bytes += body.len() as u64;
                    max_entries += 1;
                }
                // Link-text bytes remain source metadata; an explicit host
                // projection can copy only an already-selected regular body.
                SparseEntryKind::Symlink { .. } => hash.update(&[3]),
                // Identity and kind are bound above; no foreign bytes enter
                // the source cache or receive a sharing allowance.
                SparseEntryKind::Gitlink => hash.update(&[4]),
            }
        }
        if let Some(binding) = plan.file_links.binding() {
            frame(&mut hash, plan.file_links.policy().as_str().as_bytes());
            frame(&mut hash, binding);
        }
        let max_cached = if policy.uses_cas_directory() {
            MAX_CAS_CACHED_INPUTS
        } else {
            MAX_CACHED_INPUTS
        };
        Self {
            reservation: SharedInputCacheReservation {
                scope: hash.finish(),
                max_bytes,
                max_entries: max_entries.min(max_cached + 2),
                policy,
            },
        }
    }

    #[must_use]
    pub fn reservation(&self) -> SharedInputCacheReservation {
        self.reservation.clone()
    }

    #[must_use]
    pub const fn required_descriptors(&self) -> u64 {
        if self.reservation.policy.uses_cas_directory() {
            CAS_DESCRIPTOR_BUDGET
        } else {
            self.reservation.max_entries + 1
        }
    }

    #[must_use]
    pub fn budget(&self) -> ResourceVector {
        ResourceVector::from_grades(&[
            // A typed lease requires a nonzero grant even for an empty source.
            // The administrative unit is returned: no source bytes are spent.
            (Grade::Bytes, self.reservation.max_bytes.max(1)),
            (Grade::Objects, self.reservation.max_entries),
            (Grade::FileDescriptors, self.required_descriptors()),
        ])
    }
}

fn frame(hash: &mut Sha256Hasher, bytes: &[u8]) {
    hash.update(&(bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn frame_internal_id(hash: &mut Sha256Hasher, id: &InternalObjectId) {
    hash.update(&id.algorithm().code_point().to_be_bytes());
    frame(hash, id.domain().as_bytes());
    hash.update(&id.codec_version().major().to_be_bytes());
    hash.update(&id.codec_version().minor().to_be_bytes());
    frame(hash, id.digest().as_bytes());
}

/// Observable logical sharing and independent cache-seeding work. Cloned bytes
/// are NOT filesystem-exclusive physical allocation measurements. Failed seed
/// writes conservatively charge the complete admitted source body once.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SharedInputCacheStats {
    pub reflink_supported: bool,
    pub hardlink_fallback_active: bool,
    pub resident_bytes: u64,
    pub resident_entries: u64,
    pub seeded_bytes: u64,
    pub seeded_entries: u64,
    pub probe_entries: u64,
    pub cloned_bytes: u64,
    pub clone_operations: u64,
    pub hardlinked_bytes: u64,
    pub hardlink_operations: u64,
    pub fallback_bytes: u64,
    pub fallback_files: u64,
    pub unsupported_files: u64,
    pub capacity_files: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedInputCacheClosed {
    pub scope: [u8; 32],
    pub stats: SharedInputCacheStats,
}

/// A cache owns its own typed obligation; closing a workspace does not settle
/// the source descriptors retained for another job. Dropping without close
/// closes the descriptors but records an unresolved cache obligation.
#[derive(Debug)]
pub struct SharedInputCacheLease;
impl ObligationKind for SharedInputCacheLease {
    const CLASS: ObligationClass = ObligationClass::WorkspaceLease;
    const OBSERVATION: ObservationMode = ObservationMode::Internal;
    const REQUIRED_GRADES: &'static [Grade] =
        &[Grade::Bytes, Grade::Objects, Grade::FileDescriptors];
    type Reservation = SharedInputCacheReservation;
    type CommitReceipt = SharedInputCacheClosed;
    type AbortReceipt = HostRefusal;
    type AckEvidence = TrivialAck;
}
impl InternalEffect for SharedInputCacheLease {}

#[derive(Debug)]
struct CachedInput {
    file: File,
    length: u64,
}

pub(super) struct MaterializeInputRequest<'a> {
    pub(super) root: &'a File,
    pub(super) path: &'a TreePath,
    pub(super) body: &'a [u8],
    pub(super) file_mode: FileMode,
    pub(super) mode: Mode,
    pub(super) source_oid: Option<&'a [u8]>,
    pub(super) allow_hardlink: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct SharedHardlinkRecord {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) length: u64,
    pub(super) mode_bits: u32,
    pub(super) file_mode: FileMode,
    pub(super) content_key: [u8; 32],
    pub(super) mtime: i64,
    pub(super) mtime_nsec: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum MaterializedInput {
    PrivateCopy,
    Reflinked,
    Hardlinked(SharedHardlinkRecord),
}

impl MaterializedInput {
    #[must_use]
    pub(super) const fn is_shared(&self) -> bool {
        !matches!(self, Self::PrivateCopy)
    }
}

#[derive(Clone, Debug)]
struct CasEntry {
    file_name: String,
    dev: u64,
    ino: u64,
    length: u64,
    mode_bits: u32,
    file_mode: FileMode,
    mtime: i64,
    mtime_nsec: u64,
    verified_reflink_once: bool,
}

#[derive(Debug)]
struct CasDirectory {
    name: String,
    dir: File,
    next_seed_seq: u64,
    entries: BTreeMap<[u8; 32], CasEntry>,
    oid_index: BTreeMap<(Vec<u8>, FileMode, u64), [u8; 32]>,
}

/// Finite immutable input cache bound to one authorized workspace manifest scope.
///
/// For `PreferReflink` / `RequireReflink`, entries are anonymous `O_TMPFILE`
/// descriptors (at most 128). For `ReflinkOrHardlink` / `RequireHardlink`,
/// entries live in a private `0700` content-addressed directory beneath the
/// broker parent (`O(1)` open file descriptors), sealed read-only (`0400`/`0500`)
/// and reaped on [`Self::close`]. Entries are never evicted or reseeded, so
/// cumulative seed work is bounded by the same reservation as retained bytes.
#[must_use = "close the shared input cache and settle its independent lease"]
#[derive(Debug)]
pub struct SharedInputCache {
    plan: SharedInputCachePlan,
    parent: File,
    entries: BTreeMap<[u8; 32], CachedInput>,
    cas: Option<CasDirectory>,
    stats: SharedInputCacheStats,
    unusable: bool,
    obligation: ReservedObligation<SharedInputCacheLease>,
}

impl SharedInputCache {
    pub fn create(
        plan: SharedInputCachePlan,
        parent: File,
        obligation: ReservedObligation<SharedInputCacheLease>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, HostRefusal> {
        let mut stats = SharedInputCacheStats::default();
        let mut cas: Option<CasDirectory> = None;
        let check = || {
            if cancelled() {
                Err(HostRefusal::Cancelled(HostEpoch::Staging))
            } else {
                Ok(())
            }
        };
        let prepared = (|| {
            validate_parent(&parent)?;
            if obligation.reservation() != &plan.reservation
                || obligation.reserved().get(Grade::Bytes) < plan.reservation.max_bytes
                || obligation.reserved().get(Grade::Objects) < plan.reservation.max_entries
                || obligation.reserved().get(Grade::FileDescriptors) < plan.required_descriptors()
            {
                return Err(HostRefusal::ReservationMismatch);
            }
            check()?;
            if plan.reservation.policy == SharedInputPolicy::RequireHardlink {
                stats.reflink_supported = false;
                stats.hardlink_fallback_active = true;
            } else {
                stats.reflink_supported = probe(&parent, &mut stats.probe_entries, &check)?;
                if !stats.reflink_supported {
                    match plan.reservation.policy {
                        SharedInputPolicy::RequireReflink => {
                            return Err(HostRefusal::SharedInputUnavailable(
                                SharedInputFallback::UnsupportedFilesystem,
                            ));
                        }
                        SharedInputPolicy::ReflinkOrHardlink => {
                            stats.hardlink_fallback_active = true;
                        }
                        SharedInputPolicy::PreferReflink | SharedInputPolicy::RequireHardlink => {}
                    }
                }
            }
            if plan.reservation.policy.uses_cas_directory() {
                check()?;
                let seq = NEXT_CAS_DIR.fetch_add(1, Ordering::Relaxed);
                let name = format!(
                    ".fgit-shared-cas-{:02x}{:02x}{:02x}{:02x}-{}-{seq}",
                    plan.reservation.scope[0],
                    plan.reservation.scope[1],
                    plan.reservation.scope[2],
                    plan.reservation.scope[3],
                    std::process::id(),
                );
                fs::mkdirat(&parent, name.as_str(), Mode::RWXU)
                    .map_err(|error| io_error("create shared input cache directory", error))?;
                let dir = match open(&parent, name.as_bytes(), OFlags::RDONLY | OFlags::DIRECTORY) {
                    Ok(dir) => dir,
                    Err(error) => {
                        let _ = fs::unlinkat(&parent, name.as_str(), AtFlags::REMOVEDIR);
                        return Err(error);
                    }
                };
                let stat =
                    fs::fstat(&dir).map_err(|error| io_error("inspect shared cache dir", error))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
                    || stat.st_mode & 0o7777 != 0o700
                {
                    let _ = reap(&parent, &dir, name.as_bytes(), 16);
                    return Err(HostRefusal::SharedInputCorrupt);
                }
                cas = Some(CasDirectory {
                    name,
                    dir,
                    next_seed_seq: 0,
                    entries: BTreeMap::new(),
                    oid_index: BTreeMap::new(),
                });
            }
            check()
        })();
        if let Err(error) = prepared {
            if let Some(created_cas) = cas.take() {
                let cleanup = reap(&parent, &created_cas.dir, created_cas.name.as_bytes(), 16);
                drop(created_cas);
                if let Err(cause) = cleanup {
                    drop(parent);
                    return Err(HostRefusal::Containment {
                        name: "shared-input-cas".to_owned(),
                        cause: Box::new(cause),
                    });
                }
            }
            // Probe locals have already closed. Return descriptor capacity
            // only after the cache's retained parent descriptor closes too.
            drop(parent);
            let actual = ResourceVector::from_grades(&[(Grade::Objects, stats.probe_entries)]);
            let _settled = obligation
                .abort(error.clone(), &actual)
                .map_err(|_| HostRefusal::ReservationMismatch)?;
            return Err(error);
        }
        Ok(Self {
            plan,
            parent,
            entries: BTreeMap::new(),
            cas,
            stats,
            unusable: false,
            obligation,
        })
    }

    #[must_use]
    pub const fn stats(&self) -> SharedInputCacheStats {
        self.stats
    }

    #[must_use]
    pub const fn policy(&self) -> SharedInputPolicy {
        self.plan.reservation.policy
    }

    /// Name of the invocation-owned content-addressed cache directory under the
    /// broker parent, when a CAS-directory sharing policy is active.
    #[must_use]
    pub fn cas_dir_name(&self) -> Option<&str> {
        self.cas.as_ref().map(|cas| cas.name.as_str())
    }

    /// Inode identities `(st_dev, st_ino)` of all currently seeded CAS entries.
    #[must_use]
    pub fn cas_inodes(&self) -> BTreeSet<(u64, u64)> {
        self.cas
            .as_ref()
            .map(|cas| cas.entries.values().map(|e| (e.dev, e.ino)).collect())
            .unwrap_or_default()
    }

    /// Cryptographically verify every seeded CAS entry still matches its sealed
    /// read-only mode, inode identity, length, mtime, and SHA-256 content key.
    pub fn verify_cas_integrity(&self) -> Result<u64, HostRefusal> {
        let Some(cas) = self.cas.as_ref() else {
            return Ok(0);
        };
        let mut verified = 0_u64;
        for (key, entry) in &cas.entries {
            let mut file = open(&cas.dir, entry.file_name.as_bytes(), OFlags::RDONLY)?;
            let stat =
                fs::fstat(&file).map_err(|error| io_error("inspect cas shared input", error))?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                || (stat.st_dev, stat.st_ino) != (entry.dev, entry.ino)
                || stat.st_mode & 0o7777 != entry.mode_bits
                || stat.st_mode & 0o222 != 0
                || stat.st_size < 0
                || stat.st_size as u64 != entry.length
                || i64::from(stat.st_mtime) != entry.mtime
                || u64::from(stat.st_mtime_nsec) != entry.mtime_nsec
            {
                return Err(HostRefusal::SharedInputCorrupt);
            }
            verify_reader_cas_content_key(&mut file, entry.length, entry.file_mode, key, &|| {
                Ok(())
            })?;
            verified = verified.checked_add(1).ok_or(HostRefusal::ResourceLimit)?;
        }
        Ok(verified)
    }

    pub(super) fn validate_scope<A: GitHashAlgorithm>(
        &self,
        plan: &SparseWorkspacePlan<A>,
    ) -> Result<(), HostRefusal> {
        if self.unusable {
            return Err(HostRefusal::SharedInputCacheUnusable);
        }
        let expected = SharedInputCachePlan::for_workspace(plan, self.plan.reservation.policy);
        if expected.reservation.scope != self.plan.reservation.scope {
            return Err(HostRefusal::SharedInputScopeMismatch);
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn write_input(
        &mut self,
        root: &File,
        path: &TreePath,
        body: &[u8],
        mode: Mode,
        check: &dyn Fn() -> Result<(), HostRefusal>,
    ) -> Result<(File, bool), HostRefusal> {
        let file_mode = if mode.bits() & 0o100 == 0 {
            FileMode::Regular
        } else {
            FileMode::Executable
        };
        let (file, materialized) = self.materialize_input(
            MaterializeInputRequest {
                root,
                path,
                body,
                file_mode,
                mode,
                source_oid: None,
                allow_hardlink: true,
            },
            check,
        )?;
        Ok((file, materialized.is_shared()))
    }

    pub(super) fn materialize_input(
        &mut self,
        request: MaterializeInputRequest<'_>,
        check: &dyn Fn() -> Result<(), HostRefusal>,
    ) -> Result<(File, MaterializedInput), HostRefusal> {
        check()?;
        if self.unusable {
            return Err(HostRefusal::SharedInputCacheUnusable);
        }
        if self.plan.reservation.policy.uses_cas_directory() {
            return self.materialize_input_cas(request, check);
        }
        let MaterializeInputRequest {
            root,
            path,
            body,
            mode,
            ..
        } = request;
        if !self.stats.reflink_supported {
            return self.copy(
                root,
                path,
                body,
                mode,
                SharedInputFallback::UnsupportedFilesystem,
                check,
            );
        }
        let mut hash = Sha256Hasher::new();
        hash.update(CONTENT_DOMAIN);
        hash.update(&(body.len() as u64).to_be_bytes());
        for chunk in body.chunks(CHUNK) {
            check()?;
            hash.update(chunk);
        }
        let key = hash.finish();
        if !self.entries.contains_key(&key) {
            let next_bytes = self
                .stats
                .seeded_bytes
                .checked_add(body.len() as u64)
                .ok_or(HostRefusal::ResourceLimit)?;
            let next_entries = self
                .stats
                .seeded_entries
                .checked_add(1)
                .ok_or(HostRefusal::ResourceLimit)?;
            if next_bytes > self.plan.reservation.max_bytes
                || next_entries > self.plan.reservation.max_entries - 2
            {
                return self.copy(root, path, body, mode, SharedInputFallback::Capacity, check);
            }
            check()?;
            let seeded = (|| {
                let mut file = anonymous(&self.parent)
                    .map_err(|error| io_error("create anonymous shared input", error))?;
                self.stats.seeded_entries = next_entries;
                self.stats.seeded_bytes = next_bytes;
                for chunk in body.chunks(CHUNK) {
                    check()?;
                    file.write_all(chunk)
                        .map_err(|error| io_error("seed shared input", error))?;
                }
                fs::fchmod(&file, Mode::RUSR)
                    .map_err(|error| io_error("seal shared input mode", error))?;
                check()?;
                validate_source(&file, body.len() as u64)?;
                Ok::<File, HostRefusal>(file)
            })();
            let file = match seeded {
                Ok(file) => file,
                Err(error) => {
                    self.unusable = true;
                    return Err(error);
                }
            };
            self.entries.insert(
                key,
                CachedInput {
                    file,
                    length: body.len() as u64,
                },
            );
            self.stats.resident_bytes = next_bytes;
            self.stats.resident_entries = next_entries;
        }
        let source = &self.entries[&key];
        validate_source(&source.file, source.length)?;
        let mut target = create_target(root, path, mode)?;
        check()?;
        match clone_file(&target, &source.file) {
            Ok(()) => {
                let verified = verify_clone(&target, &source.file, body, check);
                if let Err(error) = verified {
                    self.unusable = true;
                    return Err(error);
                }
                check()?;
                sync(&target)?;
                add(&mut self.stats.cloned_bytes, body.len() as u64)?;
                add(&mut self.stats.clone_operations, 1)?;
                Ok((target, MaterializedInput::Reflinked))
            }
            Err(error) if unsupported(error) => {
                if self.plan.reservation.policy == SharedInputPolicy::RequireReflink {
                    return Err(HostRefusal::SharedInputUnavailable(
                        SharedInputFallback::UnsupportedFilesystem,
                    ));
                }
                // The fresh unpublished target may contain partial clone state.
                // Truncate before copying; no existing file is ever replaced.
                target
                    .set_len(0)
                    .map_err(|error| io_error("reset unsupported reflink target", error))?;
                target
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| io_error("rewind unsupported reflink target", error))?;
                for chunk in body.chunks(CHUNK) {
                    check()?;
                    target
                        .write_all(chunk)
                        .map_err(|error| io_error("copy unsupported reflink target", error))?;
                }
                sync(&target)?;
                self.note_fallback(
                    body.len() as u64,
                    SharedInputFallback::UnsupportedFilesystem,
                )?;
                Ok((target, MaterializedInput::PrivateCopy))
            }
            Err(error) => Err(io_error("clone shared input", error)),
        }
    }

    fn materialize_input_cas(
        &mut self,
        request: MaterializeInputRequest<'_>,
        check: &dyn Fn() -> Result<(), HostRefusal>,
    ) -> Result<(File, MaterializedInput), HostRefusal> {
        let MaterializeInputRequest {
            root,
            path,
            body,
            file_mode,
            mode,
            source_oid,
            allow_hardlink,
        } = request;
        let want_reflink = self.plan.reservation.policy == SharedInputPolicy::ReflinkOrHardlink
            && self.stats.reflink_supported;
        if !want_reflink && !allow_hardlink {
            let file = write_new(root, path.as_bytes(), body, mode, check)?;
            self.note_fallback(
                body.len() as u64,
                SharedInputFallback::UnsupportedFilesystem,
            )?;
            return Ok((file, MaterializedInput::PrivateCopy));
        }
        let key = {
            let cas = self
                .cas
                .as_ref()
                .ok_or(HostRefusal::SharedInputCacheUnusable)?;
            if let Some(oid) = source_oid
                && let Some(existing) =
                    cas.oid_index
                        .get(&(oid.to_vec(), file_mode, body.len() as u64))
            {
                *existing
            } else {
                cas_content_key(body, file_mode, check)?
            }
        };
        let needs_seed = {
            let cas = self
                .cas
                .as_ref()
                .ok_or(HostRefusal::SharedInputCacheUnusable)?;
            !cas.entries.contains_key(&key)
        };
        if needs_seed {
            let next_bytes = self
                .stats
                .seeded_bytes
                .checked_add(body.len() as u64)
                .ok_or(HostRefusal::ResourceLimit)?;
            let next_entries = self
                .stats
                .seeded_entries
                .checked_add(1)
                .ok_or(HostRefusal::ResourceLimit)?;
            if next_bytes > self.plan.reservation.max_bytes
                || next_entries > self.plan.reservation.max_entries - 2
            {
                return self.copy(root, path, body, mode, SharedInputFallback::Capacity, check);
            }
            check()?;
            let cas = self
                .cas
                .as_mut()
                .ok_or(HostRefusal::SharedInputCacheUnusable)?;
            let tmp_name = format!(".seed-{}", cas.next_seed_seq);
            cas.next_seed_seq = cas
                .next_seed_seq
                .checked_add(1)
                .ok_or(HostRefusal::ResourceLimit)?;
            let file_name = encode_hex(&key);
            let ro_mode = readonly_mode(file_mode);
            let seeded = (|| {
                let mut file = fs::openat2(
                    &cas.dir,
                    tmp_name.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::CLOEXEC
                        | OFlags::NOFOLLOW,
                    Mode::RUSR | Mode::WUSR,
                    RESOLVE,
                )
                .map(File::from)
                .map_err(|error| io_error("create cas shared input", error))?;
                self.stats.seeded_entries = next_entries;
                self.stats.seeded_bytes = next_bytes;
                for chunk in body.chunks(CHUNK) {
                    check()?;
                    file.write_all(chunk)
                        .map_err(|error| io_error("seed cas shared input", error))?;
                }
                fs::fchmod(&file, ro_mode)
                    .map_err(|error| io_error("seal cas shared input mode", error))?;
                sync(&file)?;
                check()?;
                let stat = fs::fstat(&file)
                    .map_err(|error| io_error("inspect cas shared input", error))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                    || stat.st_nlink != 1
                    || stat.st_mode & 0o7777 != ro_mode.bits()
                    || stat.st_size < 0
                    || stat.st_size as u64 != body.len() as u64
                {
                    return Err(HostRefusal::SharedInputCorrupt);
                }
                fs::renameat_with(
                    &cas.dir,
                    tmp_name.as_str(),
                    &cas.dir,
                    file_name.as_str(),
                    RenameFlags::NOREPLACE,
                )
                .map_err(|error| io_error("publish cas shared input", error))?;
                sync(&cas.dir)?;
                Ok::<CasEntry, HostRefusal>(CasEntry {
                    file_name,
                    dev: stat.st_dev,
                    ino: stat.st_ino,
                    length: body.len() as u64,
                    mode_bits: ro_mode.bits(),
                    file_mode,
                    mtime: i64::from(stat.st_mtime),
                    mtime_nsec: u64::from(stat.st_mtime_nsec),
                    verified_reflink_once: false,
                })
            })();
            let entry = match seeded {
                Ok(entry) => entry,
                Err(error) => {
                    let _ = fs::unlinkat(&cas.dir, tmp_name.as_str(), AtFlags::empty());
                    self.unusable = true;
                    return Err(error);
                }
            };
            cas.entries.insert(key, entry);
            if let Some(oid) = source_oid {
                cas.oid_index
                    .insert((oid.to_vec(), file_mode, body.len() as u64), key);
            }
            self.stats.resident_bytes = next_bytes;
            self.stats.resident_entries = next_entries;
        }
        let cas = self
            .cas
            .as_mut()
            .ok_or(HostRefusal::SharedInputCacheUnusable)?;
        let entry = cas
            .entries
            .get_mut(&key)
            .ok_or(HostRefusal::SharedInputCacheUnusable)?;
        let cas_stat = fs::statat(
            &cas.dir,
            entry.file_name.as_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|error| io_error("inspect cas entry", error))?;
        if FileType::from_raw_mode(cas_stat.st_mode) != FileType::RegularFile
            || (cas_stat.st_dev, cas_stat.st_ino) != (entry.dev, entry.ino)
            || cas_stat.st_mode & 0o7777 != entry.mode_bits
            || cas_stat.st_mode & 0o222 != 0
            || cas_stat.st_size < 0
            || cas_stat.st_size as u64 != entry.length
            || i64::from(cas_stat.st_mtime) != entry.mtime
            || u64::from(cas_stat.st_mtime_nsec) != entry.mtime_nsec
        {
            self.unusable = true;
            return Err(HostRefusal::SharedInputCorrupt);
        }
        if want_reflink {
            let source = open(&cas.dir, entry.file_name.as_bytes(), OFlags::RDONLY)?;
            let src_stat = fs::fstat(&source)
                .map_err(|error| io_error("inspect cas reflink source", error))?;
            if FileType::from_raw_mode(src_stat.st_mode) != FileType::RegularFile
                || (src_stat.st_dev, src_stat.st_ino) != (entry.dev, entry.ino)
                || src_stat.st_mode & 0o7777 != entry.mode_bits
                || src_stat.st_size < 0
                || src_stat.st_size as u64 != entry.length
            {
                self.unusable = true;
                return Err(HostRefusal::SharedInputCorrupt);
            }
            let target = create_target(root, path, mode)?;
            check()?;
            match clone_file(&target, &source) {
                Ok(()) => {
                    let verified = if entry.verified_reflink_once {
                        verify_clone_stat(&target, &source, entry.length)
                    } else {
                        let outcome = verify_clone(&target, &source, body, check);
                        if outcome.is_ok() {
                            entry.verified_reflink_once = true;
                        }
                        outcome
                    };
                    if let Err(error) = verified {
                        self.unusable = true;
                        return Err(error);
                    }
                    check()?;
                    sync(&target)?;
                    add(&mut self.stats.cloned_bytes, body.len() as u64)?;
                    add(&mut self.stats.clone_operations, 1)?;
                    return Ok((target, MaterializedInput::Reflinked));
                }
                Err(error) if unsupported(error) => {
                    drop(target);
                    let target_parent = open_parent(root, path)?;
                    fs::unlinkat(&target_parent, os(path.file_name()), AtFlags::empty())
                        .map_err(|e| io_error("cleanup unsupported reflink target", e))?;
                    self.stats.reflink_supported = false;
                    self.stats.hardlink_fallback_active = true;
                }
                Err(error) => return Err(io_error("clone cas shared input", error)),
            }
        }
        if !allow_hardlink {
            let file = write_new(root, path.as_bytes(), body, mode, check)?;
            self.note_fallback(
                body.len() as u64,
                SharedInputFallback::UnsupportedFilesystem,
            )?;
            return Ok((file, MaterializedInput::PrivateCopy));
        }
        let cas = self
            .cas
            .as_ref()
            .ok_or(HostRefusal::SharedInputCacheUnusable)?;
        let entry = cas
            .entries
            .get(&key)
            .ok_or(HostRefusal::SharedInputCacheUnusable)?;
        let target_parent = open_parent(root, path)?;
        check()?;
        match fs::linkat(
            &cas.dir,
            entry.file_name.as_str(),
            &target_parent,
            os(path.file_name()),
            AtFlags::empty(),
        ) {
            Ok(()) => {
                let linked = open(root, path.as_bytes(), OFlags::RDONLY)?;
                let stat = fs::fstat(&linked)
                    .map_err(|error| io_error("inspect hardlinked shared input", error))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                    || (stat.st_dev, stat.st_ino) != (entry.dev, entry.ino)
                    || stat.st_mode & 0o7777 != entry.mode_bits
                    || stat.st_mode & 0o222 != 0
                    || stat.st_size < 0
                    || stat.st_size as u64 != entry.length
                    || stat.st_nlink < 2
                {
                    self.unusable = true;
                    return Err(HostRefusal::SharedInputCorrupt);
                }
                let record = SharedHardlinkRecord {
                    dev: entry.dev,
                    ino: entry.ino,
                    length: entry.length,
                    mode_bits: entry.mode_bits,
                    file_mode: entry.file_mode,
                    content_key: key,
                    mtime: entry.mtime,
                    mtime_nsec: entry.mtime_nsec,
                };
                self.stats.hardlink_fallback_active = true;
                add(&mut self.stats.hardlinked_bytes, body.len() as u64)?;
                add(&mut self.stats.hardlink_operations, 1)?;
                Ok((linked, MaterializedInput::Hardlinked(record)))
            }
            Err(rustix::io::Errno::MLINK) => {
                if self.plan.reservation.policy == SharedInputPolicy::RequireHardlink {
                    return Err(HostRefusal::SharedInputUnavailable(
                        SharedInputFallback::Capacity,
                    ));
                }
                self.copy(root, path, body, mode, SharedInputFallback::Capacity, check)
            }
            Err(error) if unsupported(error) => {
                if self.plan.reservation.policy == SharedInputPolicy::RequireHardlink {
                    return Err(HostRefusal::SharedInputUnavailable(
                        SharedInputFallback::UnsupportedFilesystem,
                    ));
                }
                self.copy(
                    root,
                    path,
                    body,
                    mode,
                    SharedInputFallback::UnsupportedFilesystem,
                    check,
                )
            }
            Err(error) => Err(io_error("hardlink shared input", error)),
        }
    }

    fn copy(
        &mut self,
        root: &File,
        path: &TreePath,
        body: &[u8],
        mode: Mode,
        reason: SharedInputFallback,
        check: &dyn Fn() -> Result<(), HostRefusal>,
    ) -> Result<(File, MaterializedInput), HostRefusal> {
        if matches!(
            self.plan.reservation.policy,
            SharedInputPolicy::RequireReflink | SharedInputPolicy::RequireHardlink
        ) {
            return Err(HostRefusal::SharedInputUnavailable(reason));
        }
        let file = write_new(root, path.as_bytes(), body, mode, check)?;
        self.note_fallback(body.len() as u64, reason)?;
        Ok((file, MaterializedInput::PrivateCopy))
    }

    fn note_fallback(
        &mut self,
        bytes: u64,
        reason: SharedInputFallback,
    ) -> Result<(), HostRefusal> {
        add(&mut self.stats.fallback_bytes, bytes)?;
        add(&mut self.stats.fallback_files, 1)?;
        add(
            match reason {
                SharedInputFallback::UnsupportedFilesystem => &mut self.stats.unsupported_files,
                SharedInputFallback::Capacity => &mut self.stats.capacity_files,
            },
            1,
        )
    }

    /// Close every anonymous descriptor and reap any invocation-owned CAS
    /// directory before settling its independent lease. Existing workspaces
    /// retain their own references to shared extents or hardlinked inodes until
    /// those workspaces close.
    pub fn close(self) -> Result<SettledObligation<SharedInputCacheLease>, HostRefusal> {
        let Self {
            plan,
            parent,
            entries,
            cas,
            mut stats,
            obligation,
            ..
        } = self;
        drop(entries);
        if let Some(cas) = cas {
            let limit = usize::try_from(plan.reservation.max_entries)
                .unwrap_or(MAX_CAS_CACHED_INPUTS as usize)
                .saturating_add(16);
            let cleanup = reap(&parent, &cas.dir, cas.name.as_bytes(), limit);
            let cas_name = cas.name;
            drop(cas.dir);
            if let Err(cause) = cleanup {
                drop(parent);
                return Err(HostRefusal::Containment {
                    name: cas_name,
                    cause: Box::new(cause),
                });
            }
        }
        drop(parent);
        stats.resident_bytes = 0;
        stats.resident_entries = 0;
        let actual = ResourceVector::from_grades(&[
            (Grade::Bytes, stats.seeded_bytes),
            (Grade::Objects, stats.seeded_entries + stats.probe_entries),
        ]);
        obligation
            .commit_internal(
                SharedInputCacheClosed {
                    scope: plan.reservation.scope,
                    stats,
                },
                &actual,
            )
            .map_err(|_| HostRefusal::ReservationMismatch)
    }
}

pub(super) fn readonly_mode(mode: FileMode) -> Mode {
    match mode {
        FileMode::Regular => Mode::RUSR,
        FileMode::Executable => Mode::RUSR | Mode::XUSR,
    }
}

pub(super) fn cas_content_key(
    body: &[u8],
    file_mode: FileMode,
    check: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<[u8; 32], HostRefusal> {
    let mut hash = Sha256Hasher::new();
    hash.update(CAS_CONTENT_DOMAIN);
    hash.update(&[match file_mode {
        FileMode::Regular => 1,
        FileMode::Executable => 2,
    }]);
    hash.update(&(body.len() as u64).to_be_bytes());
    for chunk in body.chunks(CHUNK) {
        check()?;
        hash.update(chunk);
    }
    Ok(hash.finish())
}

pub(super) fn verify_reader_cas_content_key(
    file: &mut File,
    length: u64,
    file_mode: FileMode,
    expected_key: &[u8; 32],
    check: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<(), HostRefusal> {
    let mut hash = Sha256Hasher::new();
    hash.update(CAS_CONTENT_DOMAIN);
    hash.update(&[match file_mode {
        FileMode::Regular => 1,
        FileMode::Executable => 2,
    }]);
    hash.update(&length.to_be_bytes());
    let mut read_total = 0_u64;
    let mut chunk = [0_u8; CHUNK];
    loop {
        check()?;
        let count = file
            .read(&mut chunk)
            .map_err(|error| io_error("verify shared hardlink content", error))?;
        if count == 0 {
            break;
        }
        read_total = read_total
            .checked_add(count as u64)
            .ok_or(HostRefusal::SharedInputCorrupt)?;
        if read_total > length {
            return Err(HostRefusal::SharedInputCorrupt);
        }
        hash.update(&chunk[..count]);
    }
    if read_total != length || &hash.finish() != expected_key {
        return Err(HostRefusal::SharedInputCorrupt);
    }
    Ok(())
}

fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn verify_clone_stat(target: &File, source: &File, expected: u64) -> Result<(), HostRefusal> {
    let origin = fs::fstat(source).map_err(|error| io_error("inspect reflink source", error))?;
    let stat = fs::fstat(target).map_err(|error| io_error("inspect reflink target", error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 1
        || stat.st_size < 0
        || stat.st_size as u64 != expected
        || (stat.st_dev, stat.st_ino) == (origin.st_dev, origin.st_ino)
    {
        return Err(HostRefusal::SharedInputCorrupt);
    }
    Ok(())
}

fn add(value: &mut u64, amount: u64) -> Result<(), HostRefusal> {
    *value = value
        .checked_add(amount)
        .ok_or(HostRefusal::ResourceLimit)?;
    Ok(())
}

fn anonymous(parent: &File) -> rustix::io::Result<File> {
    fs::openat2(
        parent,
        ".",
        OFlags::RDWR | OFlags::TMPFILE | OFlags::EXCL | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
        RESOLVE,
    )
    .map(File::from)
}

const fn unsupported(error: rustix::io::Errno) -> bool {
    matches!(
        error,
        rustix::io::Errno::OPNOTSUPP
            | rustix::io::Errno::NOTTY
            | rustix::io::Errno::NOSYS
            | rustix::io::Errno::XDEV
            | rustix::io::Errno::INVAL
    )
}

fn clone_file(target: &File, source: &File) -> rustix::io::Result<()> {
    #[cfg(not(any(target_arch = "sparc", target_arch = "sparc64")))]
    {
        fs::ioctl_ficlone(target, source)
    }
    #[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
    {
        let _ = (target, source);
        Err(rustix::io::Errno::OPNOTSUPP)
    }
}

fn probe(
    parent: &File,
    opened: &mut u64,
    check: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<bool, HostRefusal> {
    check()?;
    let source = match anonymous(parent) {
        Ok(file) => file,
        Err(error) if unsupported(error) => return Ok(false),
        Err(error) => return Err(io_error("probe anonymous shared input", error)),
    };
    *opened += 1;
    check()?;
    let target = match anonymous(parent) {
        Ok(file) => file,
        Err(error) if unsupported(error) => return Ok(false),
        Err(error) => return Err(io_error("probe anonymous reflink target", error)),
    };
    *opened += 1;
    check()?;
    let supported = match clone_file(&target, &source) {
        Ok(()) => true,
        Err(error) if unsupported(error) => false,
        Err(error) => return Err(io_error("probe shared-input reflink", error)),
    };
    check()?;
    Ok(supported)
}

fn create_target(root: &File, path: &TreePath, mode: Mode) -> Result<File, HostRefusal> {
    let file = fs::openat2(
        root,
        os(path.as_bytes()),
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        mode,
        RESOLVE,
    )
    .map(File::from)
    .map_err(|error| io_error("create reflink workspace file", error))?;
    fs::fchmod(&file, mode).map_err(|error| io_error("set reflink workspace mode", error))?;
    Ok(file)
}

fn validate_source(file: &File, length: u64) -> Result<(), HostRefusal> {
    let stat = fs::fstat(file).map_err(|error| io_error("inspect shared input", error))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
        || stat.st_nlink != 0
        || stat.st_mode & 0o7777 != 0o400
        || stat.st_size < 0
        || stat.st_size as u64 != length
    {
        return Err(HostRefusal::SharedInputCorrupt);
    }
    Ok(())
}

fn verify_clone(
    target: &File,
    source: &File,
    body: &[u8],
    check: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<(), HostRefusal> {
    check()?;
    let expected = body.len() as u64;
    let origin = fs::fstat(source).map_err(|error| io_error("inspect reflink source", error))?;
    let before = fs::fstat(target).map_err(|error| io_error("inspect reflink target", error))?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
        || before.st_nlink != 1
        || before.st_size < 0
        || before.st_size as u64 != expected
        || (before.st_dev, before.st_ino) == (origin.st_dev, origin.st_ino)
    {
        return Err(HostRefusal::SharedInputCorrupt);
    }
    let mut buffer = [0; CHUNK];
    let mut offset = 0;
    for bytes in body.chunks(CHUNK) {
        check()?;
        target
            .read_exact_at(&mut buffer[..bytes.len()], offset)
            .map_err(|error| io_error("verify reflink content", error))?;
        if buffer[..bytes.len()] != *bytes {
            return Err(HostRefusal::SharedInputCorrupt);
        }
        offset += bytes.len() as u64;
    }
    check()?;
    let mut tail = [0];
    if target
        .read_at(&mut tail, expected)
        .map_err(|error| io_error("verify reflink EOF", error))?
        != 0
    {
        return Err(HostRefusal::SharedInputCorrupt);
    }
    let after = fs::fstat(target).map_err(|error| io_error("recheck reflink target", error))?;
    if after.st_size != before.st_size
        || after.st_nlink != 1
        || (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
    {
        return Err(HostRefusal::SharedInputCorrupt);
    }
    check()
}

#[cfg(test)]
mod tests;
