//! A real Linux sparse-directory adapter over the direct TreeFS model.
//!
//! The caller supplies a private, broker-owned directory descriptor and a
//! region's typed reservation. No repository path is resolved against cwd.
//! Inputs are copied into a private staging directory, synced, and renamed
//! root-last. Import reads only declared paths and emits ordinary TreeFS
//! intents; it cannot publish repository authority. A failed close retains a
//! leak in the region ledger instead of claiming cleanup.
//!
//! This profile requires Linux openat2 and a byte-preserving local filesystem.
//! It supports trusted tools, not hostile-process isolation. The broker must
//! exclude concurrent tools during import/close and protect the parent from
//! rename or deletion by other principals. The optional shared-input cache
//! shares immutable file bytes via distinct-inode reflinks where supported,
//! or (under `ReflinkOrHardlink` / `RequireHardlink`) via read-only hardlinks
//! into an invocation-owned content-addressed cache with copy-up on first write.
//! Gitlinks become empty uninitialized directories with no recursive access;
//! their opaque source identities remain in the manifest. An explicit file-link
//! copy profile projects selected, independently authorized symlink targets as
//! private read-only ordinary files. FUSE and actual host symlink
//! materialization remain unsupported.

mod file_links;
mod gitlinks;
mod inputs;
mod job_inputs;
mod shared_inputs;
pub use file_links::SymlinkInputPolicy;
use file_links::{FileLinkCopies, FileLinksPlan};
use gitlinks::GitlinkDirectories;
use inputs::WorkspaceManifest;
pub use job_inputs::JobInput;
use shared_inputs::{
    MaterializeInputRequest, MaterializedInput, SharedHardlinkRecord, cas_content_key,
    verify_reader_cas_content_key,
};
pub use shared_inputs::{
    SharedInputCache, SharedInputCacheClosed, SharedInputCacheLease, SharedInputCachePlan,
    SharedInputCacheReservation, SharedInputCacheStats, SharedInputFallback, SharedInputPolicy,
};

use crate::Commitment;
use fgit_codec::Encoder;
use fgit_crypto::{GitHashAlgorithm, NativeObjectIdentity};
use fgit_resource::{
    Grade, InternalEffect, ObligationClass, ObligationKind, ObservationMode, ReservedObligation,
    ResourceVector, SettledObligation, TrivialAck,
};
use fgit_treefs::{
    CapabilityRefusal, EntryClass, FileMode, IntentLog, PathRefusal, SparseEntryKind, SparseLimits,
    SparseManifest, TreeCapability, TreeEditIntent, TreePath, WorkspaceId,
};
use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;

const MARKER: &[u8] = b".fgit-host-receipt";
const DOMAIN: &[u8] = b"frankengit/sparse-host/linux-openat2/v2\0";
const RESOLVE: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_SYMLINKS)
    .union(ResolveFlags::NO_XDEV);

/// Observable interruption boundaries. None publishes repository state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostEpoch {
    Reserved,
    Staging,
    CreatingParent(usize),
    Writing(usize),
    SyncingParent(usize),
    Visible,
    Durable,
    ValidatingGitlink(usize),
    ValidatingLinkCopy(usize),
    Importing(usize),
    Imported,
}

/// Exact refusal at the host boundary; containment retains the owning name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostRefusal {
    Path(PathRefusal),
    Capability(CapabilityRefusal),
    IdentityMismatch,
    ReservationMismatch,
    ResourceLimit,
    LeaseBusy,
    UnsupportedEntry(TreePath),
    UndeclaredChange(TreePath),
    AliasedEntry(TreePath),
    ChangedDuringRead(TreePath),
    IncompleteWorkspace,
    SharedInputUnavailable(SharedInputFallback),
    SharedInputScopeMismatch,
    SharedInputCorrupt,
    SharedInputCacheUnusable,
    Cancelled(HostEpoch),
    Io {
        operation: &'static str,
        kind: std::io::ErrorKind,
    },
    Containment {
        name: String,
        cause: Box<Self>,
    },
}

impl std::fmt::Display for HostRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "sparse host workspace refused: {self:?}")
    }
}
impl std::error::Error for HostRefusal {}

/// Reservation binds the immutable plan and consumable write/admission ceilings.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostReservation {
    pub plan: Commitment,
    pub workspace: WorkspaceId,
    pub max_bytes: u64,
    pub max_entries: u64,
    /// Retained opaque file/directory handles plus bounded inspection headroom.
    /// Zero for plans without opaque inputs, preserving their existing budgets.
    pub max_descriptors: u64,
}

/// Runtime-consumed receipt for a workspace whose directory has been reaped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostClosed {
    pub plan: Commitment,
    pub copied_bytes: u64,
    /// Bytes written for the local plan marker by this lease, zero on reopen.
    pub metadata_bytes: u64,
    pub shared_host_bytes: u64,
    /// Number of read-only shared hardlinks detached into private writable inodes.
    pub copy_up_operations: u64,
    /// Bytes written while detaching shared hardlinks into private writable inodes.
    pub copy_up_bytes: u64,
    /// Cumulative changed payload bytes returned by successful imports.
    pub imported_bytes: u64,
    /// Entries created inside the workspace, including its plan marker.
    pub created_entries: u64,
    /// Cumulative intents returned by successful imports, including deletions.
    pub imported_entries: u64,
    pub removed_entries: u64,
}

/// Kernel-observed physical disk usage across a set of host directories beneath
/// a private broker parent, deduplicated by `(st_dev, st_ino)` using
/// `st_blocks * 512`. No symlink or cross-mount traversal is performed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PhysicalHostFootprint {
    /// Distinct regular-file inodes visited across all inspected slots.
    pub unique_file_inodes: u64,
    /// Total regular-file directory entries visited (including hardlinks).
    pub file_links: u64,
    /// Distinct directory inodes visited (including workspace roots and subdirs).
    pub directory_inodes: u64,
    /// Sum of `st_size` across distinct regular-file inodes.
    pub unique_file_logical_bytes: u64,
    /// Sum of `st_blocks * 512` across distinct regular-file inodes.
    pub unique_file_allocated_bytes: u64,
    /// Sum of `st_blocks * 512` across distinct directory inodes.
    pub directory_allocated_bytes: u64,
    /// Sum of `st_blocks * 512` across all distinct file and directory inodes.
    pub total_allocated_bytes: u64,
}

/// Measure physical kernel-allocated bytes (`st_blocks * 512`) deduplicated by
/// `(st_dev, st_ino)` across the named subdirectories of `parent`.
pub fn measure_physical_host_footprint(
    parent: &File,
    names: &[&[u8]],
    max_entries: usize,
) -> Result<PhysicalHostFootprint, HostRefusal> {
    validate_parent(parent)?;
    let mut footprint = PhysicalHostFootprint::default();
    let mut seen_files = BTreeSet::new();
    let mut seen_dirs = BTreeSet::new();
    let mut remaining = max_entries;
    for name in names {
        remaining = remaining.checked_sub(1).ok_or(HostRefusal::ResourceLimit)?;
        let dir = open(parent, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
        let stat = fs::fstat(&dir).map_err(|e| io_error("measure host root", e))?;
        record_dir_footprint(&stat, &mut seen_dirs, &mut footprint)?;
        measure_children(
            &dir,
            &mut seen_files,
            &mut seen_dirs,
            &mut footprint,
            &mut remaining,
            0,
        )?;
    }
    Ok(footprint)
}

/// Query free bytes on the filesystem hosting `parent` via `fstatvfs`.
pub fn parent_filesystem_free_bytes(parent: &File) -> Result<u64, HostRefusal> {
    validate_parent(parent)?;
    let stat = fs::fstatvfs(parent).map_err(|e| io_error("inspect parent filesystem", e))?;
    Ok(stat.f_bfree.saturating_mul(stat.f_frsize))
}

/// Internal workspace responsibility. Tools run under their own runner slot;
/// this lease remains reserved until the temporary directory is actually gone.
#[derive(Debug)]
pub struct SparseDirectoryLease;
impl ObligationKind for SparseDirectoryLease {
    const CLASS: ObligationClass = ObligationClass::WorkspaceLease;
    const OBSERVATION: ObservationMode = ObservationMode::Internal;
    const REQUIRED_GRADES: &'static [Grade] = &[Grade::Bytes, Grade::Objects];
    type Reservation = HostReservation;
    type CommitReceipt = HostClosed;
    type AbortReceipt = HostRefusal;
    type AckEvidence = TrivialAck;
}
impl InternalEffect for SparseDirectoryLease {}

/// Immutable shared inputs plus the exact writable-path manifest.
#[derive(Clone, Debug)]
pub struct SparseWorkspacePlan<A: GitHashAlgorithm> {
    manifest: WorkspaceManifest<A>,
    job_inputs: Vec<JobInput>,
    outputs: BTreeSet<TreePath>,
    directories: BTreeSet<TreePath>,
    gitlinks: BTreeMap<Vec<u8>, TreePath>,
    file_links: FileLinksPlan,
    limits: SparseLimits,
    reservation: HostReservation,
    marker: Vec<u8>,
    created_entries: u64,
}

impl<A: GitHashAlgorithm> SparseWorkspacePlan<A> {
    /// Authorize every disclosed input and every output before host I/O. An
    /// existing input becomes writable only when explicitly listed in outputs.
    pub fn new(
        manifest: Arc<SparseManifest<A>>,
        outputs: Vec<TreePath>,
        capability: &TreeCapability,
        now: u64,
        limits: SparseLimits,
    ) -> Result<Self, HostRefusal> {
        Self::new_with_symlink_policy(
            manifest,
            outputs,
            capability,
            now,
            limits,
            SymlinkInputPolicy::Refuse,
        )
    }

    /// Explicit file-link projection for trusted tools. A selected target is
    /// copied only after independent manifest membership and read authorization;
    /// the original Git symlink remains immutable and is never followed on host.
    pub fn new_with_symlink_policy(
        manifest: Arc<SparseManifest<A>>,
        outputs: Vec<TreePath>,
        capability: &TreeCapability,
        now: u64,
        limits: SparseLimits,
        symlink_policy: SymlinkInputPolicy,
    ) -> Result<Self, HostRefusal> {
        Self::from_manifest(
            WorkspaceManifest::Canonical(manifest),
            outputs,
            capability,
            now,
            limits,
            symlink_policy,
        )
    }

    fn from_manifest(
        manifest: WorkspaceManifest<A>,
        outputs: Vec<TreePath>,
        capability: &TreeCapability,
        now: u64,
        limits: SparseLimits,
        symlink_policy: SymlinkInputPolicy,
    ) -> Result<Self, HostRefusal> {
        if capability.repository_id() != manifest.receipt().repository_id() {
            return Err(HostRefusal::IdentityMismatch);
        }
        capability
            .authorize_root(now)
            .map_err(HostRefusal::Capability)?;
        if limits.max_entries == 0
            || limits.max_entries > 100_000
            || limits.max_payload_bytes == 0
            || limits.max_payload_bytes > 512 * 1024 * 1024
            || limits.max_entry_bytes > limits.max_payload_bytes
            || manifest.entries().len() > limits.max_entries
            || manifest.receipt().payload_bytes() > limits.max_payload_bytes
            || outputs.len() > limits.max_entries
        {
            return Err(HostRefusal::ResourceLimit);
        }
        let mut directories = BTreeSet::new();
        let mut files = BTreeSet::new();
        let mut gitlinks = BTreeMap::new();
        for entry in manifest.entries() {
            validate_path(entry.path())?;
            authorize_entry(
                capability,
                entry.path(),
                matches!(entry.kind(), SparseEntryKind::Directory),
                now,
            )?;
            match entry.kind() {
                SparseEntryKind::Directory => {
                    retain_path(&mut directories, &files, entry.path(), limits.max_entries)?;
                }
                SparseEntryKind::Gitlink => {
                    // A distinct semantic kind despite the empty host directory.
                    // Its source target is not part of this repository's closure.
                    retain_path(&mut directories, &files, entry.path(), limits.max_entries)?;
                    gitlinks.insert(entry.path().as_bytes().to_vec(), entry.path().clone());
                }
                SparseEntryKind::File { body, .. } if body.len() <= limits.max_entry_bytes => {
                    retain_path(&mut files, &directories, entry.path(), limits.max_entries)?;
                }
                SparseEntryKind::File { .. } => return Err(HostRefusal::ResourceLimit),
                SparseEntryKind::Symlink { .. }
                    if symlink_policy == SymlinkInputPolicy::SelectedFileCopies =>
                {
                    retain_path(&mut files, &directories, entry.path(), limits.max_entries)?;
                }
                SparseEntryKind::Symlink { .. } => {
                    return Err(HostRefusal::UnsupportedEntry(entry.path().clone()));
                }
            }
        }
        let file_links = FileLinksPlan::build(&manifest, capability, now, limits, symlink_policy)?;
        let input_files = files.len();
        let count = outputs.len();
        let outputs: BTreeSet<_> = outputs.into_iter().collect();
        if outputs.len() != count {
            return Err(HostRefusal::IdentityMismatch);
        }
        for path in &outputs {
            validate_path(path)?;
            capability
                .authorize_read(path, now)
                .map_err(HostRefusal::Capability)?;
            capability
                .authorize_write(path, now)
                .map_err(HostRefusal::Capability)?;
            gitlinks::refuse_overlap(&gitlinks, path)?;
            file_links.refuse_overlap(path)?;
            if directories.contains(path) {
                return Err(HostRefusal::UnsupportedEntry(path.clone()));
            }
            retain_path(&mut files, &directories, path, limits.max_entries)?;
            let mut ancestor = path.parent();
            while let Some(parent) = ancestor {
                retain_path(&mut directories, &files, &parent, limits.max_entries)?;
                ancestor = parent.parent();
            }
        }
        let mut bytes = Encoder::new();
        bytes.write_raw(DOMAIN);
        bytes.write_opaque_id(capability.workspace_id().as_bytes());
        bytes.write_opaque_id(manifest.receipt().repository_id().as_bytes());
        bytes
            .write_internal_object_id(manifest.receipt().source_rcr_id().as_internal_object_id())
            .map_err(|_| HostRefusal::IdentityMismatch)?;
        frame(
            &mut bytes,
            manifest.receipt().source_commit_oid().digest_bytes(),
        )?;
        frame(
            &mut bytes,
            manifest.receipt().source_tree_oid().digest_bytes(),
        )?;
        manifest.bind_candidate(&mut bytes)?;
        bytes.write_scalar(manifest.entries().len() as u64);
        for entry in manifest.entries() {
            frame(&mut bytes, entry.path().as_bytes())?;
            frame(&mut bytes, entry.source_oid().digest_bytes())?;
            bytes.write_raw_byte(match entry.kind() {
                SparseEntryKind::Directory => 0,
                SparseEntryKind::File {
                    mode: FileMode::Regular,
                    ..
                } => 1,
                SparseEntryKind::File {
                    mode: FileMode::Executable,
                    ..
                } => 2,
                SparseEntryKind::Symlink { .. } => 3,
                SparseEntryKind::Gitlink => 4,
            });
        }
        // Framed counts separate input and output sequences unambiguously.
        bytes.write_scalar(outputs.len() as u64);
        for path in &outputs {
            frame(&mut bytes, path.as_bytes())?;
        }
        bytes.write_scalar(limits.max_entries as u64);
        bytes.write_scalar(limits.max_entry_bytes as u64);
        bytes.write_scalar(limits.max_payload_bytes as u64);
        if let Some(binding) = file_links.binding() {
            frame(&mut bytes, symlink_policy.as_str().as_bytes())?;
            frame(&mut bytes, binding)?;
        }
        let plan = Commitment::of_bytes(bytes.as_bytes());
        let mut marker = DOMAIN.to_vec();
        marker.extend_from_slice(plan.digest().bytes().as_bytes());
        let created_entries = (input_files + directories.len() + 1) as u64;
        // Retained footprint and consumable work are distinct. Fund the
        // initial writes plus a finite allowance of returned import payloads
        // and intents across the whole lease, not once per import call.
        let reservation = HostReservation {
            plan,
            workspace: capability.workspace_id(),
            max_bytes: file_links.input_payload_bytes() as u64
                + marker.len() as u64
                + limits.max_payload_bytes as u64,
            max_entries: created_entries + limits.max_entries as u64,
            max_descriptors: if gitlinks.is_empty() && file_links.is_empty() {
                0
            } else {
                gitlinks.len() as u64 + file_links.descriptor_count() as u64 + 3
            },
        };
        Ok(Self {
            manifest,
            job_inputs: Vec::new(),
            outputs,
            directories,
            gitlinks,
            file_links,
            limits,
            reservation,
            marker,
            created_entries,
        })
    }

    #[must_use]
    pub fn reservation(&self) -> HostReservation {
        self.reservation.clone()
    }

    /// Whether a workflow must verify opaque source boundaries after tool
    /// quiescence, even when it requests no artifact or imported edit.
    #[must_use]
    pub fn has_opaque_inputs(&self) -> bool {
        !self.gitlinks.is_empty() || !self.file_links.is_empty()
    }

    #[must_use]
    pub const fn symlink_policy(&self) -> SymlinkInputPolicy {
        self.file_links.policy()
    }

    /// Reserve these grades in the caller's region before materialization.
    #[must_use]
    pub fn budget(&self) -> ResourceVector {
        ResourceVector::from_grades(&[
            (Grade::Bytes, self.reservation.max_bytes),
            (Grade::Objects, self.reservation.max_entries),
            (Grade::FileDescriptors, self.reservation.max_descriptors),
        ])
    }

    fn authorize(&self, capability: &TreeCapability, now: u64) -> Result<(), HostRefusal> {
        if capability.workspace_id() != self.reservation.workspace
            || capability.repository_id() != self.manifest.receipt().repository_id()
        {
            return Err(HostRefusal::IdentityMismatch);
        }
        capability
            .authorize_root(now)
            .map_err(HostRefusal::Capability)?;
        for entry in self.manifest.entries() {
            authorize_entry(
                capability,
                entry.path(),
                matches!(entry.kind(), SparseEntryKind::Directory),
                now,
            )?;
        }
        self.file_links.authorize(capability, now)?;
        for path in &self.outputs {
            capability
                .authorize_read(path, now)
                .map_err(HostRefusal::Capability)?;
            capability
                .authorize_write(path, now)
                .map_err(HostRefusal::Capability)?;
        }
        Ok(())
    }
}

/// A descriptor-owned materialization. Dropping without close is a region
/// containment failure. The immutable manifest can be shared across runs;
/// host files and imported intent logs are always private to this workspace.
#[must_use = "close the workspace and settle its region-owned lease"]
#[derive(Debug)]
pub struct SparseWorkspace<A: GitHashAlgorithm> {
    plan: SparseWorkspacePlan<A>,
    parent: Arc<File>,
    root: WorkspaceRoot,
    gitlinks: GitlinkDirectories,
    file_links: FileLinkCopies,
    shared_hardlinks: BTreeMap<TreePath, SharedHardlinkRecord>,
    name: TreePath,
    obligation: ReservedObligation<SparseDirectoryLease>,
    copied_bytes: u64,
    shared_host_bytes: u64,
    copy_up_operations: u64,
    copy_up_bytes: u64,
    metadata_bytes: u64,
    imported_bytes: u64,
    created_entries: u64,
    imported_entries: u64,
    next_cow_seq: u64,
}

impl<A: GitHashAlgorithm> SparseWorkspace<A> {
    /// A fresh slot only: an occupied final or staging name never authorizes
    /// overwrite or retry. Parent must be a broker-owned directory with mode
    /// 0700; repository text cannot provide this descriptor.
    pub fn materialize(
        plan: SparseWorkspacePlan<A>,
        parent: File,
        name: TreePath,
        obligation: ReservedObligation<SparseDirectoryLease>,
        capability: &TreeCapability,
        now: u64,
        cancelled: &dyn Fn(HostEpoch) -> bool,
    ) -> Result<Self, HostRefusal> {
        Self::materialize_inner(
            plan,
            Arc::new(parent),
            name,
            obligation,
            capability,
            now,
            cancelled,
            None,
        )
    }

    /// Materialize the same authorized bytes with a separately owned source
    /// cache. Reflink targets retain private inodes and kernel copy-on-write;
    /// unsupported filesystems use the cache's explicit fallback policy.
    /// Supplemental job inputs always use their original private-copy path.
    pub fn materialize_with_cache(
        plan: SparseWorkspacePlan<A>,
        parent: File,
        name: TreePath,
        obligation: ReservedObligation<SparseDirectoryLease>,
        capability: &TreeCapability,
        now: u64,
        cancelled: &dyn Fn(HostEpoch) -> bool,
        cache: &mut SharedInputCache,
    ) -> Result<Self, HostRefusal> {
        Self::materialize_inner(
            plan,
            Arc::new(parent),
            name,
            obligation,
            capability,
            now,
            cancelled,
            Some(cache),
        )
    }

    /// Materialize using a shared broker-owned parent directory descriptor so
    /// many simultaneously live workspaces share one parent file descriptor.
    pub fn materialize_with_shared_parent(
        plan: SparseWorkspacePlan<A>,
        parent: Arc<File>,
        name: TreePath,
        obligation: ReservedObligation<SparseDirectoryLease>,
        capability: &TreeCapability,
        now: u64,
        cancelled: &dyn Fn(HostEpoch) -> bool,
        cache: Option<&mut SharedInputCache>,
    ) -> Result<Self, HostRefusal> {
        Self::materialize_inner(
            plan, parent, name, obligation, capability, now, cancelled, cache,
        )
    }

    fn materialize_inner(
        plan: SparseWorkspacePlan<A>,
        parent: Arc<File>,
        name: TreePath,
        obligation: ReservedObligation<SparseDirectoryLease>,
        capability: &TreeCapability,
        now: u64,
        cancelled: &dyn Fn(HostEpoch) -> bool,
        mut cache: Option<&mut SharedInputCache>,
    ) -> Result<Self, HostRefusal> {
        let validation = validate_slot(&name)
            .and_then(|()| validate_parent(&parent))
            .and_then(|()| plan.authorize(capability, now))
            .and_then(|()| validate_reservation(&plan, &obligation))
            .and_then(|()| match &cache {
                Some(cache) => cache.validate_scope(&plan),
                None => Ok(()),
            })
            .and_then(|()| checkpoint(cancelled, HostEpoch::Reserved));
        if let Err(error) = validation {
            let _settled = obligation.abort_unused(error.clone());
            return Err(error);
        }
        let staging = format!(".fgit-staged-{}", name);
        if let Err(error) = fs::mkdirat(&parent, staging.as_str(), Mode::RWXU) {
            let error = io_error("reserve staging directory", error);
            let _settled = obligation.abort_unused(error.clone());
            return Err(error);
        }
        let root = match open(
            &parent,
            staging.as_bytes(),
            OFlags::RDONLY | OFlags::DIRECTORY,
        ) {
            Ok(root) => root,
            Err(error) => {
                // The directory exists but cannot be inspected. Its obligation
                // intentionally leaks; do not claim an unused reservation.
                return Err(HostRefusal::Containment {
                    name: staging,
                    cause: Box::new(error),
                });
            }
        };
        let mut root = WorkspaceRoot::new(root);
        let mut visible = false;
        let mut shared_host_bytes = 0_u64;
        let mut gitlinks = GitlinkDirectories::default();
        let mut file_links = FileLinkCopies::default();
        let mut shared_hardlinks = BTreeMap::new();
        let result = (|| {
            root.lock()?;
            write_new(
                &root,
                MARKER,
                &plan.marker,
                Mode::RUSR | Mode::WUSR,
                &|| Ok(()),
            )?;
            checkpoint(cancelled, HostEpoch::Staging)?;
            let mut aliases = BTreeSet::new();
            let mut shared_inodes = BTreeSet::new();
            for (index, path) in plan.directories.iter().enumerate() {
                checkpoint(cancelled, HostEpoch::CreatingParent(index))?;
                let parent = open_parent(&root, path)?;
                fs::mkdirat(&parent, os(path.file_name()), Mode::RWXU)
                    .map_err(|e| io_error("create generated parent", e))?;
                let directory = open(&root, path.as_bytes(), OFlags::RDONLY | OFlags::DIRECTORY)?;
                remember_inode(&directory, path, &mut aliases)?;
            }
            gitlinks = GitlinkDirectories::capture(&root, &plan.gitlinks, cancelled)?;
            for (index, entry) in plan.manifest.entries().iter().enumerate() {
                checkpoint(cancelled, HostEpoch::Writing(index))?;
                let input = match entry.kind() {
                    SparseEntryKind::File { mode, body } => Some((
                        body.as_slice(),
                        *mode,
                        plan.file_links.mode(entry.path(), *mode),
                        Some(entry.source_oid().digest_bytes()),
                        !plan.file_links.is_protected(entry.path()),
                    )),
                    SparseEntryKind::Symlink { .. } => {
                        let (body, mode) =
                            plan.file_links.copied_input(&plan.manifest, entry.path())?;
                        let file_mode = if mode.bits() & 0o100 == 0 {
                            FileMode::Regular
                        } else {
                            FileMode::Executable
                        };
                        Some((body, file_mode, mode, None, false))
                    }
                    SparseEntryKind::Directory | SparseEntryKind::Gitlink => None,
                };
                if let Some((body, file_mode, mode, source_oid, allow_hardlink)) = input {
                    let live = || checkpoint(cancelled, HostEpoch::Writing(index));
                    let (file, materialized) = match cache.as_deref_mut() {
                        Some(cache) => cache.materialize_input(
                            MaterializeInputRequest {
                                root: &root,
                                path: entry.path(),
                                body,
                                file_mode,
                                mode,
                                source_oid,
                                allow_hardlink,
                            },
                            &live,
                        )?,
                        None => (
                            write_new(&root, entry.path().as_bytes(), body, mode, &live)?,
                            MaterializedInput::PrivateCopy,
                        ),
                    };
                    if materialized.is_shared() {
                        shared_host_bytes = shared_host_bytes
                            .checked_add(body.len() as u64)
                            .ok_or(HostRefusal::ResourceLimit)?;
                    }
                    match materialized {
                        MaterializedInput::Hardlinked(record) => {
                            let inode = (record.dev, record.ino);
                            if aliases.contains(&inode) {
                                return Err(HostRefusal::AliasedEntry(entry.path().clone()));
                            }
                            shared_inodes.insert(inode);
                            shared_hardlinks.insert(entry.path().clone(), record);
                        }
                        MaterializedInput::PrivateCopy | MaterializedInput::Reflinked => {
                            let stat = fs::fstat(&file)
                                .map_err(|e| io_error("inspect workspace inode", e))?;
                            if shared_inodes.contains(&(stat.st_dev, stat.st_ino)) {
                                return Err(HostRefusal::AliasedEntry(entry.path().clone()));
                            }
                            remember_inode(&file, entry.path(), &mut aliases)?;
                        }
                    }
                }
            }
            for (index, input) in plan.job_inputs.iter().enumerate() {
                checkpoint(
                    cancelled,
                    HostEpoch::Writing(plan.manifest.entries().len() + index),
                )?;
                let file = write_new(
                    &root,
                    input.path.as_bytes(),
                    &input.body,
                    host_mode(input.mode),
                    &|| {
                        checkpoint(
                            cancelled,
                            HostEpoch::Writing(plan.manifest.entries().len() + index),
                        )
                    },
                )?;
                let stat = fs::fstat(&file).map_err(|e| io_error("inspect workspace inode", e))?;
                if shared_inodes.contains(&(stat.st_dev, stat.st_ino)) {
                    return Err(HostRefusal::AliasedEntry(input.path.clone()));
                }
                remember_inode(&file, &input.path, &mut aliases)?;
            }
            file_links =
                FileLinkCopies::capture(&root, &plan.file_links, &plan.manifest, cancelled)?;
            // Children before parents, root last. No path is returned before
            // every body and directory has crossed its selected sync boundary.
            for (index, path) in plan.directories.iter().rev().enumerate() {
                checkpoint(cancelled, HostEpoch::SyncingParent(index))?;
                sync(&open(
                    &root,
                    path.as_bytes(),
                    OFlags::RDONLY | OFlags::DIRECTORY,
                )?)?;
            }
            sync(&root)?;
            fs::renameat_with(
                &parent,
                staging.as_str(),
                &parent,
                os(name.as_bytes()),
                RenameFlags::NOREPLACE,
            )
            .map_err(|e| io_error("publish workspace directory", e))?;
            visible = true;
            checkpoint(cancelled, HostEpoch::Visible)?;
            sync(&parent)?;
            checkpoint(cancelled, HostEpoch::Durable)?;
            gitlinks.verify(&root, cancelled)?;
            file_links.verify(&root, &plan.file_links, &plan.manifest, cancelled)
        })();
        if let Err(error) = result {
            // Release pinned directory handles before bounded reaping so a
            // failed open (including descriptor exhaustion) leaves cleanup
            // its temporary descriptor headroom.
            drop(gitlinks);
            drop(file_links);
            let owned_name = if visible {
                name.as_bytes()
            } else {
                staging.as_bytes()
            };
            match reap(&parent, &root, owned_name, plan.limits.max_entries) {
                Ok(_) => {
                    // The work started: conservatively charge its reservation
                    // ceiling rather than asserting that no bytes were spent.
                    let spent = obligation.reserved();
                    let _settled = obligation
                        .abort(error.clone(), &spent)
                        .map_err(|_| HostRefusal::ReservationMismatch)?;
                    return Err(error);
                }
                Err(cleanup) => {
                    return Err(HostRefusal::Containment {
                        name: String::from_utf8_lossy(owned_name).into_owned(),
                        cause: Box::new(cleanup),
                    });
                }
            }
        }
        let copied_bytes = plan.file_links.input_payload_bytes() as u64 - shared_host_bytes
            + plan
                .job_inputs
                .iter()
                .map(|input| input.body.len() as u64)
                .sum::<u64>();
        let metadata_bytes = plan.marker.len() as u64;
        let created_entries = plan.created_entries;
        Ok(Self {
            plan,
            parent,
            root,
            gitlinks,
            file_links,
            shared_hardlinks,
            name,
            obligation,
            copied_bytes,
            shared_host_bytes,
            copy_up_operations: 0,
            copy_up_bytes: 0,
            metadata_bytes,
            imported_bytes: 0,
            created_entries,
            imported_entries: 0,
            next_cow_seq: 0,
        })
    }

    /// Reopen a completed root using the reconstructed, authorized plan.
    /// A surviving staging directory is incomplete, never a completed root.
    /// Marker equality is a plan check, not authorization or proof of commit.
    /// Supplemental job inputs must still match their exact delivered bytes
    /// and executable modes; the source marker alone cannot prove their custody.
    pub fn reopen(
        plan: SparseWorkspacePlan<A>,
        parent: File,
        name: TreePath,
        obligation: ReservedObligation<SparseDirectoryLease>,
        capability: &TreeCapability,
        now: u64,
    ) -> Result<Self, HostRefusal> {
        let opened: Result<(WorkspaceRoot, GitlinkDirectories, FileLinkCopies), HostRefusal> =
            (|| {
                validate_slot(&name)?;
                validate_parent(&parent)?;
                plan.authorize(capability, now)?;
                validate_reservation(&plan, &obligation)?;
                let root = open(&parent, name.as_bytes(), OFlags::RDONLY | OFlags::DIRECTORY)
                    .map_err(|_| HostRefusal::IncompleteWorkspace)?;
                let mut root = WorkspaceRoot::new(root);
                root.lock()?;
                check_marker(&root, &plan.marker)?;
                job_inputs::verify_retained(&root, &plan.job_inputs)?;
                let gitlinks = GitlinkDirectories::capture(&root, &plan.gitlinks, &|_| false)?;
                let file_links =
                    FileLinkCopies::capture(&root, &plan.file_links, &plan.manifest, &|_| false)?;
                Ok((root, gitlinks, file_links))
            })();
        match opened {
            Ok((root, gitlinks, file_links)) => Ok(Self {
                plan,
                parent: Arc::new(parent),
                root,
                gitlinks,
                file_links,
                shared_hardlinks: BTreeMap::new(),
                name,
                obligation,
                copied_bytes: 0,
                shared_host_bytes: 0,
                copy_up_operations: 0,
                copy_up_bytes: 0,
                metadata_bytes: 0,
                imported_bytes: 0,
                created_entries: 0,
                imported_entries: 0,
                next_cow_seq: 0,
            }),
            Err(error) => {
                let _settled = obligation.abort_unused(error.clone());
                Err(error)
            }
        }
    }

    /// Reap an interrupted staging root only after its immutable plan marker
    /// matches. A crash before that marker was written remains explicit
    /// containment requiring the broker's original creation receipt.
    pub fn discard_incomplete(
        plan: SparseWorkspacePlan<A>,
        parent: File,
        name: TreePath,
        obligation: ReservedObligation<SparseDirectoryLease>,
    ) -> Result<SettledObligation<SparseDirectoryLease>, HostRefusal> {
        validate_slot(&name)?;
        validate_parent(&parent)?;
        validate_reservation(&plan, &obligation)?;
        let staging = format!(".fgit-staged-{name}");
        let cleanup = (|| {
            let root = open(
                &parent,
                staging.as_bytes(),
                OFlags::RDONLY | OFlags::DIRECTORY,
            )?;
            let mut root = WorkspaceRoot::new(root);
            root.lock()?;
            check_marker(&root, &plan.marker)?;
            reap(&parent, &root, staging.as_bytes(), plan.limits.max_entries)
        })();
        cleanup.map_err(|cause| HostRefusal::Containment {
            name: staging,
            cause: Box::new(cause),
        })?;
        // Recovery cannot measure the dead process's partial writes. Charge
        // the reserved ceiling and retain the incomplete outcome.
        let spent = obligation.reserved();
        obligation
            .abort(HostRefusal::IncompleteWorkspace, &spent)
            .map_err(|_| HostRefusal::ReservationMismatch)
    }

    /// A path to the pinned root descriptor for a bounded trusted tool. Keep
    /// this workspace alive for the entire tool invocation; the path expires
    /// with the descriptor. The process substrate owns execution and reaping.
    #[must_use]
    pub fn tool_directory(&self) -> PathBuf {
        PathBuf::from(format!(
            "/proc/{}/fd/{}",
            std::process::id(),
            self.root.as_raw_fd()
        ))
    }

    /// Number of manifest files currently backed by read-only shared hardlinks.
    #[must_use]
    pub fn shared_hardlink_count(&self) -> usize {
        self.shared_hardlinks.len()
    }

    /// Number of read-only shared hardlinks detached into private writable inodes.
    #[must_use]
    pub const fn copy_up_operations(&self) -> u64 {
        self.copy_up_operations
    }

    /// Bytes written while detaching shared hardlinks into private writable inodes.
    #[must_use]
    pub const fn copy_up_bytes(&self) -> u64 {
        self.copy_up_bytes
    }

    /// Name of this workspace's slot beneath its private broker parent.
    #[must_use]
    pub const fn slot_name(&self) -> &TreePath {
        &self.name
    }

    fn known_shared_inodes(&self) -> BTreeSet<(u64, u64)> {
        self.shared_hardlinks
            .values()
            .map(|rec| (rec.dev, rec.ino))
            .collect()
    }

    /// Detach a read-only shared hardlink at `path` into a brand-new private
    /// writable inode by atomic `openat2(O_CREAT|O_EXCL)` + `fsync` + `renameat`.
    /// Never opens or modifies the shared cache inode. Returns `Ok(true)` if a
    /// shared hardlink was copied up, or `Ok(false)` if `path` was already private.
    pub fn copy_up_for_write(
        &mut self,
        path: &TreePath,
        capability: &TreeCapability,
        now: u64,
    ) -> Result<bool, HostRefusal> {
        self.plan.authorize(capability, now)?;
        if !self.plan.outputs.contains(path) {
            return Err(HostRefusal::UndeclaredChange(path.clone()));
        }
        gitlinks::refuse_overlap(&self.plan.gitlinks, path)?;
        self.plan.file_links.refuse_overlap(path)?;
        check_marker(&self.root, &self.plan.marker)?;
        let Some(rec) = self.shared_hardlinks.get(path).cloned() else {
            self.verify_private_writable_target(path)?;
            return Ok(false);
        };
        let mut existing = open(&self.root, path.as_bytes(), OFlags::RDONLY)?;
        let before = fs::fstat(&existing).map_err(|e| io_error("inspect copy-up source", e))?;
        if !matches_shared_hardlink(&before, &rec) {
            return Err(HostRefusal::SharedInputCorrupt);
        }
        let expected_len = usize::try_from(rec.length).map_err(|_| HostRefusal::ResourceLimit)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(expected_len)
            .map_err(|_| HostRefusal::ResourceLimit)?;
        let mut chunk = [0_u8; 8192];
        loop {
            let count = existing
                .read(&mut chunk)
                .map_err(|e| io_error("read copy-up source", e))?;
            if count == 0 {
                break;
            }
            if count > expected_len.saturating_sub(bytes.len()) {
                return Err(HostRefusal::SharedInputCorrupt);
            }
            bytes.extend_from_slice(&chunk[..count]);
        }
        if bytes.len() != expected_len
            || cas_content_key(&bytes, rec.file_mode, &|| Ok(()))? != rec.content_key
        {
            return Err(HostRefusal::SharedInputCorrupt);
        }
        let after = fs::fstat(&existing).map_err(|e| io_error("recheck copy-up source", e))?;
        if !matches_shared_hardlink(&after, &rec) {
            return Err(HostRefusal::SharedInputCorrupt);
        }
        drop(existing);
        self.atomic_replace_private(path, &bytes, host_mode(rec.file_mode))?;
        self.shared_hardlinks.remove(path);
        self.shared_host_bytes = self.shared_host_bytes.saturating_sub(rec.length);
        self.copied_bytes = self
            .copied_bytes
            .checked_add(rec.length)
            .ok_or(HostRefusal::ResourceLimit)?;
        self.copy_up_operations = self
            .copy_up_operations
            .checked_add(1)
            .ok_or(HostRefusal::ResourceLimit)?;
        self.copy_up_bytes = self
            .copy_up_bytes
            .checked_add(rec.length)
            .ok_or(HostRefusal::ResourceLimit)?;
        Ok(true)
    }

    /// Write `content` to a declared output path with copy-on-write semantics.
    /// Always creates a brand-new private inode beneath the openat2-confined
    /// workspace root and atomically replaces `path`; never opens or mutates a
    /// shared cache inode, and refuses symlinks or unauthorized hardlink aliases.
    pub fn write_file(
        &mut self,
        path: &TreePath,
        content: &[u8],
        mode: FileMode,
        capability: &TreeCapability,
        now: u64,
    ) -> Result<(), HostRefusal> {
        if content.len() > self.plan.limits.max_entry_bytes {
            return Err(HostRefusal::ResourceLimit);
        }
        self.plan.authorize(capability, now)?;
        if !self.plan.outputs.contains(path) {
            return Err(HostRefusal::UndeclaredChange(path.clone()));
        }
        gitlinks::refuse_overlap(&self.plan.gitlinks, path)?;
        self.plan.file_links.refuse_overlap(path)?;
        check_marker(&self.root, &self.plan.marker)?;
        let shared_rec = self.shared_hardlinks.get(path).cloned();
        if let Some(rec) = &shared_rec {
            let existing = open(&self.root, path.as_bytes(), OFlags::RDONLY)?;
            let stat = fs::fstat(&existing).map_err(|e| io_error("inspect write target", e))?;
            if !matches_shared_hardlink(&stat, rec) {
                return Err(HostRefusal::SharedInputCorrupt);
            }
        } else {
            self.verify_private_writable_target(path)?;
        }
        self.atomic_replace_private(path, content, host_mode(mode))?;
        if let Some(rec) = self.shared_hardlinks.remove(path) {
            self.shared_host_bytes = self.shared_host_bytes.saturating_sub(rec.length);
            self.copied_bytes = self
                .copied_bytes
                .checked_add(rec.length)
                .ok_or(HostRefusal::ResourceLimit)?;
            self.copy_up_operations = self
                .copy_up_operations
                .checked_add(1)
                .ok_or(HostRefusal::ResourceLimit)?;
            self.copy_up_bytes = self
                .copy_up_bytes
                .checked_add(content.len() as u64)
                .ok_or(HostRefusal::ResourceLimit)?;
        }
        Ok(())
    }

    /// Copy up every declared writable output path that is currently backed by
    /// a read-only shared hardlink, leaving all other input files shared.
    /// Trusted subprocess runners call this before spawning unmodified POSIX
    /// tools so writes to declared outputs never hit `EACCES` or shared inodes.
    pub fn copy_up_declared_outputs(
        &mut self,
        capability: &TreeCapability,
        now: u64,
    ) -> Result<u64, HostRefusal> {
        let targets: Vec<TreePath> = self
            .plan
            .outputs
            .iter()
            .filter(|path| self.shared_hardlinks.contains_key(*path))
            .cloned()
            .collect();
        let mut copied = 0_u64;
        for path in targets {
            if self.copy_up_for_write(&path, capability, now)? {
                copied = copied.checked_add(1).ok_or(HostRefusal::ResourceLimit)?;
            }
        }
        Ok(copied)
    }

    fn verify_private_writable_target(&self, path: &TreePath) -> Result<(), HostRefusal> {
        match open(&self.root, path.as_bytes(), OFlags::RDONLY) {
            Err(HostRefusal::Io {
                kind: std::io::ErrorKind::NotFound,
                ..
            }) => Ok(()),
            Err(error) => Err(error),
            Ok(existing) => {
                let stat =
                    fs::fstat(&existing).map_err(|e| io_error("inspect existing output", e))?;
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(HostRefusal::UnsupportedEntry(path.clone()));
                }
                if stat.st_nlink != 1
                    || self
                        .known_shared_inodes()
                        .contains(&(stat.st_dev, stat.st_ino))
                {
                    return Err(HostRefusal::AliasedEntry(path.clone()));
                }
                Ok(())
            }
        }
    }

    fn atomic_replace_private(
        &mut self,
        path: &TreePath,
        content: &[u8],
        mode: Mode,
    ) -> Result<(), HostRefusal> {
        let parent_dir = open_parent(&self.root, path)?;
        let (tmp_name, mut file) = loop {
            let seq = self.next_cow_seq;
            self.next_cow_seq = self
                .next_cow_seq
                .checked_add(1)
                .ok_or(HostRefusal::ResourceLimit)?;
            let candidate = format!(".fgit-cow-{}-{seq}", std::process::id());
            match fs::openat2(
                &parent_dir,
                candidate.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                mode,
                RESOLVE,
            ) {
                Ok(fd) => break (candidate, File::from(fd)),
                Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(io_error("create copy-up file", error)),
            }
        };
        let written = (|| {
            fs::fchmod(&file, mode).map_err(|e| io_error("set copy-up file mode", e))?;
            for chunk in content.chunks(8192) {
                file.write_all(chunk)
                    .map_err(|e| io_error("write copy-up file", e))?;
            }
            sync(&file)?;
            let stat = fs::fstat(&file).map_err(|e| io_error("inspect copy-up file", e))?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                || stat.st_nlink != 1
                || stat.st_size < 0
                || stat.st_size as u64 != content.len() as u64
            {
                return Err(HostRefusal::AliasedEntry(path.clone()));
            }
            drop(file);
            fs::renameat(
                &parent_dir,
                tmp_name.as_str(),
                &parent_dir,
                os(path.file_name()),
            )
            .map_err(|e| io_error("publish copy-up file", e))?;
            sync(&parent_dir)
        })();
        if let Err(error) = written {
            let _ = fs::unlinkat(&parent_dir, tmp_name.as_str(), AtFlags::empty());
            return Err(error);
        }
        Ok(())
    }

    /// Re-verify every still-attached read-only shared hardlink in this
    /// workspace against its immutable mode, inode identity, length, mtime,
    /// and cryptographic SHA-256 content key.
    pub fn verify_shared_hardlinks(
        &self,
        cancelled: &dyn Fn(HostEpoch) -> bool,
    ) -> Result<(), HostRefusal> {
        let known_shared = self.known_shared_inodes();
        for (index, (path, rec)) in self.shared_hardlinks.iter().enumerate() {
            checkpoint(cancelled, HostEpoch::ValidatingLinkCopy(index))?;
            let is_output = self.plan.outputs.contains(path);
            let mut file = match open(&self.root, path.as_bytes(), OFlags::RDONLY) {
                Err(HostRefusal::Io {
                    kind: std::io::ErrorKind::NotFound,
                    ..
                }) if is_output => continue,
                Err(HostRefusal::Io {
                    kind: std::io::ErrorKind::NotFound,
                    ..
                }) => return Err(HostRefusal::UndeclaredChange(path.clone())),
                result => result?,
            };
            let stat =
                fs::fstat(&file).map_err(|e| io_error("inspect shared hardlink input", e))?;
            if (stat.st_dev, stat.st_ino) != (rec.dev, rec.ino) {
                if !is_output {
                    return Err(HostRefusal::UndeclaredChange(path.clone()));
                }
                if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                    return Err(HostRefusal::UnsupportedEntry(path.clone()));
                }
                if stat.st_nlink != 1 || known_shared.contains(&(stat.st_dev, stat.st_ino)) {
                    return Err(HostRefusal::AliasedEntry(path.clone()));
                }
                continue;
            }
            if !matches_shared_hardlink(&stat, rec) {
                return Err(HostRefusal::SharedInputCorrupt);
            }
            verify_reader_cas_content_key(
                &mut file,
                rec.length,
                rec.file_mode,
                &rec.content_key,
                &|| checkpoint(cancelled, HostEpoch::ValidatingLinkCopy(index)),
            )?;
            let after =
                fs::fstat(&file).map_err(|e| io_error("recheck shared hardlink input", e))?;
            if !matches_shared_hardlink(&after, rec) {
                return Err(HostRefusal::SharedInputCorrupt);
            }
        }
        Ok(())
    }

    /// Read one explicitly selected regular output for immutable artifact custody.
    /// The caller owns the output contract, cumulative byte budget and proof of
    /// process quiescence. This does not import edits or grant cache reuse. Reads
    /// stay beneath the pinned workspace descriptor without symlink, hardlink or
    /// mount traversal, and refuse files changed during the bounded read.
    pub fn read_artifact_output(
        &self,
        path: &TreePath,
        maximum_bytes: usize,
        cancelled: &dyn Fn(HostEpoch) -> bool,
    ) -> Result<Option<(Vec<u8>, FileMode)>, HostRefusal> {
        if maximum_bytes > 64 * 1024 * 1024 || path.as_bytes() == MARKER {
            return Err(HostRefusal::ResourceLimit);
        }
        gitlinks::refuse_overlap(&self.plan.gitlinks, path)?;
        self.plan.file_links.refuse_overlap(path)?;
        self.verify_opaque_inputs(cancelled)?;
        checkpoint(cancelled, HostEpoch::Importing(0))?;
        check_marker(&self.root, &self.plan.marker)?;
        let known_shared = self.known_shared_inodes();
        let result = read_regular_checked(
            &self.root,
            path,
            maximum_bytes,
            &mut BTreeSet::new(),
            self.shared_hardlinks.get(path),
            &known_shared,
            &|| checkpoint(cancelled, HostEpoch::Importing(0)),
        )?;
        checkpoint(cancelled, HostEpoch::Imported)?;
        check_marker(&self.root, &self.plan.marker)?;
        self.verify_opaque_inputs(cancelled)?;
        Ok(result)
    }

    /// Recheck opaque submodule, projected file-link, and shared hardlink inputs
    /// after tools quiesce. Gitlink directories must remain empty. Link copies
    /// and shared hardlinks must retain exact source bytes, read-only modes and
    /// pinned inode identities. This follows no host link and authorizes no Git
    /// edit. Workflow controllers call this before accepting a job's result even
    /// when the job emits no artifact or imported edit.
    pub fn verify_opaque_inputs(
        &self,
        cancelled: &dyn Fn(HostEpoch) -> bool,
    ) -> Result<(), HostRefusal> {
        self.gitlinks.verify(&self.root, cancelled)?;
        self.file_links.verify(
            &self.root,
            &self.plan.file_links,
            &self.plan.manifest,
            cancelled,
        )?;
        self.verify_shared_hardlinks(cancelled)
    }

    /// Read a declared output set at quiescence and return an all-or-nothing
    /// semantic edit log. No arbitrary directory walk contributes to import.
    /// Successful logs consume the lease's cumulative import allowance even
    /// when a caller repeats the same edit. Refused/cancelled logs are not
    /// admitted; unchanged reads remain available after the allowance is spent.
    /// Candidate-input plans refuse with IdentityMismatch before any read: an
    /// unpublished tree is not a canonical base for an imported edit log.
    pub fn import(
        &mut self,
        capability: &TreeCapability,
        now: u64,
        cancelled: &dyn Fn(HostEpoch) -> bool,
    ) -> Result<IntentLog, HostRefusal> {
        if self.plan.manifest.is_candidate() || !self.plan.job_inputs.is_empty() {
            return Err(HostRefusal::IdentityMismatch);
        }
        self.plan.authorize(capability, now)?;
        check_marker(&self.root, &self.plan.marker)?;
        self.verify_opaque_inputs(cancelled)?;
        let inputs: BTreeMap<_, _> = self
            .plan
            .manifest
            .entries()
            .iter()
            .filter(|entry| matches!(entry.kind(), SparseEntryKind::File { .. }))
            .map(|entry| (entry.path().clone(), entry))
            .collect();
        let paths: BTreeSet<_> = inputs
            .keys()
            .chain(self.plan.outputs.iter())
            .cloned()
            .collect();
        let mut aliases = BTreeSet::new();
        let known_shared = self.known_shared_inodes();
        let mut total = 0_usize;
        let mut changed_bytes = 0_u64;
        let remaining_bytes =
            (self.plan.limits.max_payload_bytes as u64).saturating_sub(self.imported_bytes);
        let remaining_entries =
            (self.plan.limits.max_entries as u64).saturating_sub(self.imported_entries);
        let mut log = IntentLog::new();
        for (index, path) in paths.iter().enumerate() {
            checkpoint(cancelled, HostEpoch::Importing(index))?;
            let remaining = self.plan.limits.max_payload_bytes.saturating_sub(total);
            let current = read_regular_checked(
                &self.root,
                path,
                remaining.min(self.plan.limits.max_entry_bytes),
                &mut aliases,
                self.shared_hardlinks.get(path),
                &known_shared,
                &|| checkpoint(cancelled, HostEpoch::Importing(index)),
            )?;
            if let Some((body, _)) = &current {
                total += body.len();
            }
            let before = inputs.get(path).and_then(|entry| match entry.kind() {
                SparseEntryKind::File { mode, body } => Some((body.as_slice(), *mode)),
                _ => None,
            });
            if current
                .as_ref()
                .map(|(body, mode)| (body.as_slice(), *mode))
                == before
            {
                continue;
            }
            if !self.plan.outputs.contains(path) {
                return Err(HostRefusal::UndeclaredChange(path.clone()));
            }
            if log.len() as u64 >= remaining_entries {
                return Err(HostRefusal::ResourceLimit);
            }
            match current {
                Some((content, mode)) => {
                    let next_bytes = changed_bytes + content.len() as u64;
                    if next_bytes > remaining_bytes {
                        return Err(HostRefusal::ResourceLimit);
                    }
                    changed_bytes = next_bytes;
                    log.push(TreeEditIntent::Write {
                        path: path.clone(),
                        content,
                        mode,
                        entry_class: EntryClass::Content,
                    });
                }
                None => log.push(TreeEditIntent::Delete { path: path.clone() }),
            }
        }
        checkpoint(cancelled, HostEpoch::Imported)?;
        self.plan.authorize(capability, now)?;
        self.verify_opaque_inputs(cancelled)?;
        self.imported_bytes += changed_bytes;
        self.imported_entries += log.len() as u64;
        Ok(log)
    }

    /// Drain host files and settle the lease. Unknown tool outputs are cleaned
    /// descriptor-relatively under the same entry budget. A substituted mount,
    /// raced root name, or cleanup excess is explicit containment failure.
    pub fn close(self) -> Result<SettledObligation<SparseDirectoryLease>, HostRefusal> {
        drop(self.gitlinks);
        drop(self.file_links);
        let removed = reap(
            &self.parent,
            &self.root,
            self.name.as_bytes(),
            self.plan.limits.max_entries,
        )
        .map_err(|cause| HostRefusal::Containment {
            name: self.name.to_string(),
            cause: Box::new(cause),
        })?;
        let receipt = HostClosed {
            plan: self.plan.reservation.plan,
            copied_bytes: self.copied_bytes,
            metadata_bytes: self.metadata_bytes,
            shared_host_bytes: self.shared_host_bytes,
            copy_up_operations: self.copy_up_operations,
            copy_up_bytes: self.copy_up_bytes,
            imported_bytes: self.imported_bytes,
            created_entries: self.created_entries,
            imported_entries: self.imported_entries,
            removed_entries: removed as u64,
        };
        let actual = ResourceVector::from_grades(&[
            (
                Grade::Bytes,
                receipt.copied_bytes
                    + receipt.shared_host_bytes
                    + receipt.metadata_bytes
                    + receipt.imported_bytes,
            ),
            (
                Grade::Objects,
                receipt.created_entries + receipt.imported_entries,
            ),
        ]);
        self.obligation
            .commit_internal(receipt, &actual)
            .map_err(|_| HostRefusal::ReservationMismatch)
    }
}

// Reserve one entry for the marker and check the union before every clone or
// insertion. Many deep outputs cannot first expand to millions of parents.
fn retain_path(
    paths: &mut BTreeSet<TreePath>,
    other: &BTreeSet<TreePath>,
    path: &TreePath,
    limit: usize,
) -> Result<(), HostRefusal> {
    if other.contains(path) {
        return Err(HostRefusal::IdentityMismatch);
    }
    if paths.contains(path) {
        return Ok(());
    }
    if paths.len().saturating_add(other.len()).saturating_add(1) >= limit {
        return Err(HostRefusal::ResourceLimit);
    }
    paths.insert(path.clone());
    Ok(())
}

fn validate_path(path: &TreePath) -> Result<(), HostRefusal> {
    TreePath::parse_default(path.as_bytes()).map_err(HostRefusal::Path)?;
    if path.components().next() == Some(MARKER) {
        return Err(HostRefusal::UnsupportedEntry(path.clone()));
    }
    Ok(())
}
fn authorize_entry(
    capability: &TreeCapability,
    path: &TreePath,
    directory: bool,
    now: u64,
) -> Result<(), HostRefusal> {
    if directory && capability.admits_disclosure(path) {
        return Ok(());
    }
    capability
        .authorize_read(path, now)
        .map(|_| ())
        .map_err(HostRefusal::Capability)
}
fn validate_slot(path: &TreePath) -> Result<(), HostRefusal> {
    validate_path(path)?;
    if path.component_count() != 1 || path.as_bytes().len() > 220 || !path.as_bytes().is_ascii() {
        return Err(HostRefusal::UnsupportedEntry(path.clone()));
    }
    Ok(())
}
fn validate_parent(parent: &File) -> Result<(), HostRefusal> {
    let stat = fs::fstat(parent).map_err(|e| io_error("inspect broker parent", e))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory
        || stat.st_mode & 0o7777 != 0o700
    {
        return Err(HostRefusal::Io {
            operation: "private broker parent required",
            kind: std::io::ErrorKind::PermissionDenied,
        });
    }
    Ok(())
}
fn validate_reservation<A: GitHashAlgorithm>(
    plan: &SparseWorkspacePlan<A>,
    obligation: &ReservedObligation<SparseDirectoryLease>,
) -> Result<(), HostRefusal> {
    if obligation.reservation() != &plan.reservation
        || obligation.reserved().get(Grade::Bytes) < plan.reservation.max_bytes
        || obligation.reserved().get(Grade::Objects) < plan.reservation.max_entries
        || obligation.reserved().get(Grade::FileDescriptors) < plan.reservation.max_descriptors
    {
        return Err(HostRefusal::ReservationMismatch);
    }
    Ok(())
}
fn frame(bytes: &mut Encoder, value: &[u8]) -> Result<(), HostRefusal> {
    bytes
        .write_bytes("sparse-host", value)
        .map_err(|_| HostRefusal::ResourceLimit)
}
fn os(bytes: &[u8]) -> &OsStr {
    OsStr::from_bytes(bytes)
}
fn io_error(operation: &'static str, error: impl Into<std::io::Error>) -> HostRefusal {
    HostRefusal::Io {
        operation,
        kind: error.into().kind(),
    }
}
fn checkpoint(cancelled: &dyn Fn(HostEpoch) -> bool, epoch: HostEpoch) -> Result<(), HostRefusal> {
    if cancelled(epoch) {
        Err(HostRefusal::Cancelled(epoch))
    } else {
        Ok(())
    }
}
fn host_mode(mode: FileMode) -> Mode {
    match mode {
        FileMode::Regular => Mode::RUSR | Mode::WUSR,
        FileMode::Executable => Mode::RWXU,
    }
}
fn sync(file: &File) -> Result<(), HostRefusal> {
    file.sync_all().map_err(|e| io_error("sync workspace", e))
}
/// Own the directory descriptor and the advisory lock for precisely the lifetime
/// of this workspace operation. A fork or dup shares its open file description.
#[derive(Debug)]
struct WorkspaceRoot {
    file: File,
    owner: Option<u32>,
}

impl WorkspaceRoot {
    const fn new(file: File) -> Self {
        Self { file, owner: None }
    }

    fn lock(&mut self) -> Result<(), HostRefusal> {
        const LOCK_GRACE: std::time::Duration = std::time::Duration::from_millis(100);
        const LOCK_STEP: std::time::Duration = std::time::Duration::from_millis(2);
        let flags = rustix::io::fcntl_getfd(&self.file)
            .map_err(|e| io_error("inspect workspace lease fd", e))?;
        if !flags.contains(rustix::io::FdFlags::CLOEXEC) {
            rustix::io::fcntl_setfd(&self.file, flags | rustix::io::FdFlags::CLOEXEC)
                .map_err(|e| io_error("set workspace lease cloexec", e))?;
        }
        let started = std::time::Instant::now();
        loop {
            match fs::flock(&self.file, fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    self.owner = Some(std::process::id());
                    return Ok(());
                }
                Err(error) => {
                    let io_err = std::io::Error::from(error);
                    if io_err.kind() == std::io::ErrorKind::WouldBlock {
                        if started.elapsed() < LOCK_GRACE {
                            std::thread::sleep(LOCK_STEP);
                            continue;
                        }
                        return Err(HostRefusal::LeaseBusy);
                    }
                    return Err(io_error("exclusive workspace lease", io_err));
                }
            }
        }
    }
}

impl std::ops::Deref for WorkspaceRoot {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl Drop for WorkspaceRoot {
    fn drop(&mut self) {
        // Closing one fd cannot release the lock while a sibling fork still
        // has a pre-exec copy. Only the acquiring process may unlock it.
        if self.owner == Some(std::process::id()) {
            while fs::flock(&self.file, fs::FlockOperation::Unlock) == Err(rustix::io::Errno::INTR)
            {
            }
        }
    }
}

fn open(root: &File, path: &[u8], flags: OFlags) -> Result<File, HostRefusal> {
    fs::openat2(
        root,
        os(path),
        flags | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
        RESOLVE,
    )
    .map(File::from)
    .map_err(|e| io_error("open beneath workspace", e))
}
fn open_parent(root: &File, path: &TreePath) -> Result<File, HostRefusal> {
    match path.parent() {
        Some(parent) => open(root, parent.as_bytes(), OFlags::RDONLY | OFlags::DIRECTORY),
        None => root
            .try_clone()
            .map_err(|e| io_error("duplicate workspace root", e)),
    }
}
fn write_new(
    root: &File,
    path: &[u8],
    body: &[u8],
    mode: Mode,
    checkpoint: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<File, HostRefusal> {
    let mut file = fs::openat2(
        root,
        os(path),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        mode,
        RESOLVE,
    )
    .map(File::from)
    .map_err(|e| io_error("create workspace file", e))?;
    fs::fchmod(&file, mode).map_err(|e| io_error("set workspace file mode", e))?;
    for chunk in body.chunks(8192) {
        checkpoint()?;
        file.write_all(chunk)
            .map_err(|e| io_error("write workspace file", e))?;
    }
    sync(&file)?;
    Ok(file)
}
fn remember_inode(
    file: &File,
    path: &TreePath,
    aliases: &mut BTreeSet<(u64, u64)>,
) -> Result<(), HostRefusal> {
    let stat = fs::fstat(file).map_err(|e| io_error("inspect workspace inode", e))?;
    if !aliases.insert((stat.st_dev, stat.st_ino)) {
        return Err(HostRefusal::AliasedEntry(path.clone()));
    }
    Ok(())
}
fn check_marker(root: &File, expected: &[u8]) -> Result<(), HostRefusal> {
    let mut marker = Vec::new();
    open(root, MARKER, OFlags::RDONLY)?
        .take(expected.len() as u64 + 1)
        .read_to_end(&mut marker)
        .map_err(|e| io_error("read workspace identity", e))?;
    if marker != expected {
        return Err(HostRefusal::IdentityMismatch);
    }
    Ok(())
}
fn matches_shared_hardlink(stat: &fs::Stat, rec: &SharedHardlinkRecord) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && (stat.st_dev, stat.st_ino) == (rec.dev, rec.ino)
        && stat.st_mode & 0o7777 == rec.mode_bits
        && stat.st_mode & 0o222 == 0
        && stat.st_size >= 0
        && stat.st_size as u64 == rec.length
        && i64::from(stat.st_mtime) == rec.mtime
        && u64::from(stat.st_mtime_nsec) == rec.mtime_nsec
}

fn allocated_bytes(stat: &fs::Stat) -> u64 {
    u64::try_from(stat.st_blocks)
        .unwrap_or(0)
        .saturating_mul(512)
}

fn record_dir_footprint(
    stat: &fs::Stat,
    seen_dirs: &mut BTreeSet<(u64, u64)>,
    footprint: &mut PhysicalHostFootprint,
) -> Result<(), HostRefusal> {
    if seen_dirs.insert((stat.st_dev, stat.st_ino)) {
        let blocks = allocated_bytes(stat);
        footprint.directory_inodes = footprint
            .directory_inodes
            .checked_add(1)
            .ok_or(HostRefusal::ResourceLimit)?;
        footprint.directory_allocated_bytes = footprint
            .directory_allocated_bytes
            .checked_add(blocks)
            .ok_or(HostRefusal::ResourceLimit)?;
        footprint.total_allocated_bytes = footprint
            .total_allocated_bytes
            .checked_add(blocks)
            .ok_or(HostRefusal::ResourceLimit)?;
    }
    Ok(())
}

fn measure_children(
    dir: &File,
    seen_files: &mut BTreeSet<(u64, u64)>,
    seen_dirs: &mut BTreeSet<(u64, u64)>,
    footprint: &mut PhysicalHostFootprint,
    remaining: &mut usize,
    depth: usize,
) -> Result<(), HostRefusal> {
    if depth > 64 {
        return Err(HostRefusal::ResourceLimit);
    }
    let entries =
        fs::Dir::read_from(dir).map_err(|e| io_error("enumerate footprint entries", e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_error("read footprint entry", e))?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        *remaining = remaining.checked_sub(1).ok_or(HostRefusal::ResourceLimit)?;
        let stat = fs::statat(dir, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| io_error("inspect footprint entry", e))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child = open(dir, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
                record_dir_footprint(&stat, seen_dirs, footprint)?;
                measure_children(
                    &child,
                    seen_files,
                    seen_dirs,
                    footprint,
                    remaining,
                    depth + 1,
                )?;
            }
            FileType::RegularFile => {
                footprint.file_links = footprint
                    .file_links
                    .checked_add(1)
                    .ok_or(HostRefusal::ResourceLimit)?;
                if seen_files.insert((stat.st_dev, stat.st_ino)) {
                    let blocks = allocated_bytes(&stat);
                    let logical = u64::try_from(stat.st_size).unwrap_or(0);
                    footprint.unique_file_inodes = footprint
                        .unique_file_inodes
                        .checked_add(1)
                        .ok_or(HostRefusal::ResourceLimit)?;
                    footprint.unique_file_logical_bytes = footprint
                        .unique_file_logical_bytes
                        .checked_add(logical)
                        .ok_or(HostRefusal::ResourceLimit)?;
                    footprint.unique_file_allocated_bytes = footprint
                        .unique_file_allocated_bytes
                        .checked_add(blocks)
                        .ok_or(HostRefusal::ResourceLimit)?;
                    footprint.total_allocated_bytes = footprint
                        .total_allocated_bytes
                        .checked_add(blocks)
                        .ok_or(HostRefusal::ResourceLimit)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_regular(
    root: &File,
    path: &TreePath,
    limit: usize,
    aliases: &mut BTreeSet<(u64, u64)>,
    checkpoint: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<Option<(Vec<u8>, FileMode)>, HostRefusal> {
    let empty_shared = BTreeSet::new();
    read_regular_checked(root, path, limit, aliases, None, &empty_shared, checkpoint)
}

fn read_regular_checked(
    root: &File,
    path: &TreePath,
    limit: usize,
    aliases: &mut BTreeSet<(u64, u64)>,
    expected_shared: Option<&SharedHardlinkRecord>,
    known_shared: &BTreeSet<(u64, u64)>,
    checkpoint: &dyn Fn() -> Result<(), HostRefusal>,
) -> Result<Option<(Vec<u8>, FileMode)>, HostRefusal> {
    let mut file = match open(root, path.as_bytes(), OFlags::RDONLY) {
        Err(HostRefusal::Io {
            kind: std::io::ErrorKind::NotFound,
            ..
        }) => return Ok(None),
        result => result?,
    };
    let before = fs::fstat(&file).map_err(|e| io_error("inspect output", e))?;
    if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile {
        return Err(HostRefusal::UnsupportedEntry(path.clone()));
    }
    let matched_shared =
        expected_shared.filter(|rec| (before.st_dev, before.st_ino) == (rec.dev, rec.ino));
    if let Some(rec) = matched_shared {
        if !matches_shared_hardlink(&before, rec) {
            return Err(HostRefusal::SharedInputCorrupt);
        }
    } else {
        if known_shared.contains(&(before.st_dev, before.st_ino)) {
            return Err(HostRefusal::AliasedEntry(path.clone()));
        }
        if before.st_nlink != 1 {
            return Err(HostRefusal::UnsupportedEntry(path.clone()));
        }
    }
    // Git records the owner's executable bit, not the host's umask-derived
    // group/other read-write permissions. Those ordinary permissions do not
    // widen access through the broker's private 0700 parent. Privilege bits
    // and an unreadable owner mode remain outside this profile.
    let permissions = before.st_mode & 0o7777;
    if permissions & 0o7000 != 0 || permissions & 0o400 == 0 {
        return Err(HostRefusal::UnsupportedEntry(path.clone()));
    }
    let mode = if permissions & 0o100 == 0 {
        FileMode::Regular
    } else {
        FileMode::Executable
    };
    let size = usize::try_from(before.st_size).map_err(|_| HostRefusal::ResourceLimit)?;
    if size > limit {
        return Err(HostRefusal::ResourceLimit);
    }
    if matched_shared.is_none() {
        remember_inode(&file, path, aliases)?;
    }
    let mut body = Vec::new();
    body.try_reserve_exact(size)
        .map_err(|_| HostRefusal::ResourceLimit)?;
    let mut chunk = [0; 8192];
    loop {
        checkpoint()?;
        let count = file
            .read(&mut chunk)
            .map_err(|e| io_error("read declared output", e))?;
        if count == 0 {
            break;
        }
        if count > limit.saturating_sub(body.len()) {
            return Err(HostRefusal::ResourceLimit);
        }
        body.extend_from_slice(&chunk[..count]);
    }
    let after = fs::fstat(&file).map_err(|e| io_error("recheck output", e))?;
    let named = open(root, path.as_bytes(), OFlags::RDONLY)?;
    let named = fs::fstat(&named).map_err(|e| io_error("recheck output path", e))?;
    let stable = if let Some(rec) = matched_shared {
        matches_shared_hardlink(&after, rec)
            && (
                before.st_dev,
                before.st_ino,
                before.st_size,
                before.st_mode,
                before.st_mtime,
                before.st_mtime_nsec,
            ) == (
                after.st_dev,
                after.st_ino,
                after.st_size,
                after.st_mode,
                after.st_mtime,
                after.st_mtime_nsec,
            )
            && (after.st_dev, after.st_ino) == (named.st_dev, named.st_ino)
    } else {
        (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mode,
            before.st_nlink,
            before.st_mtime,
            before.st_mtime_nsec,
            before.st_ctime,
            before.st_ctime_nsec,
        ) == (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mode,
            after.st_nlink,
            after.st_mtime,
            after.st_mtime_nsec,
            after.st_ctime,
            after.st_ctime_nsec,
        ) && (after.st_dev, after.st_ino) == (named.st_dev, named.st_ino)
    };
    if !stable {
        return Err(HostRefusal::ChangedDuringRead(path.clone()));
    }
    Ok(Some((body, mode)))
}

fn reap(parent: &File, root: &File, name: &[u8], limit: usize) -> Result<usize, HostRefusal> {
    let named = open(parent, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
    let a = fs::fstat(root).map_err(|e| io_error("inspect owned root", e))?;
    let b = fs::fstat(&named).map_err(|e| io_error("inspect named root", e))?;
    if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
        return Err(HostRefusal::IdentityMismatch);
    }
    let mut remaining = limit;
    reap_children(root, &mut remaining, 0)?;
    fs::unlinkat(parent, os(name), AtFlags::REMOVEDIR)
        .map_err(|e| io_error("remove workspace root", e))?;
    sync(parent)?;
    Ok(limit - remaining)
}
fn reap_children(root: &File, remaining: &mut usize, depth: usize) -> Result<(), HostRefusal> {
    if depth > 64 {
        return Err(HostRefusal::ResourceLimit);
    }
    let entries = fs::Dir::read_from(root).map_err(|e| io_error("enumerate cleanup entries", e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_error("read cleanup entry", e))?;
        let name = entry.file_name().to_bytes();
        if matches!(name, b"." | b"..") {
            continue;
        }
        *remaining = remaining.checked_sub(1).ok_or(HostRefusal::ResourceLimit)?;
        // fstatat never follows a symlink. A substituted symlink is unlinked,
        // never traversed, while a substituted directory is opened beneath.
        let stat = fs::statat(root, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| io_error("inspect cleanup entry", e))?;
        let flags = if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
            let child = open(root, name, OFlags::RDONLY | OFlags::DIRECTORY)?;
            reap_children(&child, remaining, depth + 1)?;
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        fs::unlinkat(root, entry.file_name(), flags)
            .map_err(|e| io_error("reap workspace entry", e))?;
    }
    Ok(())
}

#[cfg(test)]
mod lease_tests {
    use super::*;

    #[test]
    fn duplicated_description_cannot_extend_a_released_workspace_lease() {
        use std::os::fd::AsFd;
        use std::process::{Command, Stdio};

        const OWNER_PID: &str = "FGIT_TEST_SPARSE_LEASE_ACQUIRING_PID";
        const DROPPED: &str = "child dropped the duplicate lease";
        if let Some(pid) = std::env::var_os(OWNER_PID) {
            let owner = pid.to_str().unwrap().parse().unwrap();
            assert_ne!(owner, std::process::id());
            // The child received the same open file description on stdin. Its
            // guard carries the original PID, just as it would across a fork.
            drop(WorkspaceRoot {
                file: File::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap()),
                owner: Some(owner),
            });
            println!("{DROPPED}");
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "fg-workspace-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let open_root = || WorkspaceRoot::new(File::open(&dir).unwrap());
        let mut owner = open_root();
        owner.lock().unwrap();
        // A duplicate holds the same kernel open file description as an fd
        // inherited across fork. Keep it alive even beyond the contention grace.
        let alias = owner.file.try_clone().unwrap();
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sparse_workspace::lease_tests::duplicated_description_cannot_extend_a_released_workspace_lease",
                "--nocapture",
            ])
            .env(OWNER_PID, std::process::id().to_string())
            .stdin(Stdio::from(alias.try_clone().unwrap()))
            .output()
            .unwrap();
        assert!(child.status.success(), "{child:?}");
        assert!(String::from_utf8(child.stdout).unwrap().contains(DROPPED));
        let mut next = open_root();
        assert_eq!(next.lock(), Err(HostRefusal::LeaseBusy));
        drop(owner);
        next.lock().unwrap();
        drop(alias);
        assert_eq!(open_root().lock(), Err(HostRefusal::LeaseBusy));
        drop(next);
        open_root().lock().unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
