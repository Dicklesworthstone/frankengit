//! Local staging custody and bounded reclamation of abandoned placements.
//!
//! A shared kernel lock precedes every `leased-v1` stage name and remains
//! owned until that stage is linked or abandoned and cleaned up. A sweeper
//! must hold the exclusive lock before inventorying or unlinking any such
//! name. Legacy stages, unknown files, directories and links are retained.
//! This lock is local custody, never repository or retention authority.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use super::{LocalFilesystemFabric, StorageOperation, StoreRefusal, storage_error};

const ANCHOR: &str = "staging-owner-v1.lock";
const MAX_SWEEP_ENTRIES: usize = 65_536;

/// Counters for one complete sweep, or the exact completed prefix of a refusal.
/// Byte counts are logical file bytes whose last named link is removed, not
/// allocated filesystem blocks. Removing another link to a published object
/// contributes a removed file but zero reclaimed body bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StagingSweepReport {
    pub scanned_entries: usize,
    pub unrecognized_entries: usize,
    pub candidate_files: usize,
    pub reclaimable_bytes: u64,
    pub removed_files: usize,
    pub removed_bytes: u64,
    /// At least one placement owns shared custody. No entries were inspected
    /// or reclaimed; a later bounded sweep may retry after it quiesces.
    pub active_owners: bool,
}

/// Typed reason that a staging sweep could not complete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StagingSweepFailure {
    Cancelled,
    InvalidLimit,
    EntryLimitExceeded {
        maximum: usize,
    },
    UnsupportedPlatform,
    UnsafePath,
    Io {
        operation: &'static str,
        kind: io::ErrorKind,
    },
}

/// A refusal retains its progress: cancellation after unlinking a prefix must
/// not imply that none of the local cleanup happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingSweepRefusal {
    pub reason: StagingSweepFailure,
    pub progress: StagingSweepReport,
}

impl std::fmt::Display for StagingSweepRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "staging reclamation refused: {:?}; removed {} files / {} logical bytes",
            self.reason, self.progress.removed_files, self.progress.removed_bytes
        )
    }
}

impl std::error::Error for StagingSweepRefusal {}

/// A batch shares one keeper even after all its data descriptors are closed.
/// Only a Weak reference stays in the fabric, so an idle fabric does not block
/// cleanup or retain a lease. Independently opened fabrics use the same kernel
/// anchor, including when their configured roots are aliases of the same inode.
#[derive(Debug, Default)]
pub(super) struct StageLeases {
    current: Mutex<Weak<StageLease>>,
}

#[derive(Debug)]
pub(super) struct StageLease {
    path: PathBuf,
    anchor: File,
}

impl StageLeases {
    pub(super) fn acquire(
        &self,
        root: &Path,
        directory: &Path,
    ) -> Result<Arc<StageLease>, StoreRefusal> {
        let acquire = || -> io::Result<Arc<StageLease>> {
            checked_root(root)?;
            checked_directory(directory)?;
            let mut current = self
                .current
                .lock()
                .map_err(|_| io::Error::other("staging custody mutex poisoned"))?;
            if let Some(lease) = current.upgrade() {
                same_anchor(&lease.path, &lease.anchor)?;
                return Ok(lease);
            }
            let path = root.join(ANCHOR);
            let anchor = open_anchor(root)?;
            // Never wait indefinitely behind maintenance. A bounded exclusive
            // sweep may cause a typed, retryable local storage WouldBlock.
            anchor.try_lock_shared().map_err(io::Error::from)?;
            same_anchor(&path, &anchor)?;
            let lease = Arc::new(StageLease { path, anchor });
            *current = Arc::downgrade(&lease);
            Ok(lease)
        };
        acquire().map_err(|error| storage_error(StorageOperation::WriteStage, error))
    }
}

impl Drop for StageLease {
    fn drop(&mut self) {
        // Release custody even if an unrelated fork inherited a descriptor.
        // StageFile keeps this keeper alive through its own final unlink.
        let _ = self.anchor.unlock();
    }
}

impl LocalFilesystemFabric {
    /// Reclaims only abandoned stages created by the versioned custody
    /// protocol. This never deletes an object, manifest or canonical root.
    ///
    /// Any live stage, including a closed staged batch awaiting publication,
    /// makes this invocation a safe no-op with `active_owners = true`. The
    /// complete directory is bounded before deletion starts; unknown entries
    /// consume that bound and are retained. Cancellation is checked before
    /// each inventory or deletion step and preserves completed-prefix counts.
    ///
    /// The operator must keep the configured store root stable, as for local
    /// placement. Persistent symlinks and replaced candidate inodes refuse or
    /// are retained; cleanup never recursively follows directories. Unix file
    /// identities are required, so other platforms return a typed refusal.
    pub fn sweep_abandoned_staging_controlled(
        &self,
        apply: bool,
        max_entries: usize,
        live: &mut impl FnMut() -> bool,
    ) -> Result<StagingSweepReport, StagingSweepRefusal> {
        let mut progress = StagingSweepReport::default();
        let result = sweep(self, apply, max_entries, live, &mut progress);
        match result {
            Ok(()) => Ok(progress),
            Err(reason) => Err(StagingSweepRefusal { reason, progress }),
        }
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "unsafe staging custody path")
}

// The operator-selected root may be an alias, matching local placement. Links
// in the managed staging directory or custody anchor remain invalid.
fn checked_root(path: &Path) -> io::Result<()> {
    if fs::metadata(path)?.is_dir() {
        Ok(())
    } else {
        Err(invalid_path())
    }
}

fn checked_directory(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.file_type().is_dir() {
        Ok(())
    } else {
        Err(invalid_path())
    }
}

fn check_anchor_metadata(metadata: &fs::Metadata) -> io::Result<()> {
    if !metadata.file_type().is_file() || metadata.len() != 0 {
        return Err(invalid_path());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(invalid_path());
        }
    }
    Ok(())
}

fn same_anchor(path: &Path, file: &File) -> io::Result<()> {
    let named = fs::symlink_metadata(path)?;
    let opened = file.metadata()?;
    check_anchor_metadata(&named)?;
    check_anchor_metadata(&opened)?;
    #[cfg(unix)]
    if file_identity(&named) != file_identity(&opened) {
        return Err(invalid_path());
    }
    Ok(())
}

fn open_anchor(root: &Path) -> io::Result<File> {
    checked_root(root)?;
    let path = root.join(ANCHOR);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = match options.open(&path) {
        Ok(file) => {
            file.sync_all()?;
            File::open(root)?.sync_all()?;
            file
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            check_anchor_metadata(&fs::symlink_metadata(&path)?)?;
            open_regular(&path, true)?
        }
        Err(error) => return Err(error),
    };
    same_anchor(&path, &file)?;
    Ok(file)
}

fn open_regular(path: &Path, writable: bool) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, open};
        let access = if writable {
            OFlags::RDWR
        } else {
            OFlags::RDONLY
        };
        let flags = access | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        Ok(File::from(open(path, flags, Mode::empty())?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        OpenOptions::new().read(true).write(writable).open(path)
    }
}

fn checkpoint(live: &mut impl FnMut() -> bool) -> Result<(), StagingSweepFailure> {
    if live() {
        Ok(())
    } else {
        Err(StagingSweepFailure::Cancelled)
    }
}

fn io_failure(operation: &'static str, error: io::Error) -> StagingSweepFailure {
    if error.kind() == io::ErrorKind::InvalidInput {
        StagingSweepFailure::UnsafePath
    } else {
        StagingSweepFailure::Io {
            operation,
            kind: error.kind(),
        }
    }
}

#[cfg(unix)]
fn file_identity(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

fn owned_stage_name(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let Some(body) = name
        .strip_prefix("leased-v1-")
        .and_then(|name| name.strip_suffix(".stage"))
    else {
        return false;
    };
    let mut parts = body.split('-');
    for length in [8, 32, 16] {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.len() != length
            || !part
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return false;
        }
    }
    parts.next().is_none()
}

#[cfg(not(unix))]
fn sweep(
    _fabric: &LocalFilesystemFabric,
    _apply: bool,
    _max_entries: usize,
    live: &mut impl FnMut() -> bool,
    _report: &mut StagingSweepReport,
) -> Result<(), StagingSweepFailure> {
    checkpoint(live)?;
    Err(StagingSweepFailure::UnsupportedPlatform)
}

#[cfg(unix)]
fn sweep(
    fabric: &LocalFilesystemFabric,
    apply: bool,
    max_entries: usize,
    live: &mut impl FnMut() -> bool,
    report: &mut StagingSweepReport,
) -> Result<(), StagingSweepFailure> {
    use std::os::unix::fs::MetadataExt;

    checkpoint(live)?;
    if max_entries == 0 || max_entries > MAX_SWEEP_ENTRIES {
        return Err(StagingSweepFailure::InvalidLimit);
    }
    checked_root(&fabric.root).map_err(|e| io_failure("inspect root", e))?;
    let directory = fabric.staging_dir();
    checked_directory(&directory).map_err(|e| io_failure("inspect staging", e))?;
    let anchor = open_anchor(&fabric.root).map_err(|e| io_failure("open custody", e))?;
    match anchor.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => {
            report.active_owners = true;
            return Ok(());
        }
        Err(fs::TryLockError::Error(error)) => return Err(io_failure("lock custody", error)),
    }
    same_anchor(&fabric.root.join(ANCHOR), &anchor)
        .map_err(|e| io_failure("validate custody", e))?;
    let directory_file =
        open_regular(&directory, false).map_err(|e| io_failure("open staging directory", e))?;
    let directory_identity = file_identity(
        &directory_file
            .metadata()
            .map_err(|e| io_failure("read directory identity", e))?,
    );
    let check_directory = || -> Result<(), StagingSweepFailure> {
        let named = fs::symlink_metadata(&directory)
            .map_err(|e| io_failure("revalidate staging directory", e))?;
        if !named.file_type().is_dir() || file_identity(&named) != directory_identity {
            return Err(StagingSweepFailure::UnsafePath);
        }
        same_anchor(&fabric.root.join(ANCHOR), &anchor)
            .map_err(|e| io_failure("revalidate custody", e))
    };
    check_directory()?;

    // Inventory all entries before the first removal. Thus exceeding the work
    // bound cannot silently return an apparently complete deletion candidate set.
    let mut candidates = Vec::new();
    let entries = fs::read_dir(&directory).map_err(|e| io_failure("scan staging", e))?;
    for entry in entries {
        checkpoint(live)?;
        let entry = entry.map_err(|e| io_failure("read staging entry", e))?;
        if report.scanned_entries == max_entries {
            return Err(StagingSweepFailure::EntryLimitExceeded {
                maximum: max_entries,
            });
        }
        report.scanned_entries += 1;
        let name = entry.file_name();
        if !owned_stage_name(&name) {
            report.unrecognized_entries += 1;
            continue;
        }
        let metadata =
            fs::symlink_metadata(entry.path()).map_err(|e| io_failure("inspect stage", e))?;
        if !metadata.file_type().is_file() {
            report.unrecognized_entries += 1;
            continue;
        }
        candidates
            .try_reserve(1)
            .map_err(|_| StagingSweepFailure::Io {
                operation: "reserve staging inventory",
                kind: io::ErrorKind::OutOfMemory,
            })?;
        candidates.push((name, metadata));
    }
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    check_directory()?;

    let result = (|| {
        for (name, selected) in candidates {
            checkpoint(live)?;
            check_directory()?;
            let path = directory.join(&name);
            let named =
                fs::symlink_metadata(&path).map_err(|e| io_failure("revalidate stage", e))?;
            if !named.file_type().is_file()
                || file_identity(&named) != file_identity(&selected)
                || named.len() != selected.len()
                || named.nlink() != selected.nlink()
            {
                return Err(StagingSweepFailure::UnsafePath);
            }
            let file =
                open_regular(&path, false).map_err(|e| io_failure("open selected stage", e))?;
            let opened = file
                .metadata()
                .map_err(|e| io_failure("read stage identity", e))?;
            if !opened.file_type().is_file()
                || file_identity(&opened) != file_identity(&selected)
                || opened.len() != selected.len()
                || opened.nlink() != selected.nlink()
            {
                return Err(StagingSweepFailure::UnsafePath);
            }
            let bytes = if opened.nlink() == 1 { opened.len() } else { 0 };
            report.reclaimable_bytes =
                report
                    .reclaimable_bytes
                    .checked_add(bytes)
                    .ok_or(StagingSweepFailure::Io {
                        operation: "count reclaimable bytes",
                        kind: io::ErrorKind::InvalidData,
                    })?;
            report.candidate_files += 1;
            if apply {
                checkpoint(live)?;
                check_directory()?;
                // Recheck the named leaf after the last caller checkpoint.
                // unlinkat below never follows it or a substituted parent.
                let current = fs::symlink_metadata(&path)
                    .map_err(|e| io_failure("recheck stage before unlink", e))?;
                if !current.file_type().is_file()
                    || file_identity(&current) != file_identity(&opened)
                    || current.len() != opened.len()
                    || current.nlink() != opened.nlink()
                {
                    return Err(StagingSweepFailure::UnsafePath);
                }
                #[cfg(target_os = "linux")]
                rustix::fs::unlinkat(&directory_file, &name, rustix::fs::AtFlags::empty())
                    .map_err(|e| io_failure("unlink abandoned stage", e.into()))?;
                #[cfg(not(target_os = "linux"))]
                fs::remove_file(&path).map_err(|e| io_failure("unlink abandoned stage", e))?;
                report.removed_files += 1;
                report.removed_bytes += bytes;
            }
        }
        Ok(())
    })();
    // Completed removals remain real even when a later checkpoint refuses.
    if report.removed_files != 0 {
        directory_file
            .sync_all()
            .map_err(|e| io_failure("sync staging cleanup", e))?;
    }
    result
}

#[cfg(all(test, unix))]
#[path = "local_staging_tests.rs"]
mod tests;
