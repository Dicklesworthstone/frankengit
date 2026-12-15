//! Local restore ownership, not canonical authority or a proof of completion.
//! The immutable intent binds the exact archive pin and destination instance,
//! plus the original approval/trust-policy digest when signed mode is selected.
//! Progress is re-derived from authenticated data, never trusted from a counter.
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use super::{Deadline, create_private, parent, require_absent, sync_directory};
use crate::source_retrieval::authority_backup::{RESTORE_LOCK_WAIT, lock_restore_custody};
use fgit_authority::StoreInstanceId;

const INTENT: &str = ".restore-intent";
const LOCK: &str = ".restore-lock";
const MAGIC: &[u8; 8] = b"FGRES001";
const INTENT_BYTES: usize = 48;
const SIGNED_MAGIC: &[u8; 8] = b"FGRES002";
const SIGNED_INTENT_BYTES: usize = 80;
const LFS_MAGIC: &[u8; 8] = b"FGRES003";
const SIGNED_LFS_MAGIC: &[u8; 8] = b"FGRES004";
const MAX_INTENT_BYTES: usize = SIGNED_INTENT_BYTES + 32;

/// Retain the OS lock through restore execution. It is advisory: repository
/// serving and hostile same-UID filesystem mutation remain outside this profile.
/// A dead process leaves a lock file, not a stale lock that needs to be broken.
#[derive(Debug)]
pub(super) struct Intent {
    root: PathBuf,
    _lock: File,
    lfs: bool,
}
impl Intent {
    #[cfg(test)]
    pub(super) fn reserve(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
    ) -> Result<Self, String> {
        Self::reserve_bound(root, pin, instance, None)
    }

    #[cfg(test)]
    pub(super) fn reserve_bound(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
        approval: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        Self::reserve_complete(root, pin, instance, approval, None)
    }

    pub(super) fn reserve_complete(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
        approval: Option<[u8; 32]>,
        lfs: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        create_private(root)?;
        let lock = private_options()
            .create_new(true)
            .open(root.join(LOCK))
            .map_err(|e| e.to_string())?;
        lock.try_lock()
            .map_err(|e| format!("restore lock unavailable: {e}"))?;
        lock.sync_all().map_err(|e| e.to_string())?;
        let mut marker = private_options()
            .create_new(true)
            .open(root.join(INTENT))
            .map_err(|e| e.to_string())?;
        marker
            .write_all(&complete_binding(pin, instance, approval, lfs))
            .and_then(|()| marker.sync_all())
            .map_err(|e| e.to_string())?;
        drop(marker);
        sync_directory(root).map_err(|e| e.to_string())?;
        sync_directory(parent(root)).map_err(|e| e.to_string())?;
        Ok(Self {
            root: root.to_path_buf(),
            _lock: lock,
            lfs: lfs.is_some(),
        })
    }

    #[cfg(test)]
    pub(super) fn open(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
    ) -> Result<Self, String> {
        Self::open_bound(root, pin, instance, None)
    }

    #[cfg(test)]
    pub(super) fn open_bound(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
        approval: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        Self::open_complete(root, pin, instance, approval, None)
    }

    #[cfg(test)]
    fn open_complete(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
        approval: Option<[u8; 32]>,
        lfs: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        Self::open_with_deadline(
            root,
            pin,
            instance,
            approval,
            lfs,
            super::Profile::default().start(),
        )
    }

    pub(super) fn open_with_deadline(
        root: &Path,
        pin: [u8; 32],
        instance: StoreInstanceId,
        approval: Option<[u8; 32]>,
        lfs: Option<[u8; 32]>,
        deadline: Deadline,
    ) -> Result<Self, String> {
        deadline.check()?;
        if !has_kind(root, true)? {
            return Err("resume requires an existing restore root".into());
        }
        let marker = root.join(INTENT);
        if !has_kind(&marker, false)? {
            return Err(
                "resume refused: missing restore intent (legacy roots cannot be resumed)".into(),
            );
        }
        let mut bytes = Vec::new();
        File::open(&marker)
            .map_err(|e| e.to_string())?
            .take((MAX_INTENT_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        // Compare the exact versioned intent before opening any database,
        // moving quarantined data or settling a publication alias. Neither
        // omission nor addition of signed policy can reinterpret a prior run.
        if bytes != complete_binding(pin, instance, approval, lfs) {
            return Err(
                "resume intent does not match archive checksum, destination instance, exact signed approval/trust policy and LFS companion checksum".into(),
            );
        }
        let lock_path = root.join(LOCK);
        if !has_kind(&lock_path, false)? {
            return Err("resume refused: missing restore lock file".into());
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(lock_path)
            .map_err(|e| e.to_string())?;
        // Archive verification and intent reads have already spent part of this
        // attempt. A holder may release during the last backoff, after expiry.
        let wait = RESTORE_LOCK_WAIT.min(deadline.remaining()?);
        let custody = lock_restore_custody(&lock, wait);
        deadline.check()?;
        custody?;
        Ok(Self {
            root: root.to_path_buf(),
            _lock: lock,
            lfs: lfs.is_some(),
        })
    }

    pub(super) fn published(&self) -> Result<bool, String> {
        has_kind(&self.root.join("authority.fsqlite"), false)
    }

    /// Return a partially moved, still-unpublished image to quarantine before
    /// ANY database reopen. In particular, never open a database without its
    /// moved WAL. All path/type/collision checks precede the first rename.
    /// Only fixed data paths may move; no archive-controlled path is used.
    pub(super) fn quarantine(&self) -> Result<PathBuf, String> {
        require_absent(&self.root.join("authority.fsqlite"))?;
        let quarantine = self.root.join(".restore-quarantine");
        let exists = has_kind(&quarantine, true)?;
        let objects_at_root = has_kind(&self.root.join("objects"), true)?;
        let manifests_at_root = has_kind(&self.root.join("manifests"), true)?;
        let wal_at_root = has_kind(&self.root.join("authority.fsqlite-wal"), false)?;
        let lfs_at_root = has_kind(&self.root.join("lfs"), true)?;
        require_absent(&self.root.join("authority.fsqlite-journal"))?;
        require_absent(&self.root.join("authority.fsqlite-shm"))?;
        if !exists && (objects_at_root || manifests_at_root || wal_at_root || lfs_at_root) {
            return Err("resume found moved data without its quarantine; no paths changed".into());
        }
        let objects_in_quarantine = has_kind(&quarantine.join("objects"), true)?;
        let manifests_in_quarantine = has_kind(&quarantine.join("manifests"), true)?;
        let wal_in_quarantine = has_kind(&quarantine.join("authority.fsqlite-wal"), false)?;
        let lfs_in_quarantine = has_kind(&quarantine.join("lfs"), true)?;
        if !self.lfs && (lfs_at_root || lfs_in_quarantine) {
            return Err("source-only restore found unowned LFS custody; no paths changed".into());
        }
        let database = has_kind(&quarantine.join("authority.fsqlite"), false)?;
        has_kind(&quarantine.join("authority.fsqlite-journal"), false)?;
        has_kind(&quarantine.join("authority.fsqlite-shm"), false)?;
        if (objects_at_root && objects_in_quarantine)
            || (manifests_at_root && manifests_in_quarantine)
            || (wal_at_root && wal_in_quarantine)
            || (lfs_at_root && lfs_in_quarantine)
        {
            return Err("resume found conflicting data locations; no paths changed".into());
        }
        if (wal_at_root || wal_in_quarantine) && !database {
            return Err("resume found a WAL without its database; no paths changed".into());
        }
        if !exists {
            create_private(&quarantine)?;
        }
        // A new preparation moves rather than hard-links the WAL. Thus a crash
        // has exactly one location per path, and normalization is repeatable.
        for (name, moved) in [
            ("objects", objects_at_root),
            ("manifests", manifests_at_root),
            ("authority.fsqlite-wal", wal_at_root),
            ("lfs", lfs_at_root),
        ] {
            if moved {
                fs::rename(self.root.join(name), quarantine.join(name))
                    .map_err(|e| e.to_string())?;
            }
        }
        sync_directory(&quarantine).map_err(|e| e.to_string())?;
        sync_directory(&self.root).map_err(|e| e.to_string())?;
        Ok(quarantine)
    }

    /// Complete a publication whose quarantine database alias survived a crash
    /// between the no-replace link and its removal. Only an alias proven to be
    /// the published file (device and inode) is removed; a different file is
    /// retained and refused.
    pub(super) fn settle_publication(&self) -> Result<(), String> {
        let quarantine = self.root.join(".restore-quarantine");
        let alias = quarantine.join("authority.fsqlite");
        if !has_kind(&alias, false)? {
            return Ok(());
        }
        if !same_file(&alias, &self.root.join("authority.fsqlite"))? {
            return Err(
                "quarantined database differs from the published authority; both retained".into(),
            );
        }
        fs::remove_file(&alias).map_err(|e| {
            format!("destination authority is visible; quarantine alias removal failed: {e}")
        })?;
        sync_directory(&quarantine)
            .map_err(|e| format!("destination authority is visible; quarantine sync failed: {e}"))
    }

    /// Called only after the final authority image AND all source objects have
    /// reverified and the node closed. The intent and lock files stay for a
    /// lost-response retry; they never claim that validation has completed.
    pub(super) fn cleanup(&self) -> Result<(), String> {
        if !self.published()? {
            return Err("cannot clean unpublished restore quarantine".into());
        }
        let quarantine = self.root.join(".restore-quarantine");
        if has_kind(&quarantine, true)? {
            fs::remove_dir_all(&quarantine)
                .map_err(|e| format!("restore is published; quarantine cleanup failed: {e}"))?;
        }
        sync_directory(&self.root)
            .map_err(|e| format!("restore is published; cleanup sync failed: {e}"))
    }
}
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}
fn binding(pin: [u8; 32], instance: StoreInstanceId) -> [u8; INTENT_BYTES] {
    let mut bytes = [0; INTENT_BYTES];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..40].copy_from_slice(&pin);
    bytes[40..].copy_from_slice(&instance.raw().to_be_bytes());
    bytes
}
fn bound_binding(pin: [u8; 32], instance: StoreInstanceId, approval: Option<[u8; 32]>) -> Vec<u8> {
    let mut bytes = binding(pin, instance).to_vec();
    if let Some(approval) = approval {
        bytes[..8].copy_from_slice(SIGNED_MAGIC);
        bytes.extend_from_slice(&approval);
    }
    bytes
}

fn complete_binding(
    pin: [u8; 32],
    instance: StoreInstanceId,
    approval: Option<[u8; 32]>,
    lfs: Option<[u8; 32]>,
) -> Vec<u8> {
    let mut bytes = bound_binding(pin, instance, approval);
    if let Some(lfs) = lfs {
        bytes[..8].copy_from_slice(if approval.is_some() {
            SIGNED_LFS_MAGIC
        } else {
            LFS_MAGIC
        });
        bytes.extend_from_slice(&lfs);
    }
    bytes
}
/// Whether two paths name the same regular file (device and inode), without
/// following a final symlink.
#[cfg(unix)]
fn same_file(left: &Path, right: &Path) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt;
    let left = fs::symlink_metadata(left).map_err(|e| e.to_string())?;
    let right = fs::symlink_metadata(right).map_err(|e| e.to_string())?;
    Ok(left.is_file() && right.is_file() && left.dev() == right.dev() && left.ino() == right.ino())
}
#[cfg(not(unix))]
fn same_file(_: &Path, _: &Path) -> Result<bool, String> {
    Err("cannot prove the quarantine alias is the published file on this platform".into())
}
/// Existing symlinks/devices and unexpected path kinds are never treated as
/// absence. Caller owns stable parent paths; this is not a hostile-host adapter.
fn has_kind(path: &Path, directory: bool) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if (directory && metadata.is_dir()) || (!directory && metadata.is_file()) => {
            Ok(true)
        }
        Ok(_) => Err(format!("unexpected restore path kind: {}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
#[path = "resume_tests.rs"]
mod tests;
