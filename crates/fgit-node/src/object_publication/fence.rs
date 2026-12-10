#![forbid(unsafe_code)]
//! A stable process-shared lease between native publication and physical GC.
//!
//! Each acquisition opens an independent descriptor. Cloning one descriptor
//! would share its operating-system lock ownership on several platforms and
//! would not exclude another operation in the same process. The sidecar is
//! never removed or replaced. Its directory has the same trusted local-owner
//! boundary as the object fabric; concurrent hostile directory replacement is
//! not an admitted storage profile.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::Path;

const LOCK_NAME: &str = "object-publication-v1.lock";

#[derive(Debug)]
pub(crate) enum ObjectPublicationFenceRefusal {
    Busy,
    Io(io::Error),
}

/// Shared publication ownership or exclusive deletion ownership. Explicitly
/// unlocking on drop releases the kernel open-file-description lock immediately
/// even if a concurrent thread forked a subprocess before `execve`; closing the
/// descriptor also releases it on panic or process exit.
#[derive(Debug)]
pub(crate) struct ObjectPublicationLease {
    _file: File,
}

impl Drop for ObjectPublicationLease {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

impl ObjectPublicationLease {
    pub(crate) fn publication(root: &Path) -> Result<Self, ObjectPublicationFenceRefusal> {
        Self::acquire(root, false)
    }

    pub(crate) fn deletion(root: &Path) -> Result<Self, ObjectPublicationFenceRefusal> {
        Self::acquire(root, true)
    }

    fn acquire(root: &Path, exclusive: bool) -> Result<Self, ObjectPublicationFenceRefusal> {
        let path = root.join(LOCK_NAME);
        // Inspect the entry before opening: a FIFO must never block admission,
        // and a dangling symlink must never create a lock outside the fabric.
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => return Err(invalid_lock()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(ObjectPublicationFenceRefusal::Io(error)),
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(ObjectPublicationFenceRefusal::Io)?;
        if !file
            .metadata()
            .map_err(ObjectPublicationFenceRefusal::Io)?
            .is_file()
        {
            return Err(invalid_lock());
        }
        let locked = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match locked {
            Ok(()) => Ok(Self { _file: file }),
            Err(fs::TryLockError::WouldBlock) => Err(ObjectPublicationFenceRefusal::Busy),
            Err(fs::TryLockError::Error(error)) => Err(ObjectPublicationFenceRefusal::Io(error)),
        }
    }
}

fn invalid_lock() -> ObjectPublicationFenceRefusal {
    ObjectPublicationFenceRefusal::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        "object publication lock must be a regular file",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-object-publication-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn independent_publishers_exclude_gc_until_the_last_owner_releases() {
        let root = Directory::new();
        let first = ObjectPublicationLease::publication(&root.0).unwrap();
        let second = ObjectPublicationLease::publication(&root.0).unwrap();
        assert!(matches!(
            ObjectPublicationLease::deletion(&root.0),
            Err(ObjectPublicationFenceRefusal::Busy)
        ));
        drop(first);
        assert!(matches!(
            ObjectPublicationLease::deletion(&root.0),
            Err(ObjectPublicationFenceRefusal::Busy)
        ));
        drop(second);
        let deleting = ObjectPublicationLease::deletion(&root.0).unwrap();
        assert!(matches!(
            ObjectPublicationLease::publication(&root.0),
            Err(ObjectPublicationFenceRefusal::Busy)
        ));
        drop(deleting);
        ObjectPublicationLease::publication(&root.0).unwrap();
    }

    #[test]
    fn independently_opened_process_obeys_both_lease_directions() {
        let root = Directory::new();
        let publication = ObjectPublicationLease::publication(&root.0).unwrap();
        check_child(&root.0, "deletion-busy");
        check_child(&root.0, "publication-ready");
        drop(publication);
        let deletion = ObjectPublicationLease::deletion(&root.0).unwrap();
        check_child(&root.0, "publication-busy");
        drop(deletion);
        check_child(&root.0, "deletion-ready");
    }

    fn check_child(root: &Path, mode: &str) {
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "object_publication::fence::tests::child_lease_probe",
            ])
            .env("FG_OBJECT_FENCE_TEST_ROOT", root)
            .env("FG_OBJECT_FENCE_TEST_MODE", mode)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        // A standalone rustc test binary has the shorter module path. Keep the
        // probe explicit and ensure a wrong selector cannot silently pass.
        if !String::from_utf8_lossy(&result.stdout).contains("1 passed") {
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "tests::child_lease_probe"])
                .env("FG_OBJECT_FENCE_TEST_ROOT", root)
                .env("FG_OBJECT_FENCE_TEST_MODE", mode)
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
            assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
        }
    }

    #[test]
    fn child_lease_probe() {
        let Ok(root) = std::env::var("FG_OBJECT_FENCE_TEST_ROOT") else {
            return;
        };
        let mode = std::env::var("FG_OBJECT_FENCE_TEST_MODE").unwrap();
        let result = if mode.starts_with("deletion") {
            ObjectPublicationLease::deletion(Path::new(&root))
        } else {
            ObjectPublicationLease::publication(Path::new(&root))
        };
        if mode.ends_with("busy") {
            assert!(matches!(result, Err(ObjectPublicationFenceRefusal::Busy)));
        } else {
            result.unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn links_are_not_lock_ownership() {
        let root = Directory::new();
        let outside = root.0.join("must-not-be-created");
        std::os::unix::fs::symlink(&outside, root.0.join(LOCK_NAME)).unwrap();
        assert!(matches!(
            ObjectPublicationLease::publication(&root.0),
            Err(ObjectPublicationFenceRefusal::Io(_))
        ));
        assert!(!outside.exists());
    }
}
