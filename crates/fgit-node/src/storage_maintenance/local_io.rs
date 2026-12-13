//! Descriptor-relative access to operator-owned maintenance files.
//!
//! An existing link or special file is not maintenance custody. In particular,
//! appending a diagnostic tombstone must never follow a link into an object.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

mod publication;
pub(super) use publication::atomic_write_synced;

#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(unix)]
pub(super) fn open_directory(
    root: &Path,
    path: &Path,
    create: bool,
    live: &mut impl FnMut() -> bool,
) -> io::Result<Option<File>> {
    use std::path::Component;

    // The operator selects the root, including any aliases in that path.
    // Open it once; every managed descendant is resolved relative to its
    // descriptor with NOFOLLOW, rather than trusting the process root path.
    let relative = path
        .strip_prefix(root)
        .map_err(|_| invalid("maintenance directory is outside the selected storage root"))?;
    if path.as_os_str().len() > 4096 || root.as_os_str().len() > 4096 {
        return Err(invalid("maintenance directory path exceeds bound"));
    }
    if !live() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "maintenance cancelled",
        ));
    }
    let root_flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::DIRECTORY;
    let flags = root_flags | OFlags::NOFOLLOW;
    let mut directory = File::from(rustix::fs::open(root, root_flags, Mode::empty())?);
    for (index, component) in relative.components().enumerate() {
        if !live() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "maintenance cancelled",
            ));
        }
        if index >= 128 {
            return Err(invalid("maintenance directory depth exceeds bound"));
        }
        let name = match component {
            Component::CurDir => continue,
            Component::Normal(name) => name,
            _ => return Err(invalid("maintenance directory path is not canonical")),
        };
        directory = match rustix::fs::openat(&directory, name, flags, Mode::empty()) {
            Ok(file) => File::from(file),
            Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
            Err(rustix::io::Errno::NOENT) => {
                match rustix::fs::mkdirat(&directory, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => directory.sync_all()?,
                    Err(rustix::io::Errno::EXIST) => {}
                    Err(error) => return Err(error.into()),
                }
                File::from(rustix::fs::openat(&directory, name, flags, Mode::empty())?)
            }
            Err(error) => return Err(error.into()),
        };
    }
    Ok(Some(directory))
}

/// Verified append-only custody handle for maintenance logs (such as
/// `tombstones.log`), amortizing directory traversal, `flock`, and `fsync`
/// across one bounded GC page without weakening `O_NOFOLLOW`/inode checks.
#[cfg(unix)]
pub(crate) struct SyncedAppendLog {
    directory: File,
    file: File,
    buffer: Vec<u8>,
}

#[cfg(unix)]
impl SyncedAppendLog {
    const FLUSH_THRESHOLD_BYTES: usize = 256 * 1024;

    pub(crate) fn open(root: &Path, path: &Path) -> io::Result<Self> {
        let parent = path
            .parent()
            .ok_or_else(|| invalid("maintenance log has no parent"))?;
        let name = path
            .file_name()
            .ok_or_else(|| invalid("maintenance log has no filename"))?;
        let directory = open_directory(root, parent, true, &mut || true)?
            .ok_or_else(|| invalid("maintenance log parent is absent"))?;
        let file = File::from(rustix::fs::openat(
            &directory,
            name,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::APPEND
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )?);
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(invalid("maintenance log must be a private regular file"));
        }
        file.try_lock().map_err(io::Error::from)?;
        let named = match rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) => named,
            Err(err) => {
                let _ = file.unlock();
                return Err(err.into());
            }
        };
        if !same_file_identity(&named, &metadata)
            || named.st_nlink != 1
            || rustix::fs::FileType::from_raw_mode(named.st_mode)
                != rustix::fs::FileType::RegularFile
        {
            let _ = file.unlock();
            return Err(invalid("maintenance log changed while acquiring custody"));
        }
        Ok(Self {
            directory,
            file,
            buffer: Vec::new(),
        })
    }

    pub(crate) fn push_line(&mut self, line: &str) -> io::Result<()> {
        if line.len() > 64 * 1024 || line.contains(['\n', '\r']) {
            return Err(invalid("maintenance log record is not one bounded line"));
        }
        self.buffer.extend_from_slice(line.as_bytes());
        self.buffer.push(b'\n');
        if self.buffer.len() >= Self::FLUSH_THRESHOLD_BYTES {
            (&self.file).write_all(&self.buffer)?;
            self.buffer.clear();
        }
        Ok(())
    }

    pub(crate) fn sync(mut self) -> io::Result<()> {
        if !self.buffer.is_empty() {
            (&self.file).write_all(&self.buffer)?;
            self.buffer.clear();
        }
        self.file.sync_all()?;
        self.directory.sync_all()
    }
}

#[cfg(unix)]
impl Drop for SyncedAppendLog {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

#[cfg(not(unix))]
pub(crate) struct SyncedAppendLog;

#[cfg(not(unix))]
impl SyncedAppendLog {
    pub(crate) fn open(_root: &Path, _path: &Path) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "maintenance log custody requires the Unix local-store profile",
        ))
    }

    pub(crate) fn push_line(&mut self, _line: &str) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "maintenance log custody requires the Unix local-store profile",
        ))
    }

    pub(crate) fn sync(self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "maintenance log custody requires the Unix local-store profile",
        ))
    }
}

pub(super) fn append_line_synced(root: &Path, path: &Path, line: &str) -> io::Result<()> {
    let mut log = SyncedAppendLog::open(root, path)?;
    log.push_line(line)?;
    log.sync()
}

/// Match std's Unix MetadataExt width conversion, including signed dev_t on
/// Apple targets. The native stat field widths differ across Unix platforms.
#[cfg(unix)]
pub(super) fn same_file_identity(named: &rustix::fs::Stat, metadata: &std::fs::Metadata) -> bool {
    let dev = i128::from(named.st_dev);
    let ino = i128::from(named.st_ino);
    let meta_dev = if dev < 0 {
        i128::from(i64::from_ne_bytes(metadata.dev().to_ne_bytes()))
    } else {
        i128::from(metadata.dev())
    };
    let meta_ino = if ino < 0 {
        i128::from(i64::from_ne_bytes(metadata.ino().to_ne_bytes()))
    } else {
        i128::from(metadata.ino())
    };
    dev == meta_dev && ino == meta_ino
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "fg-maintenance-log-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn appends_complete_records_and_refuses_a_busy_log() {
        let root = Scratch::new();
        let path = root.0.join("maintenance/tombstones.log");
        append_line_synced(&root.0, &path, "first").unwrap();
        append_line_synced(&root.0, &path, "second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first\nsecond\n");
        let held = File::open(&path).unwrap();
        held.lock().unwrap();
        assert!(append_line_synced(&root.0, &path, "busy").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first\nsecond\n");
    }

    #[test]
    fn neither_symlinks_nor_hardlinks_can_turn_log_appends_into_object_writes() {
        let root = Scratch::new();
        let object = root.0.join("object");
        let log = root.0.join("tombstones.log");
        fs::write(&object, b"retained object").unwrap();
        std::os::unix::fs::symlink(&object, &log).unwrap();
        assert!(append_line_synced(&root.0, &log, "tombstone").is_err());
        fs::remove_file(&log).unwrap();
        fs::hard_link(&object, &log).unwrap();
        assert!(append_line_synced(&root.0, &log, "tombstone").is_err());
        assert_eq!(fs::read(&object).unwrap(), b"retained object");
    }

    #[test]
    fn refuses_parent_links_and_special_files_without_blocking() {
        let root = Scratch::new();
        let outside = root.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let linked = root.0.join("maintenance");
        std::os::unix::fs::symlink(&outside, &linked).unwrap();
        assert!(append_line_synced(&root.0, &linked.join("tombstones.log"), "record").is_err());
        assert!(!outside.join("tombstones.log").exists());
        // rustix exposes mknodat on Linux but not on Apple platforms.
        #[cfg(target_os = "linux")]
        {
            let fifo = root.0.join("fifo");
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            assert!(append_line_synced(&root.0, &fifo, "record").is_err());
        }
    }

    #[test]
    fn selected_root_aliases_work_but_managed_aliases_and_escape_paths_refuse() {
        let root = Scratch::new();
        let physical = root.0.join("physical");
        fs::create_dir(&physical).unwrap();
        let alias = root.0.join("selected");
        std::os::unix::fs::symlink(&physical, &alias).unwrap();
        let log = alias.join("maintenance/nested/tombstones.log");
        append_line_synced(&alias, &log, "owned record").unwrap();
        assert_eq!(
            fs::read(physical.join("maintenance/nested/tombstones.log")).unwrap(),
            b"owned record\n"
        );
        assert!(alias.is_symlink());

        let outside = root.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let managed_alias = alias.join("maintenance/redirect");
        std::os::unix::fs::symlink(&outside, &managed_alias).unwrap();
        assert!(append_line_synced(&alias, &managed_alias.join("log"), "refused").is_err());
        assert!(!outside.join("log").exists());
        assert!(append_line_synced(&alias, &alias.join("../escape.log"), "refused").is_err());
        assert!(!root.0.join("escape.log").exists());
        assert!(append_line_synced(&alias, &outside.join("log"), "refused").is_err());
        assert!(!outside.join("log").exists());
        assert_eq!(
            open_directory(&alias, &alias.join("cancelled"), true, &mut || false)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert!(!physical.join("cancelled").exists());
    }
}
