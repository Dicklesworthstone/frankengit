//! Descriptor-relative access to operator-owned maintenance files.
//!
//! An existing link or special file is not maintenance custody. In particular,
//! appending a diagnostic tombstone must never follow a link into an object.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

#[cfg(unix)]
use rustix::fs::{AtFlags, Mode, OFlags};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(unix)]
pub(super) fn open_directory(
    path: &Path,
    create: bool,
    live: &mut impl FnMut() -> bool,
) -> io::Result<Option<File>> {
    use std::path::Component;

    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    if absolute.as_os_str().len() > 4096 {
        return Err(invalid("maintenance directory path exceeds bound"));
    }
    let flags =
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::DIRECTORY;
    let mut directory = File::from(rustix::fs::open("/", flags, Mode::empty())?);
    for (index, component) in absolute.components().enumerate() {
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
            Component::RootDir => continue,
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

#[cfg(unix)]
pub(super) fn append_line_synced(path: &Path, line: &str) -> io::Result<()> {
    if line.len() > 64 * 1024 || line.contains(['\n', '\r']) {
        return Err(invalid("maintenance log record is not one bounded line"));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid("maintenance log has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("maintenance log has no filename"))?;
    let directory = open_directory(parent, true, &mut || true)?
        .ok_or_else(|| invalid("maintenance log parent is absent"))?;
    let mut file = File::from(rustix::fs::openat(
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
    let named = rustix::fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if !same_file_identity(&named, &metadata)
        || named.st_nlink != 1
        || rustix::fs::FileType::from_raw_mode(named.st_mode) != rustix::fs::FileType::RegularFile
    {
        return Err(invalid("maintenance log changed while acquiring custody"));
    }
    let mut record = Vec::with_capacity(line.len() + 1);
    record.extend_from_slice(line.as_bytes());
    record.push(b'\n');
    file.write_all(&record)?;
    file.sync_all()?;
    directory.sync_all()
}

/// Match std's Unix MetadataExt width conversion, including signed dev_t on
/// Apple targets. The native stat field widths differ across Unix platforms.
#[cfg(unix)]
#[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
pub(super) fn same_file_identity(named: &rustix::fs::Stat, metadata: &std::fs::Metadata) -> bool {
    named.st_dev as u64 == metadata.dev() && named.st_ino as u64 == metadata.ino()
}

#[cfg(not(unix))]
pub(super) fn append_line_synced(_path: &Path, _line: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "maintenance log custody requires the Unix local-store profile",
    ))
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
        append_line_synced(&path, "first").unwrap();
        append_line_synced(&path, "second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first\nsecond\n");
        let held = File::open(&path).unwrap();
        held.lock().unwrap();
        assert!(append_line_synced(&path, "busy").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first\nsecond\n");
    }

    #[test]
    fn neither_symlinks_nor_hardlinks_can_turn_log_appends_into_object_writes() {
        let root = Scratch::new();
        let object = root.0.join("object");
        let log = root.0.join("tombstones.log");
        fs::write(&object, b"retained object").unwrap();
        std::os::unix::fs::symlink(&object, &log).unwrap();
        assert!(append_line_synced(&log, "tombstone").is_err());
        fs::remove_file(&log).unwrap();
        fs::hard_link(&object, &log).unwrap();
        assert!(append_line_synced(&log, "tombstone").is_err());
        assert_eq!(fs::read(&object).unwrap(), b"retained object");
    }

    #[test]
    fn refuses_parent_links_and_special_files_without_blocking() {
        let root = Scratch::new();
        let outside = root.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let linked = root.0.join("maintenance");
        std::os::unix::fs::symlink(&outside, &linked).unwrap();
        assert!(append_line_synced(&linked.join("tombstones.log"), "record").is_err());
        assert!(!outside.join("tombstones.log").exists());
        let fifo = root.0.join("fifo");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert!(append_line_synced(&fifo, "record").is_err());
    }
}
