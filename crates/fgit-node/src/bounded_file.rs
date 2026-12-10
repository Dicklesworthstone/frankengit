//! Bounded regular-file reading for node and CLI local inputs.
//!
//! On Unix, files are opened with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`
//! and verified against pre-open `symlink_metadata` `(dev, ino)` identity so a
//! concurrent symlink or FIFO swap cannot redirect reads or hang waiting for a
//! pipe writer.

use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;

/// Opens `path` read-only without following a final symlink or blocking on a FIFO.
///
/// # Errors
///
/// Returns the underlying OS I/O error if `path` cannot be opened, is a symlink
/// (`ELOOP` on Unix), or fails permissions/existence checks.
pub fn open_readonly(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags};
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map(File::from)
        .map_err(io::Error::from)
    }
    #[cfg(not(unix))]
    {
        File::open(path)
    }
}

/// Checks whether pre-open `symlink_metadata` and post-open `fstat` describe
/// the same filesystem object on Unix.
#[must_use]
pub fn same_identity(before: &Metadata, opened: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        before.dev() == opened.dev() && before.ino() == opened.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (before, opened);
        true
    }
}

/// Reads a bounded regular file at `path` into memory, refusing symlinks,
/// FIFOs/devices/directories, identity swaps, and files exceeding `max_bytes`.
///
/// # Errors
///
/// Returns an actionable error naming `label` if inspection, opening, identity
/// verification, allocation, or bounded reading fails.
pub fn read_regular_bytes(path: &Path, max_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let before =
        fs::symlink_metadata(path).map_err(|error| format!("cannot inspect {label}: {error}"))?;
    read_bounded_with_before(path, &before, max_bytes, label, false)
}

/// Reads a bounded regular file at `path` if present, returning `Ok(None)` only
/// when `symlink_metadata` reports `NotFound`. Symlinks (including dangling
/// symlinks), FIFOs/devices/directories, identity swaps, and oversized files
/// fail closed.
///
/// # Errors
///
/// Returns an actionable error naming `label` if the path exists as a
/// non-regular entry or cannot be safely read within `max_bytes`.
pub fn read_regular_bytes_if_present(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot inspect {label}: {error}")),
    };
    read_bounded_with_before(path, &before, max_bytes, label, false).map(Some)
}

/// Reads a bounded private regular file (`0600` or stricter on Unix) at `path`,
/// refusing group/other permissions, symlinks, FIFOs/devices/directories,
/// identity swaps, and files exceeding `max_bytes`.
///
/// # Errors
///
/// Returns an actionable error naming `label` if inspection, permission checks,
/// opening, identity verification, allocation, or bounded reading fails.
pub fn read_private_regular_bytes(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let before =
        fs::symlink_metadata(path).map_err(|error| format!("cannot inspect {label}: {error}"))?;
    read_bounded_with_before(path, &before, max_bytes, label, true)
}

/// Reads a bounded private regular file (`0600` or stricter on Unix) if present,
/// returning `Ok(None)` only when `symlink_metadata` reports `NotFound`.
/// Symlinks (including dangling symlinks), non-private permissions, FIFOs,
/// directories, identity swaps, and oversized files fail closed.
///
/// # Errors
///
/// Returns an actionable error naming `label` if the path exists and violates
/// private-file or byte-ceiling rules.
pub fn read_private_regular_bytes_if_present(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Vec<u8>>, String> {
    let before = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot inspect {label}: {error}")),
    };
    read_bounded_with_before(path, &before, max_bytes, label, true).map(Some)
}

fn read_bounded_with_before(
    path: &Path,
    before: &Metadata,
    max_bytes: usize,
    label: &str,
    require_private: bool,
) -> Result<Vec<u8>, String> {
    if !before.is_file() || before.len() > max_bytes as u64 {
        return Err(format!(
            "{label} must be a regular file of at most {max_bytes} bytes, not a symlink or device"
        ));
    }
    if require_private {
        check_private(before, label)?;
    }
    let file = open_readonly(path).map_err(|error| format!("cannot open {label}: {error}"))?;
    let opened = file
        .metadata()
        .map_err(|error| format!("cannot inspect {label}: {error}"))?;
    if !opened.is_file() || opened.len() > max_bytes as u64 {
        return Err(format!(
            "{label} changed to a non-regular or oversized file"
        ));
    }
    if require_private {
        check_private(&opened, label)?;
    }
    if !same_identity(before, &opened) {
        return Err(format!("{label} identity changed while opening"));
    }
    let mut bytes = Vec::new();
    let reserve_len = usize::try_from(opened.len())
        .unwrap_or(max_bytes)
        .min(max_bytes)
        .saturating_add(1);
    bytes
        .try_reserve(reserve_len)
        .map_err(|_| format!("{label} allocation refused"))?;
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read {label}: {error}"))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "{label} exceeded its {max_bytes}-byte limit while reading"
        ));
    }
    Ok(bytes)
}

fn check_private(metadata: &Metadata, label: &str) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(format!(
                "{label} must have private permissions (0600 or stricter)"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (metadata, label);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "fg-node-bounded-file-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn reads_empty_exact_and_optional_regular_files_and_refuses_overflow_or_directory() {
        let scratch = Scratch::new();
        let missing = scratch.0.join("absent.bin");
        assert_eq!(
            read_regular_bytes_if_present(&missing, 16, "absent").unwrap(),
            None
        );

        let empty = scratch.0.join("empty.bin");
        fs::write(&empty, b"").unwrap();
        assert_eq!(read_regular_bytes(&empty, 16, "empty").unwrap(), b"");
        assert_eq!(
            read_regular_bytes_if_present(&empty, 16, "empty").unwrap(),
            Some(Vec::new())
        );

        let exact = scratch.0.join("exact.bin");
        fs::write(&exact, b"0123456789abcdef").unwrap();
        assert_eq!(
            read_regular_bytes(&exact, 16, "exact").unwrap(),
            b"0123456789abcdef"
        );
        assert!(read_regular_bytes(&exact, 15, "exact").is_err());

        let dir_err = read_regular_bytes(&scratch.0, 16, "dir").unwrap_err();
        assert!(dir_err.contains("regular file"), "unexpected: {dir_err}");
    }

    #[cfg(unix)]
    #[test]
    fn unix_refuses_symlinks_dangling_links_nonblocking_fifos_and_non_private_permissions() {
        use rustix::fs::Mode;
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::mpsc;
        use std::time::Duration;

        let scratch = Scratch::new();
        let regular = scratch.0.join("secret.key");
        fs::write(&regular, b"secret-bytes").unwrap();
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o644)).unwrap();

        assert_eq!(
            read_regular_bytes(&regular, 64, "secret").unwrap(),
            b"secret-bytes"
        );
        let perm_err = read_private_regular_bytes(&regular, 64, "secret").unwrap_err();
        assert!(
            perm_err.contains("private permissions"),
            "unexpected: {perm_err}"
        );
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            read_private_regular_bytes(&regular, 64, "secret").unwrap(),
            b"secret-bytes"
        );
        assert_eq!(
            read_private_regular_bytes_if_present(&regular, 64, "secret").unwrap(),
            Some(b"secret-bytes".to_vec())
        );
        assert_eq!(
            read_private_regular_bytes_if_present(
                &scratch.0.join("missing-private.key"),
                64,
                "secret"
            )
            .unwrap(),
            None
        );

        // Live and dangling symlinks both fail closed.
        let link = scratch.0.join("secret.link");
        symlink(&regular, &link).unwrap();
        let link_err = read_regular_bytes(&link, 64, "secret").unwrap_err();
        assert!(link_err.contains("symlink"), "unexpected: {link_err}");
        assert!(read_regular_bytes_if_present(&link, 64, "secret").is_err());
        assert!(open_readonly(&link).is_err());

        let dangling = scratch.0.join("dangling.link");
        symlink(scratch.0.join("does-not-exist"), &dangling).unwrap();
        assert!(read_regular_bytes_if_present(&dangling, 64, "dangling").is_err());

        // Real OS FIFO never hangs open_readonly (O_NONBLOCK) and is refused by read_regular_bytes.
        let fifo = scratch.0.join("pipe.fifo");
        rustix::fs::mkfifoat(rustix::fs::CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        let fifo_clone = fifo.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let opened = open_readonly(&fifo_clone);
            let _ = tx.send(opened.map(|f| f.metadata().map(|m| m.is_file())));
        });
        let result = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("open_readonly waited for a FIFO writer instead of O_NONBLOCK");
        if let Ok(Ok(is_file)) = result {
            assert!(!is_file, "FIFO must not report as a regular file");
        }
        assert!(read_regular_bytes(&fifo, 64, "fifo").is_err());
    }
}
