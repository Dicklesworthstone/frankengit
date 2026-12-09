//! Atomic, durable publication of derived maintenance bodies.
//!
//! Resolve managed paths through directory descriptors. Cancellation before
//! replacement removes private staging bytes and preserves the previous body;
//! once replacement succeeds, complete the directory sync before returning.

use std::io;
use std::path::Path;

#[cfg(unix)]
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

#[cfg(unix)]
const WRITE_CHUNK_BYTES: usize = 32 * 1024;

#[cfg(unix)]
pub(in crate::storage_maintenance) fn atomic_write_synced(
    root: &Path,
    path: &Path,
    bytes: &[u8],
    live: &mut impl FnMut() -> bool,
) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| super::invalid("maintenance body has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| super::invalid("maintenance body has no filename"))?;
    let directory = super::open_directory(root, parent, true, live)?
        .ok_or_else(|| super::invalid("maintenance body parent is absent"))?;
    checkpoint(live)?;
    validate_destination(&directory, name)?;

    let temporary = format!(
        ".tmp-{}-{:016x}",
        std::process::id(),
        std::random::random::<u64>(..)
    );
    let file = File::from(rustix::fs::openat(
        &directory,
        temporary.as_str(),
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::CLOEXEC
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )?);
    let mut pending = PendingFile {
        directory: &directory,
        name: &temporary,
        file,
        active: true,
    };
    let result = (|| {
        for chunk in bytes.chunks(WRITE_CHUNK_BYTES) {
            checkpoint(live)?;
            pending.file.write_all(chunk)?;
        }
        checkpoint(live)?;
        pending.file.sync_all()?;
        checkpoint(live)?;

        // Neither a replaced staging entry nor a hostile destination is owned
        // custody. No writable open ever follows the destination's name.
        verify_directory(root, parent, &directory, live)?;
        verify_file(
            &directory,
            temporary.as_ref(),
            &pending.file,
            "maintenance staging custody changed",
        )?;
        validate_destination(&directory, name)?;
        rustix::fs::renameat(&directory, temporary.as_str(), &directory, name)?;
        pending.active = false;
        // Replacement is visible now. Do not turn cancellation or a failed
        // durability acknowledgement into a false claim that it was undone.
        directory.sync_all()?;
        verify_file(
            &directory,
            name,
            &pending.file,
            "maintenance published body custody changed",
        )?;
        verify_directory(root, parent, &directory, &mut || true)
    })();
    if let Err(error) = result {
        if let Err(cleanup) = pending.cleanup() {
            return Err(io::Error::other(format!(
                "maintenance publication failed ({error}); staging cleanup failed ({cleanup})"
            )));
        }
        return Err(error);
    }
    Ok(())
}

#[cfg(unix)]
fn checkpoint(live: &mut impl FnMut() -> bool) -> io::Result<()> {
    if live() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "maintenance publication cancelled before replacement",
        ))
    }
}

#[cfg(unix)]
fn verify_directory(
    root: &Path,
    path: &Path,
    directory: &File,
    live: &mut impl FnMut() -> bool,
) -> io::Result<()> {
    let current = super::open_directory(root, path, false, live)?
        .ok_or_else(|| super::invalid("maintenance publication directory disappeared"))?;
    let original = rustix::fs::fstat(directory)?;
    if !super::same_file_identity(&original, &current.metadata()?) {
        return Err(super::invalid(
            "maintenance publication directory custody changed",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn verify_file(
    directory: &File,
    name: &std::ffi::OsStr,
    file: &File,
    message: &'static str,
) -> io::Result<()> {
    let metadata = file.metadata()?;
    let named = rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || !super::same_file_identity(&named, &metadata)
        || named.st_nlink != 1
        || FileType::from_raw_mode(named.st_mode) != FileType::RegularFile
    {
        return Err(super::invalid(message));
    }
    Ok(())
}

#[cfg(unix)]
fn validate_destination(directory: &File, name: &std::ffi::OsStr) -> io::Result<()> {
    match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(named)
            if FileType::from_raw_mode(named.st_mode) == FileType::RegularFile
                && named.st_nlink == 1 =>
        {
            Ok(())
        }
        Ok(_) => Err(super::invalid(
            "maintenance body must be a regular file with one link or absent",
        )),
        Err(rustix::io::Errno::NOENT) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(unix)]
struct PendingFile<'a> {
    directory: &'a File,
    name: &'a str,
    file: File,
    active: bool,
}

#[cfg(unix)]
impl PendingFile<'_> {
    fn cleanup(&mut self) -> io::Result<()> {
        if self.active {
            let identity = self.file.metadata()?;
            match rustix::fs::statat(self.directory, self.name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(named) if super::same_file_identity(&named, &identity) => {}
                Ok(_) => return Err(super::invalid("maintenance staging cleanup lost custody")),
                Err(rustix::io::Errno::NOENT) => {
                    self.active = false;
                    return Ok(());
                }
                Err(error) => return Err(error.into()),
            }
            match rustix::fs::unlinkat(self.directory, self.name, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => self.active = false,
                Err(error) => return Err(error.into()),
            }
            self.directory.sync_all()?;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for PendingFile<'_> {
    fn drop(&mut self) {
        // Covers unwinding as well as early returns. Ordinary failures use the
        // explicit cleanup path so a cleanup failure is reported to the caller.
        if self.active {
            let _ = self.cleanup();
        }
    }
}

#[cfg(not(unix))]
pub(in crate::storage_maintenance) fn atomic_write_synced(
    _root: &Path,
    _path: &Path,
    _bytes: &[u8],
    _live: &mut impl FnMut() -> bool,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "maintenance publication custody requires the Unix local-store profile",
    ))
}

#[cfg(all(test, unix))]
mod tests;
