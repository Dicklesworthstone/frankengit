//! Local-process ownership, not an authority lease. The persistent anchor is
//! never unlinked: replacing a locked inode could admit a second live owner.
//! An inode-bound run marker distinguishes this protocol from legacy sentinels.
use super::{
    File, OpenOptions, Path, PathBuf, Read, Write, at, fs, invalid, io, private_new, sync_directory,
};

const ANCHOR: &str = "owner.lock";
const RUN: &str = "run.lock";
const UNFINISHED_RUN: &str = "run.lock.next";
const MAX_MARKER: u64 = 128;
/// The anchor descriptor is close-on-exec, but a child forked by any sibling
/// thread holds a copy of it, and so the flock, until that child execs. Wait a
/// bounded moment for such a transient holder; a live owner still refuses.
/// Ownership is taken once per service start, so a one-second bound costs
/// nothing and tolerates a heavily loaded host's scheduling delay.
const LOCK_GRACE: std::time::Duration = std::time::Duration::from_secs(1);
const LOCK_STEP: std::time::Duration = std::time::Duration::from_millis(2);

fn lock_within_grace(anchor: &File) -> io::Result<()> {
    let started = std::time::Instant::now();
    loop {
        match anchor.try_lock() {
            Ok(()) => return Ok(()),
            Err(fs::TryLockError::WouldBlock) if started.elapsed() < LOCK_GRACE => {
                std::thread::sleep(LOCK_STEP);
            }
            Err(fs::TryLockError::WouldBlock) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "a live process holds this progress directory",
                ));
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn identity(metadata: &fs::Metadata) -> io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0 {
            return Err(invalid("must be a private regular file with one link"));
        }
        Ok((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "process ownership requires Unix",
        ))
    }
}
fn same_file(path: &Path, file: &File) -> io::Result<()> {
    let named = fs::symlink_metadata(path)?;
    if identity(&named)? != identity(&file.metadata()?)? {
        return Err(invalid("ownership file was replaced"));
    }
    Ok(())
}
fn existing(path: &Path) -> io::Result<File> {
    identity(&fs::symlink_metadata(path)?)?; // Never intentionally follow links/devices.
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    same_file(path, &file)?;
    Ok(file)
}
/// The size of a replacement that an interrupted write left under its own name,
/// or `None`. Only a private regular file with one link and a size that this
/// protocol can write qualifies. Everything else refuses and stays in place.
pub(super) fn unfinished_size(path: &Path, maximum: u64) -> io::Result<Option<u64>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(at(path, error)),
    };
    identity(&metadata).map_err(|error| at(path, error))?;
    if metadata.len() > maximum {
        return Err(at(path, invalid("larger than any unfinished replacement")));
    }
    Ok(Some(metadata.len()))
}

pub(super) struct Owner {
    directory: PathBuf,
    anchor: Option<File>,
    marker: File,
    created: bool,
}
impl Owner {
    pub(super) fn acquire(directory: &Path) -> io::Result<Self> {
        let path = directory.join(ANCHOR);
        let anchor = lock_anchor(&path).map_err(|error| at(&path, error))?;
        let (device, inode) = identity(&anchor.metadata()?).map_err(|error| at(&path, error))?;
        let expected = format!("frankengit-index-owner-v1 {device} {inode}\n");
        let path = directory.join(RUN);
        // Only a matching marker AND this exclusive anchor permit resumption.
        // Never rewrite the checkpoint or pending identity. A matching marker
        // without a checkpoint is an initialization that was cut off before any
        // effect; the caller refuses to initialize over an existing checkpoint.
        let inherited = matching_marker(&path, &expected).map_err(|error| at(&path, error))?;
        let (marker, created) = match inherited {
            Some(marker) => (marker, false),
            None => (create_marker(directory, &path, &expected)?, true),
        };
        anchor
            .sync_all()
            .map_err(|error| at(&directory.join(ANCHOR), error))?;
        sync_directory(directory)?;
        let owner = Self {
            directory: directory.to_path_buf(),
            anchor: Some(anchor),
            marker,
            created,
        };
        owner.check()?;
        Ok(owner)
    }
    pub(super) fn check(&self) -> io::Result<()> {
        let anchor = self
            .anchor
            .as_ref()
            .ok_or_else(|| invalid("ownership already released"))?;
        let path = self.directory.join(ANCHOR);
        same_file(&path, anchor).map_err(|error| at(&path, error))?;
        let path = self.directory.join(RUN);
        same_file(&path, &self.marker).map_err(|error| at(&path, error))
    }
    /// The caller has not started native work. Clean only a marker acquired by
    /// this open, preserving an inherited crash marker on corrupt/wrong-scope
    /// checkpoint failure. No responsibility can be lost by closing here.
    pub(super) fn abort_open(mut self) {
        if self.created && self.check().is_ok() {
            let _ = fs::remove_file(self.directory.join(RUN));
            let _ = File::open(&self.directory).and_then(|file| file.sync_all());
        }
        drop(self.anchor.take());
    }
    /// Call only after explicit native shutdown. The run marker is removed
    /// while still locked; the permanent anchor stays available for all peers.
    /// The lock closes even if the marker stays, because no work is left that it
    /// could protect. A matching resume then takes the marker over.
    pub(super) fn release(mut self) -> io::Result<()> {
        let removed = self.check().and_then(|()| {
            let path = self.directory.join(RUN);
            fs::remove_file(&path).map_err(|error| at(&path, error))?;
            sync_directory(&self.directory)
        });
        drop(self.anchor.take());
        removed
    }
    /// Call only after explicit native shutdown, which proves that no work of
    /// this owner can still publish. Close the lock and keep the marker: the
    /// directory then looks as it does after the owning process has died.
    pub(super) fn suspend(mut self) {
        drop(self.anchor.take());
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        // Unwinding or dropping progress does not prove that native work has
        // drained. Keep this one descriptor locked until PROCESS termination.
        // The OS then closes it, providing the missing exclusive-restart proof.
        // Release, suspension and pre-work failure explicitly close it above.
        if let Some(anchor) = self.anchor.take() {
            std::mem::forget(anchor);
        }
    }
}

fn lock_anchor(path: &Path) -> io::Result<File> {
    let anchor = match private_new(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => existing(path)?,
        Err(error) => return Err(error),
    };
    // Kernel-owned, with only a bounded wait for a fork-before-exec holder.
    // No PID, elapsed-time or heartbeat guess grants ownership; an
    // unsupported lock implementation fails closed.
    lock_within_grace(&anchor)?;
    same_file(path, &anchor)?;
    if anchor.metadata()?.len() != 0 {
        return Err(invalid("invalid ownership anchor"));
    }
    Ok(anchor)
}
fn matching_marker(path: &Path, expected: &str) -> io::Result<Option<File>> {
    let mut file = match existing(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if file.metadata()?.len() > MAX_MARKER {
        return Err(invalid("invalid run marker size"));
    }
    let mut bytes = Vec::new();
    (&mut file).take(MAX_MARKER + 1).read_to_end(&mut bytes)?;
    if bytes != expected.as_bytes() {
        return Err(invalid(
            "legacy, corrupt or foreign run marker requires inspection",
        ));
    }
    Ok(Some(file))
}
/// The marker gets its name only when it is complete. A full disk or a kill
/// would otherwise leave an empty `run.lock`, which looks like an old sentinel
/// and blocks every later start. The caller holds the exclusive anchor.
fn create_marker(directory: &Path, path: &Path, expected: &str) -> io::Result<File> {
    let next = directory.join(UNFINISHED_RUN);
    if unfinished_size(&next, MAX_MARKER)?.is_some() {
        fs::remove_file(&next).map_err(|error| at(&next, error))?;
    }
    let written = private_new(&next).and_then(|mut file| {
        file.write_all(expected.as_bytes())?;
        file.sync_all()?;
        Ok(file)
    });
    let marker = written.map_err(|error| at(&next, error))?;
    fs::rename(&next, path).map_err(|error| at(path, error))?;
    Ok(marker)
}
