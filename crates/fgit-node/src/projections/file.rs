//! One cooperative owner for each disposable projection, including recovery.
//! Keep the same gate and process lock through the last acknowledged close.
use crate::NodeRequestContext;
use asupersync::sync::{LockError, Mutex as AsyncMutex, OwnedMutexGuard};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone, Copy, Debug)]
pub(crate) enum FileError {
    Cancelled,
    Busy,
    Invalid,
}

#[derive(Clone, Copy)]
pub(crate) enum Location {
    Forge,
    Inbox,
}

// Holders and queued requests own the mutex. The registry only makes a live
// mutex discoverable by another node handle opening the same projection.
pub(crate) struct ProjectionPath(Arc<Path>);

type FileGate = AsyncMutex<ProjectionPath>;
static PROJECTION_GATES: Mutex<BTreeMap<Arc<Path>, Weak<FileGate>>> = Mutex::new(BTreeMap::new());

impl Drop for ProjectionPath {
    fn drop(&mut self) {
        let mut gates = PROJECTION_GATES
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // A new reader may already have replaced our expired weak reference.
        // Only retire an expired entry while holding the lookup lock.
        if gates
            .get(&self.0)
            .is_some_and(|gate| gate.strong_count() == 0)
        {
            gates.remove(&self.0);
        }
    }
}

pub(crate) fn projection_file_gate(path: &Path) -> Arc<FileGate> {
    let mut gates = PROJECTION_GATES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(gate) = gates.get(path).and_then(Weak::upgrade) {
        return gate;
    }
    let path = Arc::<Path>::from(path);
    let gate = Arc::new(AsyncMutex::new(ProjectionPath(Arc::clone(&path))));
    gates.insert(path, Arc::downgrade(&gate));
    gate
}

#[cfg(test)]
pub(crate) fn projection_gate_count_under(root: &Path) -> usize {
    let root = root.canonicalize().unwrap();
    PROJECTION_GATES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .keys()
        .filter(|path| path.starts_with(&root))
        .count()
}

fn prepare_projection_path(path: &Path, location: Location) -> Result<PathBuf, FileError> {
    let parent = path.parent().ok_or(FileError::Invalid)?;
    let file = path.file_name().ok_or(FileError::Invalid)?;
    // Resolve the configured root alias, but require real directories for
    // each managed component, even on the initial open.
    let projections = match location {
        Location::Inbox => parent.parent().ok_or(FileError::Invalid)?,
        Location::Forge => parent,
    };
    for dir in [
        Some(projections),
        matches!(location, Location::Inbox).then_some(parent),
    ]
    .into_iter()
    .flatten()
    {
        match fs::create_dir(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(FileError::Invalid),
        }
        if !fs::symlink_metadata(dir).is_ok_and(|entry| entry.is_dir()) {
            return Err(FileError::Invalid);
        }
    }
    // Different configured storage roots can resolve to the same directory.
    // The projection itself can be absent on first use or during a rebuild.
    let directory = parent.canonicalize().map_err(|_| FileError::Invalid)?;
    Ok(directory.join(file))
}

async fn lock_projection_file(
    path: &Path,
    request: &NodeRequestContext,
    native: &asupersync::Cx,
) -> Result<OwnedMutexGuard<ProjectionPath>, FileError> {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    let lock = OwnedMutexGuard::lock(projection_file_gate(path), native);
    let mut lock = std::pin::pin!(lock);
    let mut cancel = std::pin::pin!(request.authority().wait_for_local_cancel_request());
    let result = poll_fn(|task| {
        // A parked mutex waiter otherwise wakes only when the holder unlocks.
        if cancel.as_mut().poll(task).is_ready() {
            return Poll::Ready(Err(LockError::Cancelled));
        }
        lock.as_mut().poll(task)
    })
    .await;
    result.map_err(|error| match error {
        LockError::Cancelled => FileError::Cancelled,
        _ => FileError::Invalid,
    })
}

fn projection_entry(path: &Path) -> Result<Option<fs::Metadata>, FileError> {
    match fs::symlink_metadata(path) {
        Ok(entry) if entry.is_file() => {
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::nlink(&entry) != 1 {
                return Err(FileError::Invalid);
            }
            Ok(Some(entry))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(FileError::Invalid),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Header {
    Missing,
    Damaged,
    Present,
}

fn header(path: &Path) -> Result<Header, FileError> {
    const SQLITE_HEADER: &[u8; 16] = b"SQLite format 3\0";
    let Some(before) = projection_entry(path)? else {
        return Ok(Header::Missing);
    };
    let invalid = |_| FileError::Invalid;
    let mut file = crate::bounded_file::open_readonly(path).map_err(invalid)?;
    let metadata = file.metadata().map_err(invalid)?;
    if !metadata.is_file() || !crate::bounded_file::same_identity(&before, &metadata) {
        return Err(FileError::Invalid);
    }
    // A new or interrupted bootstrap can leave an empty file. Even a
    // correct magic prefix needs the complete 100-byte SQLite header.
    if metadata.len() < 100 {
        return Ok(if metadata.len() == 0 {
            Header::Missing
        } else {
            Header::Damaged
        });
    }
    let mut magic = [0_u8; 16];
    std::io::Read::read_exact(&mut file, &mut magic).map_err(invalid)?;
    Ok(if &magic == SQLITE_HEADER {
        Header::Present
    } else {
        Header::Damaged
    })
}

// These are data files of the admitted FrankenSQLite profile. Its persistent
// -fsqlite-ns-gate and -fsqlite-ns-use locks must never be unlinked. Nor does
// this projection own arbitrary files sharing its name.
const DATA_SIDECARS: &[&str] = &[
    "-wal",
    "-shm",
    "-journal",
    "-wal-fec",
    "-wal-cert",
    "-wal-cert-head",
    ".fsqlite-shm",
    ".fsqlite-migration-state",
];

/// The async gate serializes local requests. A separate persistent lock
/// excludes other cooperating node processes through close and any retry.
pub(crate) struct ProjectionLease {
    path: PathBuf,
    lock: File,
    _gate: OwnedMutexGuard<ProjectionPath>,
}

fn writable_projection_file(path: &Path, create: bool) -> Result<File, FileError> {
    let before = projection_entry(path)?;
    let mut options = File::options();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
    }
    let invalid = |_| FileError::Invalid;
    let file = options.open(path).map_err(invalid)?;
    let opened = file.metadata().map_err(invalid)?;
    if !opened.is_file()
        || before.is_some_and(|entry| !crate::bounded_file::same_identity(&entry, &opened))
    {
        return Err(FileError::Invalid);
    }
    Ok(file)
}

impl ProjectionLease {
    pub(crate) async fn acquire(
        path: &Path,
        location: Location,
        request: &NodeRequestContext,
        cx: &asupersync::Cx,
    ) -> Result<Self, FileError> {
        check_live(request, cx)?;
        let path = prepare_projection_path(path, location)?;
        let gate = lock_projection_file(&path, request, cx).await?;
        check_live(request, cx)?;
        Self::lock(path, location, gate)
    }

    fn lock(
        path: PathBuf,
        location: Location,
        gate: OwnedMutexGuard<ProjectionPath>,
    ) -> Result<Self, FileError> {
        let lock_path = path.with_extension(match location {
            Location::Inbox => "inbox-lock",
            Location::Forge => "projection-lock",
        });
        let lock = writable_projection_file(&lock_path, true)?;
        lock.try_lock().map_err(|err| match err {
            std::fs::TryLockError::WouldBlock => FileError::Busy,
            _ => FileError::Invalid,
        })?;
        let opened = lock.metadata().map_err(|_| FileError::Invalid)?;
        if !projection_entry(&lock_path)?
            .is_some_and(|entry| crate::bounded_file::same_identity(&entry, &opened))
        {
            return Err(FileError::Invalid);
        }
        let lease = Self {
            path,
            lock,
            _gate: gate,
        };
        lease.check_files()?;
        Ok(lease)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A missing primary can leave a valid-looking WAL. Discard those
    /// data sidecars before a fresh open. Never turn a generic driver
    /// failure (including contention or a failed close) into a file wipe.
    pub(crate) fn prepare_write(
        &self,
        request: &NodeRequestContext,
        cx: &asupersync::Cx,
        force: bool,
    ) -> Result<bool, FileError> {
        let state = header(&self.path)?;
        check_live(request, cx)?;
        if force || state != Header::Present {
            self.wipe()?;
        }
        Ok(state == Header::Damaged)
    }

    pub(crate) fn require_existing(&self) -> Result<(), FileError> {
        match header(&self.path)? {
            Header::Present => Ok(()),
            _ => Err(FileError::Invalid),
        }
    }

    fn sidecar(&self, suffix: &str) -> PathBuf {
        let mut name = self.path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }

    fn check_files(&self) -> Result<(), FileError> {
        projection_entry(&self.path)?;
        for suffix in DATA_SIDECARS
            .iter()
            .chain(&["-fsqlite-ns-gate", "-fsqlite-ns-use"])
        {
            projection_entry(&self.sidecar(suffix))?;
        }
        Ok(())
    }

    fn wipe(&self) -> Result<(), FileError> {
        // Preflight every slot before discarding any file. A failed unlink
        // cannot be treated as a successful rebuild of an existing database.
        self.check_files()?;
        // The VFS namespace records refer to the main file identity. Keep
        // that inode, and never truncate until the descriptor is checked.
        let invalid = |_| FileError::Invalid;
        let database = projection_entry(&self.path)?
            .map(|_| writable_projection_file(&self.path, false))
            .transpose()?;
        for suffix in DATA_SIDECARS {
            match fs::remove_file(self.sidecar(suffix)) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(FileError::Invalid),
            }
        }
        if let Some(file) = database {
            file.set_len(0).map_err(invalid)?;
        } else if projection_entry(&self.sidecar("-fsqlite-ns-use"))?
            .is_some_and(|meta| meta.len() > 0)
        {
            // When the disposable main file was removed externally while its
            // persistent `-fsqlite-ns-use` record remained nonempty, fsqlite
            // strips `CREATE` on open so a stale namespace record never
            // silently fabricates a missing database. Materialize an empty
            // 0600 regular file under our exclusive `ProjectionLease` so a
            // quiescent open can rebind the namespace record to the new inode,
            // while any live peer or malformed transition ledger still fails
            // closed in `fsqlite-vfs`.
            let mut options = File::options();
            options.read(true).write(true).create_new(true);
            #[cfg(unix)]
            {
                use rustix::fs::OFlags;
                use std::os::unix::fs::OpenOptionsExt;
                options
                    .mode(0o600)
                    .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32);
            }
            let file = options.open(&self.path).map_err(invalid)?;
            let opened = file.metadata().map_err(invalid)?;
            if !opened.is_file()
                || !projection_entry(&self.path)?
                    .is_some_and(|entry| crate::bounded_file::same_identity(&entry, &opened))
            {
                return Err(FileError::Invalid);
            }
        }
        Ok(())
    }
}

impl Drop for ProjectionLease {
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

fn check_live(request: &NodeRequestContext, cx: &asupersync::Cx) -> Result<(), FileError> {
    if request.is_live() && !cx.is_cancel_requested() {
        Ok(())
    } else {
        Err(FileError::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    #[test]
    fn projection_recovery_rejects_links_before_touching_neighbors() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "fg-notif-lease-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let external = dir.join("outside");
        fs::create_dir(&external).unwrap();
        let alias = dir.join("root-alias");
        symlink(&dir, &alias).unwrap();
        let path = alias.join("projections/inbox/recipient.sqlite");
        symlink(&external, dir.join("projections")).unwrap();
        assert!(prepare_projection_path(&path, Location::Inbox).is_err());
        assert!(!external.join("inbox").exists());
        fs::remove_file(dir.join("projections")).unwrap();
        let database = prepare_projection_path(&path, Location::Inbox).unwrap();
        fs::write(&database, b"damaged projection").unwrap();
        let saved = external.join("saved");
        fs::write(&saved, b"outside the projection").unwrap();
        let wal = database.with_extension("sqlite-wal");
        let acquire = || {
            let gate = projection_file_gate(&database).try_lock_owned().unwrap();
            ProjectionLease::lock(database.clone(), Location::Inbox, gate)
        };
        for slot in [&database.with_extension("inbox-lock"), &wal] {
            symlink(&saved, slot).unwrap();
            assert!(acquire().is_err());
            fs::remove_file(slot).unwrap();
            fs::hard_link(&saved, slot).unwrap();
            assert!(acquire().is_err());
            fs::remove_file(slot).unwrap();
        }
        assert_eq!(fs::read(&database).unwrap(), b"damaged projection");
        fs::write(&wal, b"stale data").unwrap();
        let lease = acquire().unwrap();
        let persistent = lease.sidecar("-fsqlite-ns-use");
        let unrelated = lease.sidecar(".saved");
        fs::write(&persistent, b"namespace").unwrap();
        fs::write(&unrelated, b"neighbor").unwrap();
        let journal = lease.sidecar("-journal");
        fs::create_dir(&journal).unwrap();
        assert!(lease.wipe().is_err());
        assert_eq!(fs::read(&wal).unwrap(), b"stale data");
        assert_eq!(fs::read(&database).unwrap(), b"damaged projection");
        fs::remove_dir(journal).unwrap();
        lease.wipe().unwrap();
        assert_eq!(fs::read(&persistent).unwrap(), b"namespace");
        assert_eq!(fs::read(&unrelated).unwrap(), b"neighbor");
        drop(lease);
        assert!(!wal.exists());
        assert_eq!(fs::metadata(&database).unwrap().len(), 0);
        assert_eq!(fs::read(saved).unwrap(), b"outside the projection");

        // Removing the disposable main file while `-fsqlite-ns-use` stays
        // nonempty must recreate a 0-byte main file on wipe so fsqlite's
        // quiescent namespace rebinding can open and rebuild it without
        // unlinking `-fsqlite-ns-use`.
        fs::remove_file(&database).unwrap();
        let lease = acquire().unwrap();
        lease.wipe().unwrap();
        drop(lease);
        assert_eq!(fs::read(&persistent).unwrap(), b"namespace");
        assert_eq!(fs::metadata(&database).unwrap().len(), 0);

        // When no nonempty `-fsqlite-ns-use` exists, wipe does not fabricate
        // a placeholder file ahead of cold open.
        fs::remove_file(&database).unwrap();
        fs::remove_file(&persistent).unwrap();
        let lease = acquire().unwrap();
        lease.wipe().unwrap();
        drop(lease);
        assert!(!database.exists());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sqlite_header_distinguishes_absent_torn_valid_and_invalid_files() {
        let dir = std::env::temp_dir().join(format!(
            "fg-notif-header-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("absent.sqlite3");
        assert_eq!(header(&missing).unwrap(), Header::Missing);

        let empty = dir.join("empty.sqlite3");
        fs::write(&empty, b"").unwrap();
        assert_eq!(header(&empty).unwrap(), Header::Missing);

        let valid = dir.join("valid.sqlite3");
        fs::write(&valid, b"SQLite format 3\0extra-bytes").unwrap();
        assert_eq!(header(&valid).unwrap(), Header::Damaged);
        let mut full = [0u8; 100];
        full[..16].copy_from_slice(b"SQLite format 3\0");
        fs::write(&valid, full).unwrap();
        assert_eq!(header(&valid).unwrap(), Header::Present);

        let corrupt = dir.join("corrupt.sqlite3");
        fs::write(&corrupt, b"not-a-sqlite-header").unwrap();
        assert_eq!(header(&corrupt).unwrap(), Header::Damaged);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let live_link = dir.join("live.link");
            symlink(&valid, &live_link).unwrap();
            assert!(header(&live_link).is_err());

            let dangling_link = dir.join("dangling.link");
            symlink(dir.join("nonexistent-target"), &dangling_link).unwrap();
            assert!(header(&dangling_link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
