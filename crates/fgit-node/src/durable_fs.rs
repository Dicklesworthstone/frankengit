#![forbid(unsafe_code)]
//! Shared durable rename-and-sync-parent helper for `fgit-node` and `fgit-cli`
//! (`frankengit-relied-on-errors-dropped-petfr`).
//!
//! After a file is renamed, linked, created, or unlinked inside a directory,
//! that directory entry update is not crash-durable until the parent directory
//! itself is opened and `sync_all()`ed. Dropping that error lets callers treat
//! an unpersisted name as stored across a power cut.
//!
//! - Critical custody paths (Groups 1-6: repair keys, release attachments,
//!   account records/exports, notifications/ATP transfers, quotas/budgets/lanes,
//!   outcome checkpoints, and ECC verification receipts) use [`rename_and_sync_dir`]
//!   or [`sync_dir_strict`] and propagate every error.
//! - Rebuildable cache/index stores may continue via [`sync_dir_rebuildable`],
//!   which increments an observable failure counter and logs once per data class
//!   without disclosing private filesystem paths.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

static REBUILDABLE_DIR_SYNC_FAILURES: AtomicU64 = AtomicU64::new(0);
static LOGGED_REBUILDABLE_CLASSES: Mutex<BTreeSet<(&'static str, &'static str)>> =
    Mutex::new(BTreeSet::new());

#[cfg(test)]
thread_local! {
    static TEST_INJECTED_DIR_SYNC_FAILURES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test-only environment variable naming the `sync_dir_strict` operation at
/// which a child crash-test process must `std::process::abort()` immediately
/// after rename/link and before directory `sync_all()` (AC 4).
#[cfg(test)]
pub const CRASH_BEFORE_DIR_SYNC_ENV: &str = "FGIT_TEST_CRASH_BEFORE_DIR_SYNC_OP";

/// Test-only thread-local guard that fails the next `count` directory sync
/// calls on the current test thread without interfering with parallel tests
/// running on other threads.
#[cfg(test)]
pub struct ScopedDirSyncFailure {
    previous: usize,
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(test)]
impl ScopedDirSyncFailure {
    #[must_use]
    pub fn fail_next(count: usize) -> Self {
        let previous = TEST_INJECTED_DIR_SYNC_FAILURES.replace(count);
        Self {
            previous,
            _not_send: std::marker::PhantomData,
        }
    }
}

#[cfg(test)]
impl Drop for ScopedDirSyncFailure {
    fn drop(&mut self) {
        TEST_INJECTED_DIR_SYNC_FAILURES.set(self.previous);
    }
}

#[cfg(test)]
fn consume_injected_failure() -> Option<io::Error> {
    TEST_INJECTED_DIR_SYNC_FAILURES.with(|slot| {
        let current = slot.get();
        if current == 0 {
            return None;
        }
        slot.set(current - 1);
        Some(io::Error::new(
            io::ErrorKind::Unsupported,
            "injected directory sync_all failure",
        ))
    })
}

fn log_durability_failure(
    operation: &'static str,
    data_class: &'static str,
    error: &io::Error,
    retry_safe: bool,
) {
    eprintln!(
        "durability_error: op={operation} class={data_class} error={error} retry_safe={retry_safe}"
    );
}

/// Synchronizes `dir` and returns any open or `sync_all()` error.
///
/// Logs the operation, data class, error, and retry safety without printing any
/// private store path.
pub fn sync_dir_strict(
    dir: &Path,
    operation: &'static str,
    data_class: &'static str,
) -> io::Result<()> {
    #[cfg(test)]
    if let Some(err) = consume_injected_failure() {
        log_durability_failure(operation, data_class, &err, true);
        return Err(err);
    }
    #[cfg(test)]
    if std::env::var_os(CRASH_BEFORE_DIR_SYNC_ENV).as_deref()
        == Some(std::ffi::OsStr::new(operation))
    {
        std::process::abort();
    }
    let handle = File::open(dir).inspect_err(|err| {
        log_durability_failure(operation, data_class, err, true);
    })?;
    handle.sync_all().inspect_err(|err| {
        log_durability_failure(operation, data_class, err, true);
    })
}

/// Atomically renames `from` to `to`, then opens and synchronizes `to`'s parent
/// directory, returning any error to the caller.
///
/// If `fs::rename` itself fails, removes the unrenamed staging file `from`
/// before returning the error. If `fs::rename` succeeds and syncing the parent
/// directory fails, leaves `to` intact (never unlinking the visible target) and
/// returns the directory-sync error so the caller does not report durable
/// success.
pub fn rename_and_sync_dir(
    from: &Path,
    to: &Path,
    operation: &'static str,
    data_class: &'static str,
) -> io::Result<()> {
    let parent = to.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "durable rename target has no parent directory",
        )
    })?;
    if let Err(err) = fs::rename(from, to) {
        let _ = fs::remove_file(from);
        log_durability_failure(operation, data_class, &err, true);
        return Err(err);
    }
    sync_dir_strict(parent, operation, data_class)
}

/// Best-effort directory sync strictly limited to **rebuildable** derived
/// caches and indexes.
///
/// Increments [`rebuildable_dir_sync_failure_count`] and logs at most once per
/// `(operation, data_class)` with the data class (never the private store path).
/// Returns `true` if the sync succeeded and `false` if it failed.
pub fn sync_dir_rebuildable(dir: &Path, operation: &'static str, data_class: &'static str) -> bool {
    let result = {
        #[cfg(test)]
        if let Some(err) = consume_injected_failure() {
            Err(err)
        } else {
            File::open(dir).and_then(|d| d.sync_all())
        }
        #[cfg(not(test))]
        {
            File::open(dir).and_then(|d| d.sync_all())
        }
    };
    match result {
        Ok(()) => true,
        Err(err) => {
            REBUILDABLE_DIR_SYNC_FAILURES.fetch_add(1, Ordering::Relaxed);
            let mut logged = LOGGED_REBUILDABLE_CLASSES
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if logged.insert((operation, data_class)) {
                log_durability_failure(operation, data_class, &err, true);
            }
            false
        }
    }
}

/// Total number of failed directory syncs observed on rebuildable derived stores.
#[must_use]
pub fn rebuildable_dir_sync_failure_count() -> u64 {
    REBUILDABLE_DIR_SYNC_FAILURES.load(Ordering::Relaxed)
}

/// Read-only probe used by `fg doctor` to verify whether the filesystem hosting
/// `dir` supports directory `sync_all()`. Never treats an unsupported directory
/// sync as full crash durability.
pub fn probe_directory_sync(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|handle| handle.sync_all())
        .map_err(|err| format!("{err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;

    struct Scratch(PathBuf);
    impl Scratch {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "fgit-durable-fs-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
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
    fn rename_and_sync_dir_reports_injected_failure_and_succeeds_on_retry() {
        let scratch = Scratch::new("rename");
        let tmp = scratch.0.join(".item.tmp");
        let dest = scratch.0.join("item.dat");
        {
            let mut f = File::create(&tmp).unwrap();
            f.write_all(b"payload-v1").unwrap();
            f.sync_all().unwrap();
        }
        {
            let _fail = ScopedDirSyncFailure::fail_next(1);
            let err = rename_and_sync_dir(&tmp, &dest, "test_rename", "test_critical_class")
                .expect_err("injected folder sync failure must propagate");
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
        // Permitted twin / retry: succeeds once folder sync works, leaving exactly one file.
        let tmp2 = scratch.0.join(".item2.tmp");
        {
            let mut f = File::create(&tmp2).unwrap();
            f.write_all(b"payload-v1").unwrap();
            f.sync_all().unwrap();
        }
        rename_and_sync_dir(&tmp2, &dest, "test_rename", "test_critical_class")
            .expect("retry with working dir sync must succeed");
        assert_eq!(fs::read(&dest).unwrap(), b"payload-v1");
        let regular_count = fs::read_dir(&scratch.0)
            .unwrap()
            .filter_map(Result::ok)
            .count();
        assert_eq!(regular_count, 1, "exactly one copy must exist after retry");
    }

    #[test]
    fn rebuildable_sync_counts_failure_without_aborting_caller() {
        let scratch = Scratch::new("rebuildable");
        let before = rebuildable_dir_sync_failure_count();
        {
            let _fail = ScopedDirSyncFailure::fail_next(1);
            assert!(!sync_dir_rebuildable(
                &scratch.0,
                "test_rebuildable_sync",
                "derived_cache_test"
            ));
        }
        assert!(rebuildable_dir_sync_failure_count() > before);
        assert!(sync_dir_rebuildable(
            &scratch.0,
            "test_rebuildable_sync",
            "derived_cache_test"
        ));
    }

    #[test]
    fn scoped_dir_sync_failure_is_isolated_to_current_thread() {
        let scratch = Scratch::new("thread-isolated");
        let dir = scratch.0.clone();
        let ready = std::sync::Arc::new(std::sync::Barrier::new(2));
        let done = std::sync::Arc::new(std::sync::Barrier::new(2));

        let ready_bg = std::sync::Arc::clone(&ready);
        let done_bg = std::sync::Arc::clone(&done);
        let bg = std::thread::spawn(move || {
            ready_bg.wait();
            for _ in 0..8 {
                sync_dir_strict(&dir, "bg_sync", "bg_class")
                    .expect("sibling thread must never steal another thread's injected failure");
            }
            done_bg.wait();
        });

        {
            let _fail = ScopedDirSyncFailure::fail_next(1);
            ready.wait();
            done.wait();
            let err = sync_dir_strict(&scratch.0, "main_sync", "main_class")
                .expect_err("owning thread must still observe its own injected failure");
            assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        }
        bg.join().expect("background thread completed cleanly");
    }
}
