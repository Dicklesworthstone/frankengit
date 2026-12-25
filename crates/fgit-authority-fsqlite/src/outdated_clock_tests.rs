//! A connection whose commit clock lags after the log restarted
//! (`frankengit-zr5py`).
//!
//! `fsqlite 0.4.13` derives the clock of a connection from its own old value
//! and the change counter in the database header. A connection that opens while
//! the log is already copied into the database, but not restarted, starts from
//! a pair that does not match. When the log then restarts after commits it has
//! not read, its clock stays below theirs, and the engine refuses its writes to
//! the pages they changed as outdated.
//!
//! The first half of the test shows that this state exists and does not end by
//! itself. When it fails after an engine upgrade, the engine is repaired:
//! remove `FsqliteAuthorityStore::fresh_connection` and this file.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::Duration;

use fgit_authority::{
    AsyncAuthorityStore, AuthorityLimits, ImmutableKey, ImmutableRead, PutOutcome, StoreInstanceId,
};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::ClassLimits;
use fsqlite_types::cx::Cx;

use super::{EngineError, FsqliteAuthorityStore, TransientClass};

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "fgit-outdated-clock-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("scratch directory");
        Self(directory)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn key(number: u32) -> ImmutableKey {
    ImmutableKey::new(format!("outdated-clock/{number:04}").into_bytes()).expect("key")
}

fn open(node: &NodeRuntime, cx: &Cx, directory: &Path) -> FsqliteAuthorityStore {
    node.block_on(FsqliteAuthorityStore::open(
        cx,
        directory.join("authority.fsqlite").to_string_lossy(),
        StoreInstanceId::from_raw(95),
        AuthorityLimits::default(),
    ))
    .expect("open one connection")
}

async fn put(store: &FsqliteAuthorityStore, cx: &Cx, number: u32) {
    // The inherent method is one attempt, without the retry law.
    assert_eq!(
        store.put_if_absent(cx, &key(number), b"body").await,
        Ok(PutOutcome::Created),
        "body {number}"
    );
}

async fn checkpoint(store: &FsqliteAuthorityStore, cx: &Cx, how: &str) {
    store
        .connection
        .query(cx, how)
        .await
        .unwrap_or_else(|error| panic!("{how}: {error}"));
}

#[test]
fn a_connection_with_a_lagging_clock_still_gets_its_write_through() {
    let node = RuntimeProfile::production(1).build().expect("runtime");
    let cx = Cx::new();
    let budget = ClassLimits::finite(Duration::from_secs(60), 100_000, 1_000_000).at(node.now());
    cx.set_native_cx(node.request_cx_with_budget(budget));
    let scratch = Scratch::new("lagging");

    let mut writer = open(&node, &cx, &scratch.0);
    node.block_on(async {
        for number in 0..8 {
            put(&writer, &cx, number).await;
        }
        checkpoint(&writer, &cx, "PRAGMA wal_checkpoint(PASSIVE)").await;
    });
    let mut lagging = open(&node, &cx, &scratch.0);
    node.block_on(async {
        assert_eq!(
            lagging.read_immutable(&cx, &key(0)).await,
            Ok(ImmutableRead::Present(b"body".to_vec()))
        );
        for number in 8..12 {
            put(&writer, &cx, number).await;
        }
        checkpoint(&writer, &cx, "PRAGMA wal_checkpoint(TRUNCATE)").await;

        // The engine's defect: a new transaction does not help.
        for attempt in 0..5 {
            assert_eq!(
                lagging.put_if_absent(&cx, &key(100), b"body").await,
                Err(EngineError::Engine(TransientClass::BusySnapshot)),
                "attempt {attempt}: the engine no longer refuses this; see the top of this file"
            );
        }

        // What callers use gets through, and only once.
        assert_eq!(
            AsyncAuthorityStore::put_if_absent(&lagging, &cx, &key(100), b"body").await,
            Ok(PutOutcome::Created)
        );
        assert_eq!(
            writer.put_if_absent(&cx, &key(100), b"body").await,
            Ok(PutOutcome::IdenticalRetry)
        );
        // That commit corrected the clock of the lagging connection.
        put(&lagging, &cx, 101).await;
    });
    node.block_on(lagging.close(&cx)).expect("close");
    node.block_on(writer.close(&cx)).expect("close");
}

#[test]
fn a_failed_disk_sync_on_the_fresh_connection_stops_the_original_handle() {
    let node = RuntimeProfile::production(1).build().expect("runtime");
    let cx = Cx::new();
    let budget = ClassLimits::finite(Duration::from_secs(60), 100_000, 1_000_000).at(node.now());
    cx.set_native_cx(node.request_cx_with_budget(budget));
    let scratch = Scratch::new("failed-sync");

    let mut original = open(&node, &cx, &scratch.0);
    node.block_on(async {
        put(&original, &cx, 0).await;
        let mut fresh = original.fresh_connection(&cx).await.expect("a second one");
        put(&fresh, &cx, 1).await;
        put(&original, &cx, 2).await;

        // What `commit` records when COMMIT ends in an I/O error.
        fresh.commit_sync_tainted.store(true, Ordering::Release);
        fresh.close(&cx).await.expect("close without a checkpoint");
        assert_eq!(
            original.put_if_absent(&cx, &key(3), b"body").await,
            Err(EngineError::CommitSyncTainted)
        );
    });
    node.block_on(original.close(&cx)).expect("close");

    // A new handle starts from what is on disk and works.
    let mut reopened = open(&node, &cx, &scratch.0);
    node.block_on(put(&reopened, &cx, 3));
    node.block_on(reopened.close(&cx)).expect("close");
}
