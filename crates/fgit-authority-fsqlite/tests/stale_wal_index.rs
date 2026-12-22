#![forbid(unsafe_code)]
//! Integration tests for lock-guarded first-opener `-shm` rebuild and
//! strictly read-only stale-`-shm` detection (`frankengit-stale-wal-index-owayu`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_authority::{
    AuthorityLimits, CasOutcome, HeadGeneration, HeadInit, HeadKey, HeadRead, StoreInstanceId,
};
use fgit_authority_fsqlite::{EngineError, FsqliteAuthorityStore, PortableStoreLimits};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite::{AsyncConnection, SqliteValue};
use fsqlite_types::cx::Cx as FsqliteCx;

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "fgit-stale-wal-index-{label}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("authority.fsqlite")
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn authority_cx(runtime: &NodeRuntime) -> FsqliteCx {
    let cx = FsqliteCx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
    cx
}

fn copy_authority_files(src_dir: &Path, dst_dir: &Path) {
    fs::create_dir_all(dst_dir).expect("create dst dir");
    for entry in fs::read_dir(src_dir).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        if entry.file_type().expect("file type").is_file()
            && name.to_string_lossy().starts_with("authority.fsqlite")
        {
            fs::copy(entry.path(), dst_dir.join(&name)).expect("copy authority file");
        }
    }
}

/// Build a simulated crashed authority directory whose WAL has 6 committed
/// head updates after `old_snap`, while `old_snap` preserves the earlier `-shm`,
/// `-wal-cert`, and `-wal-cert-head` files.
fn build_crashed_store_with_stale_snapshots(
    runtime: &NodeRuntime,
    label: &str,
) -> (ScratchDir, PathBuf, PathBuf, HeadKey, Vec<u8>) {
    let root = ScratchDir::new(label);
    let live_dir = root.0.join("live");
    let old_snap = root.0.join("old_snap");
    let crash_snap = root.0.join("crash_snap");
    fs::create_dir_all(&live_dir).expect("create live dir");

    let db_path = live_dir.join("authority.fsqlite");
    let db_str = db_path.to_string_lossy().into_owned();
    let cx = authority_cx(runtime);
    let key = HeadKey::new(b"repo:stale-wal-index".to_vec()).expect("head key");

    let mut store = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            &db_str,
            StoreInstanceId::from_raw(42),
            AuthorityLimits::default(),
        ))
        .expect("open live store");

    let init = runtime
        .block_on(store.initialize_head(
            &cx,
            &key,
            HeadGeneration::try_new(1).expect("gen 1"),
            b"head-gen-1",
        ))
        .expect("init head");
    let mut token = match init {
        HeadInit::Created(receipt) => receipt.token(),
        other => panic!("expected Created, got {other:?}"),
    };

    // Snapshot while live after gen=1 (before the 6 commits).
    copy_authority_files(&live_dir, &old_snap);

    let mut newest_body = Vec::new();
    for generation in 2..=7_u64 {
        newest_body = format!("head-gen-{generation}").into_bytes();
        let outcome = runtime
            .block_on(store.compare_exchange_head(
                &cx,
                &key,
                token,
                HeadGeneration::try_new(generation).expect("gen"),
                &newest_body,
            ))
            .expect("cas head");
        token = match outcome {
            CasOutcome::Committed(receipt) => receipt.token(),
            other => panic!("expected Committed at gen {generation}, got {other:?}"),
        };
    }

    // Snapshot the live uncheckpointed WAL + DB + sidecars BEFORE clean close,
    // simulating a power cut where all WAL frames reached disk.
    copy_authority_files(&live_dir, &crash_snap);

    runtime
        .block_on(store.close(&cx))
        .expect("close live store");
    (root, old_snap, crash_snap, key, newest_body)
}

#[test]
fn all_stale_and_torn_sidecar_states_recover_newest_head_on_first_open() {
    let runtime = RuntimeProfile::production(2).build().expect("runtime");
    let (root, old_snap, crash_snap, key, newest_body) =
        build_crashed_store_with_stale_snapshots(&runtime, "matrix");

    let cases: [(&str, fn(&Path, &Path)); 8] = [
        ("control", |_, _| {}),
        ("shm_stale", |old, dst| {
            fs::copy(
                old.join("authority.fsqlite-shm"),
                dst.join("authority.fsqlite-shm"),
            )
            .expect("copy stale shm");
        }),
        ("shm_empty", |_, dst| {
            fs::write(dst.join("authority.fsqlite-shm"), []).expect("empty shm");
        }),
        ("shm_torn_mid", |_, dst| {
            let bytes = fs::read(dst.join("authority.fsqlite-shm")).expect("read shm");
            fs::write(
                dst.join("authority.fsqlite-shm"),
                &bytes[..48.min(bytes.len())],
            )
            .expect("torn shm");
        }),
        ("wal_cert_stale", |old, dst| {
            let src = old.join("authority.fsqlite-wal-cert");
            if src.exists() {
                fs::copy(src, dst.join("authority.fsqlite-wal-cert")).expect("copy stale wal-cert");
            }
        }),
        ("wal_cert_empty", |_, dst| {
            fs::write(dst.join("authority.fsqlite-wal-cert"), []).expect("empty wal-cert");
        }),
        ("wal_cert_head_stale", |old, dst| {
            let src = old.join("authority.fsqlite-wal-cert-head");
            if src.exists() {
                fs::copy(src, dst.join("authority.fsqlite-wal-cert-head"))
                    .expect("copy stale wal-cert-head");
            }
        }),
        ("wal_cert_stale_and_shm_empty", |old, dst| {
            let src = old.join("authority.fsqlite-wal-cert");
            if src.exists() {
                fs::copy(src, dst.join("authority.fsqlite-wal-cert")).expect("copy stale wal-cert");
            }
            fs::write(dst.join("authority.fsqlite-shm"), []).expect("empty shm");
        }),
    ];

    for (name, mutate) in cases {
        let case_dir = root.0.join(format!("case_{name}"));
        copy_authority_files(&crash_snap, &case_dir);
        mutate(&old_snap, &case_dir);
        let db_str = case_dir
            .join("authority.fsqlite")
            .to_string_lossy()
            .into_owned();
        let cx = authority_cx(&runtime);

        if name == "shm_stale" {
            // Strictly read-only open must NOT lie about stale head and must NOT mutate -shm.
            let shm_before = fs::read(case_dir.join("authority.fsqlite-shm")).expect("shm before");
            let ro = runtime.block_on(FsqliteAuthorityStore::open_read_only(
                &cx,
                &db_str,
                StoreInstanceId::from_raw(99),
                AuthorityLimits::default(),
            ));
            assert!(
                matches!(ro, Err(EngineError::ReadOnlyRecoveryRequired)),
                "read-only open on stale -shm must refuse with ReadOnlyRecoveryRequired, got {ro:?}"
            );
            let shm_after = fs::read(case_dir.join("authority.fsqlite-shm")).expect("shm after");
            assert_eq!(
                shm_before, shm_after,
                "read-only open must never mutate stale -shm on disk"
            );
        }

        // First writable open rebuilds -shm and observes the newest head (gen=7).
        let mut store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                &db_str,
                StoreInstanceId::from_raw(99),
                AuthorityLimits::default(),
            ))
            .unwrap_or_else(|err| panic!("case {name}: open failed: {err}"));
        let read = runtime
            .block_on(store.read_head(&cx, &key))
            .unwrap_or_else(|err| panic!("case {name}: read_head failed: {err}"));
        let receipt = match read {
            HeadRead::Present(receipt) => receipt,
            other => panic!("case {name}: expected Present, got {other:?}"),
        };
        assert_eq!(
            receipt.generation().get(),
            7,
            "case {name}: must recover newest generation 7"
        );
        assert_eq!(
            receipt.body(),
            newest_body,
            "case {name}: must recover newest head body"
        );

        // AC 5: a subsequent write lands cleanly on top of gen=7.
        let next = runtime
            .block_on(store.compare_exchange_head(
                &cx,
                &key,
                receipt.token(),
                HeadGeneration::try_new(8).expect("gen 8"),
                b"head-gen-8",
            ))
            .unwrap_or_else(|err| panic!("case {name}: post-recovery CAS failed: {err}"));
        assert!(
            matches!(next, CasOutcome::Committed(r) if r.generation().get() == 8),
            "case {name}: expected post-recovery commit at gen 8"
        );
        runtime.block_on(store.close(&cx)).expect("close store");
    }

    assert!(runtime.join_root(std::time::Duration::from_secs(5)));
}

#[test]
fn portable_backup_source_recovers_newest_head_from_stale_shm() {
    let runtime = RuntimeProfile::production(2).build().expect("runtime");
    let (root, old_snap, crash_snap, _key, newest_body) =
        build_crashed_store_with_stale_snapshots(&runtime, "portable");

    let case_dir = root.0.join("case_backup");
    copy_authority_files(&crash_snap, &case_dir);
    fs::copy(
        old_snap.join("authority.fsqlite-shm"),
        case_dir.join("authority.fsqlite-shm"),
    )
    .expect("plant stale shm");

    let db_str = case_dir
        .join("authority.fsqlite")
        .to_string_lossy()
        .into_owned();
    let cx = authority_cx(&runtime);
    let mut source = runtime
        .block_on(FsqliteAuthorityStore::open_portable_source(
            &cx,
            &db_str,
            AuthorityLimits::default(),
        ))
        .expect("open portable source on stale shm");
    let bundle = runtime
        .block_on(source.export_portable(&cx, PortableStoreLimits::default()))
        .expect("export portable bundle");
    runtime
        .block_on(source.close(&cx))
        .expect("close portable source");

    let exported_head = bundle.head.expect("exported head");
    assert_eq!(
        exported_head.generation, 7,
        "backup of crashed stale-shm store must capture newest generation 7"
    );
    assert_eq!(exported_head.body, newest_body);

    assert!(runtime.join_root(std::time::Duration::from_secs(5)));
}

#[test]
fn first_write_without_prior_read_and_concurrent_live_readers_preserve_newest_head() {
    let runtime = RuntimeProfile::production(2).build().expect("runtime");
    let (root, old_snap, crash_snap, key, newest_body) =
        build_crashed_store_with_stale_snapshots(&runtime, "live_and_write");

    let case_dir = root.0.join("case_live");
    copy_authority_files(&crash_snap, &case_dir);
    fs::copy(
        old_snap.join("authority.fsqlite-shm"),
        case_dir.join("authority.fsqlite-shm"),
    )
    .expect("plant stale shm");
    let db_str = case_dir
        .join("authority.fsqlite")
        .to_string_lossy()
        .into_owned();
    let cx = authority_cx(&runtime);

    // First opener recovers newest head and keeps shared lock held (simulating live server).
    let mut live_server = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            &db_str,
            StoreInstanceId::from_raw(42),
            AuthorityLimits::default(),
        ))
        .expect("open live server");

    // Concurrent secondary writable opener + read-only doctor must NOT unlink -shm or disturb server.
    for _ in 0..10 {
        let mut reader = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                &db_str,
                StoreInstanceId::from_raw(42),
                AuthorityLimits::default(),
            ))
            .expect("open concurrent reader");
        let HeadRead::Present(r) = runtime
            .block_on(reader.read_head(&cx, &key))
            .expect("concurrent read")
        else {
            panic!("expected present head");
        };
        assert_eq!(r.generation().get(), 7);
        assert_eq!(r.body(), newest_body);
        runtime.block_on(reader.close(&cx)).expect("close reader");

        let mut ro = runtime
            .block_on(FsqliteAuthorityStore::open_read_only(
                &cx,
                &db_str,
                StoreInstanceId::from_raw(42),
                AuthorityLimits::default(),
            ))
            .expect("read-only doctor beside live server");
        let HeadRead::Present(ro_r) = runtime
            .block_on(ro.read_head(&cx, &key))
            .expect("read-only read")
        else {
            panic!("expected present head in doctor");
        };
        assert_eq!(ro_r.generation().get(), 7);
        runtime.block_on(ro.close(&cx)).expect("close doctor");
    }

    // Live server's next write succeeds cleanly on top of gen 7.
    let HeadRead::Present(cur) = runtime
        .block_on(live_server.read_head(&cx, &key))
        .expect("read current head")
    else {
        panic!("expected present head");
    };
    let next = runtime
        .block_on(live_server.compare_exchange_head(
            &cx,
            &key,
            cur.token(),
            HeadGeneration::try_new(8).expect("gen 8"),
            b"head-gen-8-live",
        ))
        .expect("live server post-concurrent write");
    assert!(matches!(next, CasOutcome::Committed(r) if r.generation().get() == 8));
    runtime
        .block_on(live_server.close(&cx))
        .expect("close live server");

    assert!(runtime.join_root(std::time::Duration::from_secs(5)));
}

#[test]
fn header_only_wal_and_checkpoint_reset_then_grown_wal_recover_cleanly() {
    let runtime = RuntimeProfile::production(2).build().expect("runtime");
    let scratch = ScratchDir::new("reset_wal");
    let db_path = scratch.db_path();
    let db_str = db_path.to_string_lossy().into_owned();
    let cx = authority_cx(&runtime);
    let key = HeadKey::new(b"repo:reset-wal".to_vec()).expect("head key");

    // 1. Fresh store -> header-only WAL after clean checkpoint.
    let mut store = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            &db_str,
            StoreInstanceId::from_raw(55),
            AuthorityLimits::default(),
        ))
        .expect("open fresh store");
    let HeadInit::Created(r1) = runtime
        .block_on(store.initialize_head(
            &cx,
            &key,
            HeadGeneration::try_new(1).expect("gen 1"),
            b"gen-1",
        ))
        .expect("init head")
    else {
        panic!("expected Created");
    };
    let mut tok = r1.token();
    for generation in 2..=12_u64 {
        let CasOutcome::Committed(r) = runtime
            .block_on(store.compare_exchange_head(
                &cx,
                &key,
                tok,
                HeadGeneration::try_new(generation).expect("gen"),
                format!("gen-{generation}").as_bytes(),
            ))
            .expect("advance head")
        else {
            panic!("expected Committed");
        };
        tok = r.token();
    }

    // PASSIVE/RESTART checkpoint resets the WAL without truncating so old frames remain
    // physically in the file behind the new generation's frames (AC 10).
    let mut aux = runtime
        .block_on(AsyncConnection::open(&cx, db_str.clone()))
        .expect("open aux connection");
    let ckpt = runtime
        .block_on(aux.query(&cx, "PRAGMA wal_checkpoint(RESTART)"))
        .expect("checkpoint restart");
    assert_eq!(ckpt[0].get(0), Some(&SqliteValue::Integer(0)));
    runtime.block_on(aux.close(&cx)).expect("close aux");

    // Snapshot stale -shm right after checkpoint reset (0 frames in new generation),
    // then grow the WAL again with 2 new commits (so old frames follow new frames!).
    let stale_shm = fs::read(scratch.0.join("authority.fsqlite-shm")).expect("read reset shm");
    for generation in 13..=14_u64 {
        let CasOutcome::Committed(r) = runtime
            .block_on(store.compare_exchange_head(
                &cx,
                &key,
                tok,
                HeadGeneration::try_new(generation).expect("gen"),
                format!("gen-{generation}").as_bytes(),
            ))
            .expect("post-reset commit")
        else {
            panic!("expected Committed");
        };
        tok = r.token();
    }

    let crash_dir = scratch.0.join("after_reset_crash");
    copy_authority_files(&scratch.0, &crash_dir);
    fs::write(crash_dir.join("authority.fsqlite-shm"), &stale_shm).expect("plant stale reset shm");
    runtime.block_on(store.close(&cx)).expect("close store");

    let crash_db = crash_dir
        .join("authority.fsqlite")
        .to_string_lossy()
        .into_owned();
    let mut recovered = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            &crash_db,
            StoreInstanceId::from_raw(55),
            AuthorityLimits::default(),
        ))
        .expect("reopen reset+grown WAL with stale shm");
    let HeadRead::Present(head) = runtime
        .block_on(recovered.read_head(&cx, &key))
        .expect("read recovered head")
    else {
        panic!("expected Present");
    };
    assert_eq!(head.generation().get(), 14);
    assert_eq!(head.body(), b"gen-14");
    runtime
        .block_on(recovered.close(&cx))
        .expect("close recovered");

    assert!(runtime.join_root(std::time::Duration::from_secs(5)));
}
