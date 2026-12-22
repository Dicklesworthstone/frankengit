#![forbid(unsafe_code)]
//! Integration tests for `FsqliteAuthorityStore::open_read_only` and bounded
//! `integrity_quick_check` (`frankengit-doctor-damaged-store-00ziy`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_authority::{AuthorityLimits, StoreInstanceId};
use fgit_authority_fsqlite::{EngineError, FsqliteAuthorityStore};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite_types::cx::Cx as FsqliteCx;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_db(label: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "fgit-auth-ro-{label}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let db = dir.join("authority.fsqlite");
    (dir, db)
}

fn authority_cx(runtime: &NodeRuntime) -> FsqliteCx {
    let cx = FsqliteCx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
    cx
}

#[test]
fn open_read_only_and_integrity_quick_check_verify_clean_store_without_writes() {
    let (dir, db_path) = temp_db("clean");
    let db_str = db_path.to_string_lossy().into_owned();
    let runtime = RuntimeProfile::production(2).build().expect("runtime");

    // 1. Create and cleanly close an authority store.
    let cx = authority_cx(&runtime);
    let mut store = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            &db_str,
            StoreInstanceId::from_raw(77),
            AuthorityLimits::default(),
        ))
        .expect("open writable store");
    runtime
        .block_on(store.close(&cx))
        .expect("close writable store");

    let bytes_before = fs::read(&db_path).expect("read db before");

    // 2. Reopen strictly read-only and execute bounded PRAGMA quick_check(16).
    let ro_cx = authority_cx(&runtime);
    let mut ro = runtime
        .block_on(FsqliteAuthorityStore::open_read_only(
            &ro_cx,
            &db_str,
            StoreInstanceId::from_raw(999),
            AuthorityLimits::default(),
        ))
        .expect("open strictly read-only");
    assert_eq!(
        ro.instance_id(),
        StoreInstanceId::from_raw(77),
        "read-only open must adopt the persisted instance id"
    );
    let errors = runtime
        .block_on(ro.integrity_quick_check(&ro_cx))
        .expect("quick_check executes");
    assert!(
        errors.is_empty(),
        "clean store must pass quick_check: {errors:?}"
    );
    runtime
        .block_on(ro.close(&ro_cx))
        .expect("close read-only store");

    let bytes_after = fs::read(&db_path).expect("read db after");
    assert_eq!(
        bytes_before, bytes_after,
        "read-only open + quick_check must not mutate database bytes"
    );

    assert!(runtime.join_root(std::time::Duration::from_secs(5)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_read_only_refuses_missing_file_without_creating_it() {
    let (dir, db_path) = temp_db("missing");
    let db_str = db_path.to_string_lossy().into_owned();
    let runtime = RuntimeProfile::production(2).build().expect("runtime");
    let cx = authority_cx(&runtime);

    let result = runtime.block_on(FsqliteAuthorityStore::open_read_only(
        &cx,
        &db_str,
        StoreInstanceId::from_raw(1),
        AuthorityLimits::default(),
    ));
    assert!(
        matches!(result, Err(EngineError::Engine(_))),
        "opening an absent file read-only must fail, got {result:?}"
    );
    assert!(
        !db_path.exists(),
        "read-only open must never create an absent database file"
    );

    assert!(runtime.join_root(std::time::Duration::from_secs(5)));
    let _ = fs::remove_dir_all(&dir);
}
