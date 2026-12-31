#![forbid(unsafe_code)]

//! Regression and fault-injection tests for `frankengit-push-ack-before-durable-9kt0k`.
//!
//! Verifies:
//! 1. Every writable `FsqliteAuthorityStore` runs with `PRAGMA synchronous = FULL` (2)
//!    from statement 1 on both fresh creation and reopen.
//! 2. Every `AuthorityTransactionKind` is either `SyncedFull` or explicitly listed
//!    in `DEFERRED_SYNC_OPT_OUTS`, and no publication transaction may opt out.
//! 3. A COMMIT-time I/O or WAL-sync failure maps to `AuthorityFailure::Ambiguous(NoResponse)`
//!    (never `Refused`, never `Ok`), taints the connection against reuse until reopen,
//!    closes cleanly without triggering a secondary checkpoint, and allows a fresh
//!    reopened store to reconcile from disk.
//! 4. A pre-COMMIT I/O error stays `AuthorityFailure::Refused(Unavailable)` without
//!    tainting the connection.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_authority::{
    AmbiguityReason, AsyncAuthorityStore, AuthorityFailure, AuthorityLimits, AuthorityRefusal,
    CasOutcome, HeadGeneration, HeadInit, HeadKey, HeadRead, ImmutableKey, ImmutableRead,
    PutOutcome, StoreInstanceId,
};
use fgit_authority_fsqlite::{
    ALL_AUTHORITY_TRANSACTION_KINDS, AuthorityTransactionKind, CommitSyncMode,
    DEFERRED_SYNC_OPT_OUTS, EngineError, FsqliteAuthorityStore,
    PRE_HEAD_STAGING_DEFERRED_SYNC_REASON, TransientClass, commit_sync_mode, companions,
    deferred_sync_opt_out, is_commit_io_error, is_publication_transaction,
};
use fgit_runtime::boot::RuntimeProfile;
use fgit_runtime::meter::BudgetClass;
use fsqlite::FrankenError;
use fsqlite_types::cx::Cx;

static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let unique = format!(
            "fgit-9kt0k-{label}-{}-{seq}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).expect("create temp scratch dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn writable_authority_store_runs_with_synchronous_full_on_create_and_reopen() {
    let scratch = ScratchDir::new("sync-full");
    let db = scratch.path().join(companions::DATABASE);
    let runtime = RuntimeProfile::deterministic().build().expect("runtime");
    let cx = Cx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::Database));

    runtime.block_on(async {
        let mut store = FsqliteAuthorityStore::open(
            &cx,
            db.to_str().expect("utf8 db path"),
            StoreInstanceId::from_raw(9001),
            AuthorityLimits::default(),
        )
        .await
        .expect("open fresh store");
        assert_eq!(
            store.synchronous_mode(&cx).await.expect("read synchronous"),
            2,
            "fresh authority store must start with PRAGMA synchronous = FULL (2)"
        );
        assert!(!store.is_commit_sync_tainted());
        store.close(&cx).await.expect("close fresh store");

        let mut reopened = FsqliteAuthorityStore::open(
            &cx,
            db.to_str().expect("utf8 db path"),
            StoreInstanceId::from_raw(9001),
            AuthorityLimits::default(),
        )
        .await
        .expect("reopen existing store");
        assert_eq!(
            reopened
                .synchronous_mode(&cx)
                .await
                .expect("read synchronous after reopen"),
            2,
            "reopened authority store must retain PRAGMA synchronous = FULL (2)"
        );
        reopened.close(&cx).await.expect("close reopened store");
    });
}

#[test]
fn every_authority_transaction_kind_is_synced_or_explicitly_opted_out() {
    assert!(!ALL_AUTHORITY_TRANSACTION_KINDS.is_empty());
    for &kind in ALL_AUTHORITY_TRANSACTION_KINDS {
        match commit_sync_mode(kind) {
            CommitSyncMode::SyncedFull => {
                assert!(
                    deferred_sync_opt_out(kind).is_none(),
                    "{kind:?} is SyncedFull and cannot also be listed in DEFERRED_SYNC_OPT_OUTS"
                );
            }
            CommitSyncMode::DeferredCoveredByHeadSync { reason } => {
                assert!(
                    !is_publication_transaction(kind),
                    "publication transaction {kind:?} must never opt out of WAL commit sync"
                );
                assert!(!reason.trim().is_empty());
                let entry = deferred_sync_opt_out(kind).expect(
                    "every DeferredCoveredByHeadSync kind must be listed in DEFERRED_SYNC_OPT_OUTS",
                );
                assert_eq!(entry.reason, reason);
            }
        }
    }
    for entry in DEFERRED_SYNC_OPT_OUTS {
        assert!(!is_publication_transaction(entry.kind));
        assert_eq!(
            commit_sync_mode(entry.kind),
            CommitSyncMode::DeferredCoveredByHeadSync {
                reason: entry.reason,
            }
        );
    }
    // Only the two explicit pre-head staging variants may opt out.
    assert_eq!(
        DEFERRED_SYNC_OPT_OUTS.len(),
        2,
        "unexpected deferred sync opt-out entries: {DEFERRED_SYNC_OPT_OUTS:?}"
    );
    for opted_out in [
        AuthorityTransactionKind::StageImmutableBodyForHeadPublication,
        AuthorityTransactionKind::StageImmutableBodyBatchForHeadPublication,
    ] {
        assert!(!is_publication_transaction(opted_out));
        assert_eq!(
            commit_sync_mode(opted_out),
            CommitSyncMode::DeferredCoveredByHeadSync {
                reason: PRE_HEAD_STAGING_DEFERRED_SYNC_REASON,
            }
        );
    }
    // Head publication and standalone writes must always stay SyncedFull.
    for required_full in [
        AuthorityTransactionKind::EstablishSchemaAndIdentity,
        AuthorityTransactionKind::PutImmutableBody,
        AuthorityTransactionKind::PutImmutableBodyBatch,
        AuthorityTransactionKind::InitializeHead,
        AuthorityTransactionKind::CompareExchangeHead,
        AuthorityTransactionKind::PublishHeadWithOutcomes,
        AuthorityTransactionKind::PortableImport,
        AuthorityTransactionKind::MultiHeadImport,
        AuthorityTransactionKind::MultiHeadResume,
    ] {
        assert_eq!(
            commit_sync_mode(required_full),
            CommitSyncMode::SyncedFull,
            "{required_full:?} must remain SyncedFull"
        );
    }
}

#[test]
fn deferred_pre_head_staging_unconditionally_restores_synchronous_full() {
    let scratch = ScratchDir::new("deferred-restore");
    let db = scratch.path().join(companions::DATABASE);
    let runtime = RuntimeProfile::deterministic().build().expect("runtime");
    let cx = Cx::new();
    cx.set_native_cx(runtime.request_cx(BudgetClass::Database));

    runtime.block_on(async {
        let mut store = FsqliteAuthorityStore::open(
            &cx,
            db.to_str().expect("utf8 db path"),
            StoreInstanceId::from_raw(9003),
            AuthorityLimits {
                body_bytes: 256,
                ..AuthorityLimits::default()
            },
        )
        .await
        .expect("open store");
        assert_eq!(store.synchronous_mode(&cx).await.expect("sync"), 2);

        let k1 = ImmutableKey::new(b"stage/one".to_vec()).expect("k1");
        assert_eq!(
            AsyncAuthorityStore::put_if_absent_staged_for_head_publication(
                &store,
                &cx,
                &k1,
                b"payload-1",
                "covered by subsequent head publish",
            )
            .await
            .expect("staged single put"),
            PutOutcome::Created
        );
        assert_eq!(
            store
                .synchronous_mode(&cx)
                .await
                .expect("sync during staging"),
            1,
            "consecutive pre-head staged puts amortize PRAGMA synchronous=NORMAL until the covering SyncedFull commit"
        );

        let k2 = ImmutableKey::new(b"stage/two".to_vec()).expect("k2");
        let k3 = ImmutableKey::new(b"stage/three".to_vec()).expect("k3");
        assert_eq!(
            AsyncAuthorityStore::put_if_absent_batch_staged_for_head_publication(
                &store,
                &cx,
                &[
                    (k2.clone(), b"payload-2".to_vec()),
                    (k3.clone(), b"payload-3".to_vec())
                ],
                "covered by subsequent head publish",
            )
            .await
            .expect("staged batch put"),
            vec![PutOutcome::Created, PutOutcome::Created]
        );
        assert_eq!(
            store.synchronous_mode(&cx).await.expect("sync after batch"),
            1,
            "deferred staging remains active until a covering SyncedFull write runs"
        );

        // Any SyncedFull write (durable put or covering head publication) MUST restore FULL before committing!
        let k_durable = ImmutableKey::new(b"durable/cover".to_vec()).expect("k_durable");
        assert_eq!(
            AsyncAuthorityStore::put_if_absent(&store, &cx, &k_durable, b"durable-body")
                .await
                .expect("durable covering put"),
            PutOutcome::Created
        );
        assert_eq!(
            store
                .synchronous_mode(&cx)
                .await
                .expect("sync after covering durable write"),
            2,
            "PRAGMA synchronous must be restored to FULL before any SyncedFull commit"
        );

        // Oversized staged write fails cleanly without leaving NORMAL active.
        let k_big = ImmutableKey::new(b"stage/too-big".to_vec()).expect("k_big");
        let big = vec![0xABu8; 512];
        assert!(matches!(
            AsyncAuthorityStore::put_if_absent_staged_for_head_publication(
                &store,
                &cx,
                &k_big,
                &big,
                "covered by subsequent head publish",
            )
            .await,
            Err(AuthorityFailure::Refused(
                AuthorityRefusal::BodyTooLarge { .. }
            ))
        ));
        assert_eq!(
            store.synchronous_mode(&cx).await.expect("sync after error"),
            2,
            "PRAGMA synchronous must remain FULL after a rejected staged write"
        );

        store.close(&cx).await.expect("close store");
    });
}

#[test]
fn commit_io_error_classification_and_failure_mapping_are_strictly_ambiguous() {
    let io_err = FrankenError::Io(io::Error::from_raw_os_error(5));
    assert!(is_commit_io_error(&io_err));
    assert!(is_commit_io_error(&FrankenError::IoRead { page: 1 }));
    assert!(is_commit_io_error(&FrankenError::IoWrite { page: 1 }));
    assert!(is_commit_io_error(&FrankenError::ShortRead {
        expected: 4096,
        actual: 512,
    }));
    assert!(is_commit_io_error(&FrankenError::CheckpointFailed {
        detail: "EIO".to_owned(),
    }));
    assert!(!is_commit_io_error(&FrankenError::Busy));
    assert!(!is_commit_io_error(&FrankenError::Interrupt));

    // Pre-COMMIT I/O stays Permanent -> Refused(Unavailable).
    assert_eq!(
        EngineError::from(&io_err).transient_class(),
        TransientClass::Permanent
    );
    assert_eq!(
        EngineError::from(&io_err).into_failure(),
        AuthorityFailure::Refused(AuthorityRefusal::Unavailable)
    );

    // COMMIT-time I/O and subsequent tainted reuse stay OutcomeIndeterminate -> Ambiguous(NoResponse).
    for err in [
        EngineError::CommitSyncIndeterminate,
        EngineError::CommitSyncTainted,
    ] {
        assert_eq!(err.transient_class(), TransientClass::OutcomeIndeterminate);
        assert_eq!(
            err.into_failure(),
            AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse)
        );
    }
}

#[cfg(target_os = "linux")]
mod linux_commit_sync_faults {
    use super::*;
    use std::collections::BTreeMap;
    use std::process::Command;

    const CHILD_MODE_ENV: &str = "FGIT_9KT0K_CHILD_MODE";
    const CHILD_DIR_ENV: &str = "FGIT_9KT0K_CHILD_DIR";
    const PHASE_BEFORE_READ: &str = ".phase-before-read";
    const PAD_BODY_COUNT: usize = 24;

    fn parse_read_entry(line: &str) -> Option<(String, &'static str)> {
        let trimmed = line.trim_start();
        let (pid, rest) = if let Some(after) = trimmed.strip_prefix("[pid ") {
            let end = after.find(']')?;
            (
                after[..end].trim().to_owned(),
                after[end + 1..].trim_start(),
            )
        } else if let Some((head, tail)) = trimmed.split_once(char::is_whitespace)
            && !head.is_empty()
            && head.bytes().all(|b| b.is_ascii_digit())
        {
            (head.to_owned(), tail.trim_start())
        } else {
            ("main".to_owned(), trimmed)
        };
        // Ignore resumed/signal/exit lines so each syscall entry is counted once
        // per thread, matching strace `-f -e inject=...:when=N`.
        if rest.starts_with("pread64(") {
            Some((pid, "pread64"))
        } else if rest.starts_with("read(") {
            Some((pid, "read"))
        } else {
            None
        }
    }

    fn is_authority_storage_fd_line(line: &str) -> bool {
        let db_fd_suffix = format!("{}>", companions::DATABASE);
        let wal_fd_suffix = format!("{}>", companions::WAL);
        line.contains(&db_fd_suffix) || line.contains(&wal_fd_suffix)
    }

    fn require_strace() {
        let out = Command::new("strace")
            .arg("--version")
            .output()
            .expect("strace must be available on Linux to test COMMIT WAL sync faults");
        assert!(
            out.status.success(),
            "strace --version failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn spawn_traced_child(
        test_name: &str,
        mode: &str,
        dir: &Path,
        trace_path: &Path,
        extra_strace_args: &[String],
    ) -> std::process::Output {
        let exe = std::env::current_exe().expect("locate current test executable");
        let mut cmd = Command::new("strace");
        cmd.arg("-f")
            .arg("-y")
            .arg("-s")
            .arg("0")
            .arg("-o")
            .arg(trace_path);
        for arg in extra_strace_args {
            cmd.arg(arg);
        }
        cmd.arg("--")
            .arg(exe)
            .arg("--exact")
            .arg(test_name)
            .arg("--nocapture")
            .env(CHILD_MODE_ENV, mode)
            .env(CHILD_DIR_ENV, dir);
        cmd.output().expect("spawn traced child process")
    }

    fn seed_store_with_head(dir: &Path) -> (HeadKey, fgit_authority::AuthorityVersionToken) {
        let db = dir.join(companions::DATABASE);
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let head_key = HeadKey::new(b"repo/head".to_vec()).expect("head key");
        runtime.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                &cx,
                db.to_str().expect("utf8 db path"),
                StoreInstanceId::from_raw(9002),
                AuthorityLimits::default(),
            )
            .await
            .expect("open seed store");
            let HeadInit::Created(receipt) = store
                .initialize_head(&cx, &head_key, HeadGeneration::FIRST, b"head-gen-1")
                .await
                .expect("initialize head")
            else {
                panic!("expected Created on fresh head");
            };
            let body_key = ImmutableKey::new(b"seed/body-1".to_vec()).expect("body key");
            assert_eq!(
                store
                    .put_if_absent(&cx, &body_key, b"seed-payload-1")
                    .await
                    .expect("put seed body"),
                PutOutcome::Created
            );
            // Seed pad bodies so the worker thread's per-thread `pread64`/`read`
            // count advances strictly past any open-time reads on other threads
            // before we inject EIO on `seed/big-body`.
            for i in 0..PAD_BODY_COUNT {
                let pad_key =
                    ImmutableKey::new(format!("seed/pad-{i}").into_bytes()).expect("pad key");
                let pad_payload = vec![0x33u8.wrapping_add(u8::try_from(i).unwrap_or(0)); 4096];
                assert_eq!(
                    store
                        .put_if_absent(&cx, &pad_key, &pad_payload)
                        .await
                        .expect("put pad seed body"),
                    PutOutcome::Created
                );
            }
            // Multi-page body so `read_immutable` on a fresh handle must issue
            // `pread64` against `authority.fsqlite` after `open` completes.
            let big_key = ImmutableKey::new(b"seed/big-body".to_vec()).expect("big key");
            let big_payload = vec![0x5Au8; 32 * 1024];
            assert_eq!(
                store
                    .put_if_absent(&cx, &big_key, &big_payload)
                    .await
                    .expect("put big seed body"),
                PutOutcome::Created
            );
            store.close(&cx).await.expect("close seed store");
            (head_key, receipt.token())
        })
    }

    #[test]
    fn commit_sync_eio_returns_ambiguous_taints_connection_and_pre_commit_eio_stays_refused() {
        let test_fn = "linux_commit_sync_faults::commit_sync_eio_returns_ambiguous_taints_connection_and_pre_commit_eio_stays_refused";
        match std::env::var(CHILD_MODE_ENV).as_deref() {
            Ok("commit_sync_eio") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                let head_key = HeadKey::new(b"repo/head".to_vec()).expect("head key");
                runtime.block_on(async {
                    let mut store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(9002),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open store before commit fault");
                    let HeadRead::Present(receipt) =
                        store.read_head(&cx, &head_key).await.expect("read head")
                    else {
                        panic!("expected seeded head");
                    };
                    let gen2 = HeadGeneration::try_new(2).expect("gen 2");
                    // This COMMIT triggers WAL pwrite64 #1 on authority.fsqlite-wal,
                    // which strace injects with EIO to force an immediate COMMIT I/O error
                    // (`EngineError::CommitSyncIndeterminate`) without entering fsqlite's
                    // transient fsyncgate retry loop.
                    let cas_err = AsyncAuthorityStore::compare_exchange_head(
                        &store,
                        &cx,
                        &head_key,
                        receipt.token(),
                        gen2,
                        b"head-gen-2-eio",
                    )
                    .await
                    .expect_err("COMMIT sync EIO must fail with Ambiguous");
                    assert_eq!(
                        cas_err,
                        AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse),
                        "COMMIT sync EIO must return Ambiguous(NoResponse), never Refused"
                    );
                    assert!(
                        store.is_commit_sync_tainted(),
                        "connection must be permanently tainted after failed COMMIT sync"
                    );
                    // Reusing the same connection for ANY operation must refuse with CommitSyncTainted.
                    let reuse_err = store
                        .read_head(&cx, &head_key)
                        .await
                        .expect_err("tainted connection must refuse reuse");
                    assert_eq!(reuse_err, EngineError::CommitSyncTainted);
                    assert_eq!(
                        reuse_err.into_failure(),
                        AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse)
                    );
                    // Closing a tainted connection must succeed without checkpointing.
                    store.close(&cx).await.expect("close tainted connection");
                });
                return;
            }
            Ok("probe_pre_commit_read") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                let big_key = ImmutableKey::new(b"seed/big-body".to_vec()).expect("big key");
                runtime.block_on(async {
                    let store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(9002),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open store for probe");
                    for i in 0..PAD_BODY_COUNT {
                        let pad_key = ImmutableKey::new(format!("seed/pad-{i}").into_bytes())
                            .expect("pad key");
                        let got = AsyncAuthorityStore::read_immutable(&store, &cx, &pad_key)
                            .await
                            .expect("read pad body in probe");
                        assert!(matches!(got, ImmutableRead::Present(_)));
                    }
                    fs::write(dir.join(PHASE_BEFORE_READ), b"1").expect("write before-read marker");
                    let got = AsyncAuthorityStore::read_immutable(&store, &cx, &big_key)
                        .await
                        .expect("read big body in probe");
                    assert_eq!(got, ImmutableRead::Present(vec![0x5Au8; 32 * 1024]));
                    assert!(!store.is_commit_sync_tainted());
                    std::process::exit(0);
                });
                return;
            }
            Ok("pre_commit_read_eio") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                let big_key = ImmutableKey::new(b"seed/big-body".to_vec()).expect("big key");
                runtime.block_on(async {
                    let mut store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(9002),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open store for pre-commit fault");
                    for i in 0..PAD_BODY_COUNT {
                        let pad_key = ImmutableKey::new(format!("seed/pad-{i}").into_bytes())
                            .expect("pad key");
                        let got = AsyncAuthorityStore::read_immutable(&store, &cx, &pad_key)
                            .await
                            .expect("read pad body before fault");
                        assert!(matches!(got, ImmutableRead::Present(_)));
                    }
                    // Inject EIO on the target read syscall of `authority.fsqlite` before any COMMIT occurs.
                    let err = AsyncAuthorityStore::read_immutable(&store, &cx, &big_key)
                        .await
                        .expect_err("pre-COMMIT read EIO must fail");
                    assert_eq!(
                        err,
                        AuthorityFailure::Refused(AuthorityRefusal::Unavailable),
                        "pre-COMMIT I/O error must stay Refused(Unavailable), never Ambiguous"
                    );
                    assert!(
                        !store.is_commit_sync_tainted(),
                        "pre-COMMIT I/O error must not taint the connection"
                    );
                    store.close(&cx).await.expect("close untainted connection");
                });
                return;
            }
            Ok("permitted_commit_sync") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                let head_key = HeadKey::new(b"repo/head".to_vec()).expect("head key");
                runtime.block_on(async {
                    let store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(9002),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open store for permitted commit");
                    let HeadRead::Present(receipt) =
                        store.read_head(&cx, &head_key).await.expect("read head")
                    else {
                        panic!("expected seeded head");
                    };
                    let gen2 = HeadGeneration::try_new(2).expect("gen 2");
                    let CasOutcome::Committed(updated) =
                        AsyncAuthorityStore::compare_exchange_head(
                            &store,
                            &cx,
                            &head_key,
                            receipt.token(),
                            gen2,
                            b"head-gen-2-ok",
                        )
                        .await
                        .expect("permitted CAS succeeds")
                    else {
                        panic!("expected Committed");
                    };
                    assert_eq!(updated.generation(), gen2);
                    assert!(!store.is_commit_sync_tainted());
                    // Exit without close checkpoint so the trace proves COMMIT itself synced WAL.
                    std::process::exit(0);
                });
                return;
            }
            _ => {}
        }

        require_strace();

        // 1. Permitted twin: normal head CAS issues at least one WAL fsync/fdatasync AT COMMIT.
        let scratch_ok = ScratchDir::new("commit-ok");
        let (head_key, _) = seed_store_with_head(scratch_ok.path());
        let wal_ok = scratch_ok.path().join(companions::WAL);
        let ok_trace = scratch_ok.path().join("ok.strace");
        let ok_out = spawn_traced_child(
            test_fn,
            "permitted_commit_sync",
            scratch_ok.path(),
            &ok_trace,
            &[
                "-P".to_owned(),
                wal_ok.to_string_lossy().into_owned(),
                "-e".to_owned(),
                "trace=fsync,fdatasync".to_owned(),
            ],
        );
        assert!(
            ok_out.status.success(),
            "permitted child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
        let ok_raw = fs::read_to_string(&ok_trace).expect("read ok strace");
        assert!(
            ok_raw.contains("fsync(") || ok_raw.contains("fdatasync("),
            "expected at least one WAL fsync/fdatasync during head CAS commit; trace={ok_raw}"
        );

        // 2. COMMIT WAL I/O EIO: maps to Ambiguous(NoResponse), taints connection,
        // refuses reuse with CommitSyncTainted, and a fresh reopen reconciles cleanly.
        let scratch_eio = ScratchDir::new("commit-eio");
        let _ = seed_store_with_head(scratch_eio.path());
        let wal_eio = scratch_eio.path().join(companions::WAL);
        let eio_trace = scratch_eio.path().join("eio.strace");
        let eio_out = spawn_traced_child(
            test_fn,
            "commit_sync_eio",
            scratch_eio.path(),
            &eio_trace,
            &[
                "-P".to_owned(),
                wal_eio.to_string_lossy().into_owned(),
                "-e".to_owned(),
                "trace=pwrite64,write".to_owned(),
                "-e".to_owned(),
                "inject=pwrite64:error=EIO:when=1".to_owned(),
            ],
        );
        assert!(
            eio_out.status.success(),
            "commit_sync_eio child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&eio_out.stdout),
            String::from_utf8_lossy(&eio_out.stderr)
        );
        let eio_raw = fs::read_to_string(&eio_trace).expect("read eio strace");
        assert!(
            eio_raw.contains("(INJECTED)"),
            "expected injected EIO on authority.fsqlite-wal COMMIT write; trace={eio_raw}"
        );

        // Fresh reopen reconciles cleanly from disk (either gen 1 or gen 2, never corrupt).
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let db_eio = scratch_eio.path().join(companions::DATABASE);
        runtime.block_on(async {
            let mut reopened = FsqliteAuthorityStore::open(
                &cx,
                db_eio.to_str().expect("utf8 db path"),
                StoreInstanceId::from_raw(9002),
                AuthorityLimits::default(),
            )
            .await
            .expect("reopen after COMMIT sync EIO must reconcile cleanly");
            let HeadRead::Present(observed) = reopened
                .read_head(&cx, &head_key)
                .await
                .expect("read head after reconcile")
            else {
                panic!("expected reconciled head");
            };
            assert!(
                observed.body() == b"head-gen-1" || observed.body() == b"head-gen-2-eio",
                "reconciled head must be either predecessor or candidate atomically, got {:?}",
                observed.body()
            );
            reopened.close(&cx).await.expect("close reconciled store");
        });

        // 3. Pre-COMMIT read I/O EIO: on Linux, `fsqlite-core 0.4.13` opens file-backed
        // databases through `IoUringVfs`, which reads data pages via `io_uring_enter`
        // unless `io_uring_setup` is unavailable (in which case it falls back cleanly
        // to `UnixFile` `pread64`). Inject `io_uring_setup:error=ENOSYS` in both probe
        // and fault runs so `read_immutable` deterministically issues `pread64` on
        // `authority.fsqlite` or `authority.fsqlite-wal` on every Linux kernel.
        //
        // NON-CLAIM (recorded per review comment 7880): because `io_uring_setup` is
        // answered with `ENOSYS`, this pre-COMMIT read-fault step exercises only the
        // `UnixFile` `pread64` fallback read path; it does NOT exercise Linux
        // `io_uring` (`io_uring_enter`) reads on kernels where `io_uring` is active.
        //
        // Because `-P <path>` filters out non-path syscalls like `io_uring_setup`, run without
        // `-P`: advance the worker thread's per-thread read counter past any `ld.so`
        // startup reads on other threads via `PAD_BODY_COUNT`, probe the exact
        // `(pid, syscall, per_pid_count)` of the first `authority.fsqlite>` or
        // `authority.fsqlite-wal>` read after `PHASE_BEFORE_READ`, assert
        // `other_pid_max < inject_when`, and assert `(INJECTED)` lands on authority storage.
        let scratch_pre = ScratchDir::new("pre-commit-eio");
        let _ = seed_store_with_head(scratch_pre.path());
        let db_pre = scratch_pre.path().join(companions::DATABASE);
        let probe_trace = scratch_pre.path().join("probe.strace");
        let probe_out = spawn_traced_child(
            test_fn,
            "probe_pre_commit_read",
            scratch_pre.path(),
            &probe_trace,
            &[
                "-e".to_owned(),
                "trace=openat,pread64,read,io_uring_setup".to_owned(),
                "-e".to_owned(),
                "inject=io_uring_setup:error=ENOSYS".to_owned(),
            ],
        );
        assert!(
            probe_out.status.success(),
            "probe_pre_commit_read failed: stdout={} stderr={}",
            String::from_utf8_lossy(&probe_out.stdout),
            String::from_utf8_lossy(&probe_out.stderr)
        );
        let probe_raw = fs::read_to_string(&probe_trace).expect("read probe trace");
        let mut per_pid_counts: BTreeMap<(String, &'static str), usize> = BTreeMap::new();
        let mut saw_marker = false;
        let mut target_read: Option<(String, &'static str, usize)> = None;
        for line in probe_raw.lines() {
            if line.contains(PHASE_BEFORE_READ) {
                saw_marker = true;
                continue;
            }
            if let Some((pid, syscall)) = parse_read_entry(line) {
                let count = per_pid_counts.entry((pid.clone(), syscall)).or_insert(0);
                *count += 1;
                if saw_marker && target_read.is_none() && is_authority_storage_fd_line(line) {
                    target_read = Some((pid, syscall, *count));
                }
            }
        }
        assert!(
            saw_marker,
            "probe trace never saw {PHASE_BEFORE_READ}; trace={probe_raw}"
        );
        let (target_pid, target_syscall, inject_when) = target_read.unwrap_or_else(|| {
            panic!(
                "probe trace saw no authority storage read after {PHASE_BEFORE_READ}; trace={probe_raw}"
            )
        });
        let other_pid_max = per_pid_counts
            .iter()
            .filter(|((pid, sc), _)| pid != &target_pid && *sc == target_syscall)
            .map(|(_, &c)| c)
            .max()
            .unwrap_or(0);
        assert!(
            other_pid_max < inject_when,
            "another thread reached {target_syscall} count {other_pid_max} >= target when={inject_when} before read_immutable; counts={per_pid_counts:?}"
        );

        let pre_trace = scratch_pre.path().join("pre.strace");
        let pre_out = spawn_traced_child(
            test_fn,
            "pre_commit_read_eio",
            scratch_pre.path(),
            &pre_trace,
            &[
                "-e".to_owned(),
                format!("trace={target_syscall},io_uring_setup"),
                "-e".to_owned(),
                "inject=io_uring_setup:error=ENOSYS".to_owned(),
                "-e".to_owned(),
                format!("inject={target_syscall}:error=EIO:when={inject_when}"),
            ],
        );
        let pre_raw = fs::read_to_string(&pre_trace).expect("read pre strace");
        let injected_on_storage = pre_raw
            .lines()
            .any(|line| line.contains("(INJECTED)") && is_authority_storage_fd_line(line));
        assert!(
            injected_on_storage,
            "pre-COMMIT EIO injection missed on authority storage {target_syscall} #{inject_when} (target_pid={target_pid}); trace={pre_raw}; child_stdout={}; child_stderr={}",
            String::from_utf8_lossy(&pre_out.stdout),
            String::from_utf8_lossy(&pre_out.stderr)
        );
        assert!(
            pre_out.status.success(),
            "pre_commit_read_eio child failed ({target_syscall} when={inject_when}): stdout={} stderr={}",
            String::from_utf8_lossy(&pre_out.stdout),
            String::from_utf8_lossy(&pre_out.stderr)
        );
        // Sanity check the seed body is untouched after pre-COMMIT EIO.
        let body_key = ImmutableKey::new(b"seed/body-1".to_vec()).expect("body key");
        runtime.block_on(async {
            let mut check = FsqliteAuthorityStore::open(
                &cx,
                db_pre.to_str().expect("utf8 db path"),
                StoreInstanceId::from_raw(9002),
                AuthorityLimits::default(),
            )
            .await
            .expect("open pre_commit_eio store cleanly");
            assert_eq!(
                check
                    .read_immutable(&cx, &body_key)
                    .await
                    .expect("read seed body"),
                ImmutableRead::Present(b"seed-payload-1".to_vec())
            );
            check.close(&cx).await.expect("close check store");
        });
    }

    #[test]
    fn staged_pre_head_defers_wal_sync_until_covering_head_publication_and_unsynced_write_is_lost()
    {
        let test_fn = "linux_commit_sync_faults::staged_pre_head_defers_wal_sync_until_covering_head_publication_and_unsynced_write_is_lost";
        match std::env::var(CHILD_MODE_ENV).as_deref() {
            Ok("staged_only") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                runtime.block_on(async {
                    let store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(9002),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open store");
                    let k1 = ImmutableKey::new(b"deferred/one".to_vec()).expect("k1");
                    let k2 = ImmutableKey::new(b"deferred/two".to_vec()).expect("k2");
                    assert_eq!(
                        AsyncAuthorityStore::put_if_absent_staged_for_head_publication(
                            &store,
                            &cx,
                            &k1,
                            b"deferred-body-1",
                            "covered by subsequent head publication",
                        )
                        .await
                        .expect("staged single"),
                        PutOutcome::Created
                    );
                    assert_eq!(
                        AsyncAuthorityStore::put_if_absent_batch_staged_for_head_publication(
                            &store,
                            &cx,
                            &[(k2, b"deferred-body-2".to_vec())],
                            "covered by subsequent head publication",
                        )
                        .await
                        .expect("staged batch"),
                        vec![PutOutcome::Created]
                    );
                    assert_eq!(store.synchronous_mode(&cx).await.expect("sync mode"), 1);
                    // Exit without close/head publication so WAL is unsynced.
                    std::process::exit(0);
                });
                return;
            }
            Ok("staged_then_head_publish") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                let head_key = HeadKey::new(b"repo/head".to_vec()).expect("head key");
                runtime.block_on(async {
                    let store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(9002),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open store");
                    let HeadRead::Present(receipt) =
                        store.read_head(&cx, &head_key).await.expect("read head")
                    else {
                        panic!("expected seeded head");
                    };
                    let k1 = ImmutableKey::new(b"deferred/one".to_vec()).expect("k1");
                    let k2 = ImmutableKey::new(b"deferred/two".to_vec()).expect("k2");
                    assert_eq!(
                        AsyncAuthorityStore::put_if_absent_staged_for_head_publication(
                            &store,
                            &cx,
                            &k1,
                            b"deferred-body-1",
                            "covered by subsequent head publication",
                        )
                        .await
                        .expect("staged single"),
                        PutOutcome::Created
                    );
                    assert_eq!(
                        AsyncAuthorityStore::put_if_absent_batch_staged_for_head_publication(
                            &store,
                            &cx,
                            &[(k2, b"deferred-body-2".to_vec())],
                            "covered by subsequent head publication",
                        )
                        .await
                        .expect("staged batch"),
                        vec![PutOutcome::Created]
                    );
                    let gen2 = HeadGeneration::try_new(2).expect("gen 2");
                    let CasOutcome::Committed(_) = AsyncAuthorityStore::compare_exchange_head(
                        &store,
                        &cx,
                        &head_key,
                        receipt.token(),
                        gen2,
                        b"head-gen-2-covered",
                    )
                    .await
                    .expect("covering SyncedFull head publish") else {
                        panic!("expected Committed");
                    };
                    assert_eq!(
                        store
                            .synchronous_mode(&cx)
                            .await
                            .expect("sync mode after covering head publish"),
                        2,
                        "covering SyncedFull head publication must restore PRAGMA synchronous=FULL"
                    );
                    // Exit immediately without orderly close checkpoint.
                    std::process::exit(0);
                });
                return;
            }
            _ => {}
        }

        require_strace();

        // Part A: pre-head staged writes WITHOUT covering head publication issue ZERO WAL fsyncs
        // and are LOST if a power cut discards unsynced WAL frames.
        let scratch_a = ScratchDir::new("staged-only");
        let _ = seed_store_with_head(scratch_a.path());
        let wal_a = scratch_a.path().join(companions::WAL);
        let trace_a = scratch_a.path().join("staged_only.strace");
        let out_a = spawn_traced_child(
            test_fn,
            "staged_only",
            scratch_a.path(),
            &trace_a,
            &[
                "-P".to_owned(),
                wal_a.to_string_lossy().into_owned(),
                "-e".to_owned(),
                "trace=fsync,fdatasync".to_owned(),
            ],
        );
        assert!(
            out_a.status.success(),
            "staged_only child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_a.stdout),
            String::from_utf8_lossy(&out_a.stderr)
        );
        let raw_a = fs::read_to_string(&trace_a).expect("read staged_only trace");
        let syncs_a = raw_a
            .lines()
            .filter(|line| line.contains("fsync(") || line.contains("fdatasync("))
            .count();
        assert_eq!(
            syncs_a, 0,
            "pre-head staged writes must issue 0 WAL fsyncs before head publication; trace={raw_a}"
        );

        // Build synced-only power-cut copy (since WAL had 0 syncs, drop unsynced -wal/-shm).
        let cut_a = ScratchDir::new("staged-only-cut");
        fs::copy(
            scratch_a.path().join(companions::DATABASE),
            cut_a.path().join(companions::DATABASE),
        )
        .expect("copy main db");
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let k1 = ImmutableKey::new(b"deferred/one".to_vec()).expect("k1");
        let k2 = ImmutableKey::new(b"deferred/two".to_vec()).expect("k2");
        runtime.block_on(async {
            let mut reopened = FsqliteAuthorityStore::open(
                &cx,
                cut_a
                    .path()
                    .join(companions::DATABASE)
                    .to_str()
                    .expect("utf8"),
                StoreInstanceId::from_raw(9002),
                AuthorityLimits::default(),
            )
            .await
            .expect("open power-cut copy A");
            assert_eq!(
                reopened.read_immutable(&cx, &k1).await.expect("read k1"),
                ImmutableRead::Absent,
                "unsynced staged body without covering sync must be lost on synced-only power cut"
            );
            assert_eq!(
                reopened.read_immutable(&cx, &k2).await.expect("read k2"),
                ImmutableRead::Absent
            );
            reopened.close(&cx).await.expect("close A");
        });

        // Part B: same two pre-head staged writes followed by SyncedFull head publication
        // issue EXACTLY 1 WAL fsync (at head COMMIT), and BOTH staged bodies AND the new head
        // survive a synced-only power-cut copy (DB + synced WAL, stale/absent -shm).
        let scratch_b = ScratchDir::new("staged-covered");
        let (head_key, _) = seed_store_with_head(scratch_b.path());
        let wal_b = scratch_b.path().join(companions::WAL);
        let trace_b = scratch_b.path().join("staged_covered.strace");
        let out_b = spawn_traced_child(
            test_fn,
            "staged_then_head_publish",
            scratch_b.path(),
            &trace_b,
            &[
                "-P".to_owned(),
                wal_b.to_string_lossy().into_owned(),
                "-e".to_owned(),
                "trace=fsync,fdatasync".to_owned(),
            ],
        );
        assert!(
            out_b.status.success(),
            "staged_then_head_publish child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out_b.stdout),
            String::from_utf8_lossy(&out_b.stderr)
        );
        let raw_b = fs::read_to_string(&trace_b).expect("read staged_covered trace");
        let syncs_b = raw_b
            .lines()
            .filter(|line| line.contains("fsync(") || line.contains("fdatasync("))
            .count();
        assert_eq!(
            syncs_b, 1,
            "staged writes + covering head publish must issue exactly 1 WAL fsync; trace={raw_b}"
        );

        let cut_b = ScratchDir::new("staged-covered-cut");
        fs::copy(
            scratch_b.path().join(companions::DATABASE),
            cut_b.path().join(companions::DATABASE),
        )
        .expect("copy main db B");
        fs::copy(&wal_b, cut_b.path().join(companions::WAL)).expect("copy synced wal B");
        runtime.block_on(async {
            let mut reopened = FsqliteAuthorityStore::open(
                &cx,
                cut_b
                    .path()
                    .join(companions::DATABASE)
                    .to_str()
                    .expect("utf8"),
                StoreInstanceId::from_raw(9002),
                AuthorityLimits::default(),
            )
            .await
            .expect("open power-cut copy B");
            assert_eq!(
                reopened.read_immutable(&cx, &k1).await.expect("read k1"),
                ImmutableRead::Present(b"deferred-body-1".to_vec()),
                "covering head WAL sync must make earlier staged single body durable"
            );
            assert_eq!(
                reopened.read_immutable(&cx, &k2).await.expect("read k2"),
                ImmutableRead::Present(b"deferred-body-2".to_vec()),
                "covering head WAL sync must make earlier staged batch body durable"
            );
            let HeadRead::Present(head) = reopened
                .read_head(&cx, &head_key)
                .await
                .expect("read head B")
            else {
                panic!("expected head B");
            };
            assert_eq!(head.body(), b"head-gen-2-covered");
            reopened.close(&cx).await.expect("close B");
        });
    }
}
