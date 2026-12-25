#![forbid(unsafe_code)]

//! Regression tests for `frankengit-checkpoint-log-sync-iq68j`.
//!
//! Verifies at the Linux syscall boundary that `fsqlite` 0.4.13 syncs
//! `authority.fsqlite-wal` before overwriting the first page of
//! `authority.fsqlite` during both background auto-checkpoints and shutdown
//! checkpoints, and that a failed WAL sync writes zero database pages and
//! recovers cleanly on retry.

#[cfg(target_os = "linux")]
mod linux_syscall_order {
    use std::collections::HashMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use fgit_authority::{AuthorityLimits, ImmutableKey, ImmutableRead, StoreInstanceId};
    use fgit_authority_fsqlite::{FsqliteAuthorityStore, companions};
    use fgit_runtime::boot::RuntimeProfile;
    use fgit_runtime::meter::BudgetClass;
    use fsqlite::{AsyncConnection, SqliteValue};
    use fsqlite_types::cx::Cx;

    const CHILD_MODE_ENV: &str = "FGIT_IQ68J_CHILD_MODE";
    const CHILD_DIR_ENV: &str = "FGIT_IQ68J_CHILD_DIR";
    const PHASE_AFTER_OPEN: &str = "iq68j-phase-after-open";
    const PHASE_BEFORE_CLOSE: &str = "iq68j-phase-before-close";
    const PHASE_BEFORE_EXIT: &str = "iq68j-phase-before-exit";

    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "fgit-iq68j-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            );
            let path = std::env::temp_dir().join(unique);
            fs::create_dir_all(&path).expect("create temp dir");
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

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum TraceEvent {
        Marker(String),
        WalWrite { ret: i64 },
        WalSync { ret: i64, injected: bool },
        DbWrite { offset: u64, ret: i64 },
        DbSync { ret: i64, injected: bool },
    }

    fn require_strace() {
        let status = Command::new("strace")
            .arg("--version")
            .output()
            .expect("strace must be available on Linux to verify checkpoint syscall ordering");
        assert!(
            status.status.success(),
            "strace --version failed: {}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    fn parse_pid_and_body(line: &str) -> (u64, &str) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("[pid ") {
            if let Some((pid_str, after)) = rest.split_once("] ") {
                if let Ok(pid) = pid_str.trim().parse::<u64>() {
                    return (pid, after.trim());
                }
            }
        }
        if let Some((first, rest)) = trimmed.split_once(' ') {
            if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(pid) = first.parse::<u64>() {
                    return (pid, rest.trim());
                }
            }
        }
        (0, trimmed)
    }

    fn reassemble_strace_lines(raw: &str) -> Vec<String> {
        let mut pending: HashMap<u64, String> = HashMap::new();
        let mut complete = Vec::new();
        for line in raw.lines() {
            let (pid, body) = parse_pid_and_body(line);
            if let Some(prefix) = body.strip_suffix("<unfinished ...>") {
                pending.insert(pid, prefix.to_owned());
                continue;
            }
            if let Some(after_head) = body.strip_prefix("<... ") {
                if let Some((_, tail)) = after_head.split_once(" resumed>") {
                    if let Some(mut prefix) = pending.remove(&pid) {
                        prefix.push_str(tail);
                        complete.push(prefix);
                    }
                    continue;
                }
            }
            complete.push(body.to_owned());
        }
        complete
    }

    fn parse_return_code(line: &str) -> Option<(i64, bool)> {
        let (_, rhs) = line.rsplit_once(" = ")?;
        let injected = rhs.contains("(INJECTED)");
        let token = rhs.split_whitespace().next()?;
        let ret = token.parse::<i64>().ok()?;
        Some((ret, injected))
    }

    fn extract_fd_path(line: &str) -> Option<&str> {
        let open = line.find('<')?;
        let rest = &line[open + 1..];
        let close = rest.find('>')?;
        Some(&rest[..close])
    }

    fn parse_pwrite_offset(line: &str) -> Option<u64> {
        let (call, _) = line.rsplit_once(" = ")?;
        let args = call.strip_suffix(')')?;
        let (_, off_str) = args.rsplit_once(", ")?;
        off_str.trim().parse::<u64>().ok()
    }

    fn parse_trace_events(raw: &str, dir: &Path) -> Vec<TraceEvent> {
        let db_path = dir
            .join(companions::DATABASE)
            .to_string_lossy()
            .into_owned();
        let wal_path = dir.join(companions::WAL).to_string_lossy().into_owned();
        let mut events = Vec::new();

        for line in reassemble_strace_lines(raw) {
            for marker in [PHASE_AFTER_OPEN, PHASE_BEFORE_CLOSE, PHASE_BEFORE_EXIT] {
                if line.starts_with("openat(") && line.contains(marker) {
                    events.push(TraceEvent::Marker(marker.to_owned()));
                }
            }
            if line.starts_with("pwrite64(") || line.starts_with("write(") {
                let Some(path) = extract_fd_path(&line) else {
                    continue;
                };
                let Some((ret, _)) = parse_return_code(&line) else {
                    continue;
                };
                if path == wal_path && ret > 0 {
                    events.push(TraceEvent::WalWrite { ret });
                } else if path == db_path && ret > 0 {
                    let offset = parse_pwrite_offset(&line).unwrap_or(0);
                    events.push(TraceEvent::DbWrite { offset, ret });
                }
                continue;
            }
            if line.starts_with("fsync(") || line.starts_with("fdatasync(") {
                let Some(path) = extract_fd_path(&line) else {
                    continue;
                };
                let Some((ret, injected)) = parse_return_code(&line) else {
                    continue;
                };
                if path == wal_path {
                    events.push(TraceEvent::WalSync { ret, injected });
                } else if path == db_path {
                    events.push(TraceEvent::DbSync { ret, injected });
                }
            }
        }
        events
    }

    fn body_key(tag: &str) -> ImmutableKey {
        ImmutableKey::new(format!("iq68j/{tag}").into_bytes()).expect("valid immutable key")
    }

    fn payload(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add(u8::try_from(i % 251).unwrap_or(0)))
            .collect()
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
        cmd.output().expect("spawn traced child test process")
    }

    fn assert_wal_synced_before_first_db_write(
        events: &[TraceEvent],
        start_idx: usize,
        end_idx: usize,
        require_prior_wal_write: bool,
        context: &str,
    ) {
        let window = &events[start_idx..end_idx];
        let first_db_rel = window
            .iter()
            .position(|ev| matches!(ev, TraceEvent::DbWrite { .. }))
            .unwrap_or_else(|| {
                panic!(
                    "expected at least one checkpoint DB page write in {context}; events={window:?}"
                )
            });
        let first_db_idx = start_idx + first_db_rel;

        let search_start = if require_prior_wal_write {
            let last_wal_write_idx = events[..first_db_idx]
                .iter()
                .rposition(|ev| matches!(ev, TraceEvent::WalWrite { .. }))
                .unwrap_or_else(|| {
                    panic!("expected WAL writes before checkpoint DB page write in {context}")
                });
            last_wal_write_idx + 1
        } else {
            start_idx
        };

        let wal_sync_between = events[search_start..first_db_idx]
            .iter()
            .any(|ev| matches!(ev, TraceEvent::WalSync { ret: 0, .. }));
        assert!(
            wal_sync_between,
            "missing WAL fsync/fdatasync between idx {search_start} \
             and first checkpoint DB page write (idx {first_db_idx}) in {context}; \
             slice={:?}",
            &events[search_start.saturating_sub(1)..=first_db_idx]
        );

        let last_db_rel = window
            .iter()
            .rposition(|ev| matches!(ev, TraceEvent::DbWrite { .. }))
            .expect("first_db_rel already found");
        let last_db_idx = start_idx + last_db_rel;
        let db_sync_after = events[last_db_idx + 1..end_idx]
            .iter()
            .any(|ev| matches!(ev, TraceEvent::DbSync { ret: 0, .. }));
        assert!(
            db_sync_after,
            "missing DB fsync/fdatasync after checkpoint DB page writes in {context}"
        );
    }

    #[test]
    fn shutdown_checkpoint_syncs_wal_before_first_database_page_write() {
        if std::env::var(CHILD_MODE_ENV).as_deref() == Ok("shutdown") {
            let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir env"));
            let db = dir.join(companions::DATABASE);
            let runtime = RuntimeProfile::deterministic().build().expect("runtime");
            let cx = Cx::new();
            cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
            runtime.block_on(async {
                let mut store = FsqliteAuthorityStore::open(
                    &cx,
                    db.to_str().expect("utf8 db path"),
                    StoreInstanceId::from_raw(701),
                    AuthorityLimits::default(),
                )
                .await
                .expect("open store");
                fs::write(dir.join(PHASE_AFTER_OPEN), b"1").expect("mark open");
                for i in 0u8..8 {
                    store
                        .put_if_absent(&cx, &body_key(&format!("shutdown-{i}")), &payload(i, 4096))
                        .await
                        .expect("put_if_absent");
                }
                fs::write(dir.join(PHASE_BEFORE_CLOSE), b"1").expect("mark before close");
                store.close(&cx).await.expect("shutdown close");
            });
            return;
        }

        require_strace();
        let scratch = ScratchDir::new("shutdown-order");
        let trace_path = scratch.path().join("strace.log");
        let out = spawn_traced_child(
            "linux_syscall_order::shutdown_checkpoint_syncs_wal_before_first_database_page_write",
            "shutdown",
            scratch.path(),
            &trace_path,
            &[
                "-e".to_owned(),
                "trace=openat,pwrite64,write,fsync,fdatasync,ftruncate".to_owned(),
            ],
        );
        assert!(
            out.status.success(),
            "shutdown child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let raw = fs::read_to_string(&trace_path).expect("read strace log");
        let events = parse_trace_events(&raw, scratch.path());
        let after_open = events
            .iter()
            .position(|e| e == &TraceEvent::Marker(PHASE_AFTER_OPEN.to_owned()))
            .expect("after-open marker present");
        let before_close = events
            .iter()
            .position(|e| e == &TraceEvent::Marker(PHASE_BEFORE_CLOSE.to_owned()))
            .expect("before-close marker present");

        let premature_db_writes = events[after_open..before_close]
            .iter()
            .filter(|e| matches!(e, TraceEvent::DbWrite { .. }))
            .count();
        assert_eq!(
            premature_db_writes, 0,
            "8 small writes should remain in WAL until shutdown checkpoint"
        );
        assert_wal_synced_before_first_db_write(
            &events,
            before_close,
            events.len(),
            true,
            "shutdown checkpoint",
        );

        // Verify all 8 committed bodies survive reopen.
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let db = scratch.path().join(companions::DATABASE);
        runtime.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                &cx,
                db.to_str().expect("utf8 db path"),
                StoreInstanceId::from_raw(701),
                AuthorityLimits::default(),
            )
            .await
            .expect("reopen after shutdown checkpoint");
            for i in 0u8..8 {
                let got = store
                    .read_immutable(&cx, &body_key(&format!("shutdown-{i}")))
                    .await
                    .expect("read_immutable");
                assert_eq!(got, ImmutableRead::Present(payload(i, 4096)));
            }
            store.close(&cx).await.expect("close");
        });
    }

    #[test]
    fn background_checkpoint_syncs_wal_before_first_database_page_write() {
        // 560 * 8 WAL frames = 4,480 frames (> 4,000-frame fsqlite-core 0.4.13
        // `checkpoint_should_delay_for_write_pressure` cap) so background
        // auto-checkpoint runs regardless of disk write rate.
        const WRITE_COUNT: u16 = 560;
        const BODY_BYTES: usize = 16 * 1024;

        if std::env::var(CHILD_MODE_ENV).as_deref() == Ok("background") {
            let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir env"));
            let db = dir.join(companions::DATABASE);
            let runtime = RuntimeProfile::deterministic().build().expect("runtime");
            let cx = Cx::new();
            // Avoid the 15 s `BudgetClass::Database` cap when every write syncs the WAL under strace.
            cx.set_native_cx(runtime.request_cx(BudgetClass::BackgroundController));
            runtime.block_on(async {
                let store = FsqliteAuthorityStore::open(
                    &cx,
                    db.to_str().expect("utf8 db path"),
                    StoreInstanceId::from_raw(702),
                    AuthorityLimits::default(),
                )
                .await
                .expect("open store");
                fs::write(dir.join(PHASE_AFTER_OPEN), b"1").expect("mark open");
                for i in 0..WRITE_COUNT {
                    store
                        .put_if_absent(
                            &cx,
                            &body_key(&format!("bg-{i}")),
                            &payload((i % 251) as u8, BODY_BYTES),
                        )
                        .await
                        .expect("put_if_absent");
                }
                fs::write(dir.join(PHASE_BEFORE_EXIT), b"1").expect("mark before exit");
                // Exit before running store.close() so only background auto-checkpoint writes DB pages.
                std::process::exit(0);
            });
            return;
        }

        require_strace();
        let scratch = ScratchDir::new("background-order");
        let trace_path = scratch.path().join("strace.log");
        let out = spawn_traced_child(
            "linux_syscall_order::background_checkpoint_syncs_wal_before_first_database_page_write",
            "background",
            scratch.path(),
            &trace_path,
            &[
                "-e".to_owned(),
                "trace=openat,pwrite64,write,fsync,fdatasync,ftruncate".to_owned(),
            ],
        );
        assert!(
            out.status.success(),
            "background child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        let raw = fs::read_to_string(&trace_path).expect("read strace log");
        let events = parse_trace_events(&raw, scratch.path());
        let after_open = events
            .iter()
            .position(|e| e == &TraceEvent::Marker(PHASE_AFTER_OPEN.to_owned()))
            .expect("after-open marker present");
        let before_exit = events
            .iter()
            .position(|e| e == &TraceEvent::Marker(PHASE_BEFORE_EXIT.to_owned()))
            .expect("before-exit marker present");

        assert_wal_synced_before_first_db_write(
            &events,
            after_open,
            before_exit,
            true,
            "background auto-checkpoint",
        );

        // Reopen cleanly and verify all committed bodies survive recovery.
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        let db = scratch.path().join(companions::DATABASE);
        runtime.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                &cx,
                db.to_str().expect("utf8 db path"),
                StoreInstanceId::from_raw(702),
                AuthorityLimits::default(),
            )
            .await
            .expect("reopen after background checkpoint");
            for i in [0u16, 1, 159, WRITE_COUNT - 1] {
                let got = store
                    .read_immutable(&cx, &body_key(&format!("bg-{i}")))
                    .await
                    .expect("read_immutable");
                assert_eq!(
                    got,
                    ImmutableRead::Present(payload((i % 251) as u8, BODY_BYTES))
                );
            }
            store.close(&cx).await.expect("close");
        });
    }

    fn seed_uncheckpointed_wal(dir: &Path) {
        let db = dir.join(companions::DATABASE);
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        runtime.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                &cx,
                db.to_str().expect("utf8 db path"),
                StoreInstanceId::from_raw(703),
                AuthorityLimits::default(),
            )
            .await
            .expect("open baseline store");
            store
                .put_if_absent(&cx, &body_key("base-0"), &payload(1, 4096))
                .await
                .expect("seed base-0");
            store.close(&cx).await.expect("close baseline store");
        });
    }

    #[test]
    fn checkpoint_log_sync_failure_writes_no_database_page_and_retries_cleanly() {
        let test_fn = "linux_syscall_order::checkpoint_log_sync_failure_writes_no_database_page_and_retries_cleanly";
        match std::env::var(CHILD_MODE_ENV).as_deref() {
            Ok("stage_wal") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir env"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                runtime.block_on(async {
                    let store = FsqliteAuthorityStore::open(
                        &cx,
                        db.to_str().expect("utf8 db path"),
                        StoreInstanceId::from_raw(703),
                        AuthorityLimits::default(),
                    )
                    .await
                    .expect("open for staging");
                    for i in 0u8..6 {
                        store
                            .put_if_absent(
                                &cx,
                                &body_key(&format!("staged-{i}")),
                                &payload(10 + i, 4096),
                            )
                            .await
                            .expect("stage body in WAL");
                    }
                    // Exit without checkpointing so staged bodies reside solely in the WAL.
                    std::process::exit(0);
                });
                return;
            }
            Ok("run_checkpoint_expect_err") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir env"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                runtime.block_on(async {
                    let conn = AsyncConnection::open(&cx, db.to_str().expect("utf8").to_owned())
                        .await
                        .expect("open checkpoint connection");
                    let err = conn
                        .query(&cx, "PRAGMA wal_checkpoint(TRUNCATE);")
                        .await
                        .expect_err("injected WAL sync EIO must fail checkpoint");
                    eprintln!("observed_checkpoint_err={err}");
                    // Exit immediately without close checkpoint so no secondary writes occur.
                    std::process::exit(0);
                });
                return;
            }
            Ok("run_checkpoint_expect_ok") => {
                let dir = PathBuf::from(std::env::var(CHILD_DIR_ENV).expect("child dir env"));
                let db = dir.join(companions::DATABASE);
                let runtime = RuntimeProfile::deterministic().build().expect("runtime");
                let cx = Cx::new();
                cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
                runtime.block_on(async {
                    let mut conn =
                        AsyncConnection::open(&cx, db.to_str().expect("utf8").to_owned())
                            .await
                            .expect("open permitted checkpoint connection");
                    // Use RESTART (not TRUNCATE) so fsqlite reports pre-reset
                    // `(busy=0, log>0, checkpointed==log)` rather than post-truncate `(0,0,0)`.
                    let rows = conn
                        .query(&cx, "PRAGMA wal_checkpoint(RESTART);")
                        .await
                        .expect("permitted checkpoint succeeds");
                    let row = rows.first().expect("one checkpoint row");
                    assert_eq!(row.get(0), Some(&SqliteValue::Integer(0)), "not busy");
                    let Some(SqliteValue::Integer(log_frames)) = row.get(1) else {
                        panic!("expected integer log count");
                    };
                    let Some(SqliteValue::Integer(checkpointed)) = row.get(2) else {
                        panic!("expected integer checkpointed count");
                    };
                    assert!(*log_frames > 0, "WAL had frames to checkpoint");
                    assert_eq!(checkpointed, log_frames, "all WAL frames backfilled");
                    conn.close(&cx).await.expect("close connection");
                });
                return;
            }
            _ => {}
        }

        require_strace();

        // 1. Refusal case: inject EIO on the WAL sync during checkpoint.
        let scratch_fail = ScratchDir::new("sync-fail");
        seed_uncheckpointed_wal(scratch_fail.path());
        let stage_trace = scratch_fail.path().join("stage.log");
        let staged = spawn_traced_child(
            test_fn,
            "stage_wal",
            scratch_fail.path(),
            &stage_trace,
            &["-e".to_owned(), "trace=close".to_owned()],
        );
        assert!(staged.status.success(), "stage_wal failed");

        let db_path = scratch_fail.path().join(companions::DATABASE);
        let wal_path = scratch_fail.path().join(companions::WAL);
        let db_before = fs::read(&db_path).expect("read db before injected sync failure");

        let fail_trace = scratch_fail.path().join("fail.log");
        let fail_out = spawn_traced_child(
            test_fn,
            "run_checkpoint_expect_err",
            scratch_fail.path(),
            &fail_trace,
            &[
                "-P".to_owned(),
                wal_path.to_string_lossy().into_owned(),
                "-P".to_owned(),
                db_path.to_string_lossy().into_owned(),
                "-e".to_owned(),
                "trace=pwrite64,write,fsync,fdatasync".to_owned(),
                "-e".to_owned(),
                "inject=fsync,fdatasync:error=EIO:when=1".to_owned(),
            ],
        );
        assert!(
            fail_out.status.success(),
            "checkpoint fault child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&fail_out.stdout),
            String::from_utf8_lossy(&fail_out.stderr)
        );

        let raw_fail = fs::read_to_string(&fail_trace).expect("read fail trace");
        let fail_events = parse_trace_events(&raw_fail, scratch_fail.path());
        assert!(
            fail_events.iter().any(|e| matches!(
                e,
                TraceEvent::WalSync {
                    ret: -1,
                    injected: true
                }
            )),
            "expected injected EIO on authority.fsqlite-wal sync; events={fail_events:?}"
        );
        assert!(
            !fail_events
                .iter()
                .any(|e| matches!(e, TraceEvent::DbWrite { .. })),
            "failed WAL sync must write ZERO database pages; events={fail_events:?}"
        );
        let db_after_fail = fs::read(&db_path).expect("read db after injected sync failure");
        assert_eq!(
            db_before, db_after_fail,
            "database file bytes must be completely unchanged after WAL sync failure"
        );

        // Retry checkpoint cleanly without fault injection: must succeed and persist all bodies.
        let retry_trace = scratch_fail.path().join("retry.log");
        let retry_out = spawn_traced_child(
            test_fn,
            "run_checkpoint_expect_ok",
            scratch_fail.path(),
            &retry_trace,
            &[
                "-e".to_owned(),
                "trace=pwrite64,write,fsync,fdatasync".to_owned(),
            ],
        );
        assert!(
            retry_out.status.success(),
            "retry checkpoint failed: stdout={} stderr={}",
            String::from_utf8_lossy(&retry_out.stdout),
            String::from_utf8_lossy(&retry_out.stderr)
        );
        let retry_raw = fs::read_to_string(&retry_trace).expect("read retry trace");
        let retry_events = parse_trace_events(&retry_raw, scratch_fail.path());
        assert_wal_synced_before_first_db_write(
            &retry_events,
            0,
            retry_events.len(),
            false,
            "retried checkpoint after WAL sync failure",
        );

        // Verify every staged body + base body is readable after retry.
        let runtime = RuntimeProfile::deterministic().build().expect("runtime");
        let cx = Cx::new();
        cx.set_native_cx(runtime.request_cx(BudgetClass::Database));
        runtime.block_on(async {
            let mut store = FsqliteAuthorityStore::open(
                &cx,
                db_path.to_str().expect("utf8"),
                StoreInstanceId::from_raw(703),
                AuthorityLimits::default(),
            )
            .await
            .expect("reopen after retried checkpoint");
            assert_eq!(
                store
                    .read_immutable(&cx, &body_key("base-0"))
                    .await
                    .expect("read base-0"),
                ImmutableRead::Present(payload(1, 4096))
            );
            for i in 0u8..6 {
                assert_eq!(
                    store
                        .read_immutable(&cx, &body_key(&format!("staged-{i}")))
                        .await
                        .expect("read staged"),
                    ImmutableRead::Present(payload(10 + i, 4096))
                );
            }
            store.close(&cx).await.expect("close");
        });

        // 2. Near-identical permitted twin: exact same staged store without injected EIO succeeds immediately.
        let scratch_ok = ScratchDir::new("sync-permitted");
        seed_uncheckpointed_wal(scratch_ok.path());
        let ok_stage = spawn_traced_child(
            test_fn,
            "stage_wal",
            scratch_ok.path(),
            &scratch_ok.path().join("stage.log"),
            &["-e".to_owned(), "trace=close".to_owned()],
        );
        assert!(ok_stage.status.success(), "permitted twin stage_wal failed");
        let ok_trace = scratch_ok.path().join("ok.log");
        let ok_out = spawn_traced_child(
            test_fn,
            "run_checkpoint_expect_ok",
            scratch_ok.path(),
            &ok_trace,
            &[
                "-e".to_owned(),
                "trace=pwrite64,write,fsync,fdatasync".to_owned(),
            ],
        );
        assert!(
            ok_out.status.success(),
            "permitted twin checkpoint failed: stdout={} stderr={}",
            String::from_utf8_lossy(&ok_out.stdout),
            String::from_utf8_lossy(&ok_out.stderr)
        );
    }
}
