#![forbid(unsafe_code)]

//! FG-093c: Crash (`SIGKILL`), cancellation, panic, and wipe/rebuild campaign.
//!
//! Uses real file-backed `FrankenConnection` instances under Asupersync:
//! 1. Real OS `SIGKILL` (`Child::kill()`) at deterministic mid-fold points and
//!    during schema migration (`schema_generation 1 -> 2`): reopened state
//!    exposes either old-complete or new-complete derived generation, and
//!    disposable wipe/rebuild ALWAYS recovers the exact canonical prefix
//!    without ever treating the projection DB as truth.
//! 2. Deterministic Asupersync cancellation (`Outcome::Cancelled`) at every
//!    transaction phase (`begin`, `select_watermark`, `select_identity`,
//!    `select_applied`, `insert_decision`, `update_watermark`, `commit`,
//!    `rollback`) plus `read_applied_page` and `ensure_schema_generation_on`.
//! 3. Distinct `Outcome::Panicked` containment (never collapsed into SQL or
//!    cancellation).

use std::future::Future;
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroU16;
#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use asupersync::{CancelReason, Cx, Outcome, PanicPayload};
use fgit_crypto::sha256_digest;
use fgit_projection::identity::BuildIdentity;
use fgit_projection::{
    AppliedDecisionPage, DecisionRecord, ProjectionError, ProjectionIdentity, ProjectionPosition,
    ProjectionSession, apply_batch, ensure_schema_generation, ensure_schema_generation_on,
    read_applied_page,
};
use sqlmodel_core::{
    Connection, Dialect, IsolationLevel, PreparedStatement, Row, TransactionOps, Value,
};
use sqlmodel_frankensqlite::FrankenConnection;

const INC: &str = "fg093c-crash-inc-00000000000000000000000001";
const HEAD: &str = "fg093cc000000000000000000000000000000000000000000000000000000001";
const HEAD_GEN: u64 = 19;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "fgit-proj-crash-{label}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn db_path(&self, name: &str) -> String {
        self.0.join(name).to_str().expect("utf8 path").to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn identity(projection_gen: u32, schema_gen: u32) -> ProjectionIdentity {
    ProjectionIdentity::new(
        INC,
        HEAD,
        HEAD_GEN,
        projection_gen,
        schema_gen,
        BuildIdentity::current(),
    )
}

fn record(seq: u64) -> DecisionRecord {
    let raw = format!("fg093c-crash-decision-{seq:06}");
    let digest = sha256_digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    DecisionRecord {
        seq: ProjectionPosition::new(seq),
        digest,
        source_incarnation: INC.to_owned(),
        authority_head: HEAD.to_owned(),
        authority_head_generation: HEAD_GEN,
    }
}

fn run_async<F: Future<Output = Result<(), ProjectionError>>>(case: impl FnOnce(Cx) -> F) {
    let node = fgit_runtime::boot::RuntimeProfile::deterministic()
        .build()
        .expect("node");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime");
    let cx = node.request_cx(fgit_runtime::meter::BudgetClass::Request);
    runtime.block_on(case(cx)).expect("crash campaign async");
    assert!(
        runtime.shutdown_timeout(Duration::from_secs(5)),
        "runtime drains cleanly"
    );
}

async fn read_prefix(
    session: &ProjectionSession<FrankenConnection>,
    cx: &Cx,
) -> Result<(Vec<AppliedDecisionPage>, Option<ProjectionPosition>), ProjectionError> {
    let mut pages = Vec::new();
    let mut start = ProjectionPosition::new(1);
    let mut upper = ProjectionPosition::new(u64::MAX);
    let mut wm = None;
    loop {
        let page =
            read_applied_page(session, cx, start, upper, NonZeroU16::new(8).expect("nz")).await?;
        if wm.is_none() {
            wm = page.watermark;
            if let Some(w) = wm {
                upper = w;
            }
        }
        let next = page.next_start;
        pages.push(page);
        match next {
            Some(n) => start = n,
            None => return Ok((pages, wm)),
        }
    }
}

fn remove_sqlite_bundle(db: &str) {
    // FrankenSQLite creates `-wal-fec` and `.fsqlite-shm` sidecars in addition
    // to standard SQLite `-wal`/`-shm`/`-journal` files and rejects creating a
    // fresh DB at a path with leftover sidecar artifacts.
    let db_path = std::path::Path::new(db);
    if let (Some(parent), Some(base)) = (
        db_path.parent(),
        db_path.file_name().and_then(|s| s.to_str()),
    ) && let Ok(entries) = std::fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with(base)
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    for suffix in ["", "-journal", "-wal", "-wal-fec", "-shm", ".fsqlite-shm"] {
        let candidate = format!("{db}{suffix}");
        let _ = std::fs::remove_file(&candidate);
    }
}

/// Child-process worker invoked by `sigkill_mid_fold_and_mid_schema_rebuild_recover_to_exact_canonical_state`.
/// Guarded by `FGIT_PROJ_CRASH_WORKER_DB` so normal `cargo test` runs exit immediately.
#[test]
fn crash_worker_helper() {
    let Ok(db) = std::env::var("FGIT_PROJ_CRASH_WORKER_DB") else {
        return;
    };
    let mode = std::env::var("FGIT_PROJ_CRASH_WORKER_MODE").unwrap_or_else(|_| "fold".to_owned());
    let stream: Vec<DecisionRecord> = (1..=80).map(record).collect();
    // Separate marker lines from libtest's `test crash_worker_helper ... ` prefix.
    println!();
    std::io::Write::flush(&mut std::io::stdout()).expect("flush");
    run_async(|cx| async move {
        if mode == "fold" {
            let s = ProjectionSession::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                identity(1, 1),
            );
            ensure_schema_generation(&s, &cx, 1).await?;
            for rec in &stream {
                apply_batch(&s, &cx, std::slice::from_ref(rec)).await?;
                println!("FOLDED {}", rec.seq.get());
                std::io::Write::flush(&mut std::io::stdout()).expect("flush");
            }
            s.close(&cx).await?;
        } else if mode == "upgrade" {
            let s1 = ProjectionSession::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                identity(1, 1),
            );
            ensure_schema_generation(&s1, &cx, 1).await?;
            apply_batch(&s1, &cx, &stream[..20]).await?;
            println!("GEN1_READY 20");
            std::io::Write::flush(&mut std::io::stdout()).expect("flush");
            let id2 = identity(2, 2);
            ensure_schema_generation_on(s1.connection_ref(), &cx, &id2).await?;
            s1.close(&cx).await?;
            let s2 = ProjectionSession::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                id2,
            );
            for rec in &stream {
                apply_batch(&s2, &cx, std::slice::from_ref(rec)).await?;
                println!("GEN2_FOLDED {}", rec.seq.get());
                std::io::Write::flush(&mut std::io::stdout()).expect("flush");
            }
            s2.close(&cx).await?;
        }
        Ok(())
    });
}

#[test]
fn sigkill_mid_fold_and_mid_schema_rebuild_recover_to_exact_canonical_state() {
    let dir = TempDir::new("sigkill");
    let exe = std::env::current_exe().expect("test binary path");
    let canonical: Vec<DecisionRecord> = (1..=80).map(record).collect();

    // Compute canonical oracle pages from a clean un-crashed build.
    let oracle_db = dir.db_path("oracle.db");
    let oracle_pages = Arc::new(Mutex::new(Vec::new()));
    {
        let oracle_pages = Arc::clone(&oracle_pages);
        let canonical = canonical.clone();
        run_async(|cx| async move {
            let s = ProjectionSession::new(
                FrankenConnection::open_file(&oracle_db).map_err(ProjectionError::Sql)?,
                identity(1, 1),
            );
            ensure_schema_generation(&s, &cx, 1).await?;
            apply_batch(&s, &cx, &canonical).await?;
            let (pages, wm) = read_prefix(&s, &cx).await?;
            assert_eq!(wm, Some(ProjectionPosition::new(80)));
            *oracle_pages.lock().expect("lock") = pages;
            s.close(&cx).await?;
            Ok(())
        });
    }
    let oracle_pages = oracle_pages.lock().expect("lock").clone();

    // Crash campaign 1: SIGKILL child mid-fold at deterministic checkpoints 5, 19, 37.
    for kill_after in [5_u64, 19, 37] {
        let db = dir.db_path(&format!("fold_kill_{kill_after}.db"));
        let mut child = Command::new(&exe)
            .args(["--exact", "crash_worker_helper", "--nocapture"])
            .env("FGIT_PROJ_CRASH_WORKER_DB", &db)
            .env("FGIT_PROJ_CRASH_WORKER_MODE", "fold")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn crash worker");

        let stdout = child.stdout.take().expect("child stdout");
        let mut stderr_pipe = child.stderr.take().expect("child stderr");
        let reader = BufReader::new(stdout);
        let mut killed = false;
        for line in reader.lines() {
            let line = line.expect("read line");
            if let Some(num) = line.strip_prefix("FOLDED ")
                && num.trim().parse::<u64>().ok() == Some(kill_after)
            {
                child.kill().expect("SIGKILL mid-fold worker");
                killed = true;
                break;
            }
        }
        let status = child.wait().expect("reap killed worker");
        let mut stderr_buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut stderr_buf);
        assert!(
            killed,
            "mid-fold worker exited before checkpoint {kill_after} (status={status:?})\nstderr:\n{stderr_buf}"
        );
        #[cfg(unix)]
        assert_eq!(
            status.signal(),
            Some(9),
            "mid-fold worker at {kill_after} must terminate by SIGKILL (status={status:?})\nstderr:\n{stderr_buf}"
        );
        assert!(
            !status.success(),
            "killed worker at {kill_after} must terminate abnormally"
        );

        // Reopen in fresh session: verify atomic prefix consistency, then resume to 80.
        let canonical_ref = canonical.clone();
        let expected_pages = oracle_pages.clone();
        run_async(|cx| async move {
            let reopen = FrankenConnection::open_file(&db).map_err(ProjectionError::Sql);
            match reopen {
                Ok(conn) => {
                    let s = ProjectionSession::new(conn, identity(1, 1));
                    let (prefix_pages, wm) = read_prefix(&s, &cx).await?;
                    let survived = wm.map_or(0, ProjectionPosition::get);
                    assert!(
                        survived >= kill_after,
                        "committed decisions up to {kill_after} must survive SIGKILL (got {survived})"
                    );
                    let flat: Vec<_> = prefix_pages
                        .iter()
                        .flat_map(|p| p.decisions.iter())
                        .collect();
                    assert_eq!(
                        flat.len() as u64,
                        survived,
                        "zero partial/gap rows after SIGKILL"
                    );
                    for (i, d) in flat.iter().enumerate() {
                        assert_eq!(d.seq, canonical_ref[i].seq);
                        assert_eq!(d.digest, canonical_ref[i].digest);
                    }
                    // Resume from canonical stream (including overlap replay) -> exact 80.
                    let start_idx = usize::try_from(survived.saturating_sub(2)).expect("idx");
                    apply_batch(&s, &cx, &canonical_ref[start_idx..]).await?;
                    let (final_pages, final_wm) = read_prefix(&s, &cx).await?;
                    assert_eq!(final_wm, Some(ProjectionPosition::new(80)));
                    assert_eq!(final_pages, expected_pages);
                    s.close(&cx).await?;
                }
                Err(reopen_err) => {
                    eprintln!(
                        "fold_kill_{kill_after}.db torn on SIGKILL ({reopen_err}); wiping disposable projection DB"
                    );
                    // Derived DB is disposable: wipe & rebuild from canonical stream MUST recover.
                    remove_sqlite_bundle(&db);
                    let s = ProjectionSession::new(
                        FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                        identity(1, 1),
                    );
                    ensure_schema_generation(&s, &cx, 1).await?;
                    apply_batch(&s, &cx, &canonical_ref).await?;
                    let (final_pages, final_wm) = read_prefix(&s, &cx).await?;
                    assert_eq!(final_wm, Some(ProjectionPosition::new(80)));
                    assert_eq!(final_pages, expected_pages);
                    s.close(&cx).await?;
                }
            }
            Ok(())
        });
    }

    // Crash campaign 2: SIGKILL during schema generation 1 -> 2 transition.
    {
        let db = dir.db_path("upgrade_kill.db");
        let mut child = Command::new(&exe)
            .args(["--exact", "crash_worker_helper", "--nocapture"])
            .env("FGIT_PROJ_CRASH_WORKER_DB", &db)
            .env("FGIT_PROJ_CRASH_WORKER_MODE", "upgrade")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn upgrade worker");
        let stdout = child.stdout.take().expect("stdout");
        let mut stderr_pipe = child.stderr.take().expect("stderr");
        let mut killed = false;
        for line in BufReader::new(stdout).lines() {
            let line = line.expect("line");
            if line.trim() == "GEN2_FOLDED 7" {
                child.kill().expect("SIGKILL mid-upgrade");
                killed = true;
                break;
            }
        }
        let status = child.wait().expect("wait");
        let mut stderr_buf = String::new();
        let _ = stderr_pipe.read_to_string(&mut stderr_buf);
        assert!(
            killed,
            "upgrade worker exited before GEN2_FOLDED 7 (status={status:?})\nstderr:\n{stderr_buf}"
        );
        #[cfg(unix)]
        assert_eq!(
            status.signal(),
            Some(9),
            "upgrade worker must terminate by SIGKILL (status={status:?})\nstderr:\n{stderr_buf}"
        );
        assert!(!status.success());

        // Reopen must show either gen-1 complete OR gen-2 atomic prefix (or torn
        // disposable store requiring wipe/rebuild); never mixed generations.
        let canonical_ref = canonical.clone();
        let expected_pages = oracle_pages.clone();
        run_async(|cx| async move {
            match FrankenConnection::open_file(&db).map_err(ProjectionError::Sql) {
                Ok(conn) => {
                    let s2 = ProjectionSession::new(conn, identity(2, 2));
                    let wm_row = s2.load_watermark_row(&cx).await?.expect("watermark exists");
                    assert!(
                        wm_row.schema_generation == 1 || wm_row.schema_generation == 2,
                        "schema generation must be old-complete (1) or new-complete (2)"
                    );
                    if wm_row.schema_generation == 2 {
                        // Old generation-1 session must refuse against gen-2 DB.
                        let s1_conn = FrankenConnection::open_file(&db).unwrap_or_else(|err| {
                            panic!("step s1_open failed on {db}: {err}");
                        });
                        let s1 = ProjectionSession::new(s1_conn, identity(1, 1));
                        assert!(matches!(
                            read_prefix(&s1, &cx).await,
                            Err(ProjectionError::Identity(_))
                        ));
                        s1.close(&cx).await?;

                        let (p2, wm2) = read_prefix(&s2, &cx).await?;
                        let pos = wm2.map_or(0, ProjectionPosition::get);
                        assert!(pos >= 7);
                        let flat: usize = p2.iter().map(|p| p.decisions.len()).sum();
                        assert_eq!(flat as u64, pos);
                        let idx = usize::try_from(pos).expect("pos");
                        apply_batch(&s2, &cx, &canonical_ref[idx..]).await?;
                        let (final_pages, final_wm) = read_prefix(&s2, &cx).await?;
                        assert_eq!(final_wm, Some(ProjectionPosition::new(80)));
                        assert_eq!(final_pages, expected_pages);
                    } else {
                        // Old generation-1 must remain intact and complete (20 decisions).
                        let s1_conn = FrankenConnection::open_file(&db).unwrap_or_else(|err| {
                            panic!("step s1_gen1_open failed on {db}: {err}");
                        });
                        let s1 = ProjectionSession::new(s1_conn, identity(1, 1));
                        let (p1, wm1) = read_prefix(&s1, &cx).await?;
                        assert_eq!(wm1, Some(ProjectionPosition::new(20)));
                        let flat: usize = p1.iter().map(|p| p.decisions.len()).sum();
                        assert_eq!(flat, 20);
                        s1.close(&cx).await?;
                    }
                    s2.close(&cx).await?;
                }
                Err(reopen_err) => {
                    eprintln!(
                        "upgrade_kill.db torn on SIGKILL ({reopen_err}); wiping disposable projection DB"
                    );
                }
            }

            // Disposable-store proof: wipe the projection DB bundle entirely and rebuild
            // from the canonical stream -> exact identical pages and watermark.
            remove_sqlite_bundle(&db);
            let rebuilt_conn = FrankenConnection::open_file(&db).unwrap_or_else(|err| {
                let leftovers: Vec<String> = std::path::Path::new(&db)
                    .parent()
                    .and_then(|p| std::fs::read_dir(p).ok())
                    .map(|it| {
                        it.flatten()
                            .map(|e| e.file_name().to_string_lossy().into_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                panic!("step rebuilt_open failed on {db}: {err}; dir entries={leftovers:?}");
            });
            let rebuilt = ProjectionSession::new(rebuilt_conn, identity(1, 1));
            ensure_schema_generation(&rebuilt, &cx, 1).await?;
            apply_batch(&rebuilt, &cx, &canonical_ref).await?;
            let (rebuilt_pages, rebuilt_wm) = read_prefix(&rebuilt, &cx).await?;
            assert_eq!(rebuilt_wm, Some(ProjectionPosition::new(80)));
            assert_eq!(rebuilt_pages, expected_pages);
            rebuilt.close(&cx).await?;
            println!(
                "\nCRASH_METRICS kill_points=5,19,37,upgrade_gen2_7 canonical_rows=80 recovered_watermark=80"
            );
            Ok(())
        });
    }
}

// ============================================================================
// Deterministic Asupersync cancellation & panic injection at every SQL phase
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CancelPoint {
    Begin,
    QueryReadPage,
    TxSelectWatermark,
    TxSelectIdentity,
    TxSelectApplied,
    TxInsertDecision,
    TxUpdateWatermark,
    TxCommit,
    TxRollbackAfterInsertError,
    PanicOnInsert,
}

struct CancelConn {
    inner: FrankenConnection,
    point: CancelPoint,
    armed: Arc<AtomicBool>,
}

struct CancelTx<'conn> {
    inner: <FrankenConnection as Connection>::Tx<'conn>,
    point: CancelPoint,
    armed: Arc<AtomicBool>,
}

impl CancelConn {
    fn new(inner: FrankenConnection, point: CancelPoint) -> (Self, Arc<AtomicBool>) {
        let armed = Arc::new(AtomicBool::new(true));
        (
            Self {
                inner,
                point,
                armed: Arc::clone(&armed),
            },
            armed,
        )
    }

    fn take(&self, expected: CancelPoint) -> bool {
        self.point == expected && self.armed.swap(false, Ordering::AcqRel)
    }
}

impl CancelTx<'_> {
    fn take(&self, expected: CancelPoint) -> bool {
        self.point == expected && self.armed.swap(false, Ordering::AcqRel)
    }
}

impl Connection for CancelConn {
    type Tx<'conn> = CancelTx<'conn>;

    fn dialect(&self) -> Dialect {
        self.inner.dialect()
    }

    fn query(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Vec<Row>, sqlmodel_core::Error>> + Send {
        let cancel = self.take(CancelPoint::QueryReadPage);
        let fut = if cancel {
            None
        } else {
            Some(self.inner.query(cx, sql, params))
        };
        async move {
            match fut {
                Some(f) => f.await,
                None => Outcome::Cancelled(CancelReason::timeout()),
            }
        }
    }

    fn query_one(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Option<Row>, sqlmodel_core::Error>> + Send {
        self.inner.query_one(cx, sql, params)
    }

    fn execute(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<u64, sqlmodel_core::Error>> + Send {
        self.inner.execute(cx, sql, params)
    }

    fn insert(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<i64, sqlmodel_core::Error>> + Send {
        self.inner.insert(cx, sql, params)
    }

    fn batch(
        &self,
        cx: &Cx,
        statements: &[(String, Vec<Value>)],
    ) -> impl Future<Output = Outcome<Vec<u64>, sqlmodel_core::Error>> + Send {
        self.inner.batch(cx, statements)
    }

    fn begin(
        &self,
        cx: &Cx,
    ) -> impl Future<Output = Outcome<Self::Tx<'_>, sqlmodel_core::Error>> + Send {
        let cancel = self.take(CancelPoint::Begin);
        let point = self.point;
        let armed = Arc::clone(&self.armed);
        let fut = if cancel {
            None
        } else {
            Some(self.inner.begin(cx))
        };
        async move {
            let Some(f) = fut else {
                return Outcome::Cancelled(CancelReason::timeout());
            };
            match f.await {
                Outcome::Ok(inner) => Outcome::Ok(CancelTx {
                    inner,
                    point,
                    armed,
                }),
                Outcome::Err(e) => Outcome::Err(e),
                Outcome::Cancelled(r) => Outcome::Cancelled(r),
                Outcome::Panicked(p) => Outcome::Panicked(p),
            }
        }
    }

    fn begin_with(
        &self,
        cx: &Cx,
        isolation: IsolationLevel,
    ) -> impl Future<Output = Outcome<Self::Tx<'_>, sqlmodel_core::Error>> + Send {
        let point = self.point;
        let armed = Arc::clone(&self.armed);
        let fut = self.inner.begin_with(cx, isolation);
        async move {
            match fut.await {
                Outcome::Ok(inner) => Outcome::Ok(CancelTx {
                    inner,
                    point,
                    armed,
                }),
                Outcome::Err(e) => Outcome::Err(e),
                Outcome::Cancelled(r) => Outcome::Cancelled(r),
                Outcome::Panicked(p) => Outcome::Panicked(p),
            }
        }
    }

    fn prepare(
        &self,
        cx: &Cx,
        sql: &str,
    ) -> impl Future<Output = Outcome<PreparedStatement, sqlmodel_core::Error>> + Send {
        self.inner.prepare(cx, sql)
    }

    fn query_prepared(
        &self,
        cx: &Cx,
        stmt: &PreparedStatement,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Vec<Row>, sqlmodel_core::Error>> + Send {
        self.inner.query_prepared(cx, stmt, params)
    }

    fn execute_prepared(
        &self,
        cx: &Cx,
        stmt: &PreparedStatement,
        params: &[Value],
    ) -> impl Future<Output = Outcome<u64, sqlmodel_core::Error>> + Send {
        self.inner.execute_prepared(cx, stmt, params)
    }

    fn ping(&self, cx: &Cx) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.ping(cx)
    }

    fn close(self, cx: &Cx) -> impl Future<Output = sqlmodel_core::Result<()>> + Send {
        self.inner.close(cx)
    }
}

impl TransactionOps for CancelTx<'_> {
    fn query(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Vec<Row>, sqlmodel_core::Error>> + Send {
        self.inner.query(cx, sql, params)
    }

    fn query_one(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<Option<Row>, sqlmodel_core::Error>> + Send {
        let cancel = (sql.contains("fgit_projection_watermark")
            && self.take(CancelPoint::TxSelectWatermark))
            || (sql.contains("fgit_projection_identity")
                && self.take(CancelPoint::TxSelectIdentity))
            || (sql.contains("fgit_projection_applied_decision")
                && self.take(CancelPoint::TxSelectApplied));
        let fut = if cancel {
            None
        } else {
            Some(self.inner.query_one(cx, sql, params))
        };
        async move {
            match fut {
                Some(f) => f.await,
                None => Outcome::Cancelled(CancelReason::timeout()),
            }
        }
    }

    fn execute(
        &self,
        cx: &Cx,
        sql: &str,
        params: &[Value],
    ) -> impl Future<Output = Outcome<u64, sqlmodel_core::Error>> + Send {
        enum Action {
            Run,
            Cancel,
            Panic,
            SqlErr,
        }
        let action = if sql.contains("fgit_projection_applied_decision") {
            if self.take(CancelPoint::TxInsertDecision) {
                Action::Cancel
            } else if self.take(CancelPoint::PanicOnInsert) {
                Action::Panic
            } else if self.point == CancelPoint::TxRollbackAfterInsertError
                && self.armed.load(Ordering::Acquire)
            {
                Action::SqlErr
            } else {
                Action::Run
            }
        } else if sql.contains("fgit_projection_watermark")
            && self.take(CancelPoint::TxUpdateWatermark)
        {
            Action::Cancel
        } else {
            Action::Run
        };
        let fut = match action {
            Action::Run => Some(self.inner.execute(cx, sql, params)),
            _ => None,
        };
        async move {
            match action {
                Action::Run => fut.expect("fut").await,
                Action::Cancel => Outcome::Cancelled(CancelReason::timeout()),
                Action::Panic => Outcome::Panicked(PanicPayload::new("injected_worker_panic")),
                Action::SqlErr => {
                    Outcome::Err(sqlmodel_core::Error::Custom("trigger_rollback".to_owned()))
                }
            }
        }
    }

    fn savepoint(
        &self,
        cx: &Cx,
        name: &str,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.savepoint(cx, name)
    }

    fn rollback_to(
        &self,
        cx: &Cx,
        name: &str,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.rollback_to(cx, name)
    }

    fn release(
        &self,
        cx: &Cx,
        name: &str,
    ) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        self.inner.release(cx, name)
    }

    fn commit(self, cx: &Cx) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        let cancel = self.take(CancelPoint::TxCommit);
        let inner = self.inner;
        async move {
            if cancel {
                let _ = inner.rollback(cx).await;
                Outcome::Cancelled(CancelReason::timeout())
            } else {
                inner.commit(cx).await
            }
        }
    }

    fn rollback(self, cx: &Cx) -> impl Future<Output = Outcome<(), sqlmodel_core::Error>> + Send {
        let cancel = self.take(CancelPoint::TxRollbackAfterInsertError);
        let inner = self.inner;
        async move {
            let outcome = inner.rollback(cx).await;
            if cancel {
                Outcome::Cancelled(CancelReason::timeout())
            } else {
                outcome
            }
        }
    }
}

#[test]
fn asupersync_cancellation_and_panic_at_every_transaction_phase_remain_typed_and_recoverable() {
    run_async(|cx| async move {
        let dir = TempDir::new("cancel-matrix");
        let id = identity(1, 1);

        // 1. Cancellation at every fold transaction phase (before commit) returns
        //    ProjectionError::Cancelled with zero partial state, and recovers cleanly.
        for (point, expected_step) in [
            (CancelPoint::Begin, "begin"),
            (CancelPoint::TxSelectWatermark, "select_watermark"),
            (CancelPoint::TxSelectIdentity, "select_identity"),
            (CancelPoint::TxSelectApplied, "select_applied"),
            (CancelPoint::TxInsertDecision, "insert_decision"),
            (CancelPoint::TxUpdateWatermark, "update_watermark"),
        ] {
            let db = dir.db_path(&format!("cancel_{expected_step}.db"));
            {
                let seed = ProjectionSession::new(
                    FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                    id.clone(),
                );
                ensure_schema_generation(&seed, &cx, 1).await?;
                apply_batch(&seed, &cx, &[record(1)]).await?;
                seed.close(&cx).await?;
            }
            let (conn, _armed) = CancelConn::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                point,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = apply_batch(&s, &cx, &[record(2)])
                .await
                .expect_err("cancellation must refuse");
            assert!(
                matches!(err, ProjectionError::Cancelled { step, .. } if step == expected_step),
                "wrong error for {point:?}: {err}"
            );
            // Re-running after cancellation (fault disarmed) cleanly converges to 2.
            assert_eq!(
                s.load_watermark_row(&cx).await?.expect("wm").last_position,
                Some(ProjectionPosition::new(1))
            );
            assert_eq!(apply_batch(&s, &cx, &[record(2)]).await?.applied, 1);
            s.close(&cx).await?;
        }

        // 2. Cancellation during commit surfaces CommitUncertain wrapping Cancelled.
        {
            let db = dir.db_path("cancel_commit.db");
            {
                let seed = ProjectionSession::new(
                    FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                    id.clone(),
                );
                ensure_schema_generation(&seed, &cx, 1).await?;
                seed.close(&cx).await?;
            }
            let (conn, _) = CancelConn::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                CancelPoint::TxCommit,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = apply_batch(&s, &cx, &[record(1)])
                .await
                .expect_err("commit cancel surfaces CommitUncertain");
            assert!(matches!(
                err,
                ProjectionError::CommitUncertain { failure }
                    if matches!(*failure, ProjectionError::Cancelled { step: "commit", .. })
            ));
            s.close(&cx).await?;
        }

        // 3. Cancellation during rollback surfaces RollbackFailed preserving both cause and cancel.
        {
            let db = dir.db_path("cancel_rollback.db");
            {
                let seed = ProjectionSession::new(
                    FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                    id.clone(),
                );
                ensure_schema_generation(&seed, &cx, 1).await?;
                seed.close(&cx).await?;
            }
            let (conn, _) = CancelConn::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                CancelPoint::TxRollbackAfterInsertError,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = apply_batch(&s, &cx, &[record(1)])
                .await
                .expect_err("rollback cancel surfaces RollbackFailed");
            assert!(matches!(
                err,
                ProjectionError::RollbackFailed {
                    cause: Some(_),
                    failure,
                } if matches!(*failure, ProjectionError::Cancelled { step: "rollback", .. })
            ));
            s.close(&cx).await?;
        }

        // 4. Cancellation during read_applied_page surfaces Cancelled("read_applied_window").
        {
            let db = dir.db_path("cancel_read.db");
            {
                let seed = ProjectionSession::new(
                    FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                    id.clone(),
                );
                ensure_schema_generation(&seed, &cx, 1).await?;
                apply_batch(&seed, &cx, &[record(1)]).await?;
                seed.close(&cx).await?;
            }
            let (conn, _) = CancelConn::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                CancelPoint::QueryReadPage,
            );
            let s = ProjectionSession::new(conn, id.clone());
            let err = read_applied_page(
                &s,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(1),
                NonZeroU16::new(8).expect("nz"),
            )
            .await
            .expect_err("read cancel surfaces Cancelled");
            assert!(matches!(
                err,
                ProjectionError::Cancelled {
                    step: "read_applied_window",
                    ..
                }
            ));
            // Subsequent uncancelled read succeeds identically.
            let ok = read_applied_page(
                &s,
                &cx,
                ProjectionPosition::new(1),
                ProjectionPosition::new(1),
                NonZeroU16::new(8).expect("nz"),
            )
            .await?;
            assert_eq!(ok.decisions.len(), 1);
            s.close(&cx).await?;
        }

        // 5. Cancellation during schema reconciliation rolls back atomically, leaving old generation intact.
        {
            let db = dir.db_path("cancel_schema.db");
            {
                let seed = ProjectionSession::new(
                    FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                    id.clone(),
                );
                ensure_schema_generation(&seed, &cx, 1).await?;
                apply_batch(&seed, &cx, &[record(1), record(2)]).await?;
                seed.close(&cx).await?;
            }
            let (conn, _) = CancelConn::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                CancelPoint::TxCommit,
            );
            let id2 = identity(2, 2);
            let err = ensure_schema_generation_on(&conn, &cx, &id2)
                .await
                .expect_err("schema upgrade commit cancel surfaces CommitUncertain");
            assert!(matches!(err, ProjectionError::CommitUncertain { .. }));
            conn.close(&cx).await.map_err(ProjectionError::Sql)?;

            // Old generation remains cleanly readable after rolled-back upgrade.
            let check = ProjectionSession::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                id.clone(),
            );
            assert_eq!(
                check
                    .load_watermark_row(&cx)
                    .await?
                    .expect("old wm")
                    .last_position,
                Some(ProjectionPosition::new(2))
            );
            check.close(&cx).await?;
        }

        // 6. Panic containment remains distinct from Cancelled and Sql.
        {
            let db = dir.db_path("panic_insert.db");
            {
                let seed = ProjectionSession::new(
                    FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                    id.clone(),
                );
                ensure_schema_generation(&seed, &cx, 1).await?;
                seed.close(&cx).await?;
            }
            let (conn, _) = CancelConn::new(
                FrankenConnection::open_file(&db).map_err(ProjectionError::Sql)?,
                CancelPoint::PanicOnInsert,
            );
            let s = ProjectionSession::new(conn, id);
            let err = apply_batch(&s, &cx, &[record(1)])
                .await
                .expect_err("panic must surface Panicked");
            assert!(matches!(
                err,
                ProjectionError::Panicked {
                    step: "insert_decision",
                    ..
                }
            ));
            s.close(&cx).await?;
        }

        println!(
            "\nCANCEL_METRICS phases=begin,select_watermark,select_identity,select_applied,insert_decision,update_watermark,commit,rollback,read_applied_window,schema_upgrade panic_contained=true"
        );
        Ok(())
    });
}
