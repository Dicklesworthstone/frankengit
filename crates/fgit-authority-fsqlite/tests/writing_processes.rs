#![forbid(unsafe_code)]
//! Several real processes write to one authority database (`frankengit-fmpze`).
//!
//! `fsqlite 0.4.13` puts one rowid on two leaves when two processes split and
//! extend the same leaf. The writers' lock keeps that from happening. The check
//! walks `fgit_immutable_body` in tree order, because this engine's own
//! `integrity_check` does not compare leaf keys with their parent. Stock
//! SQLite judges the same workload in `recovery/two_writing_processes.sh`.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use fgit_authority::{
    AsyncAuthorityStore, AuthorityLimits, ImmutableKey, PutOutcome, StoreInstanceId,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite::{AsyncConnection, SqliteValue};
use fsqlite_types::cx::Cx;

const DATABASE_ENV: &str = "FGIT_WRITING_PROCESS_DATABASE";
const WRITER_ENV: &str = "FGIT_WRITING_PROCESS_NUMBER";
const BODIES_ENV: &str = "FGIT_WRITING_PROCESS_BODIES";

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "fgit-writing-processes-{label}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("scratch directory");
        Self(directory)
    }

    fn database(&self) -> PathBuf {
        self.0.join("authority.fsqlite")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn runtime() -> NodeRuntime {
    RuntimeProfile::deterministic().build().expect("runtime")
}

fn context(node: &NodeRuntime) -> Cx {
    let cx = Cx::new();
    cx.set_native_cx(node.request_cx(BudgetClass::BackgroundController));
    cx
}

fn open(node: &NodeRuntime, cx: &Cx, database: &Path) -> FsqliteAuthorityStore {
    node.block_on(FsqliteAuthorityStore::open(
        cx,
        database.to_string_lossy(),
        StoreInstanceId::from_raw(77),
        AuthorityLimits::default(),
    ))
    .expect("open the shared store")
}

fn body(writer: u32, number: u32) -> (ImmutableKey, Vec<u8>) {
    let key = format!("writer-{writer:02}/body-{number:05}").into_bytes();
    // Sizes between about 100 bytes and 3 KiB, so that leaves split often and
    // at different fill levels.
    let length = 100 + usize::try_from((writer * 977 + number * 1_301) % 3_000).expect("small");
    let bytes = key.iter().copied().cycle().take(length).collect();
    (ImmutableKey::new(key).expect("bounded key"), bytes)
}

/// Not a test of its own: the body of the child processes below.
#[test]
fn writing_process() {
    let Ok(database) = std::env::var(DATABASE_ENV) else {
        return;
    };
    let number = |name| {
        std::env::var(name)
            .expect("set by the parent")
            .parse::<u32>()
            .expect("a number")
    };
    let (writer, bodies) = (number(WRITER_ENV), number(BODIES_ENV));
    let node = runtime();
    let cx = context(&node);
    let mut store = open(&node, &cx, Path::new(&database));
    for index in 0..bodies {
        let (key, bytes) = body(writer, index);
        let outcome = node.block_on(store.put_if_absent(&cx, &key, &bytes));
        assert_eq!(outcome, Ok(PutOutcome::Created), "body {index}");
    }
    node.block_on(store.close(&cx)).expect("close");
}

fn start(database: &Path, writer: u32, bodies: u32) -> Child {
    Command::new(std::env::current_exe().expect("this test program"))
        .args(["--exact", "writing_process", "--nocapture"])
        .env(DATABASE_ENV, database)
        .env(WRITER_ENV, writer.to_string())
        .env(BODIES_ENV, bodies.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("start a writing process")
}

/// The rowids of the body table in the order of its leaves.
fn rowids(node: &NodeRuntime, cx: &Cx, database: &Path) -> Vec<i64> {
    let mut connection = node
        .block_on(AsyncConnection::open(cx, database.to_string_lossy()))
        .expect("open for the walk");
    // Asking for the body keeps the key's index from answering instead.
    let rows = node
        .block_on(connection.query(
            cx,
            "SELECT rowid, length(body_bytes) FROM fgit_immutable_body",
        ))
        .expect("walk the table");
    node.block_on(connection.close(cx)).expect("close the walk");
    rows.iter()
        .map(|row| match row.get(0) {
            Some(SqliteValue::Integer(rowid)) => *rowid,
            other => panic!("unexpected rowid {other:?}"),
        })
        .collect()
}

fn assert_ordered(rowids: &[i64]) {
    let disorder: Vec<_> = rowids
        .windows(2)
        .filter(|pair| pair[0] >= pair[1])
        .collect();
    assert!(
        disorder.is_empty(),
        "rowids out of order between leaves: {disorder:?}"
    );
}

#[test]
fn processes_that_write_together_leave_an_ordered_tree() {
    const ROUNDS: u32 = 6;
    const WRITERS: u32 = 4;
    const BODIES: u32 = 120;
    for round in 0..ROUNDS {
        let scratch = Scratch::new(&format!("together-{round}"));
        let database = scratch.database();
        // The first opener writes the schema. Half of the rounds leave that to
        // the racing processes as well.
        let node = runtime();
        let cx = context(&node);
        if round % 2 == 0 {
            let mut store = open(&node, &cx, &database);
            node.block_on(store.close(&cx)).expect("close");
        }
        let writers: Vec<_> = (0..WRITERS)
            .map(|writer| start(&database, writer, BODIES))
            .collect();
        for mut writer in writers {
            assert!(
                writer.wait().expect("writer ends").success(),
                "round {round}: every write must succeed"
            );
        }
        let rowids = rowids(&node, &cx, &database);
        assert_ordered(&rowids);
        assert_eq!(rowids.len(), (WRITERS * BODIES) as usize, "round {round}");
    }
}

#[test]
fn a_writer_killed_at_any_moment_does_not_block_the_next_one() {
    let scratch = Scratch::new("killed");
    let database = scratch.database();
    let node = runtime();
    let cx = context(&node);
    let mut store = open(&node, &cx, &database);
    let mut written = 0_u32;
    for round in 0..12_u32 {
        let mut writer = start(&database, 10 + round, 100_000);
        std::thread::sleep(Duration::from_millis(u64::from(150 + round * 37)));
        writer.kill().expect("SIGKILL");
        writer.wait().expect("reaped");
        for suffix in ["-write-gate.lock", "-write-queue.lock"] {
            let lock = File::open(format!("{}{suffix}", database.display())).expect("lock file");
            assert!(
                lock.try_lock().is_ok(),
                "round {round}: a dead writer still holds {suffix}"
            );
        }
        let (key, bytes) = body(1, round);
        // As in production, through the retry layer: right after the kill the
        // engine may answer `BusyRecovery` while it repairs its shared index.
        assert_eq!(
            node.block_on(AsyncAuthorityStore::put_if_absent(
                &store, &cx, &key, &bytes
            )),
            Ok(PutOutcome::Created),
            "round {round}"
        );
        written += 1;
    }
    node.block_on(store.close(&cx)).expect("close");
    let rowids = rowids(&node, &cx, &database);
    assert_ordered(&rowids);
    assert!(
        rowids.len() > written as usize,
        "the killed writers must have written something before they died"
    );
}
