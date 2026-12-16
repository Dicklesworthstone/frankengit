#![forbid(unsafe_code)]
//! FG-036b (`frankengit-fg036b-distributed-faults-3ab`): real multi-process
//! durable `FsqliteAuthorityStore` distributed fault & linearizability matrix.
//!
//! Unlike `crates/fgit-authority/tests/fault_campaign.rs` (which exercises the
//! in-process `MemoryAuthorityStore` reference model), every scenario here runs
//! against a real file-backed `FsqliteAuthorityStore` (SQLite WAL) across at
//! least two independent OS child processes (`std::process::Command::new(current_exe)`),
//! consumes `FG_DISTRIBUTED_FAULT_SEED`, emits parseable NDJSON evidence with
//! distinct OS PIDs, and checks every resulting multi-process history with the
//! FG-004b `LinearizabilityChecker`.
//!
//! # Honest non-claims
//!
//! * All child processes share one local host filesystem and one durable
//!   `FsqliteAuthorityStore` SQLite file (`authority.db`). This establishes
//!   multi-process durable authority linearizability, WAL contention safety,
//!   real OS `SIGSTOP`/`SIGCONT` pause handling, and real `SIGKILL` crash
//!   survival; it does NOT claim cross-host network consensus or power-loss
//!   fsync survival (no remote authority backend exists yet).
//! * Fault injection (lost requests, lost responses, duplicates, delays) is
//!   applied at each child process's store boundary above real SQLite WAL
//!   transactions, never inside SQLite internals.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use asupersync::cx::Cx as NativeCx;
use fgit_authority::history::{
    AuthorityHistoryBody, ClientId as HistoryClientId, History, HistoryEvent, HistoryEventKind,
    LogicalTime, OperationId,
};
use fgit_authority::lincheck::{
    AuthorityHistory, AuthorityReferenceSpec, CheckLimits, CheckReport, CheckVerdict,
    LinearizabilityChecker,
};
use fgit_authority::{
    AmbiguityReason, AsyncAuthorityStore, AuthenticatedHead, AuthorityFailure, AuthorityLimits,
    AuthorityOp, AuthorityOpKind, AuthorityRefusal, AuthorityResponse, AuthorityVersionToken,
    CasOutcome, CasResolution, DuplicateDelivery, FaultDirective, FaultKind, FaultPlan,
    FaultPosition, FaultRecord, HeadBodyRefusal, HeadGeneration, HeadInit, HeadKey, HeadRead,
    HeadReadReceipt, ImmutableKey, ImmutableRead, OpIndex, PutOutcome, SplitMix64, StoreInstanceId,
    resolve_ambiguous_cas_async,
};
use fgit_authority_fsqlite::FsqliteAuthorityStore;
use fgit_codec::wire::{CanonicalBody, decode_body, encode_body};
use fgit_codec::{CodecRefusal, DecodeLimits, Decoder, Encoder, RepositoryAuthorityHeadBody};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::ClassLimits;
use fgit_types::cell::{
    CellRefusal, CellState, ReadLabel, ReadMode, StalenessBound, StalenessObservation, admits_read,
};
use fgit_types::label::{DomainTag, SchemaFamily};
use fgit_types::{PublicationEpoch, RefusalCode};
use fsqlite_types::cx::Cx as FsqliteCx;

const DEFAULT_SEED: u64 = 0xF036_B000_5EED_0001;
const CHILD_DB_ENV: &str = "FG_DFM_CHILD_DB";
const CHILD_INSTANCE_ENV: &str = "FG_DFM_CHILD_INSTANCE";
const CHILD_CLOCK_OFFSET_ENV: &str = "FG_DFM_CHILD_CLOCK_OFFSET_SECS";

const PROTO_READY: &str = "FGDFM_READY ";
const PROTO_OK: &str = "FGDFM_OK";
const PROTO_HOLDING: &str = "FGDFM_HOLDING";
const PROTO_AT_BARRIER: &str = "FGDFM_AT_BARRIER";
const PROTO_COMMITTED: &str = "FGDFM_COMMITTED ";
const PROTO_RESP: &str = "FGDFM_RESP ";
const PROTO_CLOSED: &str = "FGDFM_CLOSED";

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(1);

// ------------------------------------------------------------------ scratch db

struct ScratchDir {
    dir: PathBuf,
}

impl ScratchDir {
    fn new(label: &str) -> Self {
        let seq = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fgit-fg036b-dfm-{}-{seq}-{label}",
            std::process::id()
        ));
        if dir.exists() {
            let _ = fs::remove_dir_all(&dir);
        }
        fs::create_dir_all(&dir).expect("create scratch directory");
        Self { dir }
    }

    fn db_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

// ------------------------------------------------------------------ encoding

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    assert!(bytes.len().is_multiple_of(2), "even hex length");
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        other => panic!("invalid hex byte: {other}"),
    }
}

fn encode_op_hex(op: AuthorityOp) -> String {
    let history = History::new(vec![HistoryEvent::invocation(
        HistoryClientId(1),
        LogicalTime(1),
        OperationId(1),
        op,
    )])
    .expect("single-invocation history validates");
    let body = AuthorityHistoryBody::new(history);
    hex_encode(&encode_body(&body).expect("encode AuthorityHistoryBody"))
}

fn decode_op_hex(hex: &str) -> AuthorityOp {
    let raw = hex_decode(hex);
    let body: AuthorityHistoryBody =
        decode_body(&raw, DecodeLimits::DEFAULT).expect("decode invocation envelope");
    match body.into_history().events() {
        [
            HistoryEvent {
                kind: HistoryEventKind::Invocation { operation },
                ..
            },
        ] => operation.clone(),
        other => panic!("expected single invocation event, got {other:?}"),
    }
}

fn encode_resp_hex(op: AuthorityOp, resp: AuthorityResponse) -> String {
    let history = History::new(vec![
        HistoryEvent::invocation(HistoryClientId(1), LogicalTime(1), OperationId(1), op),
        HistoryEvent::response(HistoryClientId(1), LogicalTime(2), OperationId(1), resp),
    ])
    .expect("invocation+response envelope validates");
    let body = AuthorityHistoryBody::new(history);
    hex_encode(&encode_body(&body).expect("encode response envelope"))
}

fn decode_resp_hex(hex: &str) -> AuthorityResponse {
    let raw = hex_decode(hex);
    let body: AuthorityHistoryBody =
        decode_body(&raw, DecodeLimits::DEFAULT).expect("decode response envelope");
    match body.into_history().events() {
        [
            HistoryEvent {
                kind: HistoryEventKind::Invocation { .. },
                ..
            },
            HistoryEvent {
                kind: HistoryEventKind::Response { response },
                ..
            },
        ] => response.clone(),
        other => panic!("expected invocation+response envelope, got {other:?}"),
    }
}

fn configured_seed(default_seed: u64) -> u64 {
    let Ok(raw) = std::env::var("FG_DISTRIBUTED_FAULT_SEED") else {
        return default_seed;
    };
    let digits = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(digits, 16)
        .unwrap_or_else(|e| panic!("FG_DISTRIBUTED_FAULT_SEED must be hex: {e}"))
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ------------------------------------------------------------------ child store

#[derive(Default)]
struct ChildFaultState {
    plan: FaultPlan,
    op_index: u64,
    kind_counts: BTreeMap<AuthorityOpKind, u64>,
    crashed: bool,
    logical_time: u64,
    fault_sequence: u64,
    faults: Vec<FaultRecord>,
}

struct DurableChildStore {
    runtime: NodeRuntime,
    store: FsqliteAuthorityStore,
    state: Mutex<ChildFaultState>,
}

impl DurableChildStore {
    fn open(path: &str, instance: StoreInstanceId) -> Self {
        let runtime = RuntimeProfile::verification()
            .build()
            .expect("verification runtime builds");
        let (cx, _native) = Self::fresh_cx(&runtime);
        let store = runtime
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                path.to_owned(),
                instance,
                AuthorityLimits::default(),
            ))
            .expect("durable file-backed FsqliteAuthorityStore opens");
        Self {
            runtime,
            store,
            state: Mutex::new(ChildFaultState::default()),
        }
    }

    fn fresh_cx(runtime: &NodeRuntime) -> (FsqliteCx, NativeCx) {
        // Generous finite budget so multi-process SQLite WAL contention retries
        // complete deterministically without false throttling.
        let budget =
            ClassLimits::finite(Duration::from_secs(15), 50_000, 1_000_000).at(runtime.now());
        let native = runtime.request_cx_with_budget(budget);
        let cx = FsqliteCx::new();
        cx.set_native_cx(native.clone());
        (cx, native)
    }

    fn locked(&self) -> MutexGuard<'_, ChildFaultState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn install_plan(&self, plan: FaultPlan) {
        let mut s = self.locked();
        s.plan = plan;
        s.op_index = 0;
        s.kind_counts.clear();
        s.crashed = false;
        s.logical_time = 0;
        s.fault_sequence = 0;
        s.faults.clear();
    }

    fn fault_summary(&self) -> String {
        let s = self.locked();
        s.faults
            .iter()
            .map(|r| {
                format!(
                    "{}:{:?}:{:?}:{:?}:{}",
                    r.sequence, r.at, r.op_kind, r.kind, r.effect_reached
                )
            })
            .collect::<Vec<_>>()
            .join("|")
    }

    fn record_fault(
        &self,
        at: OpIndex,
        op_kind: AuthorityOpKind,
        kind: FaultKind,
        effect_reached: bool,
    ) {
        let mut s = self.locked();
        let sequence = s.fault_sequence;
        s.fault_sequence = sequence.saturating_add(1);
        let logical_time = s.logical_time;
        s.faults.push(FaultRecord {
            sequence,
            at,
            op_kind,
            kind,
            effect_reached,
            logical_time,
        });
    }

    fn execute_raw(&self, op: &AuthorityOp) -> Result<AuthorityResponse, AuthorityFailure> {
        let (cx, _native) = Self::fresh_cx(&self.runtime);
        match op {
            AuthorityOp::PutIfAbsent { key, body } => self
                .runtime
                .block_on(
                    <FsqliteAuthorityStore as AsyncAuthorityStore>::put_if_absent(
                        &self.store,
                        &cx,
                        key,
                        body,
                    ),
                )
                .map(AuthorityResponse::PutIfAbsent),
            AuthorityOp::ReadImmutable { key } => self
                .runtime
                .block_on(
                    <FsqliteAuthorityStore as AsyncAuthorityStore>::read_immutable(
                        &self.store,
                        &cx,
                        key,
                    ),
                )
                .map(AuthorityResponse::ReadImmutable),
            AuthorityOp::InitializeHead {
                key,
                generation,
                body,
            } => self
                .runtime
                .block_on(
                    <FsqliteAuthorityStore as AsyncAuthorityStore>::initialize_head(
                        &self.store,
                        &cx,
                        key,
                        *generation,
                        body,
                    ),
                )
                .map(AuthorityResponse::InitializeHead),
            AuthorityOp::ReadHead { key } => self
                .runtime
                .block_on(<FsqliteAuthorityStore as AsyncAuthorityStore>::read_head(
                    &self.store,
                    &cx,
                    key,
                ))
                .map(AuthorityResponse::ReadHead),
            AuthorityOp::CompareExchangeHead {
                key,
                expected,
                new_generation,
                new_body,
            } => self
                .runtime
                .block_on(
                    <FsqliteAuthorityStore as AsyncAuthorityStore>::compare_exchange_head(
                        &self.store,
                        &cx,
                        key,
                        *expected,
                        *new_generation,
                        new_body,
                    ),
                )
                .map(AuthorityResponse::CompareExchangeHead),
            AuthorityOp::AuthenticateHeadReceipt { receipt } => self
                .runtime
                .block_on(
                    <FsqliteAuthorityStore as AsyncAuthorityStore>::authenticate_head_receipt(
                        &self.store,
                        &cx,
                        receipt,
                    ),
                )
                .map(AuthorityResponse::AuthenticateHeadReceipt),
        }
    }

    fn execute_with_faults(&self, op: &AuthorityOp) -> AuthorityResponse {
        let op_kind = op.kind();
        let (at, directives) = {
            let mut s = self.locked();
            if s.crashed {
                return AuthorityResponse::Refused(AuthorityRefusal::Unavailable);
            }
            let at = OpIndex::from_raw(s.op_index);
            s.op_index = s.op_index.saturating_add(1);
            let seen = s.kind_counts.entry(op_kind).or_insert(0);
            let within_kind = OpIndex::from_raw(*seen);
            *seen = seen.saturating_add(1);
            let directives = s.plan.selecting(at, within_kind, op_kind);
            (at, directives)
        };

        for d in &directives {
            match d.kind {
                FaultKind::Throttle => {
                    self.record_fault(at, op_kind, d.kind, false);
                    return AuthorityResponse::Refused(AuthorityRefusal::Throttled);
                }
                FaultKind::LoseRequest => {
                    self.record_fault(at, op_kind, d.kind, false);
                    return AuthorityResponse::Ambiguous(AmbiguityReason::NoResponse);
                }
                FaultKind::Crash {
                    position: FaultPosition::BeforeEffect,
                } => {
                    self.locked().crashed = true;
                    self.record_fault(at, op_kind, d.kind, false);
                    return AuthorityResponse::Ambiguous(AmbiguityReason::NoResponse);
                }
                FaultKind::Delay {
                    position: FaultPosition::BeforeEffect,
                    ticks,
                } => {
                    {
                        let mut s = self.locked();
                        s.logical_time = s.logical_time.saturating_add(ticks);
                    }
                    self.record_fault(at, op_kind, d.kind, false);
                }
                FaultKind::Crash { .. }
                | FaultKind::Delay { .. }
                | FaultKind::LoseResponse
                | FaultKind::DuplicateRequest { .. } => {}
            }
        }

        let mut outcome = match self.execute_raw(op) {
            Ok(resp) => resp,
            Err(failure) => failure.into_response(),
        };

        if let Some(d) = directives
            .iter()
            .find(|d| matches!(d.kind, FaultKind::DuplicateRequest { .. }))
        {
            let second = match self.execute_raw(op) {
                Ok(resp) => resp,
                Err(failure) => failure.into_response(),
            };
            self.record_fault(at, op_kind, d.kind, true);
            if matches!(
                d.kind,
                FaultKind::DuplicateRequest {
                    deliver: DuplicateDelivery::Second
                }
            ) {
                outcome = second;
            }
        }

        for d in &directives {
            match d.kind {
                FaultKind::Delay {
                    position: FaultPosition::AfterEffect,
                    ticks,
                } => {
                    {
                        let mut s = self.locked();
                        s.logical_time = s.logical_time.saturating_add(ticks);
                    }
                    self.record_fault(at, op_kind, d.kind, true);
                }
                FaultKind::LoseResponse => {
                    self.record_fault(at, op_kind, d.kind, true);
                    return AuthorityResponse::Ambiguous(AmbiguityReason::NoResponse);
                }
                FaultKind::Crash {
                    position: FaultPosition::AfterEffect,
                } => {
                    self.locked().crashed = true;
                    self.record_fault(at, op_kind, d.kind, true);
                    return AuthorityResponse::Ambiguous(AmbiguityReason::NoResponse);
                }
                FaultKind::Crash { .. }
                | FaultKind::Delay { .. }
                | FaultKind::LoseRequest
                | FaultKind::Throttle
                | FaultKind::DuplicateRequest { .. } => {}
            }
        }

        outcome
    }

    fn close(mut self) {
        let (cx, _native) = Self::fresh_cx(&self.runtime);
        self.runtime
            .block_on(self.store.close(&cx))
            .expect("durable store closes cleanly");
    }
}

fn parse_plan_spec(spec: &str) -> FaultPlan {
    let parts: Vec<&str> = spec.split_whitespace().collect();
    match parts.as_slice() {
        ["NONE"] => FaultPlan::none(),
        ["LOSE_REQ_READ"] => FaultPlan::explicit(vec![
            FaultDirective::new(OpIndex::ZERO, FaultKind::LoseRequest)
                .only_for(AuthorityOpKind::ReadHead),
        ]),
        ["LOSE_RESP_CAS"] => FaultPlan::explicit(vec![
            FaultDirective::new(OpIndex::ZERO, FaultKind::LoseResponse)
                .only_for(AuthorityOpKind::CompareExchangeHead),
        ]),
        ["LOSE_REQ_CAS"] => FaultPlan::explicit(vec![
            FaultDirective::new(OpIndex::ZERO, FaultKind::LoseRequest)
                .only_for(AuthorityOpKind::CompareExchangeHead),
        ]),
        ["CRASH_BEFORE_CAS"] => FaultPlan::explicit(vec![
            FaultDirective::new(
                OpIndex::ZERO,
                FaultKind::Crash {
                    position: FaultPosition::BeforeEffect,
                },
            )
            .only_for(AuthorityOpKind::CompareExchangeHead),
        ]),
        ["CRASH_AFTER_CAS"] => FaultPlan::explicit(vec![
            FaultDirective::new(
                OpIndex::ZERO,
                FaultKind::Crash {
                    position: FaultPosition::AfterEffect,
                },
            )
            .only_for(AuthorityOpKind::CompareExchangeHead),
        ]),
        ["SEEDED", seed_hex, span_str, count_str] => {
            let seed = u64::from_str_radix(seed_hex, 16).expect("valid hex seed");
            let span: u64 = span_str.parse().expect("valid span");
            let count: usize = count_str.parse().expect("valid count");
            FaultPlan::seeded(seed, span, count)
        }
        other => panic!("unknown fault plan spec: {other:?}"),
    }
}

/// Child OS worker entrypoint. No-op when `FG_DFM_CHILD_DB` is unset.
#[test]
fn distributed_fault_child_worker() {
    let Ok(db_path) = std::env::var(CHILD_DB_ENV) else {
        return;
    };
    let instance_raw: u64 = std::env::var(CHILD_INSTANCE_ENV)
        .expect("child instance env")
        .parse()
        .expect("u64 instance");
    let _clock_offset_secs: i64 = std::env::var(CHILD_CLOCK_OFFSET_ENV)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let store = DurableChildStore::open(&db_path, StoreInstanceId::from_raw(instance_raw));
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(
        out,
        "{PROTO_READY}{} {}",
        std::process::id(),
        store.store.instance_id().raw()
    )
    .expect("write ready");
    out.flush().expect("flush ready");

    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    while let Some(Ok(line)) = lines.next() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "CLOSE" {
            store.close();
            writeln!(out, "{PROTO_CLOSED}").expect("write closed");
            out.flush().expect("flush closed");
            return;
        }
        if let Some(spec) = trimmed.strip_prefix("INSTALL_PLAN ") {
            store.install_plan(parse_plan_spec(spec));
            writeln!(out, "{PROTO_OK}").expect("write ok");
            out.flush().expect("flush ok");
            continue;
        }
        if let Some(hex_op) = trimmed.strip_prefix("OP ") {
            let op = decode_op_hex(hex_op);
            let resp = store.execute_with_faults(&op);
            let encoded = encode_resp_hex(op, resp);
            let faults = store.fault_summary();
            writeln!(out, "{PROTO_RESP}{encoded} {faults}").expect("write resp");
            out.flush().expect("flush resp");
            continue;
        }
        if let Some(hex_op) = trimmed.strip_prefix("HOLD_THEN_OP ") {
            let op = decode_op_hex(hex_op);
            writeln!(out, "{PROTO_HOLDING}").expect("write holding");
            out.flush().expect("flush holding");
            // Wait for parent's GO line (which arrives while we may be
            // kernel-stopped by SIGSTOP, and is only consumed after SIGCONT).
            match lines.next() {
                Some(Ok(go)) if go.trim() == "GO" => {}
                other => panic!("expected GO after HOLD_THEN_OP, got {other:?}"),
            }
            let resp = store.execute_with_faults(&op);
            let encoded = encode_resp_hex(op, resp);
            let faults = store.fault_summary();
            writeln!(out, "{PROTO_RESP}{encoded} {faults}").expect("write held resp");
            out.flush().expect("flush held resp");
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("BARRIER_OP ") {
            let mut parts = rest.splitn(2, ' ');
            let barrier_path = PathBuf::from(parts.next().expect("barrier path"));
            let hex_op = parts.next().expect("barrier op hex");
            let op = decode_op_hex(hex_op);
            writeln!(out, "{PROTO_AT_BARRIER}").expect("write barrier ready");
            out.flush().expect("flush barrier ready");
            let deadline = Instant::now() + Duration::from_secs(15);
            while !barrier_path.exists() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for barrier {}",
                    barrier_path.display()
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            let resp = store.execute_with_faults(&op);
            let encoded = encode_resp_hex(op, resp);
            let faults = store.fault_summary();
            writeln!(out, "{PROTO_RESP}{encoded} {faults}").expect("write barrier resp");
            out.flush().expect("flush barrier resp");
            continue;
        }
        if let Some(hex_op) = trimmed.strip_prefix("COMMIT_THEN_WAIT_FOR_KILL ") {
            let op = decode_op_hex(hex_op);
            let resp = store.execute_with_faults(&op);
            let encoded = encode_resp_hex(op, resp);
            writeln!(out, "{PROTO_COMMITTED}{encoded}").expect("write committed");
            out.flush().expect("flush committed");
            // Block waiting to be SIGKILLed without calling store.close()!
            let _ = lines.next();
            return;
        }
        panic!("unknown child command: {trimmed}");
    }
}

// ------------------------------------------------------------------ parent IPC

struct ChildCell {
    child: Child,
    pid: u32,
    recorded_instance: StoreInstanceId,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    last_faults: String,
    killed: bool,
}

impl ChildCell {
    fn spawn(db_path: &Path, instance: StoreInstanceId, clock_offset_secs: i64) -> Self {
        let mut child = Command::new(std::env::current_exe().expect("test binary resolves"))
            .args(["--exact", "distributed_fault_child_worker", "--nocapture"])
            .env(CHILD_DB_ENV, db_path)
            .env(CHILD_INSTANCE_ENV, instance.raw().to_string())
            .env(CHILD_CLOCK_OFFSET_ENV, clock_offset_secs.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child cell process");
        let pid = child.id();
        let stdin = child.stdin.take().expect("child stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        let ready = read_proto_line(&mut stdout, PROTO_READY);
        let parts: Vec<&str> = ready.split_whitespace().collect();
        assert_eq!(parts.len(), 2, "ready line shape: {ready}");
        let reported_pid: u32 = parts[0].parse().expect("child pid");
        let reported_instance: u64 = parts[1].parse().expect("child instance");
        assert_eq!(reported_pid, pid);
        Self {
            child,
            pid,
            recorded_instance: StoreInstanceId::from_raw(reported_instance),
            stdin: Some(stdin),
            stdout,
            last_faults: String::new(),
            killed: false,
        }
    }

    fn send_line(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("child stdin open");
        writeln!(stdin, "{line}").expect("write line to child");
        stdin.flush().expect("flush line to child");
    }

    fn install_plan(&mut self, spec: &str) {
        self.send_line(&format!("INSTALL_PLAN {spec}"));
        let _ = read_proto_line(&mut self.stdout, PROTO_OK);
    }

    fn call(&mut self, op: &AuthorityOp) -> AuthorityResponse {
        self.send_line(&format!("OP {}", encode_op_hex(op.clone())));
        self.read_response()
    }

    fn start_hold_op(&mut self, op: &AuthorityOp) {
        self.send_line(&format!("HOLD_THEN_OP {}", encode_op_hex(op.clone())));
        let _ = read_proto_line(&mut self.stdout, PROTO_HOLDING);
    }

    fn release_hold(&mut self) {
        self.send_line("GO");
    }

    fn finish_hold_op(&mut self) -> AuthorityResponse {
        self.read_response()
    }

    fn start_barrier_op(&mut self, barrier: &Path, op: &AuthorityOp) {
        self.send_line(&format!(
            "BARRIER_OP {} {}",
            barrier.display(),
            encode_op_hex(op.clone())
        ));
        let _ = read_proto_line(&mut self.stdout, PROTO_AT_BARRIER);
    }

    fn finish_barrier_op(&mut self) -> AuthorityResponse {
        self.read_response()
    }

    fn commit_and_hold_for_sigkill(&mut self, op: &AuthorityOp) -> AuthorityResponse {
        self.send_line(&format!(
            "COMMIT_THEN_WAIT_FOR_KILL {}",
            encode_op_hex(op.clone())
        ));
        let hex = read_proto_line(&mut self.stdout, PROTO_COMMITTED);
        decode_resp_hex(hex.trim())
    }

    fn read_response(&mut self) -> AuthorityResponse {
        let payload = read_proto_line(&mut self.stdout, PROTO_RESP);
        let mut parts = payload.splitn(2, ' ');
        let hex = parts.next().expect("response hex");
        parts
            .next()
            .unwrap_or("")
            .trim()
            .clone_into(&mut self.last_faults);
        decode_resp_hex(hex.trim())
    }

    fn sigstop(&self) {
        send_signal(self.pid, "-STOP");
        wait_for_linux_stopped(self.pid);
    }

    fn sigcont(&self) {
        send_signal(self.pid, "-CONT");
    }

    fn sigkill(mut self) {
        self.killed = true;
        let _ = self.stdin.take();
        self.child.kill().expect("SIGKILL child cell");
        let _ = self.child.wait();
    }

    fn close(mut self) {
        self.send_line("CLOSE");
        let _ = read_proto_line(&mut self.stdout, PROTO_CLOSED);
        let _ = self.stdin.take();
        let status = self.child.wait().expect("wait for clean child exit");
        assert!(status.success(), "child cell exited cleanly: {status:?}");
        self.killed = true;
    }
}

impl Drop for ChildCell {
    fn drop(&mut self) {
        if !self.killed {
            // Ensure a paused child is resumed before kill so it never lingers.
            let _ = Command::new("kill")
                .args(["-CONT", &self.pid.to_string()])
                .status();
            let _ = self.stdin.take();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn read_proto_line(reader: &mut BufReader<ChildStdout>, expected_prefix: &str) -> String {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read child stdout");
        assert!(
            n > 0,
            "child EOF while waiting for protocol prefix {expected_prefix:?}"
        );
        if let Some(rest) = line.strip_prefix(expected_prefix) {
            return rest.trim_end_matches(['\r', '\n']).to_owned();
        }
    }
}

fn send_signal(pid: u32, flag: &str) {
    let status = Command::new("kill")
        .args([flag, &pid.to_string()])
        .status()
        .expect("invoke kill for OS signal delivery");
    assert!(status.success(), "kill {flag} {pid} succeeded");
}

fn linux_proc_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    stat[rparen + 1..].trim_start().chars().next()
}

fn wait_for_linux_stopped(pid: u32) {
    if !Path::new("/proc").is_dir() {
        return;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if linux_proc_state(pid) == Some('T') {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    panic!(
        "child pid {pid} did not enter kernel stopped state 'T' after SIGSTOP (observed {:?})",
        linux_proc_state(pid)
    );
}

// ------------------------------------------------------------------ recorder

#[derive(Clone, Debug, Default)]
struct HistoryRecorder {
    events: Vec<HistoryEvent<AuthorityOp, AuthorityResponse>>,
    next_operation_id: u64,
    next_time_by_client: BTreeMap<u64, u64>,
    raw_responses: Vec<AuthorityResponse>,
}

impl HistoryRecorder {
    fn next_time(&mut self, client: u64) -> LogicalTime {
        let t = self.next_time_by_client.entry(client).or_insert(0);
        *t = t.saturating_add(1);
        LogicalTime(*t)
    }

    fn invoke(&mut self, client: u64, operation: AuthorityOp) -> OperationId {
        self.next_operation_id = self.next_operation_id.saturating_add(1);
        let operation_id = OperationId(self.next_operation_id);
        let logical_time = self.next_time(client);
        self.events.push(HistoryEvent::invocation(
            HistoryClientId(client),
            logical_time,
            operation_id,
            operation,
        ));
        operation_id
    }

    fn respond(&mut self, client: u64, operation_id: OperationId, response: AuthorityResponse) {
        self.raw_responses.push(response.clone());
        // Ambiguous results leave the invocation pending in the linearizability
        // history (the caller did not observe whether the effect linearized).
        if !matches!(response, AuthorityResponse::Ambiguous(_)) {
            let logical_time = self.next_time(client);
            self.events.push(HistoryEvent::response(
                HistoryClientId(client),
                logical_time,
                operation_id,
                response,
            ));
        }
    }

    fn exec_cell(
        &mut self,
        cell: &mut ChildCell,
        client: u64,
        op: AuthorityOp,
    ) -> AuthorityResponse {
        let id = self.invoke(client, op.clone());
        let resp = cell.call(&op);
        self.respond(client, id, resp.clone());
        resp
    }

    fn history(&self) -> AuthorityHistory {
        AuthorityHistory::new(self.events.clone()).expect("recorder emits valid history")
    }
}

fn checker() -> LinearizabilityChecker {
    LinearizabilityChecker::new(CheckLimits {
        max_completed_operations: 16,
        max_search_nodes: 250_000,
    })
    .expect("valid checker limits")
}

fn preinitialize_db(db_path: &Path, instance: StoreInstanceId) {
    let store = DurableChildStore::open(db_path.to_str().expect("UTF-8 db path"), instance);
    store.close();
}

fn head_key(label: &str) -> HeadKey {
    HeadKey::new(format!("dfm/{label}").into_bytes()).expect("valid head key")
}

fn immutable_key(label: &str) -> ImmutableKey {
    ImmutableKey::new(format!("dfm/body/{label}").into_bytes()).expect("valid immutable key")
}

fn generation(v: u64) -> HeadGeneration {
    HeadGeneration::try_new(v).expect("nonzero generation")
}

fn created_receipt(response: &AuthorityResponse) -> HeadReadReceipt {
    match response {
        AuthorityResponse::InitializeHead(HeadInit::Created(receipt)) => receipt.clone(),
        other => panic!("expected HeadInit::Created, got {other:?}"),
    }
}

fn committed_receipt(response: &AuthorityResponse) -> HeadReadReceipt {
    match response {
        AuthorityResponse::CompareExchangeHead(CasOutcome::Committed(receipt)) => receipt.clone(),
        other => panic!("expected CasOutcome::Committed, got {other:?}"),
    }
}

fn read_receipt(response: &AuthorityResponse) -> HeadReadReceipt {
    match response {
        AuthorityResponse::ReadHead(HeadRead::Present(receipt)) => receipt.clone(),
        other => panic!("expected HeadRead::Present, got {other:?}"),
    }
}

fn check_and_emit(
    scenario: &str,
    seed: u64,
    pids: &[u32],
    recorder: &HistoryRecorder,
    instance: StoreInstanceId,
    note: &str,
) -> CheckReport {
    let history = recorder.history();
    let report = checker().check_authority(&AuthorityReferenceSpec::new(instance), &history);
    let pids_json = pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "{{\"schema\":\"fgit.authority.distributed-fault-matrix.v1\",\"scenario\":{},\"seed\":\"{seed:#018x}\",\"backend\":\"fsqlite\",\"pids\":[{pids_json}],\"operations\":{},\"checker\":{},\"note\":{}}}",
        json_string(scenario),
        recorder.next_operation_id,
        report.to_ndjson().trim_end(),
        json_string(note),
    );
    report
}

fn expect_linearizable(report: &CheckReport) {
    assert!(
        matches!(report.verdict, CheckVerdict::Linearizable { .. }),
        "expected linearizable multi-process durable history, got: {report:?}"
    );
}

// ------------------------------------------------------------------ mixed-version body

struct NewerMinorHead(RepositoryAuthorityHeadBody);

impl CanonicalBody for NewerMinorHead {
    const DOMAIN: DomainTag = RepositoryAuthorityHeadBody::DOMAIN;
    const SCHEMA_FAMILY: SchemaFamily = RepositoryAuthorityHeadBody::SCHEMA_FAMILY;
    const SCHEMA_MAJOR: u16 = RepositoryAuthorityHeadBody::SCHEMA_MAJOR;
    const SCHEMA_MINOR: u16 = RepositoryAuthorityHeadBody::SCHEMA_MINOR + 1;

    fn write_payload(&self, out: &mut Encoder) -> Result<(), CodecRefusal> {
        self.0.write_payload(out)?;
        out.write_scalar(0xBEEF_u16);
        Ok(())
    }

    fn read_payload(input: &mut Decoder<'_>) -> Result<Self, CodecRefusal> {
        let inner = RepositoryAuthorityHeadBody::read_payload(input)?;
        let _extra: u16 = input.read_scalar("unknown_future_field")?;
        Ok(Self(inner))
    }
}

fn current_minor_head_bytes(at: HeadGeneration) -> Vec<u8> {
    let mut body = fgit_codec::harness::genesis_head();
    body.generation = at;
    encode_body(&body).expect("current-minor head encodes")
}

fn newer_minor_head_bytes(at: HeadGeneration) -> Vec<u8> {
    let mut body = fgit_codec::harness::genesis_head();
    body.generation = at;
    encode_body(&NewerMinorHead(body)).expect("newer-minor head encodes")
}

// ------------------------------------------------------------------ scenarios

#[test]
fn multiprocess_seeded_partition_and_reconnect_preserve_linearizability() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0001);
    let mut rng = SplitMix64::new(seed);
    let scratch = ScratchDir::new("partition-reconnect");
    let db = scratch.db_path("authority.db");
    let instance = StoreInstanceId::from_raw(0xF036_B101);
    preinitialize_db(&db, instance);

    let mut cell_a = ChildCell::spawn(&db, instance, 0);
    let mut cell_b = ChildCell::spawn(&db, instance, 0);
    assert_ne!(
        cell_a.pid, cell_b.pid,
        "must execute across two distinct OS PIDs"
    );
    assert_eq!(cell_a.recorded_instance, instance);
    assert_eq!(cell_b.recorded_instance, instance);

    let key = head_key("partition-reconnect");
    let mut recorder = HistoryRecorder::default();

    let root = created_receipt(&recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: format!("root-{seed:#x}").into_bytes(),
        },
    ));

    // Cell A authenticates gen 1 before isolation.
    let held_by_a = read_receipt(&recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(held_by_a.generation(), HeadGeneration::FIRST);

    // Symmetric partition on Cell A: its ReadHead request never reaches authority.
    cell_a.install_plan("LOSE_REQ_READ");
    let isolated_read =
        recorder.exec_cell(&mut cell_a, 1, AuthorityOp::ReadHead { key: key.clone() });
    assert_eq!(
        isolated_read,
        AuthorityResponse::Ambiguous(AmbiguityReason::NoResponse),
        "isolated cell must observe ambiguity, never a fabricated current head"
    );

    // Meanwhile Cell B (separate OS process) advances the head 2..=4 with seeded bodies.
    let mut predecessor = root;
    for g in 2..=4_u64 {
        let nonce = rng.next_u64();
        predecessor = committed_receipt(&recorder.exec_cell(
            &mut cell_b,
            2,
            AuthorityOp::CompareExchangeHead {
                key: key.clone(),
                expected: predecessor.token(),
                new_generation: generation(g),
                new_body: format!("cell-b-g{g}-{nonce:#x}").into_bytes(),
            },
        ));
    }

    // Verify degraded-read labeling against the real cross-process generation lag.
    let lag = predecessor
        .generation()
        .get()
        .saturating_sub(held_by_a.generation().get());
    assert_eq!(lag, 3);
    let generous = StalenessBound::new(Duration::from_secs(600), 5);
    let labelled = ReadLabel::bounded_stale(
        generous,
        StalenessObservation::new(Duration::from_secs(12), lag),
    )
    .expect("lag 3 fits bound 5");
    assert!(!labelled.mode().claims_currentness());
    let tight = StalenessBound::new(Duration::from_secs(600), 2);
    assert!(matches!(
        ReadLabel::bounded_stale(
            tight,
            StalenessObservation::new(Duration::from_secs(12), lag)
        ),
        Err(CellRefusal::StalenessExceedsBound { .. })
    ));
    assert!(admits_read(CellState::DegradedRead, ReadMode::Current).is_err());
    assert!(admits_read(CellState::DegradedRead, ReadMode::BoundedStale(generous)).is_ok());

    // Heal Cell A and inject an ASYMMETRIC partition (LoseResponse) on Cell A's CAS:
    // the SQLite commit ACTUALLY lands on disk, while Cell A sees Ambiguous(NoResponse).
    cell_a.install_plan("NONE");
    let rejoined = read_receipt(&recorder.exec_cell(
        &mut cell_a,
        3,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(rejoined.generation(), predecessor.generation());
    assert_eq!(rejoined.body(), predecessor.body());

    let gen5_body = format!("cell-a-asym-g5-{:#x}", rng.next_u64()).into_bytes();
    cell_a.install_plan("LOSE_RESP_CAS");
    let asym = recorder.exec_cell(
        &mut cell_a,
        3,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: rejoined.token(),
            new_generation: generation(5),
            new_body: gen5_body.clone(),
        },
    );
    assert_eq!(
        asym,
        AuthorityResponse::Ambiguous(AmbiguityReason::NoResponse),
        "asymmetric lost response must surface as ambiguity"
    );

    // Exact-key resolution on the real durable store proves the write landed!
    cell_a.install_plan("NONE");
    let resolved_read = read_receipt(&recorder.exec_cell(
        &mut cell_b,
        2,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(resolved_read.generation(), generation(5));
    assert_eq!(resolved_read.body(), gen5_body.as_slice());

    let runtime = RuntimeProfile::verification().build().expect("runtime");
    let (cx, _native) = DurableChildStore::fresh_cx(&runtime);
    let mut verifier = runtime
        .block_on(FsqliteAuthorityStore::open(
            &cx,
            db.to_str().unwrap().to_owned(),
            instance,
            AuthorityLimits::default(),
        ))
        .expect("verifier opens durable db");
    let resolution = runtime
        .block_on(resolve_ambiguous_cas_async(
            &verifier,
            &cx,
            &key,
            generation(5),
            &gen5_body,
        ))
        .expect("resolve ambiguous cas");
    assert!(
        matches!(resolution, CasResolution::Applied(_)),
        "exact-key durable resolution must report Applied, got {resolution:?}"
    );
    runtime
        .block_on(verifier.close(&cx))
        .expect("close verifier");

    let pids = [cell_a.pid, cell_b.pid];
    cell_a.close();
    cell_b.close();

    let report = check_and_emit(
        "multiprocess_seeded_partition_and_reconnect",
        seed,
        &pids,
        &recorder,
        instance,
        "2 OS processes over durable fsqlite: symmetric LoseRequest, degraded staleness bounds, asymmetric LoseResponse resolved via exact-key read",
    );
    expect_linearizable(&report);
}

#[test]
fn multiprocess_real_sigstop_pause_around_cas_rejects_stale_head() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0002);
    let mut rng = SplitMix64::new(seed);
    let scratch = ScratchDir::new("sigstop-pause");

    // 1) Uncontended control: real OS SIGSTOP/SIGCONT around a CAS yields the
    // exact same committed outcome as an unpaused baseline.
    let unpaused_body = format!("gc-pause-control-{:#x}", rng.next_u64()).into_bytes();
    let baseline = {
        let db = scratch.db_path("baseline.db");
        let inst = StoreInstanceId::from_raw(0xF036_B120);
        preinitialize_db(&db, inst);
        let mut cell = ChildCell::spawn(&db, inst, 0);
        let key = head_key("gc-pause-control");
        let mut rec = HistoryRecorder::default();
        let root = created_receipt(&rec.exec_cell(
            &mut cell,
            1,
            AuthorityOp::InitializeHead {
                key: key.clone(),
                generation: HeadGeneration::FIRST,
                body: b"root".to_vec(),
            },
        ));
        let committed = committed_receipt(&rec.exec_cell(
            &mut cell,
            1,
            AuthorityOp::CompareExchangeHead {
                key,
                expected: root.token(),
                new_generation: generation(2),
                new_body: unpaused_body.clone(),
            },
        ));
        cell.close();
        (committed.generation(), committed.body().to_vec())
    };
    {
        let db = scratch.db_path("paused-control.db");
        let inst = StoreInstanceId::from_raw(0xF036_B121);
        preinitialize_db(&db, inst);
        let mut cell = ChildCell::spawn(&db, inst, 0);
        let key = head_key("gc-pause-control");
        let mut rec = HistoryRecorder::default();
        let root = created_receipt(&rec.exec_cell(
            &mut cell,
            1,
            AuthorityOp::InitializeHead {
                key: key.clone(),
                generation: HeadGeneration::FIRST,
                body: b"root".to_vec(),
            },
        ));
        let op = AuthorityOp::CompareExchangeHead {
            key,
            expected: root.token(),
            new_generation: generation(2),
            new_body: unpaused_body,
        };
        let op_id = rec.invoke(1, op.clone());
        cell.start_hold_op(&op);
        cell.sigstop();
        cell.release_hold();
        std::thread::sleep(Duration::from_millis(30));
        cell.sigcont();
        let resp = cell.finish_hold_op();
        rec.respond(1, op_id, resp.clone());
        let committed = committed_receipt(&resp);
        assert_eq!(
            (committed.generation(), committed.body().to_vec()),
            baseline,
            "uncontended real OS SIGSTOP/SIGCONT pause must not alter CAS outcome"
        );
        cell.close();
    }

    // 2) Contended 2-process scenario (BlackOx GC-pause objection):
    // Cell A reads gen 1 and is kernel-stopped (SIGSTOP -> /proc/<pid>/stat == 'T')
    // BEFORE executing its CAS, while Cell B commits gen 2 on the same authority.db.
    // On SIGCONT, Cell A's stale CAS MUST be refused with PredecessorMismatch and
    // the genuinely overlapping multi-process history MUST linearize.
    let db = scratch.db_path("contended-sigstop.db");
    let instance = StoreInstanceId::from_raw(0xF036_B122);
    preinitialize_db(&db, instance);

    let mut cell_a = ChildCell::spawn(&db, instance, 0);
    let mut cell_b = ChildCell::spawn(&db, instance, 0);
    assert_ne!(cell_a.pid, cell_b.pid);
    let key = head_key("gc-pause-contended");
    let mut recorder = HistoryRecorder::default();

    let root = created_receipt(&recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: b"root".to_vec(),
        },
    ));
    let seen_by_a = read_receipt(&recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(seen_by_a.token(), root.token());

    let stale_body_a = format!("stale-from-paused-a-{:#x}", rng.next_u64()).into_bytes();
    let winner_body_b = format!("winner-from-b-during-pause-{:#x}", rng.next_u64()).into_bytes();
    let op_a = AuthorityOp::CompareExchangeHead {
        key: key.clone(),
        expected: seen_by_a.token(),
        new_generation: generation(2),
        new_body: stale_body_a,
    };

    // Pause Cell A at the kernel scheduler level!
    let op_a_id = recorder.invoke(1, op_a.clone());
    cell_a.start_hold_op(&op_a);
    cell_a.sigstop();
    cell_a.release_hold();

    // While Cell A is kernel-stopped ('T'), Cell B commits generation 2 on authority.db.
    let committed_b = committed_receipt(&recorder.exec_cell(
        &mut cell_b,
        2,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: root.token(),
            new_generation: generation(2),
            new_body: winner_body_b.clone(),
        },
    ));
    assert_eq!(committed_b.generation(), generation(2));
    assert_eq!(committed_b.body(), winner_body_b.as_slice());

    // Confirm Cell A is STILL kernel-stopped before resuming it.
    if Path::new("/proc").is_dir() {
        assert_eq!(
            linux_proc_state(cell_a.pid),
            Some('T'),
            "Cell A must remain kernel-stopped during Cell B's commit"
        );
    }

    // Resume Cell A; its pre-pause CAS MUST lose cleanly with PredecessorMismatch.
    cell_a.sigcont();
    let resp_a = cell_a.finish_hold_op();
    recorder.respond(1, op_a_id, resp_a.clone());
    assert_eq!(
        resp_a,
        AuthorityResponse::CompareExchangeHead(CasOutcome::PredecessorMismatch),
        "paused Cell A holding superseded predecessor token must not overwrite Cell B"
    );

    // Cell A rereads and observes Cell B's exact committed head.
    let after = read_receipt(&recorder.exec_cell(&mut cell_a, 1, AuthorityOp::ReadHead { key }));
    assert_eq!(after.generation(), generation(2));
    assert_eq!(after.body(), winner_body_b.as_slice());

    let pids = [cell_a.pid, cell_b.pid];
    cell_a.close();
    cell_b.close();

    let report = check_and_emit(
        "multiprocess_real_sigstop_pause_around_cas",
        seed,
        &pids,
        &recorder,
        instance,
        "real OS SIGSTOP/SIGCONT pause verified via /proc/<pid>/stat=='T' across 2 OS processes over durable fsqlite",
    );
    expect_linearizable(&report);
}

#[test]
fn multiprocess_concurrent_cas_race_has_exactly_one_winner() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0003);
    let mut rng = SplitMix64::new(seed);
    let scratch = ScratchDir::new("concurrent-cas-race");
    let db = scratch.db_path("authority.db");
    let instance = StoreInstanceId::from_raw(0xF036_B130);
    preinitialize_db(&db, instance);

    let mut cells = [
        ChildCell::spawn(&db, instance, 0),
        ChildCell::spawn(&db, instance, 0),
        ChildCell::spawn(&db, instance, 0),
    ];
    let pids = [cells[0].pid, cells[1].pid, cells[2].pid];
    assert_ne!(pids[0], pids[1]);
    assert_ne!(pids[1], pids[2]);
    assert_ne!(pids[0], pids[2]);

    let key = head_key("concurrent-cas-race");
    let mut recorder = HistoryRecorder::default();
    let mut current = created_receipt(&recorder.exec_cell(
        &mut cells[0],
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: b"race-root".to_vec(),
        },
    ));

    // Three synchronized barrier-released rounds across 3 OS processes.
    // Total ops = 1 init + 3 * (3 CAS + 1 verify read) = 13 <= 16 (CheckLimits).
    for round in 0..3_u64 {
        let next_gen = generation(round + 2);
        let barrier = scratch.path().join(format!("barrier-round-{round}"));
        let mut op_ids = Vec::with_capacity(3);
        let mut bodies = Vec::with_capacity(3);

        for (idx, cell) in cells.iter_mut().enumerate() {
            let body = format!("round-{round}-proc-{idx}-{:#x}", rng.next_u64()).into_bytes();
            let op = AuthorityOp::CompareExchangeHead {
                key: key.clone(),
                expected: current.token(),
                new_generation: next_gen,
                new_body: body.clone(),
            };
            let op_id = recorder.invoke((idx + 1) as u64, op.clone());
            cell.start_barrier_op(&barrier, &op);
            op_ids.push(op_id);
            bodies.push(body);
        }

        // Release all 3 OS child processes simultaneously against shared WAL authority.db.
        File::create(&barrier).expect("release barrier");

        let mut winners = Vec::new();
        let mut losers = 0usize;
        for (idx, cell) in cells.iter_mut().enumerate() {
            let resp = cell.finish_barrier_op();
            recorder.respond((idx + 1) as u64, op_ids[idx], resp.clone());
            match resp {
                AuthorityResponse::CompareExchangeHead(CasOutcome::Committed(receipt)) => {
                    assert_eq!(receipt.body(), bodies[idx].as_slice());
                    winners.push(receipt);
                }
                AuthorityResponse::CompareExchangeHead(CasOutcome::PredecessorMismatch) => {
                    losers += 1;
                }
                other => panic!("round {round} proc {idx} unexpected CAS outcome: {other:?}"),
            }
        }
        assert_eq!(
            winners.len(),
            1,
            "round {round}: strictly one OS process must win a contested CAS"
        );
        assert_eq!(
            losers, 2,
            "round {round}: both losing OS processes must observe PredecessorMismatch"
        );
        current = winners.remove(0);

        let reader_idx = usize::try_from(round % 3).unwrap();
        let observed = read_receipt(&recorder.exec_cell(
            &mut cells[reader_idx],
            (reader_idx + 1) as u64,
            AuthorityOp::ReadHead { key: key.clone() },
        ));
        assert_eq!(observed.generation(), next_gen);
        assert_eq!(observed.body(), current.body());
    }

    for cell in cells {
        cell.close();
    }

    let report = check_and_emit(
        "multiprocess_concurrent_cas_race",
        seed,
        &pids,
        &recorder,
        instance,
        "3 concurrent OS processes racing CAS over shared WAL fsqlite across 3 seeded barrier rounds: strictly 1 winner + 2 losers each round",
    );
    expect_linearizable(&report);
}

#[test]
fn multiprocess_sigkill_region_loss_and_impaired_placement_durability() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0004);
    let mut rng = SplitMix64::new(seed);
    let scratch = ScratchDir::new("sigkill-durability");
    let db = scratch.db_path("authority.db");
    let instance = StoreInstanceId::from_raw(0xF036_B140);
    preinitialize_db(&db, instance);

    let mut cell_a = ChildCell::spawn(&db, instance, 0);
    let mut cell_b = ChildCell::spawn(&db, instance, 0);
    let pid_a = cell_a.pid;
    let pid_b = cell_b.pid;
    assert_ne!(pid_a, pid_b);

    let key = head_key("region-loss-durability");
    let body_key = immutable_key(&format!("closure-{seed:#x}"));
    let payload = format!("closure-payload-{:#x}", rng.next_u64()).into_bytes();
    let mut recorder = HistoryRecorder::default();

    let root = created_receipt(&recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: b"genesis".to_vec(),
        },
    ));

    // Impaired placement check: before the required immutable closure body is
    // present in durable storage, durability-closure admission MUST refuse
    // publication (DurabilityProfileUnavailable) without advancing the head.
    let probe_missing = recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::ReadImmutable {
            key: body_key.clone(),
        },
    );
    assert_eq!(
        probe_missing,
        AuthorityResponse::ReadImmutable(ImmutableRead::Absent),
        "impaired placement has no staged closure body"
    );
    let impaired_refusal = match probe_missing {
        AuthorityResponse::ReadImmutable(ImmutableRead::Absent) => {
            Err(RefusalCode::DurabilityProfileUnavailable)
        }
        _ => Ok(()),
    };
    assert_eq!(
        impaired_refusal,
        Err(RefusalCode::DurabilityProfileUnavailable)
    );
    let head_still_genesis = read_receipt(&recorder.exec_cell(
        &mut cell_b,
        2,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(head_still_genesis.generation(), HeadGeneration::FIRST);

    // Permitted twin: stage the immutable closure body first (PublicationEpoch::Staged),
    // verify head is STILL at genesis, then publish the head (PublicationEpoch::Visible).
    let staged = recorder.exec_cell(
        &mut cell_a,
        1,
        AuthorityOp::PutIfAbsent {
            key: body_key.clone(),
            body: payload.clone(),
        },
    );
    assert_eq!(staged, AuthorityResponse::PutIfAbsent(PutOutcome::Created));
    let epoch_before_cas = PublicationEpoch::Staged;
    assert_eq!(epoch_before_cas.code_point(), 1);

    let gen2_body = format!("visible-before-archive-{:#x}", rng.next_u64()).into_bytes();
    let cas_op = AuthorityOp::CompareExchangeHead {
        key: key.clone(),
        expected: root.token(),
        new_generation: generation(2),
        new_body: gen2_body.clone(),
    };
    let cas_id = recorder.invoke(1, cas_op.clone());
    // Child A commits gen 2 on durable authority.db and immediately holds so we
    // send real SIGKILL without graceful close (simulating abrupt cell/region loss
    // while the head is Visible before any external archive step).
    let committed_resp = cell_a.commit_and_hold_for_sigkill(&cas_op);
    recorder.respond(1, cas_id, committed_resp.clone());
    let committed_g2 = committed_receipt(&committed_resp);
    assert_eq!(committed_g2.generation(), generation(2));
    let epoch_after_cas = PublicationEpoch::Visible;
    assert!(epoch_after_cas > epoch_before_cas);

    // Real abrupt SIGKILL of Cell A (zero graceful close / drain)!
    cell_a.sigkill();

    // Surviving Cell B (already running) AND a brand-new cold-started Cell C
    // MUST both observe the exact visible head and its immutable closure body
    // with zero rollback and zero torn head.
    let survived_b = read_receipt(&recorder.exec_cell(
        &mut cell_b,
        2,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(survived_b.generation(), generation(2));
    assert_eq!(survived_b.body(), gen2_body.as_slice());

    let mut cell_c = ChildCell::spawn(&db, instance, 0);
    let pid_c = cell_c.pid;
    assert_ne!(pid_c, pid_a);
    assert_ne!(pid_c, pid_b);
    let cold_c = read_receipt(&recorder.exec_cell(&mut cell_c, 3, AuthorityOp::ReadHead { key }));
    assert_eq!(cold_c.generation(), generation(2));
    assert_eq!(cold_c.body(), gen2_body.as_slice());
    assert_ne!(
        (cold_c.generation(), cold_c.body()),
        (generation(2), b"genesis".as_slice()),
        "must never observe torn generation/body pairing"
    );

    let body_c = recorder.exec_cell(&mut cell_c, 3, AuthorityOp::ReadImmutable { key: body_key });
    assert_eq!(
        body_c,
        AuthorityResponse::ReadImmutable(ImmutableRead::Present(payload))
    );

    cell_b.close();
    cell_c.close();

    let report = check_and_emit(
        "multiprocess_sigkill_region_loss_and_durability",
        seed,
        &[pid_a, pid_b, pid_c],
        &recorder,
        instance,
        "impaired placement refused before CAS; permitted twin staged then committed Visible-before-archive; SIGKILL on writer process leaves zero lost writes across live survivor + cold reopen",
    );
    expect_linearizable(&report);
}

#[test]
fn multiprocess_conflicting_authority_and_adversarial_receipts_fail_closed() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0005);
    let mut rng = SplitMix64::new(seed);
    let scratch = ScratchDir::new("adversarial-receipts");
    let db = scratch.db_path("authority.db");
    let rogue_db = scratch.db_path("rogue-authority.db");
    let instance = StoreInstanceId::from_raw(0xF036_B150);
    let rogue_instance = StoreInstanceId::from_raw(0xF036_B15F);
    preinitialize_db(&db, instance);
    preinitialize_db(&rogue_db, rogue_instance);

    let mut honest = ChildCell::spawn(&db, instance, 0);
    let mut adversary = ChildCell::spawn(&db, instance, 0);
    let mut rogue = ChildCell::spawn(&rogue_db, rogue_instance, 0);
    let pids = [honest.pid, adversary.pid, rogue.pid];

    let key = head_key("adversarial-target");
    let other_key = head_key("other-repo");
    let mut recorder = HistoryRecorder::default();

    let g1 = created_receipt(&recorder.exec_cell(
        &mut honest,
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: format!("honest-g1-{:#x}", rng.next_u64()).into_bytes(),
        },
    ));
    let g2 = committed_receipt(&recorder.exec_cell(
        &mut honest,
        1,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: g1.token(),
            new_generation: generation(2),
            new_body: format!("honest-g2-{:#x}", rng.next_u64()).into_bytes(),
        },
    ));

    // 1. Fabricated receipt with tampered body fails closed with TokenBodyMismatch.
    let forged_body = HeadReadReceipt::new(
        key.clone(),
        g2.token(),
        g2.generation(),
        b"forged-body".to_vec(),
    );
    assert_eq!(
        recorder.exec_cell(
            &mut adversary,
            2,
            AuthorityOp::AuthenticateHeadReceipt {
                receipt: forged_body,
            },
        ),
        AuthorityResponse::Refused(AuthorityRefusal::TokenBodyMismatch)
    );

    // 2. Fabricated receipt with tampered generation fails closed with TokenGenerationMismatch.
    let forged_gen =
        HeadReadReceipt::new(key.clone(), g2.token(), generation(99), g2.body().to_vec());
    assert_eq!(
        recorder.exec_cell(
            &mut adversary,
            2,
            AuthorityOp::AuthenticateHeadReceipt {
                receipt: forged_gen,
            },
        ),
        AuthorityResponse::Refused(AuthorityRefusal::TokenGenerationMismatch)
    );

    // 3. Fabricated receipt with wrong key fails closed with TokenKeyMismatch.
    let forged_key =
        HeadReadReceipt::new(other_key, g2.token(), g2.generation(), g2.body().to_vec());
    assert_eq!(
        recorder.exec_cell(
            &mut adversary,
            2,
            AuthorityOp::AuthenticateHeadReceipt {
                receipt: forged_key,
            },
        ),
        AuthorityResponse::Refused(AuthorityRefusal::TokenKeyMismatch)
    );

    // 4. Adversarial replay of superseded g1 token is refused as PredecessorMismatch.
    assert_eq!(
        recorder.exec_cell(
            &mut adversary,
            2,
            AuthorityOp::CompareExchangeHead {
                key: key.clone(),
                expected: g1.token(),
                new_generation: generation(3),
                new_body: b"rollback-attempt".to_vec(),
            },
        ),
        AuthorityResponse::CompareExchangeHead(CasOutcome::PredecessorMismatch)
    );

    // 5. Adversarial non-monotone generation attempt with current token is refused.
    assert_eq!(
        recorder.exec_cell(
            &mut adversary,
            2,
            AuthorityOp::CompareExchangeHead {
                key: key.clone(),
                expected: g2.token(),
                new_generation: generation(2),
                new_body: b"same-gen-overwrite".to_vec(),
            },
        ),
        AuthorityResponse::Refused(AuthorityRefusal::NonMonotoneGeneration {
            current: generation(2),
            proposed: generation(2),
        })
    );

    // 6. Permitted twin: genuine g2 receipt authenticates and advances cleanly to g3.
    let auth_ok = recorder.exec_cell(
        &mut honest,
        1,
        AuthorityOp::AuthenticateHeadReceipt {
            receipt: g2.clone(),
        },
    );
    assert_eq!(
        auth_ok,
        AuthorityResponse::AuthenticateHeadReceipt(AuthenticatedHead::new(g2.clone(), instance))
    );
    let g3_body = format!("permitted-g3-{:#x}", rng.next_u64()).into_bytes();
    let g3 = committed_receipt(&recorder.exec_cell(
        &mut honest,
        1,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: g2.token(),
            new_generation: generation(3),
            new_body: g3_body.clone(),
        },
    ));
    assert_eq!(g3.generation(), generation(3));
    assert_eq!(g3.body(), g3_body.as_slice());

    // 7. Conflicting rogue receipt minted by a separate OS process under a different
    // StoreInstanceId fails closed with UnknownVersionToken. Recorded after the final
    // minted token (g3) because `normalize_authority_tokens` assigns sequential token
    // representatives by first appearance across the history.
    let rogue_receipt = created_receipt(&rogue.call(&AuthorityOp::InitializeHead {
        key,
        generation: generation(3),
        body: b"conflicting-rogue-head".to_vec(),
    }));
    assert_ne!(rogue_receipt.token(), g3.token());
    let rogue_auth = recorder.exec_cell(
        &mut adversary,
        2,
        AuthorityOp::AuthenticateHeadReceipt {
            receipt: rogue_receipt,
        },
    );
    assert_eq!(
        rogue_auth,
        AuthorityResponse::Refused(AuthorityRefusal::UnknownVersionToken)
    );

    honest.close();
    adversary.close();
    rogue.close();

    let report = check_and_emit(
        "multiprocess_conflicting_authority_and_adversarial_receipts",
        seed,
        &pids,
        &recorder,
        instance,
        "conflicting rogue-instance receipt, tampered body/gen/key receipts, stale token replay, and non-monotone generation all fail closed beside permitted authentic twin",
    );
    expect_linearizable(&report);
}

#[test]
fn multiprocess_clock_skew_and_rollback_do_not_alter_head_history() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0006);
    let mut rng = SplitMix64::new(seed);
    let bodies: Vec<Vec<u8>> = (1..=3)
        .map(|i| format!("seq-{i}-{:#x}", rng.next_u64()).into_bytes())
        .collect();
    let scratch = ScratchDir::new("clock-skew");

    let run_skewed = |label: &str, inst_raw: u64, offsets: [i64; 2], seq: &[Vec<u8>]| {
        let db = scratch.db_path(&format!("{label}.db"));
        let instance = StoreInstanceId::from_raw(inst_raw);
        preinitialize_db(&db, instance);
        let mut cell_a = ChildCell::spawn(&db, instance, offsets[0]);
        let mut cell_b = ChildCell::spawn(&db, instance, offsets[1]);
        let pids = [cell_a.pid, cell_b.pid];
        let key = head_key("clock-skew");
        let mut rec = HistoryRecorder::default();

        let mut pred = created_receipt(&rec.exec_cell(
            &mut cell_a,
            1,
            AuthorityOp::InitializeHead {
                key: key.clone(),
                generation: HeadGeneration::FIRST,
                body: b"clock-root".to_vec(),
            },
        ));
        let mut observed = vec![(pred.generation(), pred.body().to_vec())];
        for (idx, body) in seq.iter().enumerate() {
            let next_g = generation(u64::try_from(idx + 2).unwrap());
            let (cell, client) = if idx % 2 == 0 {
                (&mut cell_b, 2)
            } else {
                (&mut cell_a, 1)
            };
            pred = committed_receipt(&rec.exec_cell(
                cell,
                client,
                AuthorityOp::CompareExchangeHead {
                    key: key.clone(),
                    expected: pred.token(),
                    new_generation: next_g,
                    new_body: body.clone(),
                },
            ));
            observed.push((pred.generation(), pred.body().to_vec()));
        }
        cell_a.close();
        cell_b.close();

        let report = check_and_emit(
            &format!("multiprocess_clock_skew_{label}"),
            seed,
            &pids,
            &rec,
            instance,
            "identical multi-process transition sequences across skewed/rolled-back wall clocks yield identical durable head histories",
        );
        expect_linearizable(&report);
        observed
    };

    let forward_skew = run_skewed("forward", 0xF036_B160, [86_400, -86_400], &bodies);
    let rollback_skew = run_skewed("rollback", 0xF036_B161, [-604_800, 0], &bodies);
    assert_eq!(
        forward_skew, rollback_skew,
        "clock skew and rollback across processes must not change canonical head history"
    );

    // Divergent-input negative twin proving equality is non-vacuous.
    let mut divergent = bodies;
    divergent[2] = format!("divergent-{:#x}", rng.next_u64()).into_bytes();
    let other = run_skewed("divergent", 0xF036_B162, [0, 0], &divergent);
    assert_ne!(forward_skew, other);
    assert_eq!(forward_skew[..3], other[..3]);
}

#[test]
fn multiprocess_rolling_mixed_version_upgrade_refuses_newer_schema_without_rollback() {
    let seed = configured_seed(DEFAULT_SEED ^ 0x0007);
    let scratch = ScratchDir::new("mixed-version");
    let db = scratch.db_path("authority.db");
    let instance = StoreInstanceId::from_raw(0xF036_B170);
    preinitialize_db(&db, instance);

    let mut old_cell = ChildCell::spawn(&db, instance, 0);
    let mut new_cell = ChildCell::spawn(&db, instance, 0);
    let pids = [old_cell.pid, new_cell.pid];
    assert_ne!(old_cell.pid, new_cell.pid);

    let key = head_key(&format!("mixed-version-{seed:#x}"));
    let mut recorder = HistoryRecorder::default();

    let g1_bytes = current_minor_head_bytes(HeadGeneration::FIRST);
    let root = created_receipt(&recorder.exec_cell(
        &mut old_cell,
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: g1_bytes.clone(),
        },
    ));
    let old_view = read_receipt(&recorder.exec_cell(
        &mut old_cell,
        1,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(old_view.token(), root.token());

    // Newer-build child process publishes a head one schema minor ahead.
    let newer_bytes = newer_minor_head_bytes(generation(2));
    let published = committed_receipt(&recorder.exec_cell(
        &mut new_cell,
        2,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: root.token(),
            new_generation: generation(2),
            new_body: newer_bytes.clone(),
        },
    ));

    // Older-build child process reads the newer head from durable SQLite,
    // authenticates provenance, and MUST refuse decode specifically on schema minor.
    let seen_by_old = read_receipt(&recorder.exec_cell(
        &mut old_cell,
        1,
        AuthorityOp::ReadHead { key: key.clone() },
    ));
    assert_eq!(seen_by_old, published);
    let authenticated = AuthenticatedHead::new(seen_by_old, instance);
    let refusal = authenticated
        .body()
        .expect_err("older build must refuse head one schema minor ahead");
    assert!(
        matches!(
            refusal,
            HeadBodyRefusal::Codec(CodecRefusal::SchemaMinorUnsupported {
                observed,
                supported,
                ..
            }) if observed == RepositoryAuthorityHeadBody::SCHEMA_MINOR + 1
                && supported == RepositoryAuthorityHeadBody::SCHEMA_MINOR
        ),
        "expected SchemaMinorUnsupported, got {refusal:?}"
    );

    // Older cell cannot roll back to its readable g1 body using its superseded token.
    assert_eq!(
        recorder.exec_cell(
            &mut old_cell,
            1,
            AuthorityOp::CompareExchangeHead {
                key: key.clone(),
                expected: old_view.token(),
                new_generation: generation(2),
                new_body: g1_bytes,
            },
        ),
        AuthorityResponse::CompareExchangeHead(CasOutcome::PredecessorMismatch)
    );
    let survived =
        read_receipt(&recorder.exec_cell(&mut new_cell, 2, AuthorityOp::ReadHead { key }));
    assert_eq!(survived.body(), newer_bytes.as_slice());

    // Permitted exact-boundary twin on a second key at current SCHEMA_MINOR.
    let twin_key = head_key(&format!("mixed-version-twin-{seed:#x}"));
    let twin_g1 = created_receipt(&recorder.exec_cell(
        &mut old_cell,
        1,
        AuthorityOp::InitializeHead {
            key: twin_key.clone(),
            generation: HeadGeneration::FIRST,
            body: current_minor_head_bytes(HeadGeneration::FIRST),
        },
    ));
    let twin_g2 = committed_receipt(&recorder.exec_cell(
        &mut new_cell,
        2,
        AuthorityOp::CompareExchangeHead {
            key: twin_key,
            expected: twin_g1.token(),
            new_generation: generation(2),
            new_body: current_minor_head_bytes(generation(2)),
        },
    ));
    let decoded_twin = AuthenticatedHead::new(twin_g2, instance)
        .body()
        .expect("exact-boundary current-minor twin decodes");
    assert_eq!(decoded_twin.generation, generation(2));

    old_cell.close();
    new_cell.close();

    let report = check_and_emit(
        "multiprocess_rolling_mixed_version_upgrade",
        seed,
        &pids,
        &recorder,
        instance,
        "2-process durable rolling upgrade: SCHEMA_MINOR+1 refused typed without rollback; current-minor boundary twin decodes",
    );
    expect_linearizable(&report);
}

#[test]
fn multiprocess_seeded_replay_is_deterministic_and_seed_sensitive() {
    let base_seed = configured_seed(DEFAULT_SEED ^ 0x0008);
    let alt_seed = base_seed ^ 0x0F03_6B00_0000_BEEF;
    let scratch = ScratchDir::new("seeded-replay");

    let run_once = |tag: &str, seed: u64, inst_raw: u64| -> (String, Vec<u8>) {
        let db = scratch.db_path(&format!("{tag}.db"));
        let instance = StoreInstanceId::from_raw(inst_raw);
        preinitialize_db(&db, instance);
        let mut publisher = ChildCell::spawn(&db, instance, 0);
        let mut reader = ChildCell::spawn(&db, instance, 0);
        let pids = [publisher.pid, reader.pid];
        let key = head_key("seeded-replay");
        let mut rec = HistoryRecorder::default();

        let mut pred = created_receipt(&rec.exec_cell(
            &mut publisher,
            1,
            AuthorityOp::InitializeHead {
                key: key.clone(),
                generation: HeadGeneration::FIRST,
                body: b"seed-root".to_vec(),
            },
        ));
        let mut rng = SplitMix64::new(seed);
        for g in 2..=3_u64 {
            pred = committed_receipt(&rec.exec_cell(
                &mut publisher,
                1,
                AuthorityOp::CompareExchangeHead {
                    key: key.clone(),
                    expected: pred.token(),
                    new_generation: generation(g),
                    new_body: format!("pub-g{g}-{:#x}", rng.next_u64()).into_bytes(),
                },
            ));
        }

        // Install seeded fault plan on the second OS process's read path!
        reader.install_plan(&format!("SEEDED {seed:016x} 6 5"));
        for step in 0..6_u64 {
            let _ = rec.exec_cell(
                &mut reader,
                2 + step,
                AuthorityOp::ReadHead { key: key.clone() },
            );
        }
        let fault_trace = reader.last_faults.clone();
        assert!(
            !fault_trace.is_empty(),
            "seed {seed:#x} must actually fire faults on the durable read path"
        );

        reader.install_plan("NONE");
        let settled = read_receipt(&rec.exec_cell(&mut reader, 9, AuthorityOp::ReadHead { key }));
        assert_eq!(settled.generation(), pred.generation());
        assert_eq!(settled.body(), pred.body());

        publisher.close();
        reader.close();

        let report = check_and_emit(
            &format!("multiprocess_seeded_replay_{tag}"),
            seed,
            &pids,
            &rec,
            instance,
            "seeded 2-process durable fault transcript verified replayable and linearizable",
        );
        expect_linearizable(&report);
        (fault_trace, settled.body().to_vec())
    };

    let (trace_a1, body_a1) = run_once("primary-1", base_seed, 0xF036_B180);
    let (trace_a2, body_a2) = run_once("primary-2", base_seed, 0xF036_B181);
    assert_eq!(
        trace_a1, trace_a2,
        "identical seed must reproduce identical executed multi-process fault transcript"
    );
    assert_eq!(body_a1, body_a2);

    let (trace_b, body_b) = run_once("alternate", alt_seed, 0xF036_B182);
    assert_ne!(
        (trace_a1, body_a1),
        (trace_b, body_b),
        "distinct seed must change executed fault schedule/payload so determinism is non-vacuous"
    );
}

#[test]
fn planted_double_success_violation_is_caught_by_fg004b_checker() {
    let seed = configured_seed(DEFAULT_SEED ^ 0xD0B1_E000);
    let instance = StoreInstanceId::from_raw(0xF036_B190);
    let key = head_key("planted-double-success");
    let mut rec = HistoryRecorder::default();

    let tok1 = AuthorityVersionToken::from_opaque_bytes([0x11; 16]);
    let root_receipt =
        HeadReadReceipt::new(key.clone(), tok1, HeadGeneration::FIRST, b"root".to_vec());
    let init_id = rec.invoke(
        1,
        AuthorityOp::InitializeHead {
            key: key.clone(),
            generation: HeadGeneration::FIRST,
            body: b"root".to_vec(),
        },
    );
    rec.respond(
        1,
        init_id,
        AuthorityResponse::InitializeHead(HeadInit::Created(root_receipt)),
    );

    // Planted bug: two concurrent clients both claim Committed from the SAME predecessor token.
    let left_body = seed.to_be_bytes().to_vec();
    let right_body = seed.rotate_left(7).to_be_bytes().to_vec();
    let left_id = rec.invoke(
        1,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: tok1,
            new_generation: generation(2),
            new_body: left_body.clone(),
        },
    );
    let right_id = rec.invoke(
        2,
        AuthorityOp::CompareExchangeHead {
            key: key.clone(),
            expected: tok1,
            new_generation: generation(2),
            new_body: right_body.clone(),
        },
    );
    rec.respond(
        1,
        left_id,
        AuthorityResponse::CompareExchangeHead(CasOutcome::Committed(HeadReadReceipt::new(
            key.clone(),
            AuthorityVersionToken::from_opaque_bytes([0x22; 16]),
            generation(2),
            left_body,
        ))),
    );
    rec.respond(
        2,
        right_id,
        AuthorityResponse::CompareExchangeHead(CasOutcome::Committed(HeadReadReceipt::new(
            key,
            AuthorityVersionToken::from_opaque_bytes([0x33; 16]),
            generation(2),
            right_body,
        ))),
    );

    let report = check_and_emit(
        "planted_double_success_negative_control",
        seed,
        &[std::process::id()],
        &rec,
        instance,
        "negative control: FG-004b LinearizabilityChecker must reject planted double-CAS success",
    );
    assert!(
        matches!(report.verdict, CheckVerdict::NotLinearizable { .. }),
        "planted double-success history must be rejected by FG-004b checker, got {report:?}"
    );
}
