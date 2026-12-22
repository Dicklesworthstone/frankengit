//! Live differential bridge check over a real file-backed `FsqliteAuthorityStore`
//! (`frankengit-root-doctrine-x2mv.4.67`,
//! `frankengit-lean-proof-bridge-hist04-hist05-l2ft`).
//!
//! Exercises:
//! 1. `HIST-03` + `HIST-05`: interrupted publication, competing CAS loser retry,
//!    and SHA-1 / SHA-256 coupled ref+forge+pinned-`policy_epoch` publication
//!    against a real file-backed `FsqliteAuthorityStore` with close+reopen
//!    verification and byte-for-byte Lean vector parity against `MemoryAuthorityStore`.
//! 2. `HIST-04`: scripted store-boundary `FaultKind::LoseResponse` (commit-before-loss)
//!    and `FaultKind::LoseRequest` (loss-before-commit) with a REAL SQLite
//!    close+reopen right at each `AbstractOp::Crash` boundary, exact-key
//!    `resolve_ambiguous_cas`, `resolve_outcome`, and duplicate retry parity.
//! 3. All four planted divergences (`PlantedDivergence::ALL`) failing closed
//!    against the `OrderedResidue` refinement oracle.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};

use asupersync::cx::Cx as NativeCx;
use fgit_authority::{
    AmbiguityReason, AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityOpKind,
    AuthorityRefusal, AuthorityStore, AuthorityVersionToken, CasOutcome, DuplicateAbsenceWitness,
    EffectLog, EffectRecord, FaultKind, FaultLog, FaultPlan, FaultPosition, FaultRecord,
    FaultableAuthorityStore, HeadGeneration, HeadInit, HeadKey, HeadRead, HeadReadReceipt,
    ImmutableKey, ImmutableRead, MemoryAuthorityStore, OpIndex, PutOutcome, StoreInstanceId,
};
use fgit_authority_fsqlite::{EngineError, FsqliteAuthorityStore};
use fgit_proof_bridge::{
    AuthorityDiffRefusal, PlantedDivergence, plant_divergence, record_authority_histories,
    record_crash_lost_response_histories, record_wal_durable_sigkill_histories,
    render_authority_diff, verify_against_ordered_residue, verify_persisted_authority_histories,
};
use fgit_runtime::boot::{NodeRuntime, RuntimeProfile};
use fgit_runtime::meter::BudgetClass;
use fsqlite_types::cx::Cx as FsqliteCx;

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!("fgit-lean-diff-{}-{label}.db", std::process::id()));
        let scratch = Self { path };
        scratch.remove();
        scratch
    }

    fn as_str(&self) -> &str {
        self.path.to_str().expect("temporary path is valid UTF-8")
    }

    fn remove(&self) {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let mut path = self.path.clone().into_os_string();
            path.push(suffix);
            let _ = std::fs::remove_file(PathBuf::from(path));
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        self.remove();
    }
}

struct BlockingFsqliteAuthority<'a> {
    node: &'a NodeRuntime,
    cx: FsqliteCx,
    store: FsqliteAuthorityStore,
    _native: NativeCx,
}

impl<'a> BlockingFsqliteAuthority<'a> {
    fn open(node: &'a NodeRuntime, path: &str, instance: StoreInstanceId) -> Self {
        let native = node.request_cx(BudgetClass::Request);
        let cx = FsqliteCx::new();
        cx.set_native_cx(native.clone());
        let store = node
            .block_on(FsqliteAuthorityStore::open(
                &cx,
                path.to_owned(),
                instance,
                AuthorityLimits::default(),
            ))
            .expect("file-backed FsqliteAuthorityStore opens");
        Self {
            node,
            cx,
            store,
            _native: native,
        }
    }

    fn close(mut self) -> Result<(), EngineError> {
        self.node.block_on(self.store.close(&self.cx))
    }
}

impl AuthorityStore for BlockingFsqliteAuthority<'_> {
    fn instance_id(&self) -> StoreInstanceId {
        self.store.instance_id()
    }

    fn limits(&self) -> AuthorityLimits {
        self.store.limits()
    }

    fn put_if_absent(
        &self,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        self.node
            .block_on(self.store.put_if_absent(&self.cx, key, body))
            .map_err(EngineError::into_failure)
    }

    fn read_immutable(&self, key: &ImmutableKey) -> Result<ImmutableRead, AuthorityFailure> {
        self.node
            .block_on(self.store.read_immutable(&self.cx, key))
            .map_err(EngineError::into_failure)
    }

    fn initialize_head(
        &self,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        self.node
            .block_on(self.store.initialize_head(&self.cx, key, generation, body))
            .map_err(EngineError::into_failure)
    }

    fn read_head(&self, key: &HeadKey) -> Result<HeadRead, AuthorityFailure> {
        self.node
            .block_on(self.store.read_head(&self.cx, key))
            .map_err(EngineError::into_failure)
    }

    fn compare_exchange_head(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.node
            .block_on(self.store.compare_exchange_head(
                &self.cx,
                key,
                expected,
                new_generation,
                new_body,
            ))
            .map_err(EngineError::into_failure)
    }

    fn publish_head_with_outcomes(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.node
            .block_on(self.store.publish_head_with_outcomes(
                &self.cx,
                key,
                expected,
                new_generation,
                new_body,
                outcomes,
                witness,
            ))
            .map_err(EngineError::into_failure)
    }

    fn authenticate_head_receipt(
        &self,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, AuthorityFailure> {
        self.node
            .block_on(self.store.authenticate_head_receipt(&self.cx, receipt))
            .map_err(EngineError::into_failure)
    }
}

/// Real file-backed `FsqliteAuthorityStore` wrapped with a scripted store-boundary
/// fault engine AND live SQLite close+reopen support for `HIST-04` (`Op.crash` +
/// `Op.lostResponse`).
#[derive(Default)]
struct FaultState {
    plan: FaultPlan,
    op_index: u64,
    kind_counts: BTreeMap<AuthorityOpKind, u64>,
    crashed: bool,
    logical_time: u64,
    fault_sequence: u64,
    effect_sequence: u64,
    faults: Vec<FaultRecord>,
    effects: Vec<EffectRecord>,
}

struct ReopenableFaultingFsqlite<'a> {
    node: &'a NodeRuntime,
    path: String,
    instance: StoreInstanceId,
    inner: Mutex<Option<BlockingFsqliteAuthority<'a>>>,
    faults: Mutex<FaultState>,
}

impl<'a> ReopenableFaultingFsqlite<'a> {
    fn open(node: &'a NodeRuntime, path: &str, instance: StoreInstanceId) -> Self {
        let store = BlockingFsqliteAuthority::open(node, path, instance);
        Self {
            node,
            path: path.to_owned(),
            instance,
            inner: Mutex::new(Some(store)),
            faults: Mutex::new(FaultState::default()),
        }
    }

    /// Closes the live SQLite handle and reopens the exact on-disk database file,
    /// witnessing a real process-restart boundary at `AbstractOp::Crash`.
    fn reopen_on_disk(&self) -> Result<(), AuthorityDiffRefusal> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(store) = guard.take() {
            store
                .close()
                .map_err(|err| AuthorityDiffRefusal::UnexpectedObservation {
                    scenario: "reopen_on_disk",
                    detail: format!("FsqliteAuthorityStore close failed: {err:?}"),
                })?;
        }
        *guard = Some(BlockingFsqliteAuthority::open(
            self.node,
            &self.path,
            self.instance,
        ));
        Ok(())
    }

    fn close_final(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(store) = guard.take() {
            store.close().expect("final close succeeds");
        }
    }

    fn fault_state(&self) -> MutexGuard<'_, FaultState> {
        self.faults.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn run_faulted<T>(
        &self,
        op_kind: AuthorityOpKind,
        mut apply: impl FnMut(&BlockingFsqliteAuthority<'a>) -> Result<(T, bool), AuthorityFailure>,
    ) -> Result<T, AuthorityFailure> {
        let (at, directives) = {
            let mut st = self.fault_state();
            if st.crashed {
                return Err(AuthorityFailure::Refused(AuthorityRefusal::Unavailable));
            }
            let at = OpIndex::from_raw(st.op_index);
            st.op_index = st.op_index.saturating_add(1);
            let seen = st.kind_counts.entry(op_kind).or_insert(0);
            let within_kind = OpIndex::from_raw(*seen);
            *seen = seen.saturating_add(1);
            let directives = st.plan.selecting(at, within_kind, op_kind);
            (at, directives)
        };

        for directive in &directives {
            match directive.kind {
                FaultKind::Throttle => {
                    self.record_fault(at, op_kind, directive.kind, false);
                    return Err(AuthorityFailure::Refused(AuthorityRefusal::Throttled));
                }
                FaultKind::LoseRequest => {
                    self.record_fault(at, op_kind, directive.kind, false);
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
                FaultKind::Crash {
                    position: FaultPosition::BeforeEffect,
                } => {
                    self.fault_state().crashed = true;
                    self.record_fault(at, op_kind, directive.kind, false);
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
                FaultKind::Delay {
                    position: FaultPosition::BeforeEffect,
                    ticks,
                } => {
                    {
                        let mut st = self.fault_state();
                        st.logical_time = st.logical_time.saturating_add(ticks);
                    }
                    self.record_fault(at, op_kind, directive.kind, false);
                }
                FaultKind::Crash { .. }
                | FaultKind::Delay { .. }
                | FaultKind::LoseResponse
                | FaultKind::DuplicateRequest { .. } => {}
            }
        }

        let (mut result, mutated) = {
            let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let store = guard.as_ref().expect("SQLite store is open");
            apply(store)?
        };
        self.record_effect(at, op_kind, mutated);

        if let Some(directive) = directives
            .iter()
            .find(|d| matches!(d.kind, FaultKind::DuplicateRequest { .. }))
        {
            let (second, mutated2) = {
                let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                let store = guard.as_ref().expect("SQLite store is open");
                apply(store)?
            };
            self.record_effect(at, op_kind, mutated2);
            self.record_fault(at, op_kind, directive.kind, true);
            if matches!(
                directive.kind,
                FaultKind::DuplicateRequest {
                    deliver: fgit_authority::DuplicateDelivery::Second
                }
            ) {
                result = second;
            }
        }

        for directive in &directives {
            match directive.kind {
                FaultKind::Delay {
                    position: FaultPosition::AfterEffect,
                    ticks,
                } => {
                    {
                        let mut st = self.fault_state();
                        st.logical_time = st.logical_time.saturating_add(ticks);
                    }
                    self.record_fault(at, op_kind, directive.kind, true);
                }
                FaultKind::LoseResponse => {
                    self.record_fault(at, op_kind, directive.kind, true);
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
                FaultKind::Crash {
                    position: FaultPosition::AfterEffect,
                } => {
                    self.fault_state().crashed = true;
                    self.record_fault(at, op_kind, directive.kind, true);
                    return Err(AuthorityFailure::Ambiguous(AmbiguityReason::NoResponse));
                }
                FaultKind::Crash { .. }
                | FaultKind::Delay { .. }
                | FaultKind::LoseRequest
                | FaultKind::Throttle
                | FaultKind::DuplicateRequest { .. } => {}
            }
        }
        Ok(result)
    }

    fn record_fault(
        &self,
        at: OpIndex,
        op_kind: AuthorityOpKind,
        kind: FaultKind,
        effect_reached: bool,
    ) {
        let mut st = self.fault_state();
        let sequence = st.fault_sequence;
        st.fault_sequence = sequence.saturating_add(1);
        let logical_time = st.logical_time;
        st.faults.push(FaultRecord {
            sequence,
            at,
            op_kind,
            kind,
            effect_reached,
            logical_time,
        });
    }

    fn record_effect(&self, at: OpIndex, op_kind: AuthorityOpKind, mutated: bool) {
        let mut st = self.fault_state();
        let sequence = st.effect_sequence;
        st.effect_sequence = sequence.saturating_add(1);
        let logical_time = st.logical_time;
        st.effects.push(EffectRecord {
            sequence,
            at,
            op_kind,
            mutated,
            logical_time,
        });
    }
}

impl FaultableAuthorityStore for ReopenableFaultingFsqlite<'_> {
    fn install_fault_plan(&self, plan: FaultPlan) {
        let mut st = self.fault_state();
        st.plan = plan;
        st.op_index = 0;
        st.kind_counts.clear();
        st.crashed = false;
        st.logical_time = 0;
        st.fault_sequence = 0;
        st.effect_sequence = 0;
        st.faults.clear();
        st.effects.clear();
    }

    fn fault_log(&self) -> FaultLog {
        FaultLog::from_records(self.fault_state().faults.clone())
    }

    fn effect_log(&self) -> EffectLog {
        EffectLog::from_records(self.fault_state().effects.clone())
    }

    fn is_crashed(&self) -> bool {
        self.fault_state().crashed
    }

    fn restart(&self) {
        self.fault_state().crashed = false;
    }
}

impl AuthorityStore for ReopenableFaultingFsqlite<'_> {
    fn instance_id(&self) -> StoreInstanceId {
        self.instance
    }

    fn limits(&self) -> AuthorityLimits {
        AuthorityLimits::default()
    }

    fn put_if_absent(
        &self,
        key: &ImmutableKey,
        body: &[u8],
    ) -> Result<PutOutcome, AuthorityFailure> {
        self.run_faulted(AuthorityOpKind::PutIfAbsent, |s| {
            let out = s.put_if_absent(key, body)?;
            let mutated = matches!(out, PutOutcome::Created);
            Ok((out, mutated))
        })
    }

    fn read_immutable(&self, key: &ImmutableKey) -> Result<ImmutableRead, AuthorityFailure> {
        self.run_faulted(AuthorityOpKind::ReadImmutable, |s| {
            Ok((s.read_immutable(key)?, false))
        })
    }

    fn initialize_head(
        &self,
        key: &HeadKey,
        generation: HeadGeneration,
        body: &[u8],
    ) -> Result<HeadInit, AuthorityFailure> {
        self.run_faulted(AuthorityOpKind::InitializeHead, |s| {
            let out = s.initialize_head(key, generation, body)?;
            let mutated = matches!(out, HeadInit::Created(_));
            Ok((out, mutated))
        })
    }

    fn read_head(&self, key: &HeadKey) -> Result<HeadRead, AuthorityFailure> {
        self.run_faulted(AuthorityOpKind::ReadHead, |s| {
            Ok((s.read_head(key)?, false))
        })
    }

    fn compare_exchange_head(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.run_faulted(AuthorityOpKind::CompareExchangeHead, |s| {
            let out = s.compare_exchange_head(key, expected, new_generation, new_body)?;
            let mutated = matches!(out, CasOutcome::Committed(_));
            Ok((out, mutated))
        })
    }

    fn publish_head_with_outcomes(
        &self,
        key: &HeadKey,
        expected: AuthorityVersionToken,
        new_generation: HeadGeneration,
        new_body: &[u8],
        outcomes: &[(ImmutableKey, Vec<u8>)],
        witness: &DuplicateAbsenceWitness,
    ) -> Result<CasOutcome, AuthorityFailure> {
        self.run_faulted(AuthorityOpKind::CompareExchangeHead, |s| {
            let out = s.publish_head_with_outcomes(
                key,
                expected,
                new_generation,
                new_body,
                outcomes,
                witness,
            )?;
            let mutated = matches!(out, CasOutcome::Committed(_));
            Ok((out, mutated))
        })
    }

    fn authenticate_head_receipt(
        &self,
        receipt: &HeadReadReceipt,
    ) -> Result<AuthenticatedHead, AuthorityFailure> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .as_ref()
            .expect("SQLite store is open")
            .authenticate_head_receipt(receipt)
    }
}

#[test]
fn fsqlite_authority_hist03_hist04_hist05_match_lean_model_and_reject_all_planted_divergences() {
    let node = RuntimeProfile::deterministic()
        .build()
        .expect("deterministic runtime builds");

    // 1. HIST-03 + HIST-05 + HIST-06 + HIST-07 + HIST-08 (SHA-1 & SHA-256) over real file-backed SQLite.
    let scratch = Scratch::new("fsqlite-lean-diff-hist03-08");
    let persistent =
        BlockingFsqliteAuthority::open(&node, scratch.as_str(), StoreInstanceId::from_raw(41));

    let persistent_traces = record_authority_histories(&persistent)
        .expect("file-backed FsqliteAuthorityStore traces must refine OrderedResidue");
    assert_eq!(persistent_traces.len(), 11);
    persistent
        .close()
        .expect("FsqliteAuthorityStore closes cleanly");

    // Reopen exact same on-disk SQLite file and verify all 5 heads (including SHA-1 & SHA-256
    // coupled ref+forge+policy_epoch=2) and all terminal decisions survived reopen.
    let reopened =
        BlockingFsqliteAuthority::open(&node, scratch.as_str(), StoreInstanceId::from_raw(41));
    verify_persisted_authority_histories(&reopened)
        .expect("reopened file-backed FsqliteAuthorityStore must preserve all published histories");
    reopened
        .close()
        .expect("reopened FsqliteAuthorityStore closes cleanly");

    let memory = MemoryAuthorityStore::new(StoreInstanceId::from_raw(41));
    let memory_traces = record_authority_histories(&memory)
        .expect("MemoryAuthorityStore traces must refine OrderedResidue");

    assert_eq!(
        persistent_traces, memory_traces,
        "persistent FsqliteAuthorityStore and reference MemoryAuthorityStore must emit identical Lean traces"
    );
    assert_eq!(
        render_authority_diff(&persistent_traces),
        render_authority_diff(&memory_traces),
        "emitted Lean Vectors.lean must be byte-identical across both backends"
    );

    // 2. HIST-04 (FaultKind::LoseResponse commit-before-loss + FaultKind::LoseRequest
    // loss-before-commit) with REAL on-disk SQLite close+reopen at every AbstractOp::Crash step.
    let scratch_hist04 = Scratch::new("fsqlite-lean-diff-hist04");
    let faulted_fsqlite = ReopenableFaultingFsqlite::open(
        &node,
        scratch_hist04.as_str(),
        StoreInstanceId::from_raw(43),
    );
    let mut reopen_count = 0_usize;
    let persistent_hist04 = record_crash_lost_response_histories(&faulted_fsqlite, || {
        reopen_count += 1;
        faulted_fsqlite.reopen_on_disk()
    })
    .expect("HIST-04 on real file-backed FsqliteAuthorityStore must refine OrderedResidue");
    faulted_fsqlite.close_final();
    assert_eq!(
        reopen_count, 2,
        "HIST-04 must execute a real SQLite close+reopen at both Op.crash boundaries"
    );

    let memory_hist04_store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(43));
    let memory_hist04 = record_crash_lost_response_histories(&memory_hist04_store, || Ok(()))
        .expect("HIST-04 on MemoryAuthorityStore must refine OrderedResidue");
    assert_eq!(
        persistent_hist04, memory_hist04,
        "HIST-04 traces must be byte-identical between file-backed FsqliteAuthorityStore and MemoryAuthorityStore"
    );

    // 3. Combined suite across HIST-03..HIST-08: all 7 planted divergences MUST fail closed.
    let mut all_persistent = persistent_traces;
    all_persistent.extend(persistent_hist04);
    for kind in PlantedDivergence::ALL {
        let planted = plant_divergence(&all_persistent, kind);
        let failures: Vec<_> = planted
            .iter()
            .filter_map(|trace| verify_against_ordered_residue(trace).err())
            .collect();
        assert_eq!(
            failures.len(),
            1,
            "planted divergence {kind:?} must fail refinement verification"
        );
        assert!(matches!(
            failures[0],
            AuthorityDiffRefusal::LeanOracleMismatch { .. }
        ));
    }
}

/// HIST-07 real child-process `SIGKILL` + cold reopen differential check over
/// file-backed `FsqliteAuthorityStore` across SHA-1 & SHA-256 (`frankengit-3wzm`).
#[test]
fn hist07_real_child_sigkill_wal_durable_cold_reopen_refines_lean_model() {
    if let Ok(db_path) = std::env::var("FGIT_HIST07_SIGKILL_CHILD_DB") {
        // Child worker mode: open real FsqliteAuthorityStore, persist both SHA-1 & SHA-256
        // HIST-07 durable heads, announce readiness, then pause to receive a real OS SIGKILL.
        let node = RuntimeProfile::deterministic()
            .build()
            .expect("child runtime");
        let store = BlockingFsqliteAuthority::open(&node, &db_path, StoreInstanceId::from_raw(77));
        let _ = record_wal_durable_sigkill_histories(&store, || Ok(()))
            .expect("child publishes durable SHA-1 & SHA-256 heads");
        println!("FGIT_HIST07_CHILD_DURABLE_READY");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        // Wait for parent's SIGKILL (never clean-close!).
        std::thread::sleep(std::time::Duration::from_secs(30));
        return;
    }

    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let scratch = Scratch::new("fsqlite-hist07-real-sigkill");
    let exe = std::env::current_exe().expect("current test binary");
    let mut child = Command::new(exe)
        .args([
            "--exact",
            "hist07_real_child_sigkill_wal_durable_cold_reopen_refines_lean_model",
            "--nocapture",
        ])
        .env("FGIT_HIST07_SIGKILL_CHILD_DB", scratch.as_str())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn HIST-07 SIGKILL child");

    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut saw_ready = false;
    while reader.read_line(&mut line).expect("read child stdout") > 0 {
        if line.contains("FGIT_HIST07_CHILD_DURABLE_READY") {
            saw_ready = true;
            break;
        }
        line.clear();
    }
    assert!(
        saw_ready,
        "child must signal durable WAL persistence before SIGKILL"
    );

    // Deliver REAL SIGKILL (never graceful shutdown!) and reap child.
    child.kill().expect("deliver OS SIGKILL to child");
    let status = child.wait().expect("wait reaped SIGKILL child");
    assert!(
        !status.success(),
        "SIGKILL child must terminate abnormally (got {status:?})"
    );

    // Cold-reopen exact same on-disk FsqliteAuthorityStore file and verify both
    // SHA-1 and SHA-256 durable heads survived SIGKILL intact!
    let node = RuntimeProfile::deterministic()
        .build()
        .expect("parent runtime");
    let reopened =
        BlockingFsqliteAuthority::open(&node, scratch.as_str(), StoreInstanceId::from_raw(77));
    for (slot_name, expected_gen) in [
        ("fg/head/v1/diff-wal-durable-sigkill-live-sha1", 2_u64),
        ("fg/head/v1/diff-wal-durable-sigkill-live-sha256", 2_u64),
    ] {
        let key = HeadKey::new(slot_name.as_bytes().to_vec()).expect("key");
        let HeadRead::Present(receipt) = reopened.read_head(&key).expect("cold reopen read_head")
        else {
            panic!("durable head `{slot_name}` lost across SIGKILL!");
        };
        assert_eq!(
            receipt.generation().get(),
            expected_gen,
            "durable head `{slot_name}` must survive real SIGKILL at generation {expected_gen}"
        );
    }
    reopened.close().expect("close reopened store");

    // Also run the reopenable wrapper projecting real close+reopen into OrderedResidue
    // and asserting SigkillRollsBackDurableRoot mutant rejection.
    let scratch2 = Scratch::new("fsqlite-hist07-trace-reopen");
    let faulted =
        ReopenableFaultingFsqlite::open(&node, scratch2.as_str(), StoreInstanceId::from_raw(78));
    let mut reopens = 0_usize;
    let traces = record_wal_durable_sigkill_histories(&faulted, || {
        reopens += 1;
        faulted.reopen_on_disk()
    })
    .expect("HIST-07 WAL durable traces must refine OrderedResidue");
    faulted.close_final();
    assert_eq!(reopens, 2);
    assert_eq!(traces.len(), 2);

    let mutated = plant_divergence(&traces, PlantedDivergence::SigkillRollsBackDurableRoot);
    let failures = mutated
        .iter()
        .filter(|t| verify_against_ordered_residue(t).is_err())
        .count();
    assert_eq!(
        failures, 1,
        "planted SigkillRollsBackDurableRoot mutant must be rejected"
    );
}
