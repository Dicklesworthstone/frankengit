//! Live differential bridge check over a real file-backed `FsqliteAuthorityStore`
//! (`frankengit-root-doctrine-x2mv.4.67`).
//!
//! Runs the exact same interrupted-publication and competing-CAS-loser-retry
//! histories as `fgit-proof-bridge-gen authority-diff` against the production
//! persistent FrankenSQLite authority store, confirms byte-for-byte trace parity
//! with the reference `MemoryAuthorityStore` profile, verifies every step against
//! the `OrderedResidue` refinement oracle, and proves both planted divergences
//! fail closed.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use asupersync::cx::Cx as NativeCx;
use fgit_authority::{
    AuthenticatedHead, AuthorityFailure, AuthorityLimits, AuthorityStore, AuthorityVersionToken,
    CasOutcome, DuplicateAbsenceWitness, HeadGeneration, HeadInit, HeadKey, HeadRead,
    HeadReadReceipt, ImmutableKey, ImmutableRead, MemoryAuthorityStore, PutOutcome,
    StoreInstanceId,
};
use fgit_authority_fsqlite::{EngineError, FsqliteAuthorityStore};
use fgit_proof_bridge::{
    AuthorityDiffRefusal, PlantedDivergence, plant_divergence, record_authority_histories,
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
        path.push(format!(
            "fgit-x2mv467-lean-diff-{}-{label}.db",
            std::process::id()
        ));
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

#[test]
fn fsqlite_authority_interrupted_publication_and_cas_retry_match_lean_model_and_reject_planted_divergence()
 {
    let node = RuntimeProfile::deterministic()
        .build()
        .expect("deterministic runtime builds");
    let scratch = Scratch::new("fsqlite-lean-diff");
    let persistent =
        BlockingFsqliteAuthority::open(&node, scratch.as_str(), StoreInstanceId::from_raw(41));

    let persistent_traces = record_authority_histories(&persistent)
        .expect("file-backed FsqliteAuthorityStore traces must refine OrderedResidue");
    persistent
        .close()
        .expect("FsqliteAuthorityStore closes cleanly");

    // Reopen the exact same on-disk SQLite file and verify all published heads
    // and terminal decisions survive persistence reopen intact.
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

    // Planted divergence controls: both must fail closed against OrderedResidue.
    for kind in [
        PlantedDivergence::InterruptedAdvancesGeneration,
        PlantedDivergence::RetryFlipsTerminalOutcome,
    ] {
        let planted = plant_divergence(&persistent_traces, kind);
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
