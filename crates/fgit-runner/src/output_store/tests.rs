//! Real private-file custody; fixture substrates exercise provenance only.
use super::*;
use crate::{
    BuildCommand, ContainmentSubstrate, DeterminismDeclaration, EnvironmentBinding, JobRequest,
    LogRedactionReceipt, ResourceCeilings, ResourceUsage, ReuseMiss, RunnerControlPlane,
    RunnerPolicy, RunnerText, SecretBroker, SourceObject, SpotCheckSchedule, SubstrateObservation,
    SubstrateRefusal, WorkflowStepDeclaration,
};
use fgit_resource::kinds::{
    ContainmentClass, ExitClass, NetworkPolicy, RunnerReaped, SandboxProfile,
};
use std::cell::Cell;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "fgit-output-custody-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> PathBuf {
        self.0.join("outputs.journal")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn root(label: &str) -> Commitment {
    Commitment::of_bytes(label.as_bytes())
}
fn text(value: &str) -> RunnerText {
    RunnerText::parse("fixture", value).unwrap()
}
fn trust() -> TrustDomain {
    TrustDomain::new(text("trusted-fixture"))
}
fn scope() -> OutputStoreScope {
    OutputStoreScope {
        tenant: TenantId::from_bytes([1; 16]),
        repository: RepositoryId::from_bytes([2; 16]),
        store_id: root("retained-instance"),
    }
}
fn capsule(mode: &str) -> BuildInputCapsule {
    BuildInputCapsule::new(
        root("head"),
        vec![SourceObject::new(root("source"), 37)],
        root("lockfile"),
        text("pinned-toolchain"),
        BuildCommand::new(text("compiler"), vec![text("--locked")]).unwrap(),
        vec![EnvironmentBinding::new(text("MODE"), text(mode)).unwrap()],
    )
    .unwrap()
}
fn step() -> LoweredWorkflowStep {
    WorkflowStepDeclaration::new(
        text("compile"),
        DeterminismDeclaration::DeclaredDeterministic,
    )
    .lower()
}
fn policy(sample: bool) -> ReusePolicy {
    ReusePolicy::new(
        vec![step().step_id().clone()],
        SpotCheckSchedule::new(u16::from(sample), 1, root("sample-seed")).unwrap(),
    )
    .unwrap()
}
fn run(id: &str) -> ExecutionRunId {
    ExecutionRunId::parse(id).unwrap()
}
fn create(temp: &Temp) -> FileOutputStore {
    FileOutputStore::create(&temp.path(), scope(), OutputStoreLimits::default()).unwrap()
}
fn open(temp: &Temp, pin: Option<OutputStorePin>) -> Result<FileOutputStore, OutputStoreRefusal> {
    FileOutputStore::open(
        &temp.path(),
        scope(),
        OutputStoreLimits::default(),
        pin,
        &|| true,
    )
}
struct Substrate(Result<SubstrateObservation, SubstrateRefusal>);
impl ContainmentSubstrate for Substrate {
    fn launch(
        &mut self,
        _plan: &crate::SandboxPlan,
    ) -> Result<SubstrateObservation, SubstrateRefusal> {
        self.0.clone()
    }
}
fn observation(artifacts: &[&str], exit: ExitClass) -> SubstrateObservation {
    SubstrateObservation {
        exit,
        usage: ResourceUsage::measured(7, 11, 13, 0, 2, 17),
        reaped: RunnerReaped {
            processes_reaped: 3,
            containment: ContainmentClass::NonCooperative,
        },
        log_redaction: LogRedactionReceipt::new(root("redacted-log"), 123, 2),
        artifacts: artifacts.iter().map(|value| root(value)).collect(),
    }
}
fn execute(
    capsule: &BuildInputCapsule,
    order: u64,
    observed: Result<SubstrateObservation, SubstrateRefusal>,
) -> CheckReceipt {
    let ceilings = ResourceCeilings::new(100, 100, 100, 0, 4, 100).unwrap();
    let mut control = RunnerControlPlane::new(ceilings, 1).unwrap();
    let mut broker = SecretBroker::default();
    let admitted = control
        .admit(
            capsule.clone(),
            RunnerPolicy::new(
                trust(),
                SandboxProfile::ProcessIsolated,
                NetworkPolicy::Denied,
                ceilings,
            )
            .unwrap(),
            JobRequest::new(false, Vec::new(), Vec::new(), order).unwrap(),
            &mut broker,
            order,
        )
        .unwrap();
    control
        .execute(admitted, &mut Substrate(observed), &mut broker)
        .unwrap()
}
fn receipt(capsule: &BuildInputCapsule, order: u64, artifacts: &[&str]) -> CheckReceipt {
    execute(
        capsule,
        order,
        Ok(observation(artifacts, ExitClass::Succeeded)),
    )
}
fn record(
    store: &mut FileOutputStore,
    capsule: &BuildInputCapsule,
    id: &str,
    receipt: &CheckReceipt,
) -> Result<(), OutputStoreRefusal> {
    store.record_execution(
        trust(),
        capsule,
        &step(),
        &policy(false),
        run(id),
        receipt,
        &|| true,
    )
}
fn hit(store: &FileOutputStore, capsule: &BuildInputCapsule) -> ReuseReceipt {
    let ReuseDecision::Reuse(value) = store
        .decide(trust(), capsule, &step(), &policy(true))
        .unwrap()
    else {
        panic!("exact fixture should be reusable")
    };
    *value
}
fn negative(store: &FileOutputStore, capsule: &BuildInputCapsule) -> ReuseNegativeEvidence {
    let ReuseDecision::Execute(miss) = store
        .decide(trust(), capsule, &step(), &policy(true))
        .unwrap()
    else {
        panic!("class should be quarantined")
    };
    let ReuseMiss::ClassQuarantined { evidence, .. } = *miss else {
        panic!("wrong reuse miss")
    };
    *evidence
}

#[test]
fn original_capsule_receipt_and_policy_survive_reopen_without_new_execution() {
    let temp = Temp::new();
    let input = capsule("release");
    let original = receipt(&input, 10, &["library", "symbols"]);
    let mut store = create(&temp);
    record(&mut store, &input, "producer", &original).unwrap();
    let pin = store.pin();
    let bytes = fs::read(temp.path()).unwrap();
    record(&mut store, &input, "producer", &original).unwrap();
    assert_eq!(store.pin(), pin);
    assert_eq!(fs::read(temp.path()).unwrap(), bytes);
    assert_eq!(
        record(&mut store, &input, "different-producer", &original),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::ConflictingExactOutput
        ))
    );
    // Even receipt fields outside the compact execution evidence cannot replace
    // an original producer's full retained observation on an idempotent call.
    let mut changed_observation = original.clone();
    changed_observation.usage.cpu_micros = crate::ResourceMeasurement::Measured(
        changed_observation.usage.cpu_micros.measured().unwrap() + 1,
    );
    assert_eq!(
        record(&mut store, &input, "producer", &changed_observation),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::ConflictingExactOutput
        ))
    );
    drop(store);
    let store = open(&temp, Some(pin)).unwrap();
    let selected = hit(&store, &input);
    assert_eq!(selected.original_execution().run_id(), &run("producer"));
    assert_eq!(
        selected.original_execution().evidence(),
        original.evidence()
    );
    assert_eq!(selected.artifacts(), original.artifacts());
    let retained = store
        .retained_execution(&trust(), &input, &step())
        .unwrap()
        .unwrap();
    assert_eq!(retained.capsule(), &input);
    assert_eq!(retained.run_id(), &run("producer"));
    assert_eq!(retained.receipt(), &original);
    assert_eq!(fs::read(temp.path()).unwrap(), bytes);

    let changed = capsule("debug");
    assert!(
        matches!(store.decide(trust(), &changed, &step(), &policy(false)).unwrap(),
        ReuseDecision::Execute(miss) if matches!(*miss, ReuseMiss::ExactOutputAbsent { .. }))
    );
    assert!(
        matches!(store.decide(TrustDomain::new(text("fork")), &input, &step(), &policy(false)).unwrap(),
        ReuseDecision::Execute(miss) if matches!(*miss, ReuseMiss::ExactOutputAbsent { .. }))
    );
    let denied = ReusePolicy::new(Vec::new(), policy(false).spot_checks()).unwrap();
    for denied in [
        denied,
        ReusePolicy::release_verification(policy(false).spot_checks()),
    ] {
        assert!(
            matches!(store.decide(trust(), &input, &step(), &denied).unwrap(),
            ReuseDecision::Execute(miss) if matches!(*miss, ReuseMiss::PolicyDenied))
        );
    }
    let random = WorkflowStepDeclaration::new(
        text("compile"),
        DeterminismDeclaration::DeclaredNondeterministic,
    )
    .lower();
    assert!(
        matches!(store.decide(trust(), &input, &random, &policy(false)).unwrap(),
        ReuseDecision::Execute(miss) if matches!(*miss, ReuseMiss::NondeterministicDeclaration))
    );
}

#[test]
fn quarantine_and_failed_reverification_are_durable_and_complete_recovery_preserves_producers() {
    let temp = Temp::new();
    let inputs = [capsule("one"), capsule("two")];
    let originals = [
        receipt(&inputs[0], 1, &["one"]),
        receipt(&inputs[1], 2, &["two"]),
    ];
    let mut store = create(&temp);
    for index in 0..2 {
        record(
            &mut store,
            &inputs[index],
            &format!("producer-{index}"),
            &originals[index],
        )
        .unwrap();
    }
    let selected = hit(&store, &inputs[0]);
    let mismatch = receipt(&inputs[0], 3, &["poison"]);
    assert!(matches!(
        store
            .complete_spot_check(&selected, run("sample"), &inputs[0], &mismatch, &|| true)
            .unwrap(),
        SpotCheckResult::Mismatch(_)
    ));
    let first_negative = negative(&store, &inputs[0]);
    assert_eq!(negative(&store, &inputs[1]), first_negative);
    let pin = store.pin();
    drop(store);
    let mut store = open(&temp, Some(pin)).unwrap();
    assert_eq!(negative(&store, &inputs[0]), first_negative);
    let one = receipt(&inputs[0], 4, &["one"]);
    let failure = execute(&inputs[1], 5, Ok(observation(&["two"], ExitClass::Failed)));
    let coverage = [ReuseReverification::new(
        &inputs[0],
        run("reverify-0"),
        &one,
    )];
    assert_eq!(
        store.reverify_class(&first_negative, &step(), &policy(false), &coverage, &|| {
            true
        }),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::ReverificationCoverageMismatch
        ))
    );
    assert_eq!(store.pin(), pin);
    let failed = [
        ReuseReverification::new(&inputs[0], run("reverify-0"), &one),
        ReuseReverification::new(&inputs[1], run("reverify-1"), &failure),
    ];
    assert_eq!(
        store.reverify_class(&first_negative, &step(), &policy(false), &failed, &|| true),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::ExecutionDidNotSucceed
        ))
    );
    let advanced = negative(&store, &inputs[0]);
    assert_eq!(advanced.reexecution_run_id(), &run("reverify-1"));
    let pin = store.pin();
    drop(store);
    let mut store = open(&temp, Some(pin)).unwrap();
    assert_eq!(negative(&store, &inputs[1]), advanced);
    let fresh = [
        receipt(&inputs[0], 6, &["one"]),
        receipt(&inputs[1], 7, &["two"]),
    ];
    let observations = [
        ReuseReverification::new(&inputs[0], run("fresh-0"), &fresh[0]),
        ReuseReverification::new(&inputs[1], run("fresh-1"), &fresh[1]),
    ];
    assert_eq!(
        store.reverify_class(
            &first_negative,
            &step(),
            &policy(false),
            &observations,
            &|| true
        ),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::QuarantineEvidenceMismatch
        ))
    );
    store
        .reverify_class(&advanced, &step(), &policy(false), &observations, &|| true)
        .unwrap();
    let pin = store.pin();
    drop(store);
    let store = open(&temp, Some(pin)).unwrap();
    for index in 0..2 {
        assert_eq!(
            hit(&store, &inputs[index]).original_execution().run_id(),
            &run(&format!("producer-{index}"))
        );
        assert_eq!(
            store
                .retained_execution(&trust(), &inputs[index], &step())
                .unwrap()
                .unwrap()
                .receipt(),
            &originals[index]
        );
    }
}

#[test]
fn equal_evidence_different_negative_run_requires_the_exact_current_witness_after_restart() {
    let temp = Temp::new();
    let input = capsule("one");
    let original = receipt(&input, 1, &["good"]);
    let mismatch = receipt(&input, 2, &["bad"]);
    let mut store = create(&temp);
    record(&mut store, &input, "producer", &original).unwrap();
    let selected = hit(&store, &input);
    store
        .complete_spot_check(&selected, run("a"), &input, &mismatch, &|| true)
        .unwrap();
    let stale = negative(&store, &input);
    store
        .complete_spot_check(&selected, run("z"), &input, &mismatch, &|| true)
        .unwrap();
    let current = negative(&store, &input);
    assert_eq!(stale.evidence(), current.evidence());
    assert_ne!(stale, current);
    assert_ne!(negative_commitment(&stale), negative_commitment(&current));
    let pin = store.pin();
    drop(store);
    let mut store = open(&temp, Some(pin)).unwrap();
    let matching = receipt(&input, 3, &["good"]);
    let observations = [ReuseReverification::new(&input, run("fresh"), &matching)];
    assert_eq!(
        store.reverify_class(&stale, &step(), &policy(false), &observations, &|| true),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::QuarantineEvidenceMismatch
        ))
    );
    assert_eq!(store.pin(), pin);
    // Replay independently refuses a validly encoded operation carrying the
    // stale complete witness, even if its frame checksum is recomputed.
    let forged = Operation::Reverify {
        class: stale.class().clone(),
        expected_negative: negative_commitment(&stale),
        step: step(),
        policy: policy(false),
        executions: vec![RetainedOutputExecution {
            capsule: input.clone(),
            run_id: run("fresh"),
            receipt: matching.clone(),
        }],
    };
    let mut clone = clone_store(&store.store);
    assert!(matches!(
        apply(&mut clone, &forged, store.limits, &|| true),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::QuarantineEvidenceMismatch
        ))
    ));
    store
        .reverify_class(&current, &step(), &policy(false), &observations, &|| true)
        .unwrap();
    assert_eq!(
        hit(&store, &input).original_execution().run_id(),
        &run("producer")
    );
}

#[test]
fn foreign_producer_and_unscheduled_checks_cannot_quarantine_an_instance() {
    let first = Temp::new();
    let second = Temp::new();
    let input = capsule("one");
    let original = receipt(&input, 1, &["good"]);
    let mut a = create(&first);
    let mut b = create(&second);
    record(&mut a, &input, "producer-a", &original).unwrap();
    record(&mut b, &input, "producer-b", &original).unwrap();
    let pin = b.pin();
    let mismatch = receipt(&input, 2, &["bad"]);
    assert_eq!(
        b.complete_spot_check(&hit(&a, &input), run("sample"), &input, &mismatch, &|| true),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::ReceiptBindingMismatch
        ))
    );
    let ReuseDecision::Reuse(unscheduled) =
        b.decide(trust(), &input, &step(), &policy(false)).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        b.complete_spot_check(&unscheduled, run("sample"), &input, &mismatch, &|| true),
        Err(OutputStoreRefusal::Reuse(
            ReuseRefusal::SpotCheckNotScheduled
        ))
    );
    assert_eq!(b.pin(), pin);
    assert_eq!(
        hit(&b, &input).original_execution().run_id(),
        &run("producer-b")
    );
}

#[test]
fn independent_pin_detects_lost_quarantine_and_damaged_tails_are_not_repaired() {
    let temp = Temp::new();
    let input = capsule("one");
    let mut store = create(&temp);
    record(
        &mut store,
        &input,
        "producer",
        &receipt(&input, 1, &["good"]),
    )
    .unwrap();
    let producer_bytes = fs::read(temp.path()).unwrap();
    let producer_pin = store.pin();
    let selected = hit(&store, &input);
    store
        .complete_spot_check(
            &selected,
            run("sample"),
            &input,
            &receipt(&input, 2, &["bad"]),
            &|| true,
        )
        .unwrap();
    let quarantine_pin = store.pin();
    let all = fs::read(temp.path()).unwrap();
    drop(store);
    fs::write(temp.path(), &producer_bytes).unwrap();
    assert!(matches!(
        open(&temp, Some(quarantine_pin)),
        Err(OutputStoreRefusal::CheckpointMismatch)
    ));
    assert_eq!(fs::read(temp.path()).unwrap(), producer_bytes);
    // An unanchored older complete history is locally valid, as documented.
    drop(open(&temp, Some(producer_pin)).unwrap());
    for length in [all.len() - 1, producer_bytes.len() + 2] {
        fs::write(temp.path(), &all[..length]).unwrap();
        assert!(matches!(
            open(&temp, None),
            Err(OutputStoreRefusal::CorruptJournal)
        ));
        assert_eq!(fs::read(temp.path()).unwrap(), all[..length]);
    }
    fs::write(temp.path(), &all).unwrap();
    let mut wrong = scope();
    wrong.store_id = root("wrong-instance");
    assert!(matches!(
        FileOutputStore::open(
            &temp.path(),
            wrong,
            OutputStoreLimits::default(),
            None,
            &|| true
        ),
        Err(OutputStoreRefusal::ScopeMismatch)
    ));
    let reopened = open(&temp, Some(quarantine_pin)).unwrap();
    assert_eq!(
        negative(&reopened, &input).reexecution_run_id(),
        &run("sample")
    );
}

#[test]
fn receipt_tampering_with_recomputed_frame_hash_still_refuses_semantic_replay() {
    let temp = Temp::new();
    let input = capsule("one");
    let original = receipt(&input, 1, &["original-artifact"]);
    let mut store = create(&temp);
    let initial = store.pin();
    record(&mut store, &input, "producer", &original).unwrap();
    drop(store);
    let mut bytes = fs::read(temp.path()).unwrap();
    let length = u32::from_be_bytes(
        bytes[HEADER_BYTES as usize..HEADER_BYTES as usize + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    let start = HEADER_BYTES as usize + 4;
    let payload = &mut bytes[start..start + length];
    let digest = original.artifacts()[0].digest();
    let position = payload
        .windows(32)
        .position(|window| window == digest.bytes().as_bytes())
        .unwrap();
    payload[position] ^= 1;
    let hash = frame_hash(initial.tail(), payload);
    bytes[start + length..].copy_from_slice(hash.digest().bytes().as_bytes());
    fs::write(temp.path(), &bytes).unwrap();
    assert!(matches!(
        open(&temp, None),
        Err(OutputStoreRefusal::CorruptJournal | OutputStoreRefusal::ReceiptBindingMismatch)
    ));
    assert_eq!(fs::read(temp.path()).unwrap(), bytes);
}

#[test]
fn conflicting_duplicate_original_observation_is_rejected_during_actual_reopen() {
    let temp = Temp::new();
    let input = capsule("one");
    let original = receipt(&input, 1, &["good"]);
    let mut store = create(&temp);
    record(&mut store, &input, "producer", &original).unwrap();
    let pin = store.pin();
    drop(store);
    // Usage is retained faithfully, but is not part of the existing compact
    // producer reference or evidence. A checksum-correct duplicate must not
    // exploit that distinction to bypass the public full-observation check.
    let mut changed = original;
    changed.usage.cpu_micros =
        crate::ResourceMeasurement::Measured(changed.usage.cpu_micros.measured().unwrap() + 1);
    let operation = Operation::Record {
        trust: trust(),
        step: step(),
        policy: policy(false),
        execution: RetainedOutputExecution {
            capsule: input,
            run_id: run("producer"),
            receipt: changed,
        },
    };
    let payload = codec::encode(&operation, OutputStoreLimits::default(), &|| true).unwrap();
    let hash = frame_hash(pin.tail(), &payload);
    let mut file = OpenOptions::new().append(true).open(temp.path()).unwrap();
    write_frame(&mut file, &payload, hash, |file| file.sync_all()).unwrap();
    drop(file);
    let bytes = fs::read(temp.path()).unwrap();
    assert!(matches!(
        open(&temp, Some(pin)),
        Err(OutputStoreRefusal::CorruptJournal)
    ));
    assert_eq!(fs::read(temp.path()).unwrap(), bytes);
}

#[test]
fn cancellation_capacity_and_failed_append_never_return_an_unconfirmed_hit() {
    let temp = Temp::new();
    let input = capsule("one");
    let original = receipt(&input, 1, &["good"]);
    let mut store = create(&temp);
    let empty_pin = store.pin();
    assert_eq!(
        store.record_execution(
            trust(),
            &input,
            &step(),
            &policy(false),
            run("producer"),
            &original,
            &|| false
        ),
        Err(OutputStoreRefusal::Cancelled)
    );
    assert_eq!(store.pin(), empty_pin);
    store.limits.record_bytes = 16;
    assert_eq!(
        record(&mut store, &input, "producer", &original),
        Err(OutputStoreRefusal::JournalFull)
    );
    assert_eq!(store.pin(), empty_pin);
    store.limits = OutputStoreLimits::default();
    // A read-only descriptor injects an actual write failure without changing
    // the original file's contents or manufacturing a successful fsync.
    store.file = File::open(temp.path()).unwrap();
    assert_eq!(
        record(&mut store, &input, "producer", &original),
        Err(OutputStoreRefusal::StorageUnavailable)
    );
    assert!(store.is_failed());
    assert_eq!(
        store.decide(trust(), &input, &step(), &policy(false)),
        Err(OutputStoreRefusal::FailedJournal)
    );
    drop(store);
    let mut store = open(&temp, Some(empty_pin)).unwrap();
    record(&mut store, &input, "producer", &original).unwrap();
    let pin = store.pin();
    drop(store);
    let before = fs::read(temp.path()).unwrap();
    let ticks = Cell::new(0usize);
    assert!(matches!(
        FileOutputStore::open(
            &temp.path(),
            scope(),
            OutputStoreLimits::default(),
            Some(pin),
            &|| {
                ticks.set(ticks.get() + 1);
                ticks.get() < 8
            }
        ),
        Err(OutputStoreRefusal::Cancelled)
    ));
    assert_eq!(fs::read(temp.path()).unwrap(), before);
    let mut store = open(&temp, Some(pin)).unwrap();
    store.limits.entries = 1;
    let other = capsule("two");
    assert_eq!(
        record(&mut store, &other, "other", &receipt(&other, 2, &["two"])),
        Err(OutputStoreRefusal::JournalFull)
    );
    assert_eq!(store.pin(), pin);
}

#[test]
fn unretained_valid_adverse_results_disable_hits_and_old_fence_reverification() {
    for reverify in [false, true] {
        for failure in 0..3 {
            let temp = Temp::new();
            let input = capsule("one");
            let original = receipt(&input, 1, &["good"]);
            let mut store = create(&temp);
            record(&mut store, &input, "producer", &original).unwrap();
            let selected = hit(&store, &input);
            let expected = if reverify {
                store
                    .complete_spot_check(
                        &selected,
                        run("first-sample"),
                        &input,
                        &receipt(&input, 2, &["bad"]),
                        &|| true,
                    )
                    .unwrap();
                Some(negative(&store, &input))
            } else {
                None
            };
            let pin = store.pin();
            let bytes = fs::read(temp.path()).unwrap();
            match failure {
                0 => store.limits.record_bytes = 1,
                1 => store.limits.journal_bytes = pin.byte_len(),
                _ => {}
            }
            // Structural refusal remains distinct from recognized adverse
            // evidence, even when byte capacity would also refuse retention.
            if let Some(expected) = &expected {
                assert_eq!(
                    store.reverify_class(expected, &step(), &policy(false), &[], &|| true),
                    Err(OutputStoreRefusal::Reuse(
                        ReuseRefusal::ReverificationCoverageMismatch
                    ))
                );
            } else {
                assert_eq!(
                    store.complete_spot_check(
                        &selected,
                        run("producer"),
                        &input,
                        &original,
                        &|| true
                    ),
                    Err(OutputStoreRefusal::Reuse(
                        ReuseRefusal::ReexecutionUsesOriginalRun
                    ))
                );
            }
            assert!(!store.is_failed());
            let adverse = if failure == 1 {
                execute(&input, 3, Ok(observation(&["good"], ExitClass::Failed)))
            } else {
                receipt(&input, 3, &["new-mismatch"])
            };
            let calls = Cell::new(0usize);
            let live = || {
                calls.set(calls.get() + 1);
                failure != 2 || calls.get() < if reverify { 3 } else { 2 }
            };
            let result = if let Some(expected) = &expected {
                let observations = [ReuseReverification::new(&input, run("adverse"), &adverse)];
                store.reverify_class(expected, &step(), &policy(false), &observations, &live)
            } else {
                store
                    .complete_spot_check(&selected, run("adverse"), &input, &adverse, &live)
                    .map(|_| ())
            };
            assert_eq!(
                result,
                Err(if failure == 2 {
                    OutputStoreRefusal::Cancelled
                } else {
                    OutputStoreRefusal::JournalFull
                }),
                "reverify={reverify} failure={failure}"
            );
            assert!(store.is_failed());
            assert_eq!(store.pin(), pin);
            assert_eq!(fs::read(temp.path()).unwrap(), bytes);
            store.limits = OutputStoreLimits::default();
            assert_eq!(
                store.decide(trust(), &input, &step(), &policy(false)),
                Err(OutputStoreRefusal::FailedJournal)
            );
            assert!(matches!(
                store.retained_execution(&trust(), &input, &step()),
                Err(OutputStoreRefusal::FailedJournal)
            ));
            if let Some(expected) = expected {
                let older_fence_match = receipt(&input, 3, &["good"]);
                let observations = [ReuseReverification::new(
                    &input,
                    run("recovery"),
                    &older_fence_match,
                )];
                assert_eq!(
                    store.reverify_class(
                        &expected,
                        &step(),
                        &policy(false),
                        &observations,
                        &|| true
                    ),
                    Err(OutputStoreRefusal::FailedJournal)
                );
            }
        }
    }
}

#[test]
fn frame_writer_reports_partial_writes_and_sync_failure_without_success() {
    struct FailingWriter {
        bytes: Vec<u8>,
        remaining: usize,
    }
    impl Write for FailingWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::other("injected partial write"));
            }
            let count = bytes.len().min(self.remaining);
            self.bytes.extend_from_slice(&bytes[..count]);
            self.remaining -= count;
            Ok(count)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let payload = b"bounded-record";
    let hash = frame_hash(root("previous"), payload);
    let synchronized = Cell::new(false);
    let mut partial = FailingWriter {
        bytes: Vec::new(),
        remaining: 7,
    };
    assert!(
        write_frame(&mut partial, payload, hash, |_| {
            synchronized.set(true);
            Ok(())
        })
        .is_err()
    );
    assert_eq!(partial.bytes.len(), 7);
    assert!(!synchronized.get());
    assert_eq!(&partial.bytes[..4], &(payload.len() as u32).to_be_bytes());
    let mut complete = Vec::new();
    assert!(
        write_frame(&mut complete, payload, hash, |_| {
            synchronized.set(true);
            Err(io::Error::other("injected fsync failure"))
        })
        .is_err()
    );
    assert!(synchronized.get());
    assert_eq!(complete.len(), 4 + payload.len() + 32);
    assert_eq!(&complete[4..4 + payload.len()], payload);
    assert_eq!(
        &complete[4 + payload.len()..],
        hash.digest().bytes().as_bytes()
    );
}

#[test]
fn private_single_owner_paths_reject_aliases_permissions_and_competing_locks() {
    let temp = Temp::new();
    let store = create(&temp);
    assert!(matches!(
        open(&temp, None),
        Err(OutputStoreRefusal::LockUnavailable)
    ));
    assert!(FileOutputStore::create(&temp.path(), scope(), OutputStoreLimits::default()).is_err());
    drop(store);
    let alias = temp.0.join("alias");
    symlink(temp.path(), &alias).unwrap();
    assert!(matches!(
        FileOutputStore::open(&alias, scope(), OutputStoreLimits::default(), None, &|| {
            true
        }),
        Err(OutputStoreRefusal::StorageUnavailable)
    ));
    fs::remove_file(&alias).unwrap();
    fs::hard_link(temp.path(), &alias).unwrap();
    assert!(matches!(
        open(&temp, None),
        Err(OutputStoreRefusal::StorageUnavailable)
    ));
    fs::remove_file(&alias).unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        open(&temp, None),
        Err(OutputStoreRefusal::StorageUnavailable)
    ));
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        open(&temp, None),
        Err(OutputStoreRefusal::StorageUnavailable)
    ));
    fs::set_permissions(&temp.0, fs::Permissions::from_mode(0o700)).unwrap();
    drop(open(&temp, None).unwrap());
}

#[test]
fn all_terminal_observations_roundtrip_without_changing_original_receipt_fields() {
    let input = capsule("one");
    let mut observations = vec![
        Ok(observation(&["output"], ExitClass::Succeeded)),
        Ok(observation(&["failed-output"], ExitClass::Failed)),
        Ok(observation(&[], ExitClass::Cancelled)),
        Ok(observation(&[], ExitClass::ResourceCeiling)),
        Err(SubstrateRefusal::UnsupportedPolicy),
        Err(SubstrateRefusal::TrustedHostOnly),
        Err(SubstrateRefusal::NoCapacity),
        Err(SubstrateRefusal::IsolationUnavailable),
        Err(SubstrateRefusal::ReapingUnverifiable),
        Err(SubstrateRefusal::OutputCaptureLimitExceeded),
    ];
    for dimension in 0..6 {
        for exit in [ExitClass::Succeeded, ExitClass::ResourceCeiling] {
            let mut measured = observation(&[], exit);
            match dimension {
                0 => measured.usage.cpu_micros = crate::ResourceMeasurement::Measured(101),
                1 => measured.usage.memory_bytes = crate::ResourceMeasurement::Measured(101),
                2 => measured.usage.disk_bytes = crate::ResourceMeasurement::Measured(101),
                3 => measured.usage.network_bytes = crate::ResourceMeasurement::Measured(1),
                4 => measured.usage.processes = crate::ResourceMeasurement::Measured(5),
                _ => measured.usage.wall_clock_millis = crate::ResourceMeasurement::Measured(101),
            }
            observations.push(Ok(measured));
        }
    }
    for kind in [
        io::ErrorKind::NotFound,
        io::ErrorKind::PermissionDenied,
        io::ErrorKind::WouldBlock,
        io::ErrorKind::TimedOut,
        io::ErrorKind::Other,
    ] {
        observations.push(Err(SubstrateRefusal::SpawnFailed { kind }));
    }
    for (index, observed) in observations.into_iter().enumerate() {
        let original = execute(&input, index as u64 + 1, observed);
        let operation = Operation::SpotCheck {
            key: ReuseKey::new(trust(), input.id(), step().step_id().clone()),
            execution: RetainedOutputExecution {
                capsule: input.clone(),
                run_id: run("original"),
                receipt: original.clone(),
            },
        };
        let bytes = codec::encode(&operation, OutputStoreLimits::default(), &|| true).unwrap();
        let Operation::SpotCheck { execution, .. } =
            codec::decode(&bytes, OutputStoreLimits::default(), &|| true).unwrap()
        else {
            panic!()
        };
        assert_eq!(execution.receipt, original);
        assert_eq!(execution.capsule, input);
    }
}

#[test]
fn trusted_host_v2_receipts_preserve_honest_profile_unmeasured_usage_v1_compat_and_isolation_refusal()
 {
    let temp = Temp::new();
    let mut store = create(&temp);

    // 1. Newly emitted v2 isolated receipt encodes with v2 tag (4), passes
    //    `RequireIsolation`, and round-trips through FileOutputStore as `V2Explicit`.
    let isolated_capsule = capsule("isolated-v2");
    let isolated_receipt = receipt(&isolated_capsule, 1, &["isolated-artifact"]);
    assert_eq!(
        isolated_receipt.receipt_format(),
        crate::CheckReceiptFormat::V2Explicit
    );
    assert_eq!(
        isolated_receipt.sandbox_profile(),
        SandboxProfile::ProcessIsolated
    );
    assert_eq!(isolated_receipt.network_policy(), NetworkPolicy::Denied);
    assert!(isolated_receipt.is_isolated());
    assert_eq!(
        isolated_receipt.require_isolation(NetworkPolicy::Denied),
        Ok(())
    );
    let isolated_op = Operation::Record {
        trust: trust(),
        step: step(),
        policy: policy(false),
        execution: RetainedOutputExecution {
            capsule: isolated_capsule.clone(),
            run_id: run("v2-isolated-run"),
            receipt: isolated_receipt.clone(),
        },
    };
    let isolated_v2_bytes =
        codec::encode(&isolated_op, OutputStoreLimits::default(), &|| true).unwrap();
    assert_eq!(
        isolated_v2_bytes[0], 4,
        "newly emitted v2 isolated receipt must use v2 tag 4"
    );
    record(
        &mut store,
        &isolated_capsule,
        "v2-isolated-run",
        &isolated_receipt,
    )
    .unwrap();

    // 1b. Pre-change legacy v1 bytes (tag 1, no sandbox/network bytes stored)
    //     still decode cleanly, are marked `LegacyV1UnverifiedIsolation`, are
    //     refused by `RequireIsolation`, and are accepted by `AcceptTrustedHost`.
    let legacy_v1_bytes =
        codec::encode_legacy_v1_for_test(&isolated_op, OutputStoreLimits::default(), &|| true)
            .unwrap();
    assert_eq!(
        legacy_v1_bytes[0], 1,
        "legacy v1 record bytes must carry v1 tag 1"
    );
    let Operation::Record {
        execution: decoded_legacy_v1,
        ..
    } = codec::decode(&legacy_v1_bytes, OutputStoreLimits::default(), &|| true).unwrap()
    else {
        panic!("expected Record operation from legacy v1 bytes")
    };
    assert_eq!(
        decoded_legacy_v1.receipt.receipt_format(),
        crate::CheckReceiptFormat::LegacyV1UnverifiedIsolation
    );
    assert!(decoded_legacy_v1.receipt.is_legacy_v1());
    assert!(!decoded_legacy_v1.receipt.is_isolated());
    assert_eq!(
        decoded_legacy_v1.receipt.evidence(),
        isolated_receipt.evidence()
    );
    assert_eq!(decoded_legacy_v1.receipt.usage(), isolated_receipt.usage());
    assert_eq!(
        decoded_legacy_v1
            .receipt
            .require_isolation(NetworkPolicy::Denied),
        Err(crate::IsolationPolicyRefusal::LegacyUnverifiedReceiptFormat)
    );
    assert_eq!(
        decoded_legacy_v1
            .receipt
            .evaluate_policy(crate::CheckReceiptAcceptancePolicy::AcceptTrustedHost),
        Ok(())
    );

    // 2. Trusted-host unsandboxed receipt encodes with v2 tag (4), records
    //    UnsandboxedTrustedHost + Unrestricted + NotMeasured dimensions, and is
    //    refused by any policy requiring isolation.
    let trusted_capsule = capsule("trusted-host-v2");
    let ceilings = ResourceCeilings::new(100_000, 100_000, 100_000, 100_000, 8, 10_000).unwrap();
    let mut control = RunnerControlPlane::new(ceilings, 1).unwrap();
    let mut broker = SecretBroker::default();
    let admitted = control
        .admit(
            trusted_capsule.clone(),
            RunnerPolicy::trusted_host_unsandboxed(trust(), ceilings).unwrap(),
            JobRequest::new(false, Vec::new(), Vec::new(), 2).unwrap(),
            &mut broker,
            2,
        )
        .unwrap();
    let trusted_obs = SubstrateObservation {
        exit: ExitClass::Succeeded,
        usage: ResourceUsage {
            cpu_micros: crate::ResourceMeasurement::Measured(20_000),
            memory_bytes: crate::ResourceMeasurement::NotMeasured,
            disk_bytes: crate::ResourceMeasurement::NotMeasured,
            network_bytes: crate::ResourceMeasurement::NotMeasured,
            processes: crate::ResourceMeasurement::NotMeasured,
            wall_clock_millis: crate::ResourceMeasurement::Measured(42),
        },
        reaped: RunnerReaped {
            processes_reaped: 1,
            containment: ContainmentClass::Cooperative,
        },
        log_redaction: LogRedactionReceipt::new(root("trusted-log"), 12, 0),
        artifacts: vec![root("trusted-artifact")],
    };
    let trusted_receipt = control
        .execute(admitted, &mut Substrate(Ok(trusted_obs)), &mut broker)
        .unwrap();
    assert_eq!(
        trusted_receipt.sandbox_profile(),
        SandboxProfile::UnsandboxedTrustedHost
    );
    assert_eq!(
        trusted_receipt.network_policy(),
        NetworkPolicy::Unrestricted
    );
    assert!(!trusted_receipt.is_isolated());
    assert_eq!(
        trusted_receipt.usage().network_bytes,
        crate::ResourceMeasurement::NotMeasured
    );
    assert_eq!(
        trusted_receipt.usage().memory_bytes,
        crate::ResourceMeasurement::NotMeasured
    );
    assert_eq!(
        trusted_receipt.usage().disk_bytes,
        crate::ResourceMeasurement::NotMeasured
    );
    assert_eq!(
        trusted_receipt.usage().cpu_micros,
        crate::ResourceMeasurement::Measured(20_000)
    );
    assert_eq!(
        trusted_receipt.usage().wall_clock_millis,
        crate::ResourceMeasurement::Measured(42)
    );
    assert_eq!(
        trusted_receipt.require_isolation(NetworkPolicy::Denied),
        Err(crate::IsolationPolicyRefusal::UnsandboxedExecution {
            profile: SandboxProfile::UnsandboxedTrustedHost,
        })
    );
    assert_eq!(
        trusted_receipt.require_isolation(NetworkPolicy::Unrestricted),
        Err(crate::IsolationPolicyRefusal::UnsandboxedExecution {
            profile: SandboxProfile::UnsandboxedTrustedHost,
        })
    );
    let v2_op = Operation::Record {
        trust: trust(),
        step: step(),
        policy: policy(false),
        execution: RetainedOutputExecution {
            capsule: trusted_capsule.clone(),
            run_id: run("v2-run"),
            receipt: trusted_receipt.clone(),
        },
    };
    let v2_bytes = codec::encode(&v2_op, OutputStoreLimits::default(), &|| true).unwrap();
    assert_eq!(v2_bytes[0], 4, "trusted-host receipt must use v2 tag 4");
    record(&mut store, &trusted_capsule, "v2-run", &trusted_receipt).unwrap();

    // 3. Reopening the journal reads BOTH isolated v2 and trusted-host v2
    //    receipts faithfully, preserving explicit format, sandbox, network,
    //    and measured/not-measured resource fields.
    let pin = store.pin();
    drop(store);
    let reopened = open(&temp, Some(pin)).unwrap();
    let loaded_isolated = reopened
        .retained_execution(&trust(), &isolated_capsule, &step())
        .unwrap()
        .expect("v2 isolated retained execution");
    assert_eq!(loaded_isolated.receipt, isolated_receipt);
    assert_eq!(
        loaded_isolated.receipt.receipt_format(),
        crate::CheckReceiptFormat::V2Explicit
    );
    assert!(!loaded_isolated.receipt.is_legacy_v1());
    assert!(loaded_isolated.receipt.is_isolated());
    assert_eq!(
        loaded_isolated.receipt.evaluate_policy(
            crate::CheckReceiptAcceptancePolicy::RequireIsolation {
                max_network: NetworkPolicy::Denied,
            }
        ),
        Ok(())
    );
    let loaded_v2 = reopened
        .retained_execution(&trust(), &trusted_capsule, &step())
        .unwrap()
        .expect("v2 retained execution");
    assert_eq!(loaded_v2.receipt, trusted_receipt);
    assert_eq!(
        loaded_v2.receipt.receipt_format(),
        crate::CheckReceiptFormat::V2Explicit
    );
    assert!(!loaded_v2.receipt.is_legacy_v1());
    assert!(!loaded_v2.receipt.is_isolated());
    assert_eq!(
        loaded_v2.receipt.sandbox_profile(),
        SandboxProfile::UnsandboxedTrustedHost
    );
    assert_eq!(
        loaded_v2.receipt.network_policy(),
        NetworkPolicy::Unrestricted
    );
    assert_eq!(
        loaded_v2.receipt.usage().network_bytes,
        crate::ResourceMeasurement::NotMeasured
    );
    assert_eq!(
        loaded_v2
            .receipt
            .evaluate_policy(crate::CheckReceiptAcceptancePolicy::RequireIsolation {
                max_network: NetworkPolicy::Unrestricted,
            }),
        Err(crate::IsolationPolicyRefusal::UnsandboxedExecution {
            profile: SandboxProfile::UnsandboxedTrustedHost,
        })
    );
    assert_eq!(
        loaded_v2
            .receipt
            .evaluate_policy(crate::CheckReceiptAcceptancePolicy::AcceptTrustedHost),
        Ok(())
    );
    let receipt_digest = {
        let id = trusted_receipt.evidence().id();
        let internal = id.as_internal_object_id();
        fgit_types::Digest::new(internal.algorithm(), *internal.digest())
    };
    let by_digest = reopened
        .retained_execution_by_receipt_digest(&trust(), receipt_digest)
        .unwrap()
        .expect("lookup by receipt digest");
    assert_eq!(by_digest.receipt, trusted_receipt);

    // 3b. Tampering a v2 record to present a trusted-host receipt as ProcessIsolated
    // fails closed during decode (AC 2).
    let mut forged_v1 = v2_bytes.clone();
    forged_v1[0] = 1; // force legacy v1 decoder over v2 trusted-host payload -> fails closed
    assert!(
        codec::decode(&forged_v1, OutputStoreLimits::default(), &|| true).is_err(),
        "decoder must refuse to present a trusted-host payload as legacy isolated v1"
    );
    let mut forged = v2_bytes.clone();
    // Locate the v2 sandbox=UnsandboxedTrustedHost(3), network=Unrestricted(2) pair.
    // The receipt's logical order follows it, before the outcome and the usage mask.
    let mut start = vec![3u8, 2u8];
    start.extend_from_slice(&trusted_receipt.logical_order().to_be_bytes());
    let found: Vec<usize> = forged
        .windows(start.len())
        .enumerate()
        .filter_map(|(at, window)| (window == start).then_some(at))
        .collect();
    assert_eq!(found.len(), 1, "the sandbox byte is found exactly once");
    forged[found[0]] = 0; // ProcessIsolated instead of UnsandboxedTrustedHost
    assert!(
        codec::decode(&forged, OutputStoreLimits::default(), &|| true).is_err(),
        "decoder must refuse a tampered v2 record claiming ProcessIsolated over trusted-host evidence"
    );

    // 3c. Every resource dimension round-trips faithfully in both Measured and
    // NotMeasured states through the v2 codec (AC 6).
    for (dim_idx, (measured_usage, unmeasured_usage)) in [
        (
            ResourceUsage {
                cpu_micros: crate::ResourceMeasurement::Measured(12_345),
                ..ResourceUsage::not_measured()
            },
            ResourceUsage::not_measured(),
        ),
        (
            ResourceUsage {
                memory_bytes: crate::ResourceMeasurement::Measured(65_536),
                ..ResourceUsage::not_measured()
            },
            ResourceUsage::not_measured(),
        ),
        (
            ResourceUsage {
                disk_bytes: crate::ResourceMeasurement::Measured(4_096),
                ..ResourceUsage::not_measured()
            },
            ResourceUsage::not_measured(),
        ),
        (
            ResourceUsage {
                network_bytes: crate::ResourceMeasurement::Measured(512),
                ..ResourceUsage::not_measured()
            },
            ResourceUsage::not_measured(),
        ),
        (
            ResourceUsage {
                processes: crate::ResourceMeasurement::Measured(3),
                ..ResourceUsage::not_measured()
            },
            ResourceUsage::not_measured(),
        ),
        (
            ResourceUsage {
                wall_clock_millis: crate::ResourceMeasurement::Measured(77),
                ..ResourceUsage::not_measured()
            },
            ResourceUsage::not_measured(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for (state_idx, usage) in [measured_usage, unmeasured_usage].into_iter().enumerate() {
            let cap = capsule(&format!("dim-{dim_idx}-state-{state_idx}"));
            let mut dim_ctrl = RunnerControlPlane::new(ceilings, 1).unwrap();
            let adm = dim_ctrl
                .admit(
                    cap.clone(),
                    RunnerPolicy::trusted_host_unsandboxed(trust(), ceilings).unwrap(),
                    JobRequest::new(
                        false,
                        Vec::new(),
                        Vec::new(),
                        (dim_idx * 2 + state_idx + 10) as u64,
                    )
                    .unwrap(),
                    &mut broker,
                    (dim_idx * 2 + state_idx + 10) as u64,
                )
                .unwrap();
            let obs = SubstrateObservation {
                exit: ExitClass::Succeeded,
                usage,
                reaped: RunnerReaped {
                    processes_reaped: 1,
                    containment: ContainmentClass::Cooperative,
                },
                log_redaction: LogRedactionReceipt::new(root("dim-log"), 4, 0),
                artifacts: vec![root("dim-art")],
            };
            let rec = dim_ctrl
                .execute(adm, &mut Substrate(Ok(obs)), &mut broker)
                .unwrap();
            let op = Operation::Record {
                trust: trust(),
                step: step(),
                policy: policy(false),
                execution: RetainedOutputExecution {
                    capsule: cap,
                    run_id: run(&format!("dim-{dim_idx}-{state_idx}")),
                    receipt: rec.clone(),
                },
            };
            let enc = codec::encode(&op, OutputStoreLimits::default(), &|| true).unwrap();
            assert_eq!(enc[0], 4);
            let Operation::Record { execution, .. } =
                codec::decode(&enc, OutputStoreLimits::default(), &|| true).unwrap()
            else {
                panic!("expected Record")
            };
            assert_eq!(execution.receipt.usage(), usage);
            assert_eq!(execution.receipt, rec);
        }
    }

    // 4. An isolated policy receiving unmeasured usage turns into a containment failure.
    let mut isolated_control = RunnerControlPlane::new(ceilings, 1).unwrap();
    let isolated_admitted = isolated_control
        .admit(
            capsule("isolated-missing-metric"),
            RunnerPolicy::new(
                trust(),
                SandboxProfile::ProcessIsolated,
                NetworkPolicy::Denied,
                ceilings,
            )
            .unwrap(),
            JobRequest::new(false, Vec::new(), Vec::new(), 3).unwrap(),
            &mut broker,
            3,
        )
        .unwrap();
    let mut missing_net = observation(&["x"], ExitClass::Succeeded);
    missing_net.usage.network_bytes = crate::ResourceMeasurement::NotMeasured;
    let failed_receipt = isolated_control
        .execute(
            isolated_admitted,
            &mut Substrate(Ok(missing_net)),
            &mut broker,
        )
        .unwrap();
    assert_eq!(
        failed_receipt.outcome(),
        crate::CheckOutcome::ContainmentFailure {
            kind: crate::ContainmentFailureKind::UnmeasuredResourceDimension {
                dimension: crate::ResourceDimension::NetworkBytes,
            },
        }
    );
    assert_eq!(
        failed_receipt.require_isolation(NetworkPolicy::Denied),
        Err(crate::IsolationPolicyRefusal::UnmeasuredResource {
            dimension: crate::ResourceDimension::NetworkBytes,
        })
    );
}

#[test]
fn detach_reattach_releases_lock_catches_up_incrementally_and_open_readonly_shares_locks() {
    let temp = Temp::new();
    let journal = temp.path();
    let mut store = create(&temp);
    let cap1 = capsule("detach-1");
    let rec1 = receipt(&cap1, 1, &["a"]);
    record(&mut store, &cap1, "run-1", &rec1).unwrap();
    let pin1 = store.pin();

    // Detach drops the exclusive lock so BOTH concurrent read-only opens and
    // another exclusive writer can open the journal immediately.
    let detached = store.detach().unwrap();
    let reader_a = FileOutputStore::open_readonly(
        &journal,
        scope(),
        OutputStoreLimits::default(),
        Some(pin1),
        &|| true,
    )
    .expect("first shared reader succeeds while writer is detached");
    let reader_b = FileOutputStore::open_readonly(
        &journal,
        scope(),
        OutputStoreLimits::default(),
        Some(pin1),
        &|| true,
    )
    .expect("second concurrent shared reader succeeds alongside first");
    assert!(
        reader_a
            .retained_execution(&trust(), &cap1, &step())
            .unwrap()
            .is_some()
    );
    assert!(
        reader_b
            .retained_execution(&trust(), &cap1, &step())
            .unwrap()
            .is_some()
    );
    // Read-only handle refuses mutations and detach.
    let mut reader_mut = reader_a;
    let cap_ro = capsule("ro-attempt");
    let rec_ro = receipt(&cap_ro, 2, &["ro"]);
    assert_eq!(
        record(&mut reader_mut, &cap_ro, "run-ro", &rec_ro),
        Err(OutputStoreRefusal::StorageUnavailable)
    );
    assert!(matches!(
        reader_mut.detach(),
        Err(OutputStoreRefusal::StorageUnavailable)
    ));
    drop(reader_b);

    // Another writer appends cap2 while our original session is detached.
    let mut peer = open(&temp, Some(pin1)).unwrap();
    let cap2 = capsule("detach-2");
    let rec2 = receipt(&cap2, 3, &["b"]);
    record(&mut peer, &cap2, "run-2", &rec2).unwrap();
    let pin2 = peer.pin();
    drop(peer);

    // Reattaching catches up incrementally from pin1..pin2 and sees both cap1 and cap2.
    let mut reattached = detached
        .reattach(&journal, Some(pin2), &|| true)
        .expect("reattach incrementally catches up after peer append");
    assert_eq!(reattached.pin(), pin2);
    assert!(
        reattached
            .retained_execution(&trust(), &cap1, &step())
            .unwrap()
            .is_some()
    );
    assert!(
        reattached
            .retained_execution(&trust(), &cap2, &step())
            .unwrap()
            .is_some()
    );

    // Uncontended detach -> reattach at exact same pin succeeds in O(1).
    let detached2 = reattached.detach().unwrap();
    let reattached2 = detached2
        .reattach(&journal, Some(pin2), &|| true)
        .expect("uncontended reattach succeeds");
    assert_eq!(reattached2.pin(), pin2);

    // Truncation while detached still fails closed with CheckpointMismatch.
    let detached3 = reattached2.detach().unwrap();
    let truncated = fs::read(&journal).unwrap()[..HEADER_BYTES as usize].to_vec();
    fs::write(&journal, truncated).unwrap();
    assert!(matches!(
        detached3.reattach(&journal, Some(pin2), &|| true),
        Err(OutputStoreRefusal::CheckpointMismatch)
    ));
}

#[test]
fn retained_receipt_sidecar_codec_roundtrips_all_outcomes_and_refuses_tamper_or_wrong_trust() {
    let input = capsule("sidecar-receipts");
    for (order, exit) in [
        (1_u64, ExitClass::Succeeded),
        (2, ExitClass::Failed),
        (3, ExitClass::Cancelled),
        (4, ExitClass::ResourceCeiling),
    ] {
        let original = execute(&input, order, Ok(observation(&["diag"], exit)));
        let execution = RetainedOutputExecution::new(
            &trust(),
            input.clone(),
            run("sidecar-run"),
            original.clone(),
        )
        .expect("valid receipt constructs retained execution");
        let encoded =
            encode_retained_receipt(&trust(), &execution, OutputStoreLimits::default(), &|| true)
                .expect("encode retained receipt sidecar");
        let decoded =
            decode_retained_receipt(&trust(), &encoded, OutputStoreLimits::default(), &|| true)
                .expect("decode retained receipt sidecar");
        assert_eq!(decoded.receipt(), &original);
        assert_eq!(decoded.capsule(), &input);

        // Wrong trust domain fails closed with ScopeMismatch.
        let other_trust = TrustDomain::new(RunnerText::parse("trust", "other-domain").unwrap());
        assert_eq!(
            decode_retained_receipt(
                &other_trust,
                &encoded,
                OutputStoreLimits::default(),
                &|| true,
            ),
            Err(OutputStoreRefusal::ScopeMismatch)
        );

        // Any tampered byte fails closed with CorruptJournal (or ReceiptBindingMismatch).
        let mut tampered = encoded.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            decode_retained_receipt(&trust(), &tampered, OutputStoreLimits::default(), &|| true),
            Err(OutputStoreRefusal::CorruptJournal | OutputStoreRefusal::ReceiptBindingMismatch)
        ));

        // Trailing garbage bytes fail closed with CorruptJournal.
        let mut trailing = encoded;
        trailing.push(0x00);
        assert_eq!(
            decode_retained_receipt(&trust(), &trailing, OutputStoreLimits::default(), &|| true),
            Err(OutputStoreRefusal::CorruptJournal)
        );
    }
}
