//! Real artifact custody + production parser + real typed broker receipt.
//! Candidate bytes are codec fixtures and authority is the reference engine;
//! these checks do not claim a native candidate evaluation or whole-node gate.

use super::super::{
    Report, effect_id, effect_position, failure_receipt, recovery::read_outcome, settle,
};
use super::*;
use fgit_agent::{
    AgentInstanceId, Capability, CapabilityId, CurrentAuthorityRevocationCheckedEffectBroker,
    EffectJournalEntry, IntentRunCommitment,
    effect_journal::{
        EffectJournalEncoder, EffectJournalPersistenceRefusal, EffectJournalPosition,
        EffectJournalSink, RecoveredEffectJournal,
    },
    workspace_effect::{
        WorkspaceCompletionRefused, WorkspaceEffectOutcome, WorkspaceEffectReceipt,
        WorkspaceEffectRequest, WorkspaceFailureReason,
        prepare_recovered_workspace_acknowledgement,
    },
};
use fgit_resource::RegionId;
use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Debug)]
struct Sink(Rc<RefCell<(EffectJournalEncoder, Vec<u8>)>>);
impl EffectJournalSink for Sink {
    fn run_commitment(&self) -> IntentRunCommitment {
        self.0.borrow().0.run_commitment()
    }
    fn position(&self) -> EffectJournalPosition {
        self.0.borrow().0.position()
    }
    fn append(
        &mut self,
        entry: &EffectJournalEntry,
    ) -> Result<(), EffectJournalPersistenceRefusal> {
        if entry.sequence == 3 {
            return Err(EffectJournalPersistenceRefusal::Unavailable);
        }
        let mut state = self.0.borrow_mut();
        let bytes = state
            .0
            .encode(entry)
            .map_err(|_| EffectJournalPersistenceRefusal::Binding)?;
        state.1.extend_from_slice(&bytes);
        Ok(())
    }
}

struct Fixture {
    _scratch: Scratch,
    directory: custody::Directory,
    original: NativeTaskClaimRequest,
    run: IntentRun,
    spec: spec::Spec,
    input: [u8; 32],
    effect: WorkspaceEffectRequest,
    prefix: RecoveredEffectJournal,
    pin: [u8; 32],
    completion: Result<WorkspaceEffectReceipt, WorkspaceCompletionRefused>,
}

fn fixture(failed: bool) -> Fixture {
    let scratch = Scratch::new();
    let (original, run) = claim_with_run(&scratch);
    let spec = parse(&document(Format::Sha1, &["file"]), Format::Sha1).unwrap();
    let input = spec.commitment(&original, PATCH);
    let directory = custody::Directory::open(&scratch.0, run.run_id(), true).unwrap();
    directory.write_new("input.json", spec.canonical()).unwrap();
    let failure = failure_receipt(
        &original,
        input,
        WorkspaceFailureReason::Refused,
        "retained failure",
    )
    .unwrap();
    if failed {
        directory.write_new("failure.json", &failure).unwrap();
    } else {
        let bundle = b"original bounded codec fixture";
        let receipt = receipt(&original, &spec, Format::Sha1, bundle);
        directory
            .write_new(
                "candidate.fgpatch",
                &artifact::encode(bundle, &receipt).unwrap(),
            )
            .unwrap();
    }
    let retained = read_outcome(&directory, &original, &spec, input, Format::Sha1).unwrap();
    let effect = WorkspaceEffectRequest::new(
        effect_id(&original.expected_run()),
        None,
        spec.expected,
        input,
        run.resource_budget(),
    );
    let (encoder, bytes) = EffectJournalEncoder::new(&run).unwrap();
    let sink = Sink(Rc::new(RefCell::new((encoder, bytes))));
    let mut broker = CurrentAuthorityRevocationCheckedEffectBroker::open_with_journal(
        run.clone(),
        RegionId::new(1),
        AgentInstanceId::new(2),
        Box::new(sink.clone()),
    )
    .unwrap();
    let cap = Capability::issue(
        CapabilityId::new(3),
        run.allowed_operation_classes(),
        run.resource_budget(),
        LogicalTime::new(10),
        run.expiry(),
    )
    .unwrap();
    let started = broker
        .reserve_workspace_effect(&cap, LogicalTime::new(20), effect)
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap();
    let before = broker.durable_position().unwrap().unwrap();
    let completion = match retained.outcome {
        WorkspaceEffectOutcome::Candidate(output) => started.finish(output),
        WorkspaceEffectOutcome::Failed(_) => {
            started.fail(WorkspaceFailureReason::Refused, &failure)
        }
    };
    let pin = match &completion {
        Err(WorkspaceCompletionRefused::After { receipt, .. }) => *receipt.commitment(),
        _ => panic!("injected ACK append failure"),
    };
    assert!(broker.durable_position().is_err());
    assert!(broker.close().is_quiescent());
    let prefix = RecoveredEffectJournal::decode(&run, &sink.0.borrow().1, Some(before)).unwrap();
    Fixture {
        _scratch: scratch,
        directory,
        original,
        run,
        spec,
        input,
        effect,
        prefix,
        pin,
        completion,
    }
}

#[test]
fn consistent_candidate_or_failure_file_substitution_cannot_replace_the_live_pin() {
    for failed in [false, true] {
        let fixture = fixture(failed);
        let retained = read_outcome(
            &fixture.directory,
            &fixture.original,
            &fixture.spec,
            fixture.input,
            Format::Sha1,
        )
        .unwrap();
        assert!(
            prepare_recovered_workspace_acknowledgement(
                &fixture.run,
                &fixture.prefix,
                &fixture.effect,
                retained.outcome,
                &fixture.pin,
                LogicalTime::new(1000),
            )
            .is_ok()
        );
        if failed {
            let bytes = failure_receipt(
                &fixture.original,
                fixture.input,
                WorkspaceFailureReason::Refused,
                "substituted but well-formed failure",
            )
            .unwrap();
            std::fs::write(fixture.directory.path().join("failure.json"), bytes).unwrap();
        } else {
            let bundle = b"substituted but internally consistent codec payload";
            let receipt = receipt(&fixture.original, &fixture.spec, Format::Sha1, bundle);
            let bytes = artifact::encode(bundle, &receipt).unwrap();
            std::fs::write(fixture.directory.path().join("candidate.fgpatch"), bytes).unwrap();
        }
        // Each substituted file passes its own internal framing and original
        // request/input checks. Only the independently retained live pin rejects it.
        let replaced = read_outcome(
            &fixture.directory,
            &fixture.original,
            &fixture.spec,
            fixture.input,
            Format::Sha1,
        )
        .unwrap();
        assert!(
            prepare_recovered_workspace_acknowledgement(
                &fixture.run,
                &fixture.prefix,
                &fixture.effect,
                replaced.outcome,
                &fixture.pin,
                LogicalTime::new(1000),
            )
            .is_err()
        );
    }
}

#[test]
fn recovery_refuses_conflicting_or_missing_artifacts_without_starting_another_attempt() {
    let fixture = fixture(false);
    fixture
        .directory
        .write_new("failure.json", b"conflicting outcome")
        .unwrap();
    assert!(
        read_outcome(
            &fixture.directory,
            &fixture.original,
            &fixture.spec,
            fixture.input,
            Format::Sha1
        )
        .is_err()
    );
    std::fs::remove_file(fixture.directory.path().join("candidate.fgpatch")).unwrap();
    std::fs::remove_file(fixture.directory.path().join("failure.json")).unwrap();
    assert!(
        read_outcome(
            &fixture.directory,
            &fixture.original,
            &fixture.spec,
            fixture.input,
            Format::Sha1
        )
        .is_err()
    );
    assert!(custody::Directory::open(&fixture._scratch.0, fixture.run.run_id(), true).is_err());
}

#[test]
fn bounded_ack_error_output_preserves_both_independent_reconciliation_pins() {
    let fixture = fixture(false);
    let options = super::super::super::options::parse(&[
        "show".into(),
        "/private/node".into(),
        "11".repeat(16),
        "27".repeat(16),
        "/private/task".into(),
        "--trusted-local".into(),
        "--sponsor".into(),
        "03".repeat(16),
        "--expected-incarnation".into(),
        "33".repeat(16),
    ])
    .unwrap();
    let mut report = Report::new(&options);
    let basis = effect_position(fixture.prefix.position());
    report.put("effect_reconciliation_basis", basis.clone());
    assert!(settle(fixture.completion, &mut report).is_err());
    report.error(&"bounded persistence diagnostic ".repeat(4000));
    let encoded = report.encode(65_536).unwrap();
    let decoded = fgit_schema::json::parse(encoded.as_bytes()).unwrap();
    let fields = decoded.object().unwrap();
    assert_eq!(fields["effect_reconciliation_basis"], basis);
    assert_eq!(
        fields["effect_receipt"].text(),
        Some(hex(&fixture.pin).as_str())
    );
    assert_eq!(fields["status"].text(), Some("needs_reconciliation"));
    assert_eq!(report.exit, 4);
}
