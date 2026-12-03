//! Recovery uses real broker-produced frames and independently retained pins.
//! The test sink confirms the pure storage contract; actual partial-file and
//! custody behavior is qualified separately by the native file owner tests.

use super::*;

struct Completed {
    run: IntentRun,
    request: WorkspaceEffectRequest,
    prefix: RecoveredEffectJournal,
    outcome: WorkspaceEffectOutcome,
    pin: [u8; 32],
    bytes: Vec<u8>,
}

fn completed(fault: Option<Fault>, failed: bool) -> Completed {
    let run = run();
    let sink = Sink::new(&run, fault);
    let mut broker = broker(&run, sink.clone());
    let request = request(1);
    let started = broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), request)
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap();
    let prefix = sink.recover(&run, true);
    let result = if failed {
        started.fail(WorkspaceFailureReason::Refused, b"retained failure receipt")
    } else {
        started.finish(output())
    };
    let receipt = match result {
        Ok(receipt) => receipt,
        Err(WorkspaceCompletionRefused::After { receipt, .. }) => *receipt,
        Err(error) => panic!("completion should retain its typed observation: {error}"),
    };
    let outcome = *receipt.outcome();
    let pin = *receipt.commitment();
    let bytes = sink.0.borrow().bytes.clone();
    assert!(broker.close().is_quiescent());
    Completed {
        run,
        request,
        prefix,
        outcome,
        pin,
        bytes,
    }
}

fn prepare(fixture: &Completed) -> PreparedWorkspaceAcknowledgement {
    prepare_recovered_workspace_acknowledgement(
        &fixture.run,
        &fixture.prefix,
        &fixture.request,
        fixture.outcome,
        &fixture.pin,
        LogicalTime::new(1000),
    )
    .unwrap()
}

#[derive(Default)]
struct Confirm {
    fail: Option<EffectJournalPersistenceRefusal>,
    wrong_position: bool,
    calls: usize,
}

impl WorkspaceAcknowledgementSink for Confirm {
    fn persist_workspace_acknowledgement(
        &mut self,
        prepared: &PreparedWorkspaceAcknowledgement,
    ) -> Result<EffectJournalPosition, EffectJournalPersistenceRefusal> {
        self.calls += 1;
        if let Some(reason) = self.fail {
            return Err(reason);
        }
        Ok(if self.wrong_position {
            prepared.before_position()
        } else {
            prepared.after_position()
        })
    }
}

#[test]
fn recovered_ack_is_byte_identical_to_live_ack_and_cleanup_survives_expiry() {
    let fixture = completed(Some(Fault::After(3)), false);
    let prepared = prepare(&fixture);
    assert_eq!(
        prepared.frame(),
        &fixture.bytes[fixture.prefix.position().bytes as usize..]
    );
    assert!(!prepared.already_acknowledged());
    assert_eq!(prepared.observation().charged(), cost());
    assert_eq!(prepared.observation().commitment(), &fixture.pin);
    let mut sink = Confirm::default();
    let settled = prepared.persist(&mut sink).unwrap();
    assert_eq!(sink.calls, 1);
    assert_eq!(settled.journal().records()[0].budget_consumed, cost());
    assert_eq!(
        settled.journal().records()[0].obligation_state,
        ObligationState::Acknowledged
    );
    let observed = verify_retained_workspace_outcome(
        &fixture.run,
        &fixture.request,
        fixture.outcome,
        &settled.journal().records()[0],
    )
    .unwrap();
    assert_eq!(observed, *settled.observation());
    settled
        .journal()
        .reconciliation_report(&fixture.run, LogicalTime::new(1001))
        .unwrap();
}

#[test]
fn already_acknowledged_retry_still_confirms_storage_and_preserves_exact_tail() {
    let fixture = completed(None, false);
    let settled = prepare(&fixture).persist(&mut Confirm::default()).unwrap();
    let prepared = prepare_recovered_workspace_acknowledgement(
        &fixture.run,
        settled.journal(),
        &fixture.request,
        fixture.outcome,
        &fixture.pin,
        LogicalTime::new(1001),
    )
    .unwrap();
    assert!(prepared.already_acknowledged());
    assert!(prepared.frame().is_empty());
    assert_eq!(prepared.before_position(), prepared.after_position());
    let mut sink = Confirm::default();
    let retry = prepared.persist(&mut sink).unwrap();
    assert!(retry.already_acknowledged());
    assert_eq!(sink.calls, 1);
    assert_eq!(retry.after_position(), settled.after_position());
    assert_eq!(retry.journal().entries(), settled.journal().entries());
}

#[test]
fn failed_attempt_acknowledges_failure_without_candidate_or_refund() {
    let fixture = completed(Some(Fault::Before(3)), true);
    let recovered = prepare(&fixture).persist(&mut Confirm::default()).unwrap();
    assert!(matches!(
        recovered.observation().outcome(),
        WorkspaceEffectOutcome::Failed(_)
    ));
    assert!(recovered.observation().outcome().candidate().is_none());
    assert_eq!(recovered.observation().charged(), cost());
    assert_eq!(recovered.journal().records()[0].budget_consumed, cost());
}

#[test]
fn persistence_failure_retains_exact_retry_but_does_not_confirm_successor() {
    let fixture = completed(Some(Fault::Before(3)), false);
    let prepared = prepare(&fixture);
    let frame = prepared.frame().to_vec();
    let before = prepared.before_position();
    let failure = prepared
        .persist(&mut Confirm {
            fail: Some(EffectJournalPersistenceRefusal::OutcomeUnknown),
            ..Confirm::default()
        })
        .unwrap_err();
    assert_eq!(
        failure.reason(),
        EffectJournalPersistenceRefusal::OutcomeUnknown
    );
    assert_eq!(failure.prepared().frame(), frame);
    assert_eq!(failure.prepared().before_position(), before);
    assert_eq!(failure.prepared().observation().commitment(), &fixture.pin);
    let failure = failure
        .into_prepared()
        .persist(&mut Confirm {
            wrong_position: true,
            ..Confirm::default()
        })
        .unwrap_err();
    assert_eq!(failure.reason(), EffectJournalPersistenceRefusal::Binding);
    let settled = failure
        .into_prepared()
        .persist(&mut Confirm::default())
        .unwrap();
    assert_eq!(settled.after_position().entries, before.entries + 1);
}

#[test]
fn unanchored_prefix_or_different_complete_run_cannot_settle_an_attempt() {
    let fixture = completed(Some(Fault::Before(3)), false);
    let unanchored = RecoveredEffectJournal::decode(&fixture.run, &fixture.bytes, None).unwrap();
    assert!(
        prepare_recovered_workspace_acknowledgement(
            &fixture.run,
            &unanchored,
            &fixture.request,
            fixture.outcome,
            &fixture.pin,
            LogicalTime::new(1000),
        )
        .is_err()
    );
    // Same run ID and source receipt; changing expiry still changes the full run.
    let different = run_with(scope(), 101);
    assert_eq!(different.run_id(), fixture.run.run_id());
    assert!(
        prepare_recovered_workspace_acknowledgement(
            &different,
            &fixture.prefix,
            &fixture.request,
            fixture.outcome,
            &fixture.pin,
            LogicalTime::new(1000),
        )
        .is_err()
    );
}

#[test]
fn exact_input_outcome_and_independent_receipt_pin_are_required() {
    let fixture = completed(Some(Fault::Before(3)), false);
    let wrong_input = WorkspaceEffectRequest::new(
        fixture.request.effect_id(),
        None,
        oid(1),
        [0x52; 32],
        cost(),
    );
    let replacements = [
        WorkspaceEffectOutcome::Candidate(
            WorkspaceEffectOutput::from_retained_bytes(
                oid(2),
                oid(3),
                b"substituted bundle",
                b"retained host receipt",
            )
            .unwrap(),
        ),
        WorkspaceEffectOutcome::Candidate(
            WorkspaceEffectOutput::from_retained_bytes(
                oid(2),
                oid(3),
                b"retained native bundle",
                b"substituted host receipt",
            )
            .unwrap(),
        ),
        WorkspaceEffectOutcome::Failed(
            WorkspaceEffectFailure::from_retained_bytes(
                WorkspaceFailureReason::Refused,
                b"substituted failure receipt",
            )
            .unwrap(),
        ),
    ];
    assert!(
        prepare_recovered_workspace_acknowledgement(
            &fixture.run,
            &fixture.prefix,
            &wrong_input,
            fixture.outcome,
            &fixture.pin,
            LogicalTime::new(1000),
        )
        .is_err()
    );
    for outcome in replacements {
        assert!(
            prepare_recovered_workspace_acknowledgement(
                &fixture.run,
                &fixture.prefix,
                &fixture.request,
                outcome,
                &fixture.pin,
                LogicalTime::new(1000),
            )
            .is_err()
        );
    }
    for pin in [[0; 32], [0x99; 32]] {
        assert!(
            prepare_recovered_workspace_acknowledgement(
                &fixture.run,
                &fixture.prefix,
                &fixture.request,
                fixture.outcome,
                &pin,
                LogicalTime::new(1000),
            )
            .is_err()
        );
    }
    let failed = completed(Some(Fault::Before(3)), true);
    let replaced = WorkspaceEffectOutcome::Failed(
        WorkspaceEffectFailure::from_retained_bytes(
            WorkspaceFailureReason::Refused,
            b"different failure receipt",
        )
        .unwrap(),
    );
    assert!(
        prepare_recovered_workspace_acknowledgement(
            &failed.run,
            &failed.prefix,
            &failed.request,
            replaced,
            &failed.pin,
            LogicalTime::new(1000),
        )
        .is_err()
    );
}

#[test]
fn reservation_or_abort_cannot_be_relabelled_as_completed_work() {
    for abort in [false, true] {
        let run = run();
        let sink = Sink::new(&run, None);
        let mut broker = broker(&run, sink.clone());
        let request = request(1);
        let reserved = broker
            .reserve_workspace_effect(&cap(), LogicalTime::new(20), request)
            .unwrap();
        if abort {
            reserved.abort(WorkspaceAbortReason::Cancelled).unwrap();
        } else {
            drop(reserved);
        }
        let prefix = sink.recover(&run, true);
        let outcome = WorkspaceEffectOutcome::Candidate(output());
        let pin = outcome.commitment(run.commitment().unwrap(), &request);
        assert!(
            prepare_recovered_workspace_acknowledgement(
                &run,
                &prefix,
                &request,
                outcome,
                &pin,
                LogicalTime::new(1000),
            )
            .is_err()
        );
        let _ = broker.close();
    }
}

#[test]
fn cleanup_preserves_other_acknowledgements_and_all_original_consumed_budget() {
    let run = run();
    let sink = Sink::new(&run, Some(Fault::Before(7)));
    let mut broker = broker(&run, sink.clone());
    let half = ResourceVector::from_grades(&[(Grade::Bytes, 2048), (Grade::CpuMicros, 500)]);
    let request1 = WorkspaceEffectRequest::new(EffectId::new(1), None, oid(1), [1; 32], half);
    broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), request1)
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap()
        .finish(output())
        .unwrap();
    let request2 = WorkspaceEffectRequest::new(EffectId::new(2), None, oid(1), [2; 32], half);
    let started = broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(22), request2)
        .unwrap()
        .start(LogicalTime::new(23))
        .unwrap();
    let prefix = sink.recover(&run, true);
    let Err(WorkspaceCompletionRefused::After { receipt, .. }) = started.finish(output()) else {
        panic!("injected missing ACK");
    };
    let prepared = prepare_recovered_workspace_acknowledgement(
        &run,
        &prefix,
        &request2,
        *receipt.outcome(),
        receipt.commitment(),
        LogicalTime::new(1000),
    )
    .unwrap();
    let settled = prepared.persist(&mut Confirm::default()).unwrap();
    assert_eq!(&settled.journal().records()[0], &prefix.records()[0]);
    assert_eq!(settled.journal().records()[0].budget_consumed, half);
    assert_eq!(settled.journal().records()[1].budget_consumed, half);
    assert_eq!(
        settled.journal().entries().len(),
        prefix.entries().len() + 1
    );
    assert!(broker.close().is_quiescent());
}
