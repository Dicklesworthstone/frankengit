//! Exact lifecycle/codec tests with a fault-injecting host append boundary.
//! The native host owns filesystem durability and actual candidate validation.

#[path = "tests/recovery.rs"]
mod recovery;

use super::*;
use crate::{
    AgentInstanceId, AuthorityReadReceipt, CapabilityId, ClassSet,
    CurrentAuthorityRevocationCheckedEffectBroker, RunId,
    effect_journal::{
        EffectJournalCodecRefusal, EffectJournalEncoder, EffectJournalPersistenceRefusal,
        EffectJournalPosition, EffectJournalSink, RecoveredEffectJournal,
    },
};
use fgit_authority::{
    AuthorityStore, HeadInit, HeadKey, MemoryAuthorityStore, StoreInstanceId,
    initialize_repository, outcome_index_root,
};
use fgit_codec::RepositoryAuthorityHeadBody;
use fgit_resource::{GradeDisposition, RegionId};
use fgit_types::{
    GitOidSha1, GitOidSha256, HeadGeneration, PolicyEpoch, RegistryEpoch, RepositoryId,
};

fn run_with(scope: ClassSet, expiry: u64) -> IntentRun {
    let root = outcome_index_root(&[]).unwrap();
    let body = RepositoryAuthorityHeadBody {
        repository_id: RepositoryId::from_bytes([0x27; 16]),
        generation: HeadGeneration::FIRST,
        predecessor_head_id: None,
        decision_tail_id: None,
        latest_decision_sequence: None,
        latest_committed_rcr_id: None,
        latest_repository_sequence: None,
        ref_root: root,
        forge_position_root: root,
        outcome_index_root: root,
        retention_root: root,
        outbox_root: root,
        configuration_root: root,
        policy_epoch: PolicyEpoch::FIRST,
        format_registry_epoch: RegistryEpoch::FIRST,
        last_checkpoint_id: None,
    };
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(1947));
    let key = HeadKey::new(b"workspace-effect-tests".to_vec()).unwrap();
    let read = match initialize_repository(&store, &key, &body).unwrap() {
        HeadInit::Created(read) => read,
        _ => panic!("fresh authority"),
    };
    let authenticated = store.authenticate_head_receipt(&read).unwrap();
    let authority = AuthorityReadReceipt::from_authenticated_head(
        &authenticated,
        LogicalTime::new(10),
        [0x61; 32],
    )
    .unwrap();
    IntentRun::new_authenticated(
        RunId::new(21),
        authority,
        scope,
        cost(),
        LogicalTime::new(expiry),
    )
    .unwrap()
}

fn run() -> IntentRun {
    run_with(scope(), 100)
}
fn scope() -> ClassSet {
    ClassSet::from_classes(&WORKSPACE_EFFECT_OPERATIONS)
}
fn cost() -> ResourceVector {
    ResourceVector::from_grades(&[(Grade::Bytes, 4096), (Grade::CpuMicros, 1000)])
}
fn cap_with(scope: ClassSet, expiry: u64) -> Capability {
    Capability::issue(
        CapabilityId::new(23),
        scope,
        cost(),
        LogicalTime::new(10),
        LogicalTime::new(expiry),
    )
    .unwrap()
}
fn cap() -> Capability {
    cap_with(scope(), 100)
}
fn oid(marker: u8) -> GitOid {
    GitOid::Sha256(GitOidSha256::from_bytes([marker; 32]))
}
fn request(id: u128) -> WorkspaceEffectRequest {
    WorkspaceEffectRequest::new(EffectId::new(id), None, oid(1), [0x51; 32], cost())
}
fn output() -> WorkspaceEffectOutput {
    WorkspaceEffectOutput::from_retained_bytes(
        oid(2),
        oid(3),
        b"retained native bundle",
        b"retained host receipt",
    )
    .unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Fault {
    Before(u64),
    After(u64),
}
#[derive(Debug)]
struct SinkState {
    encoder: EffectJournalEncoder,
    acknowledged: EffectJournalPosition,
    bytes: Vec<u8>,
    fault: Option<Fault>,
}
#[derive(Clone, Debug)]
struct Sink(Rc<RefCell<SinkState>>);
impl Sink {
    fn new(run: &IntentRun, fault: Option<Fault>) -> Self {
        let (encoder, bytes) = EffectJournalEncoder::new(run).unwrap();
        let acknowledged = encoder.position();
        Self(Rc::new(RefCell::new(SinkState {
            encoder,
            acknowledged,
            bytes,
            fault,
        })))
    }
    fn recover(&self, run: &IntentRun, anchored: bool) -> RecoveredEffectJournal {
        let state = self.0.borrow();
        RecoveredEffectJournal::decode(run, &state.bytes, anchored.then_some(state.acknowledged))
            .unwrap()
    }
}
impl EffectJournalSink for Sink {
    fn run_commitment(&self) -> IntentRunCommitment {
        self.0.borrow().encoder.run_commitment()
    }
    fn position(&self) -> EffectJournalPosition {
        self.0.borrow().acknowledged
    }
    fn append(
        &mut self,
        entry: &super::super::EffectJournalEntry,
    ) -> Result<(), EffectJournalPersistenceRefusal> {
        let mut state = self.0.borrow_mut();
        if matches!(state.fault, Some(Fault::Before(sequence)) if sequence == entry.sequence) {
            return Err(EffectJournalPersistenceRefusal::Unavailable);
        }
        let frame = state
            .encoder
            .encode(entry)
            .map_err(|_| EffectJournalPersistenceRefusal::Binding)?;
        state.bytes.extend_from_slice(&frame);
        if matches!(state.fault, Some(Fault::After(sequence)) if sequence == entry.sequence) {
            return Err(EffectJournalPersistenceRefusal::OutcomeUnknown);
        }
        state.acknowledged = state.encoder.position();
        Ok(())
    }
}
fn broker(run: &IntentRun, sink: Sink) -> CurrentAuthorityRevocationCheckedEffectBroker {
    CurrentAuthorityRevocationCheckedEffectBroker::open_with_journal(
        run.clone(),
        RegionId::new(71),
        AgentInstanceId::new(72),
        Box::new(sink),
    )
    .unwrap()
}

#[test]
fn native_candidate_attempt_uses_checked_facade_and_recovers_exact_retained_bytes() {
    let run = run();
    let sink = Sink::new(&run, None);
    let mut broker = broker(&run, sink.clone());
    let request = request(1);
    let reserved = broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), request)
        .unwrap();
    assert_eq!(
        broker.records()[0].obligation_state,
        ObligationState::Reserved
    );
    assert_eq!(broker.journal().len(), 2);
    let started = reserved.start(LogicalTime::new(21)).unwrap();
    assert_eq!(
        broker.records()[0].obligation_state,
        ObligationState::Committed
    );
    assert_eq!(broker.records()[0].budget_consumed, cost());
    assert_eq!(broker.journal().len(), 3);
    let receipt = started.finish(output()).unwrap();
    assert!(matches!(
        receipt.outcome(),
        WorkspaceEffectOutcome::Candidate(_)
    ));
    assert_eq!(receipt.charged(), cost());
    assert_eq!(receipt.settlement().state(), ObligationState::Acknowledged);
    let recovered = sink.recover(&run, true);
    assert!(recovered.is_anchored());
    assert_eq!(recovered.entries().len(), 4);
    let observed = verify_retained_workspace_outcome(
        &run,
        &request,
        WorkspaceEffectOutcome::Candidate(output()),
        &recovered.records()[0],
    )
    .unwrap();
    assert_eq!(observed.commitment(), receipt.commitment());
    assert_eq!(
        observed.outcome().candidate().unwrap().candidate_commit(),
        oid(2)
    );
    assert!(matches!(
        broker.reserve_workspace_effect(&cap(), LogicalTime::new(22), request),
        Err(WorkspaceEffectRefusal::Broker(reason)) if matches!(*reason, BrokerRefusal::DuplicateEffectId { .. })
    ));
    assert!(broker.close().is_quiescent());
    assert!(matches!(
        CurrentAuthorityRevocationCheckedEffectBroker::open_with_journal(
            run,
            RegionId::new(75),
            AgentInstanceId::new(76),
            Box::new(sink),
        ),
        Err(crate::RevocationCheckedEffectRefusal::Journal(
            EffectJournalRefusal::PersistenceBinding
        ))
    ));
}

#[test]
fn failed_attempt_is_explicit_candidate_absence_and_never_refunds_consumed_budget() {
    let run = run();
    let sink = Sink::new(&run, None);
    let mut broker = broker(&run, sink.clone());
    let req = request(1);
    let started = broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), req)
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap();
    let receipt = started
        .fail(
            WorkspaceFailureReason::Cancelled,
            b"native context expired after work started",
        )
        .unwrap();
    assert!(receipt.outcome().candidate().is_none());
    let WorkspaceEffectOutcome::Failed(failure) = receipt.outcome() else {
        panic!("explicit failure")
    };
    assert_eq!(failure.reason(), WorkspaceFailureReason::Cancelled);
    assert_eq!(receipt.charged(), cost());
    let recovered = sink.recover(&run, true);
    let observed =
        verify_retained_workspace_outcome(&run, &req, *receipt.outcome(), &recovered.records()[0])
            .unwrap();
    assert!(observed.outcome().candidate().is_none());
    assert!(matches!(
        broker.reserve_workspace_effect(&cap(), LogicalTime::new(22), request(2)),
        Err(WorkspaceEffectRefusal::Broker(reason)) if matches!(*reason, BrokerRefusal::BudgetExhausted { .. })
    ));
    assert!(broker.close().is_quiescent());
}

#[test]
fn start_rechecks_run_capability_and_clock_and_only_unused_abort_releases_budget() {
    for (run_expiry, cap_expiry, at) in [(25, 100, 25), (100, 25, 25), (100, 100, 19)] {
        let run = run_with(scope(), run_expiry);
        let sink = Sink::new(&run, None);
        let mut broker = broker(&run, sink);
        let reserved = broker
            .reserve_workspace_effect(
                &cap_with(scope(), cap_expiry),
                LogicalTime::new(20),
                request(1),
            )
            .unwrap();
        let WorkspaceStartRefused::Before { reservation, .. } =
            reserved.start(LogicalTime::new(at)).unwrap_err()
        else {
            panic!("expiry or clock reversal must not charge/start");
        };
        let receipt = reservation.abort(WorkspaceAbortReason::Expired).unwrap();
        assert_eq!(receipt.settlement().state(), ObligationState::Aborted);
        assert_eq!(broker.records()[0].budget_consumed, ResourceVector::ZERO);
        assert!(broker.close().is_quiescent());
    }
}

#[test]
fn durable_original_scope_and_independent_capability_are_required_before_acceptance() {
    let run = run();
    let mut volatile = CurrentAuthorityRevocationCheckedEffectBroker::open(
        run.clone(),
        RegionId::new(1),
        AgentInstanceId::new(2),
    )
    .unwrap();
    assert!(matches!(
        volatile.reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1)),
        Err(WorkspaceEffectRefusal::DurableJournalRequired)
    ));
    assert!(volatile.records().is_empty());
    assert!(volatile.close().is_quiescent());

    for missing in WORKSPACE_EFFECT_OPERATIONS {
        let reduced = ClassSet::from_classes(
            &WORKSPACE_EFFECT_OPERATIONS
                .into_iter()
                .filter(|operation| *operation != missing)
                .collect::<Vec<_>>(),
        );
        let narrow_run = run_with(reduced, 100);
        let mut owner = broker(&narrow_run, Sink::new(&narrow_run, None));
        assert!(matches!(
            owner.reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1)),
            Err(WorkspaceEffectRefusal::OperationOutsideRun(operation)) if operation == missing
        ));
        assert!(owner.records().is_empty());
        assert!(owner.close().is_quiescent());

        let mut owner = broker(&run, Sink::new(&run, None));
        assert!(matches!(
            owner.reserve_workspace_effect(&cap_with(reduced, 100), LogicalTime::new(20), request(1)),
            Err(WorkspaceEffectRefusal::OperationOutsideCapability(operation)) if operation == missing
        ));
        assert!(owner.records().is_empty());
        assert!(owner.close().is_quiescent());
    }
    assert!(
        WORKSPACE_EFFECT_OPERATIONS
            .into_iter()
            .all(|operation| !crate::requires_effect_time_revocation(operation))
    );
    assert!(!WORKSPACE_EFFECT_OPERATIONS.contains(&OperationClass::PreparePublication));
}

#[test]
fn persistence_faults_before_start_never_expose_an_execution_token() {
    for fault in [
        Fault::Before(0),
        Fault::After(0),
        Fault::Before(1),
        Fault::After(1),
    ] {
        let run = run();
        let sink = Sink::new(&run, Some(fault));
        let mut broker = broker(&run, sink.clone());
        assert!(
            broker
                .reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1))
                .is_err()
        );
        assert!(matches!(
            broker.durable_position(),
            Err(EffectJournalRefusal::PersistencePoisoned)
        ));
        assert!(
            broker
                .reserve_workspace_effect(&cap(), LogicalTime::new(21), request(2))
                .is_err()
        );
        let recovered = sink.recover(&run, false);
        assert!(
            recovered
                .records()
                .iter()
                .all(|record| record.obligation_state == ObligationState::Reserved)
        );
        assert!(broker.close().is_quiescent());
    }
}

#[test]
fn ambiguous_start_retains_full_charge_and_debt_without_a_started_token() {
    for fault in [Fault::Before(2), Fault::After(2)] {
        let run = run();
        let sink = Sink::new(&run, Some(fault));
        let mut broker = broker(&run, sink.clone());
        let reserved = broker
            .reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1))
            .unwrap();
        let WorkspaceStartRefused::After { debt, .. } =
            reserved.start(LogicalTime::new(21)).unwrap_err()
        else {
            panic!("charged start failure must preserve debt");
        };
        assert_eq!(debt.charged(), cost());
        assert_eq!(
            debt.effect
                .obligation
                .ledger()
                .charged_to(debt.effect.obligation.id()),
            Some(cost().mask(GradeDisposition::Consumable))
        );
        assert!(matches!(
            broker.durable_position(),
            Err(EffectJournalRefusal::PersistencePoisoned)
        ));
        let recovered = sink.recover(&run, false);
        assert!(
            verify_retained_workspace_outcome(
                &run,
                &request(1),
                WorkspaceEffectOutcome::Candidate(output()),
                &recovered.records()[0]
            )
            .is_err()
        );
        assert!(!broker.close().is_quiescent());
        drop(debt);
    }
}

#[test]
fn ambiguous_ack_preserves_actual_outcome_and_charge_beside_journal_debt() {
    for fault in [Fault::Before(3), Fault::After(3)] {
        let run = run();
        let sink = Sink::new(&run, Some(fault));
        let mut broker = broker(&run, sink.clone());
        let started = broker
            .reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1))
            .unwrap()
            .start(LogicalTime::new(21))
            .unwrap();
        let WorkspaceCompletionRefused::After { receipt, .. } =
            started.finish(output()).unwrap_err()
        else {
            panic!("actual terminal fact must survive failed journal ACK");
        };
        assert!(receipt.outcome().candidate().is_some());
        assert_eq!(receipt.charged(), cost());
        assert_eq!(receipt.settlement().state(), ObligationState::Acknowledged);
        assert!(matches!(
            broker.durable_position(),
            Err(EffectJournalRefusal::PersistencePoisoned)
        ));
        let recovered = sink.recover(&run, false);
        assert_eq!(
            verify_retained_workspace_outcome(
                &run,
                &request(1),
                *receipt.outcome(),
                &recovered.records()[0]
            )
            .is_ok(),
            matches!(fault, Fault::After(3)),
        );
        assert!(broker.close().is_quiescent());
    }
}

#[test]
fn malformed_output_retains_charged_owner_and_a_crash_is_not_a_terminal_outcome() {
    let run = run();
    let sink = Sink::new(&run, None);
    let mut broker = broker(&run, sink.clone());
    let started = broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1))
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap();
    let wrong_domain = WorkspaceEffectOutput::from_retained_bytes(
        GitOid::Sha1(GitOidSha1::from_bytes([2; 20])),
        GitOid::Sha1(GitOidSha1::from_bytes([3; 20])),
        b"retained other-format bundle",
        b"host receipt",
    )
    .unwrap();
    let WorkspaceCompletionRefused::Before {
        effect,
        reason: WorkspaceEffectRefusal::OutputBinding,
    } = started.finish(wrong_domain).unwrap_err()
    else {
        panic!("wrong native domain must retain the charged owner");
    };
    assert_eq!(
        broker.records()[0].obligation_state,
        ObligationState::Committed
    );
    let recovered = sink.recover(&run, true);
    assert!(
        verify_retained_workspace_outcome(
            &run,
            &request(1),
            WorkspaceEffectOutcome::Candidate(output()),
            &recovered.records()[0]
        )
        .is_err()
    );
    drop(effect);
    assert!(!broker.close().is_quiescent());
}

#[test]
fn recovered_outcome_rejects_substituted_bytes_run_request_and_terminal_kind() {
    let run = run();
    let sink = Sink::new(&run, None);
    let mut broker = broker(&run, sink.clone());
    let req = request(1);
    let receipt = broker
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), req)
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap()
        .finish(output())
        .unwrap();
    let recovered = sink.recover(&run, true);
    let record = &recovered.records()[0];
    let empty_cpu = WorkspaceEffectRequest::new(
        EffectId::new(1),
        None,
        oid(1),
        [0x51; 32],
        cost().with(Grade::CpuMicros, 0),
    );
    assert!(matches!(
        verify_retained_workspace_outcome(&run, &empty_cpu, *receipt.outcome(), record),
        Err(WorkspaceEffectRefusal::EmptyCost)
    ));
    let zero_base = WorkspaceEffectRequest::new(EffectId::new(1), None, oid(0), [0x51; 32], cost());
    assert!(matches!(
        verify_retained_workspace_outcome(&run, &zero_base, *receipt.outcome(), record),
        Err(WorkspaceEffectRefusal::BaseObject)
    ));
    let mutated = WorkspaceEffectOutput::from_retained_bytes(
        oid(2),
        oid(3),
        b"changed bundle",
        b"retained host receipt",
    )
    .unwrap();
    assert!(
        verify_retained_workspace_outcome(
            &run,
            &req,
            WorkspaceEffectOutcome::Candidate(mutated),
            record
        )
        .is_err()
    );
    let wrong_run = run_with(scope(), 101);
    assert!(
        verify_retained_workspace_outcome(&wrong_run, &req, *receipt.outcome(), record).is_err()
    );
    assert!(
        verify_retained_workspace_outcome(&run, &request(2), *receipt.outcome(), record).is_err()
    );
    let wrong_input =
        WorkspaceEffectRequest::new(EffectId::new(1), None, oid(1), [0x52; 32], cost());
    assert!(
        verify_retained_workspace_outcome(&run, &wrong_input, *receipt.outcome(), record).is_err()
    );
    let failure = WorkspaceEffectFailure::from_retained_bytes(
        WorkspaceFailureReason::Refused,
        b"retained host receipt",
    )
    .unwrap();
    assert!(
        verify_retained_workspace_outcome(
            &run,
            &req,
            WorkspaceEffectOutcome::Failed(failure),
            record
        )
        .is_err()
    );
    let mut erased_charge = record.clone();
    erased_charge.budget_consumed = ResourceVector::ZERO;
    assert!(
        verify_retained_workspace_outcome(&run, &req, *receipt.outcome(), &erased_charge).is_err()
    );
    assert!(broker.close().is_quiescent());

    let state = sink.0.borrow();
    assert!(matches!(
        RecoveredEffectJournal::decode(&run, &state.bytes[..state.bytes.len() - 1], None),
        Err(EffectJournalCodecRefusal::IncompleteTail(_))
    ));
}

#[test]
fn bounded_artifact_and_nonzero_cost_checks_preserve_ownership() {
    assert!(WorkspaceEffectOutput::from_retained_bytes(oid(2), oid(3), b"", b"receipt").is_err());
    assert!(WorkspaceEffectOutput::from_retained_bytes(oid(2), oid(3), b"bundle", b"").is_err());
    assert!(
        WorkspaceEffectFailure::from_retained_bytes(
            WorkspaceFailureReason::Refused,
            &vec![0; MAX_WORKSPACE_EFFECT_RECEIPT_BYTES + 1]
        )
        .is_err()
    );
    let run = run();
    let mut owner = broker(&run, Sink::new(&run, None));
    for amount in [
        ResourceVector::single(Grade::Bytes, 1),
        ResourceVector::single(Grade::CpuMicros, 1),
    ] {
        let req = WorkspaceEffectRequest::new(EffectId::new(1), None, oid(1), [1; 32], amount);
        assert!(matches!(
            owner.reserve_workspace_effect(&cap(), LogicalTime::new(20), req),
            Err(WorkspaceEffectRefusal::EmptyCost)
        ));
    }
    assert!(owner.records().is_empty());
    let started = owner
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1))
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap();
    let huge_output =
        WorkspaceEffectOutput::from_retained_bytes(oid(2), oid(3), &vec![0; 4096], b"receipt")
            .unwrap();
    let WorkspaceCompletionRefused::Before {
        effect,
        reason: WorkspaceEffectRefusal::ArtifactLimit,
    } = started.finish(huge_output).unwrap_err()
    else {
        panic!("over-budget output must preserve charged cleanup owner");
    };
    let receipt = effect
        .fail(
            WorkspaceFailureReason::ResourceLimit,
            b"actual retained limit refusal",
        )
        .unwrap();
    assert!(receipt.outcome().candidate().is_none());
    assert_eq!(receipt.charged(), cost());
    assert!(owner.close().is_quiescent());
}

#[test]
fn returnable_capacity_is_refused_before_start_and_during_passive_recovery() {
    let run = run();
    let sink = Sink::new(&run, None);
    let mut owner = broker(&run, sink.clone());
    for grade in Grade::ALL
        .into_iter()
        .filter(|grade| grade.disposition() == GradeDisposition::Returnable)
    {
        let req = WorkspaceEffectRequest::new(
            EffectId::new(1),
            None,
            oid(1),
            [0x51; 32],
            cost().with(grade, 1),
        );
        assert!(matches!(
            owner.reserve_workspace_effect(&cap(), LogicalTime::new(20), req),
            Err(WorkspaceEffectRefusal::ReturnableCost(observed)) if observed == grade
        ));
    }
    assert!(owner.records().is_empty());
    assert!(sink.recover(&run, true).records().is_empty());
    let receipt = owner
        .reserve_workspace_effect(&cap(), LogicalTime::new(20), request(1))
        .unwrap()
        .start(LogicalTime::new(21))
        .unwrap()
        .finish(output())
        .unwrap();
    let recovered = sink.recover(&run, true);
    for grade in Grade::ALL
        .into_iter()
        .filter(|grade| grade.disposition() == GradeDisposition::Returnable)
    {
        let req = WorkspaceEffectRequest::new(
            EffectId::new(1),
            None,
            oid(1),
            [0x51; 32],
            cost().with(grade, 1),
        );
        assert!(matches!(
            verify_retained_workspace_outcome(&run, &req, *receipt.outcome(), &recovered.records()[0]),
            Err(WorkspaceEffectRefusal::ReturnableCost(observed)) if observed == grade
        ));
    }
    assert!(owner.close().is_quiescent());
}
