use super::*;
use crate::effect_journal::{EffectJournalEncoder, RecoveredEffectJournal};
use crate::{
    AgentInstanceId, Capability, CapabilityId, EffectBroker, EffectId, EffectJournalEntry,
    EffectJournalEvent, EffectRequest, EffectTerminalOutcome, SituationComponentKind,
    SituationDelta, SituationOmissionReason,
};
use fgit_resource::{LifecycleEvent, ObligationClass, RegionId};

fn history(
    run: &IntentRun,
    entries: &[EffectJournalEntry],
    anchored: bool,
) -> RecoveredEffectJournal {
    let (mut encoder, mut bytes) = EffectJournalEncoder::new(run).unwrap();
    for entry in entries {
        bytes.extend_from_slice(&encoder.encode(entry).unwrap());
    }
    RecoveredEffectJournal::decode(run, &bytes, anchored.then_some(encoder.position())).unwrap()
}

fn effect_histories(run: &IntentRun) -> (Vec<EffectJournalEntry>, Vec<EffectJournalEntry>) {
    let capability = Capability::issue(
        CapabilityId::new(41),
        run.allowed_operation_classes(),
        run.resource_budget(),
        LogicalTime::new(10),
        run.expiry(),
    )
    .unwrap();
    let mut broker = EffectBroker::open(run.clone(), RegionId::new(1), AgentInstanceId::new(1));
    let grant = broker
        .request(
            &capability,
            LogicalTime::new(20),
            &EffectRequest {
                effect_id: EffectId::new(42),
                parent_effect_id: None,
                operation: OperationClass::TreeFsWorkspace,
                cost: run.resource_budget(),
                input_commitment: [0x53; 32],
            },
        )
        .unwrap();
    let reserved = broker.journal();
    let _released = broker.abort(grant).unwrap();
    let aborted = broker.journal();
    assert!(broker.close().is_quiescent());
    (reserved, aborted)
}

#[test]
fn unknown_debt_is_not_empty_and_known_empty_does_not_mutate_or_reclaim_task() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = f.run(801);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    store.persist_claim(&request, &run).unwrap();
    let original_bytes = fs::read(f.path.join(JOURNAL_NAME)).unwrap();
    let original_request = request.encode().unwrap();
    let unknown = store.collect_situation(&run, None).unwrap();
    assert_eq!(
        unknown.readiness(),
        NativeTaskSituationReadiness::ObligationsUnavailable
    );
    assert!(unknown.reconciliation().is_none());
    assert!(unknown.effect_position().is_none());
    assert_eq!(unknown.receipt().observed_component_count(), 1);
    assert_eq!(
        unknown
            .receipt()
            .component(SituationComponentKind::Obligations)
            .omission_reason(),
        Some(SituationOmissionReason::NotAvailable)
    );

    let empty = history(&run, &[], true);
    let observed = store.collect_situation(&run, Some(&empty)).unwrap();
    assert_eq!(
        observed.readiness(),
        NativeTaskSituationReadiness::CurrentClaimObserved
    );
    assert_eq!(observed.receipt().observed_component_count(), 2);
    assert_eq!(observed.receipt().omitted_component_count(), 8);
    assert_eq!(observed.reconciliation().unwrap().counts().total(), 0);
    assert_eq!(observed.effect_position(), Some(empty.position()));
    for kind in SituationComponentKind::ALL {
        if !matches!(
            kind,
            SituationComponentKind::TaskProjection | SituationComponentKind::Obligations
        ) {
            assert_eq!(
                observed.receipt().component(kind).omission_reason(),
                Some(SituationOmissionReason::NotConfigured)
            );
        }
    }
    assert_eq!(store.position(), request.claimed_position());
    assert_eq!(fs::read(f.path.join(JOURNAL_NAME)).unwrap(), original_bytes);
    assert_eq!(request.encode().unwrap(), original_request);
}

#[test]
fn unanchored_or_other_complete_run_journal_cannot_certify_clear_debt() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = f.run(802);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    store.persist_claim(&request, &run).unwrap();
    for invalid in [history(&run, &[], false), history(&f.run(803), &[], true)] {
        assert!(store.collect_situation(&run, Some(&invalid)).is_err());
        assert_eq!(store.position(), request.claimed_position());
    }
}

#[test]
fn same_numeric_run_id_does_not_replace_the_claimed_complete_run_or_authority() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let original = f.run(804);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &original);
    store.persist_claim(&request, &original).unwrap();
    let changed = IntentRun::new_authenticated(
        original.run_id(),
        f.authority.clone(),
        original.allowed_operation_classes(),
        original.resource_budget(),
        LogicalTime::new(99),
    )
    .unwrap();
    let observation = store
        .collect_situation(&changed, Some(&history(&changed, &[], true)))
        .unwrap();
    assert_eq!(
        observation.readiness(),
        NativeTaskSituationReadiness::ClaimOwnedByAnotherRun
    );
    assert!(
        store
            .collect_situation(&original, Some(&history(&changed, &[], true)))
            .is_err()
    );

    let different_read = AuthorityReadReceipt::from_authenticated_head(
        &f.authenticated,
        LogicalTime::new(11),
        [0x71; 32],
    )
    .unwrap();
    let rebound = IntentRun::new_authenticated(
        original.run_id(),
        different_read,
        original.allowed_operation_classes(),
        original.resource_budget(),
        original.expiry(),
    )
    .unwrap();
    assert!(matches!(
        store.collect_situation(&rebound, None),
        Err(NativeTaskRefusal::Binding)
    ));
}

#[test]
fn debt_survives_expiry_and_generations_change_only_with_actual_journal_evidence() {
    let f = Fixture::new();
    let at = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
    let run = f.run(805);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    store.persist_claim(&request, &run).unwrap();
    let (reserved, aborted) = effect_histories(&run);
    let debt = history(&run, &reserved, true);
    let before = store.collect_situation(&run, Some(&debt)).unwrap();
    assert_eq!(before.reconciliation().unwrap().counts().reserved(), 1);
    assert_eq!(
        before.readiness(),
        NativeTaskSituationReadiness::ObligationsUnsettled
    );

    at.store(30, Ordering::Relaxed);
    let later = store.collect_situation(&run, Some(&debt)).unwrap();
    let time_only = SituationDelta::between(before.receipt(), later.receipt()).unwrap();
    assert!(time_only.observation_time_advanced());
    assert!(time_only.component_changes().is_empty());
    assert_ne!(
        before.reconciliation().unwrap().report_id(),
        later.reconciliation().unwrap().report_id()
    );

    let settled = history(&run, &aborted, true);
    let after = store.collect_situation(&run, Some(&settled)).unwrap();
    assert_eq!(after.reconciliation().unwrap().counts().aborted(), 1);
    let delta = SituationDelta::between(later.receipt(), after.receipt()).unwrap();
    assert_eq!(delta.component_changes().len(), 1);
    assert_eq!(
        delta.component_changes()[0].kind(),
        SituationComponentKind::Obligations
    );
    assert_eq!(
        after.readiness(),
        NativeTaskSituationReadiness::CurrentClaimObserved
    );

    at.store(200, Ordering::Relaxed);
    let expired = store.collect_situation(&run, Some(&debt)).unwrap();
    assert_eq!(
        expired.readiness(),
        NativeTaskSituationReadiness::ObligationsUnsettled
    );
    assert!(!expired.reconciliation().unwrap().run_open_at_observation());
    assert_eq!(expired.reconciliation().unwrap().counts().unsettled(), 1);
}

#[test]
fn lease_expiry_run_expiry_release_and_new_owner_never_offer_the_old_claim() {
    let f = Fixture::new();
    let at = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
    let run = f.run(806);
    let empty = history(&run, &[], true);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    store.persist_claim(&request, &run).unwrap();
    for (time, expected) in [
        (80, NativeTaskSituationReadiness::ClaimExpired),
        (100, NativeTaskSituationReadiness::RunExpired),
    ] {
        at.store(time, Ordering::Relaxed);
        let observed = store.collect_situation(&run, Some(&empty)).unwrap();
        assert_eq!(observed.readiness(), expected);
    }
    // A separate fresh fixture avoids rolling the observation clock backwards.
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = f.run(807);
    let empty = history(&run, &[], true);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    store.persist_claim(&request, &run).unwrap();
    store
        .release_claim(&request, &run, TaskReleaseDisposition::ReturnToOpen)
        .unwrap();
    let released = store.collect_situation(&run, Some(&empty)).unwrap();
    assert_eq!(
        released.readiness(),
        NativeTaskSituationReadiness::TaskUnclaimed
    );
    let next_run = f.run(808);
    let next = f.prepare(&mut store, &next_run);
    store.persist_claim(&next, &next_run).unwrap();
    let reassigned = store.collect_situation(&run, Some(&empty)).unwrap();
    assert_eq!(
        reassigned.readiness(),
        NativeTaskSituationReadiness::ClaimOwnedByAnotherRun
    );
    let delta = SituationDelta::between(released.receipt(), reassigned.receipt()).unwrap();
    assert_eq!(delta.component_changes().len(), 1);
    assert_eq!(
        delta.component_changes()[0].kind(),
        SituationComponentKind::TaskProjection
    );
}

#[test]
fn acknowledged_effects_keep_consumed_budget_spent() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = f.run(809);
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    store.persist_claim(&request, &run).unwrap();
    let (mut entries, _) = effect_histories(&run);
    // Feed the actual durable codec a valid committed-and-acknowledged history;
    // acknowledgement's zero incremental charge must retain the commit spend.
    for event in [
        EffectJournalEvent::BoundObligation {
            effect_id: EffectId::new(42),
            obligation_class: ObligationClass::WorkspaceAttempt,
            external_idempotency_key: None,
        },
        EffectJournalEvent::Lifecycle {
            effect_id: EffectId::new(42),
            event: LifecycleEvent::Commit,
            budget_consumed: run.resource_budget(),
            output_commitments: Vec::new(),
            reconciliation_evidence: None,
            terminal_outcome: None,
        },
        EffectJournalEvent::Lifecycle {
            effect_id: EffectId::new(42),
            event: LifecycleEvent::Acknowledge,
            budget_consumed: ResourceVector::ZERO,
            output_commitments: vec![[0x64; 32]],
            reconciliation_evidence: None,
            terminal_outcome: Some(EffectTerminalOutcome::Acknowledged),
        },
    ] {
        entries.push(EffectJournalEntry {
            sequence: entries.len() as u64,
            event,
        });
    }
    let journal = history(&run, &entries, true);
    let observed = store.collect_situation(&run, Some(&journal)).unwrap();
    assert_eq!(observed.reconciliation().unwrap().counts().unsettled(), 0);
    assert_eq!(
        observed
            .reconciliation()
            .unwrap()
            .cumulative_budget_consumed(),
        run.resource_budget()
    );
    assert_eq!(
        observed.readiness(),
        NativeTaskSituationReadiness::BudgetAlreadySpent
    );
}

#[test]
fn cancelled_collection_never_changes_the_task_journal() {
    let f = Fixture::new();
    let live = std::sync::atomic::AtomicBool::new(true);
    let clock = || {
        if live.load(Ordering::Relaxed) {
            Ok(LogicalTime::new(20))
        } else {
            Err(NativeTaskRefusal::Cancelled)
        }
    };
    let run = f.run(810);
    let mut store = f.create(&clock);
    let before = fs::read(f.path.join(JOURNAL_NAME)).unwrap();
    live.store(false, Ordering::Relaxed);
    assert!(matches!(
        store.collect_situation(&run, None),
        Err(NativeTaskRefusal::Cancelled)
    ));
    assert_eq!(fs::read(f.path.join(JOURNAL_NAME)).unwrap(), before);
}
