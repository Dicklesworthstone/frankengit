//! Cold checkpoint-source reads through actual model-store publication and CAS.
//! Immutable-read counts establish bounded work, not filesystem latency.

use super::*;
use crate::merge::native::event_history::MAX_HISTORY_STEPS;
use fgit_forge::PullRequestNumber;
use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
use fgit_types::{GitHashAlgorithm, GitOid, RefName};

type Collected = (
    BTreeMap<(AggregateId, AggregateVersion), ForgeEvent>,
    HistoryReadSummary,
    Option<VerifiedAggregateHistory>,
);

fn collect_selected(
    fixture: &Fixture,
    selected: &BTreeMap<AggregateId, ForgePositionStateEntry>,
    limits: HistoryReadLimits,
    prior: Option<&VerifiedAggregateHistory>,
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<Collected, AdmissionError> {
    fixture.store.reset();
    let mut events = BTreeMap::new();
    let (summary, index) = run(visit_selected_indexed_at(
        &fixture.store,
        &(),
        &fixture.basis,
        &fixture.forge,
        &fixture.outbox,
        selected,
        limits,
        prior,
        INDEX_BYTES,
        &mut |event, bytes| {
            assert_eq!(bytes, encode_body(event).unwrap().len());
            assert!(
                events
                    .insert((event.aggregate, event.version), event.clone())
                    .is_none()
            );
            Ok(())
        },
        cancelled,
    ))?;
    Ok((events, summary, index))
}

fn cold_result(
    fixture: &Fixture,
    limits: HistoryReadLimits,
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<Collected, AdmissionError> {
    collect_selected(fixture, &fixture.selected(&[1]), limits, None, cancelled)
}

fn checkpointed_fixture() -> (Fixture, PublicationBasis) {
    let opening = batch(vec![event(1, 1)]);
    let edit = batch(vec![event(1, 2)]);
    let mut fixture = Fixture::new(
        std::slice::from_ref(&opening),
        std::slice::from_ref(&opening),
    );
    fixture.append(&edit, &[opening, edit.clone()]);
    let checkpointed = fixture.basis.clone();
    fixture.checkpoint();
    fixture.append(&batch(vec![event(1, 3)]), &[]);
    assert!(fixture.outbox.entries().is_empty());
    (fixture, checkpointed)
}

fn pr_event(version: u64) -> ForgeEvent {
    let format = GitHashAlgorithm::Sha1;
    PullRequestCommand {
        number: PullRequestNumber::try_new(1).unwrap(),
        expected_version: if version == 1 {
            ExpectedVersion::NewStream
        } else {
            ExpectedVersion::Exactly(AggregateVersion::try_new(version - 1).unwrap())
        },
        action: if version == 1 {
            PullRequestAction::Open
        } else {
            PullRequestAction::Update
        },
        data: PullRequestData {
            source_ref: RefName::try_new(b"refs/heads/topic").unwrap(),
            target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
            source_tip: GitOid::from_hex(format, &"11".repeat(format.digest_len())).unwrap(),
            target_tip: GitOid::from_hex(format, &"22".repeat(format.digest_len())).unwrap(),
            title: format!("PR at version {version}"),
            body: "Retained pull request history".into(),
        },
    }
    .proposed_event(PrincipalId::from_bytes([4; 16]), format)
    .unwrap()
}

#[test]
fn cold_issue_and_pr_history_uses_checkpoint_sources_beyond_the_replay_bound() {
    let batches: Vec<_> = (1..=3)
        .map(|version| batch(vec![event(1, version), pr_event(version)]))
        .collect();
    let mut fixture = Fixture::new(&[], &[]);
    let opening_decision = fixture.append(&batches[0], &batches[..1]);
    fixture.append(&batches[1], &batches[..2]);
    let original_generation = fixture.basis.generation().get();
    // The old source RCRs are genuinely published, then separated from the
    // selected head by more edges than an ordinary cold genesis walk permits.
    for _ in 0..=MAX_HISTORY_STEPS {
        fixture.checkpoint();
    }
    let retained_forge_root = fixture.basis.body().forge_position_root;
    fixture.append(&batches[2], &[]);
    assert!(
        fixture.basis.generation().get() - original_generation
            > u64::try_from(MAX_HISTORY_STEPS).unwrap()
    );
    assert!(fixture.outbox.entries().is_empty());
    let selected = batches[0]
        .events
        .iter()
        .map(|event| {
            (
                event.aggregate,
                *fixture
                    .forge
                    .entry(storage::aggregate_label(event.aggregate).unwrap())
                    .unwrap(),
            )
        })
        .collect();
    let expected: BTreeMap<_, _> = batches
        .iter()
        .flat_map(|batch| &batch.events)
        .map(|event| ((event.aggregate, event.version), event.clone()))
        .collect();
    // This old decision is not needed as long as a verified reachable
    // checkpoint supplies every selected version. Object presence alone is
    // neither queried nor used to fill a missing version.
    *fixture.store.fault.lock().unwrap() = Some((opening_decision, false));
    let (events, summary, index) = collect_selected(
        &fixture,
        &selected,
        HistoryReadLimits::DEFAULT,
        None,
        &|| false,
    )
    .unwrap();
    assert_eq!(events, expected);
    assert_eq!(summary.scanned_events, 6);
    assert!(fixture.store.count() < 12);
    let index = index.unwrap();
    assert_eq!(index.source_head(), fixture.basis.id());
    let (warm, _, _) = collect_selected(
        &fixture,
        &selected,
        HistoryReadLimits::DEFAULT,
        Some(&index),
        &|| false,
    )
    .unwrap();
    assert_eq!(warm, expected);
    assert_eq!(fixture.store.count(), 3);

    // A capsule does not promise a complete aggregate prefix. Without its
    // retained maps the same cold read still obeys the original edge bound.
    *fixture.store.fault.lock().unwrap() = Some((
        storage::body_key(
            storage::POSITION_NAMESPACE,
            fixture.basis.body().repository_id,
            retained_forge_root,
        )
        .unwrap(),
        false,
    ));
    refuses(
        collect_selected(
            &fixture,
            &selected,
            HistoryReadLimits::DEFAULT,
            None,
            &|| false,
        ),
        RefusalCode::ResourceBudgetExceeded,
    );
}

#[test]
fn missing_historical_maps_fall_back_but_corrupt_maps_refuse() {
    let (fixture, checkpointed) = checkpointed_fixture();
    let expected = fixture.read(&[1], None, 0).0;
    for (namespace, root) in [
        (
            storage::POSITION_NAMESPACE,
            checkpointed.body().forge_position_root,
        ),
        (delivery::OUTBOX_NAMESPACE, checkpointed.body().outbox_root),
    ] {
        let key = storage::body_key(namespace, checkpointed.body().repository_id, root).unwrap();
        *fixture.store.fault.lock().unwrap() = Some((key.clone(), false));
        assert_eq!(fixture.read(&[1], None, 0).0, expected);
        *fixture.store.fault.lock().unwrap() = Some((key, true));
        refuses(
            cold_result(&fixture, HistoryReadLimits::DEFAULT, &|| false),
            RefusalCode::EvidenceInvalid,
        );
    }
}

#[test]
fn checkpoint_capsule_and_retained_payloads_must_remain_verifiable() {
    let (fixture, _) = checkpointed_fixture();
    let capsule_key = body_key_for_id(
        fixture
            .basis
            .body()
            .last_checkpoint_id
            .unwrap()
            .as_internal_object_id(),
    )
    .unwrap();
    let mut keys = vec![capsule_key];
    for version in [1, 2] {
        keys.push(
            storage::body_key(
                storage::EVENT_NAMESPACE,
                fixture.basis.body().repository_id,
                storage::root(&batch(vec![event(1, version)])).unwrap(),
            )
            .unwrap(),
        );
    }
    for key in keys {
        for (corrupt, expected) in [
            (false, RefusalCode::EvidenceMissing),
            (true, RefusalCode::EvidenceInvalid),
        ] {
            *fixture.store.fault.lock().unwrap() = Some((key.clone(), corrupt));
            refuses(
                cold_result(&fixture, HistoryReadLimits::DEFAULT, &|| false),
                expected,
            );
        }
    }
}

#[test]
fn historical_selected_frontier_cannot_regress_or_change_at_the_same_version() {
    for same_version in [false, true] {
        let history = if same_version {
            vec![batch(vec![event(1, 1), event(1, 2)])]
        } else {
            (1..=3)
                .map(|version| batch(vec![event(1, version)]))
                .collect()
        };
        let mut fixture = Fixture::new(&history, &[]);
        fixture.checkpoint();
        let current = batch(vec![event(1, 2)]);
        let frontier = ForgePositionStateEntry::try_new(
            storage::aggregate_label(current.events[0].aggregate).unwrap(),
            1,
            1,
            storage::root(&current).unwrap(),
        )
        .unwrap();
        let forge = CanonicalForgePositionState::try_new(
            fixture.basis.body().repository_id,
            vec![frontier],
        )
        .unwrap();
        fixture.append_with_forge(&current, &[], Some(forge));
        refuses(
            cold_result(&fixture, HistoryReadLimits::DEFAULT, &|| false),
            RefusalCode::EvidenceInvalid,
        );
    }
}

#[test]
fn historical_frontier_range_is_checked_before_its_source_can_complete_history() {
    let opening = batch(vec![event(1, 1)]);
    let mut fixture = Fixture::new(std::slice::from_ref(&opening), &[]);
    let malformed = ForgePositionStateEntry::try_new(
        storage::aggregate_label(opening.events[0].aggregate).unwrap(),
        0,
        2,
        storage::root(&opening).unwrap(),
    )
    .unwrap();
    let forge =
        CanonicalForgePositionState::try_new(fixture.basis.body().repository_id, vec![malformed])
            .unwrap();
    fixture.append_with_forge(&batch(Vec::new()), &[], Some(forge));
    fixture.checkpoint();
    fixture.append(&batch(vec![event(1, 3)]), &[]);
    refuses(
        cold_result(&fixture, HistoryReadLimits::DEFAULT, &|| false),
        RefusalCode::EvidenceInvalid,
    );
}

#[test]
fn conflicting_retained_outbox_payload_cannot_hide_behind_complete_coverage() {
    let opening = batch(vec![event(1, 1)]);
    let edit = batch(vec![event(1, 2)]);
    let mut changed = event(1, 1);
    let fgit_forge::ForgeEventPayload::IssueChangedNative(change) = &mut changed.payload else {
        unreachable!()
    };
    let IssueAction::Open { body, .. } = &mut change.action else {
        unreachable!()
    };
    *body = "conflicting retained opening".into();
    let mut fixture = Fixture::new(&[opening.clone(), edit], &[opening, batch(vec![changed])]);
    fixture.checkpoint();
    fixture.append(&batch(vec![event(1, 3)]), &[]);
    refuses(
        cold_result(&fixture, HistoryReadLimits::DEFAULT, &|| false),
        RefusalCode::EvidenceInvalid,
    );
}

#[test]
fn checkpoint_sources_share_scan_budgets_and_honor_cancellation() {
    let history = [
        batch(vec![event(1, 1)]),
        batch(vec![event(1, 2)]),
        batch(vec![event(2, 1)]),
    ];
    let mut fixture = Fixture::new(&history, &history);
    fixture.checkpoint();
    fixture.append(&batch(vec![event(1, 3)]), &[]);
    let (expected, summary, _) = fixture.read(&[1], None, 0);
    assert_eq!(summary.scanned_events, 4);
    let exact = HistoryReadLimits {
        events: summary.scanned_events,
        scan_bytes: summary.scanned_bytes,
    };
    assert_eq!(cold_result(&fixture, exact, &|| false).unwrap().0, expected);
    for limits in [
        HistoryReadLimits {
            events: exact.events - 1,
            ..exact
        },
        HistoryReadLimits {
            scan_bytes: exact.scan_bytes - 1,
            ..exact
        },
    ] {
        refuses(
            cold_result(&fixture, limits, &|| false),
            RefusalCode::ResourceBudgetExceeded,
        );
    }
    // Current frontier, decision edge, checkpoint edge, and both maps have
    // been read before the first retained frontier read triggers cancellation.
    refuses(
        cold_result(&fixture, exact, &|| fixture.store.count() >= 8),
        RefusalCode::CancellationInProgress,
    );
    assert_eq!(cold_result(&fixture, exact, &|| false).unwrap().0, expected);
}

#[test]
fn repeated_checkpoints_do_not_repeat_map_or_payload_scans() {
    let mut observations = Vec::new();
    for count in [1, 9] {
        let opening = batch(vec![event(1, 1)]);
        let mut fixture = Fixture::new(
            std::slice::from_ref(&opening),
            std::slice::from_ref(&opening),
        );
        fixture.append(&batch(vec![event(1, 2)]), &[]);
        for _ in 0..count {
            fixture.checkpoint();
        }
        fixture.append(&batch(vec![event(1, 3)]), &[]);
        let (events, summary, _) = fixture.read(&[1], None, 0);
        assert_eq!(events.len(), 3);
        observations.push((fixture.store.count(), summary));
    }
    assert_eq!(observations[1].0 - observations[0].0, 2 * (9 - 1));
    assert_eq!(observations[0].1, observations[1].1);
}
