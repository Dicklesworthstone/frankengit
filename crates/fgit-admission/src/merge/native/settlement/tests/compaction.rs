//! Compaction crash-boundary, schema v1->v2 migration, and Invariant 22
//! (exactly-once delivery across compaction) tests.

use super::*;
use crate::merge::native::settlement::compaction::settle_and_compact_projection_outbox_at_async;

#[test]
fn projection_receipt_cannot_cover_an_event_published_after_its_watermark() {
    let fixture = Fixture::new();
    let selected = fixture.basis();
    let mut empty = genesis_head();
    empty.repository_id = fixture.context.repository_id;
    let prior = fgit_authority::authority_head_identity(&empty).unwrap();
    assert_ne!(prior, selected.id());
    let settle = |head| {
        run(settle_and_compact_projection_outbox_at_async(
            &fixture.store,
            &(),
            &fixture.context,
            &fixture.projection(MaterializationFault::None),
            AdmissionLimits::default(),
            head,
            b"watermark:verified",
            64,
            CompactionCrashBoundary::None,
            &|| Ok(()),
        ))
    };

    assert!(matches!(
        settle(prior),
        Err(AdmissionError::AsyncProjectionUnavailable(
            RefusalCode::AuthorityReceiptStale
        ))
    ));
    assert_eq!(fixture.basis(), selected);
    assert_eq!(fixture.effect().state(), ObligationState::Committed);
    let report = settle(selected.id()).unwrap().unwrap();
    assert_eq!(report.compacted_entries, 1);
    assert_eq!(report.remaining_active_entries, 0);

    let after = fixture.basis();
    assert_ne!(selected.id(), after.id());
    assert!(matches!(
        settle(selected.id()),
        Err(AdmissionError::AsyncProjectionUnavailable(
            RefusalCode::AuthorityReceiptStale
        ))
    ));
    assert!(settle(after.id()).unwrap().is_none());
    assert_eq!(fixture.basis(), after);
}

#[test]
fn every_compaction_crash_boundary_converges_without_duplicate_delivery() {
    for boundary in [
        CompactionCrashBoundary::BeforeSettledChunkStage,
        CompactionCrashBoundary::AfterSettledChunkStageBeforeOutboxV2Stage,
        CompactionCrashBoundary::AfterOutboxV2StageBeforeAuthorityCas,
        CompactionCrashBoundary::AfterAuthorityCasBeforeReply,
    ] {
        let fixture = Fixture::new();
        let before = fixture.basis();
        let before_state = run(delivery::read_in(&fixture.store, &(), &before, &|| false)).unwrap();
        assert!(
            before_state.outbox.settled_checkpoint().is_none(),
            "fresh fixture starts on schema v1"
        );
        assert_eq!(before_state.outbox.entries().len(), 1);

        let err = run(settle_and_compact_projection_outbox_async(
            &fixture.store,
            &(),
            &fixture.context,
            &fixture.projection(MaterializationFault::None),
            AdmissionLimits::default(),
            b"watermark:head=1:sha256=deadbeef",
            64,
            boundary,
            &|| Ok(()),
        ))
        .expect_err("injected crash boundary must interrupt compaction");
        assert!(matches!(
            err,
            AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress)
        ));

        let after_crash = fixture.basis();
        if boundary == CompactionCrashBoundary::AfterAuthorityCasBeforeReply {
            assert_ne!(
                after_crash.id(),
                before.id(),
                "post-CAS crash already published v2 authority head"
            );
            // Retry observes the already-compacted v2 head and converges cleanly.
            let retry = run(settle_and_compact_projection_outbox_async(
                &fixture.store,
                &(),
                &fixture.context,
                &fixture.projection(MaterializationFault::None),
                AdmissionLimits::default(),
                b"watermark:head=1:sha256=deadbeef",
                64,
                CompactionCrashBoundary::None,
                &|| Ok(()),
            ))
            .expect("retry after post-CAS crash must converge");
            assert!(
                retry.is_none(),
                "no duplicate compaction after post-CAS crash"
            );
        } else {
            assert_eq!(
                after_crash, before,
                "pre-CAS crash {boundary:?} must not publish authority state"
            );
            let report = run(settle_and_compact_projection_outbox_async(
                &fixture.store,
                &(),
                &fixture.context,
                &fixture.projection(MaterializationFault::None),
                AdmissionLimits::default(),
                b"watermark:head=1:sha256=deadbeef",
                64,
                CompactionCrashBoundary::None,
                &|| Ok(()),
            ))
            .expect("retry after pre-CAS crash must succeed")
            .expect("v1 entry must compact");
            assert!(report.migrated_from_v1);
            assert_eq!(report.compacted_entries, 1);
            assert_eq!(report.remaining_active_entries, 0);
            assert_eq!(report.chunk_ordinal, 1);
            assert_eq!(report.settled_count, 1);
        }

        // Verify resulting v2 state and Invariant 22 (zero duplicate delivery).
        let final_basis = fixture.basis();
        let final_state = run(delivery::read_in(
            &fixture.store,
            &(),
            &final_basis,
            &|| false,
        ))
        .unwrap();
        assert!(final_state.outbox.entries().is_empty());
        let cp = final_state
            .outbox
            .settled_checkpoint()
            .expect("migrated to schema v2");
        assert_eq!(cp.chunk_count(), 1);
        assert_eq!(cp.settled_count(), 1);

        let mut transport = Transport::new(fixture.key, []);
        let recovered = fixture
            .deliver(&mut transport, 3, MaterializationFault::None)
            .expect("compacted delivery resolves terminal effect without resending");
        assert_eq!(recovered.state(), ObligationState::Acknowledged);
        assert!(
            transport.calls.is_empty(),
            "Invariant 22: compacted key must never contact destination again"
        );
    }
}

#[test]
fn missing_compaction_chunk_fails_closed_and_never_triggers_duplicate_send() {
    let fixture = Fixture::new();
    let report = run(settle_and_compact_projection_outbox_async(
        &fixture.store,
        &(),
        &fixture.context,
        &fixture.projection(MaterializationFault::None),
        AdmissionLimits::default(),
        b"watermark:head=1:verified",
        64,
        CompactionCrashBoundary::None,
        &|| Ok(()),
    ))
    .unwrap()
    .unwrap();

    // Verify incremental delivery read matches full oracle before and after.
    let basis = fixture.basis();
    let full = run(delivery::read_in(&fixture.store, &(), &basis, &|| false)).unwrap();
    let inc = run(delivery::read_incremental_in(
        &fixture.store,
        &(),
        &basis,
        Some((
            &full,
            basis.body().forge_position_root,
            basis.body().outbox_root,
        )),
        &|| false,
    ))
    .unwrap();
    assert_eq!(inc, full);

    // Hide the settled compaction chunk and verify fail-closed refusal.
    let chunk_key = storage::body_key(
        delivery::OUTBOX_SETTLED_CHUNK_NAMESPACE,
        fixture.context.repository_id,
        report.chunk_root,
    )
    .unwrap();
    *fixture.store.missing_body.lock().unwrap() = Some(chunk_key);
    assert!(matches!(
        run(delivery::read_in(&fixture.store, &(), &basis, &|| false)),
        Err(AdmissionError::AsyncProjectionUnavailable(
            RefusalCode::EvidenceMissing
        ))
    ));
    let mut transport = Transport::new(fixture.key, []);
    assert!(matches!(
        fixture.deliver(&mut transport, 3, MaterializationFault::None),
        Err(AdmissionError::AsyncProjectionUnavailable(
            RefusalCode::EvidenceMissing
        ))
    ));
    assert!(
        transport.calls.is_empty(),
        "missing compaction chunk must refuse rather than resend"
    );

    // Restore the chunk and confirm deterministic recovery.
    *fixture.store.missing_body.lock().unwrap() = None;
    let recovered = fixture
        .deliver(&mut transport, 3, MaterializationFault::None)
        .unwrap();
    assert_eq!(recovered.state(), ObligationState::Acknowledged);
    assert!(transport.calls.is_empty());
}

#[test]
fn projection_receipt_cannot_replace_a_paused_delivery_attempt() {
    let fixture = Fixture::new();
    fixture.stop_after(StopAfter::Pending(3));
    let mut first = Transport::new(
        fixture.key,
        [
            Observation::Probe(ProbeVerdict::NotDelivered),
            Observation::Delivery(DeliveryVerdict::TransientFailure),
        ],
    );
    assert!(
        fixture
            .deliver(&mut first, 3, MaterializationFault::None)
            .is_err()
    );
    assert_eq!(first.calls, [Call::Probe, Call::Deliver(2)]);
    fixture.resume();
    let head = fixture.basis();
    let effect = fixture.effect();
    let progress = fixture.progress();
    assert_eq!(effect.state(), ObligationState::DeferredExternally);
    assert_eq!(progress.state(), ReconcileState::Pending { attempt: 3 });

    let report = run(settle_and_compact_projection_outbox_async(
        &fixture.store,
        &(),
        &fixture.context,
        &fixture.projection(MaterializationFault::None),
        AdmissionLimits::default(),
        b"watermark:projection-absorbed",
        64,
        CompactionCrashBoundary::None,
        &|| Ok(()),
    ))
    .unwrap();
    assert!(report.is_none());
    assert_eq!(fixture.basis(), head);
    assert_eq!(fixture.effect(), effect);
    assert_eq!(fixture.progress(), progress);

    let mut retry = Transport::new(
        fixture.key,
        [Observation::Delivery(DeliveryVerdict::Accepted)],
    );
    let settled = fixture
        .deliver(&mut retry, 3, MaterializationFault::None)
        .unwrap();
    assert_eq!(retry.calls, [Call::Deliver(3)]);
    assert_eq!(settled.state(), ObligationState::Acknowledged);
}

#[test]
fn unresolved_escalation_is_never_compacted_and_keeps_active_slot() {
    let fixture = Fixture::new();
    let mut escalate = Transport::new(
        fixture.key,
        [
            Observation::Probe(ProbeVerdict::NotDelivered),
            Observation::Delivery(DeliveryVerdict::AmbiguousTimeout),
            Observation::Probe(ProbeVerdict::Unknown),
        ],
    );
    let escalated = fixture
        .deliver(&mut escalate, 2, MaterializationFault::None)
        .expect("exhausted policy escalates");
    assert_eq!(escalated.state(), ObligationState::Escalated);

    // Neither terminal-only compaction nor projection compaction may drop an escalated entry.
    assert!(
        run(compact_settled_outbox_async(
            &fixture.store,
            &(),
            &fixture.context,
            &fixture.projection(MaterializationFault::None),
            AdmissionLimits::default(),
            64,
            CompactionCrashBoundary::None,
            &|| Ok(()),
        ))
        .unwrap()
        .is_none()
    );
    assert!(
        run(settle_and_compact_projection_outbox_async(
            &fixture.store,
            &(),
            &fixture.context,
            &fixture.projection(MaterializationFault::None),
            AdmissionLimits::default(),
            b"watermark:attempt",
            64,
            CompactionCrashBoundary::None,
            &|| Ok(()),
        ))
        .unwrap()
        .is_none()
    );
    let state = run(delivery::read_in(
        &fixture.store,
        &(),
        &fixture.basis(),
        &|| false,
    ))
    .unwrap();
    assert_eq!(state.outbox.entries().len(), 1);
    assert!(state.outbox.settled_checkpoint().is_none());
}
