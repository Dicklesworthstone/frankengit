//! Reference-store catch-up checks through actual chronicle publication and CAS.
//! These establish model behavior and immutable-read counts, not live durability.

use super::*;
use fgit_authority::{
    PublicationOutcome, body_key_for_id, collect_cumulative_outcomes, publish_decisions,
};
use fgit_chronicle::{PublicationPlan, ResultingRoots};
use fgit_codec::{CryptoBodyIdentity, encode_body};
use fgit_types::{CANONICAL_CODEC_VERSION, DigestBytes, TenantId, TxId};

#[path = "tests_retained.rs"]
mod tests_retained;

impl Fixture {
    fn key() -> HeadKey {
        HeadKey::new(b"aggregate-history-index/head".to_vec()).unwrap()
    }

    fn append(&mut self, added: &ForgeEventBatch, active: &[ForgeEventBatch]) -> ImmutableKey {
        self.append_with_forge(added, active, None)
    }

    fn append_with_forge(
        &mut self,
        added: &ForgeEventBatch,
        active: &[ForgeEventBatch],
        forge_override: Option<CanonicalForgePositionState>,
    ) -> ImmutableKey {
        let repository = self.basis.body().repository_id;
        let event_root = run(storage::stage_body(
            &self.store,
            &(),
            repository,
            storage::EVENT_NAMESPACE,
            added,
        ))
        .unwrap();
        let forge = forge_override
            .unwrap_or_else(|| storage::advance_positions(&self.forge, added, event_root).unwrap());
        let forge_root = run(storage::stage_body(
            &self.store,
            &(),
            repository,
            storage::POSITION_NAMESPACE,
            &forge,
        ))
        .unwrap();
        let entries = active
            .iter()
            .map(|batch| {
                let root = run(storage::stage_body(
                    &self.store,
                    &(),
                    repository,
                    storage::EVENT_NAMESPACE,
                    batch,
                ))
                .unwrap();
                let effect = AsciiSlug::from_static("forge-event");
                let destination = AsciiSlug::from_static("forge-projection");
                let key = derive_outbox_delivery_key(OutboxDeliveryIdentityInput::new(
                    repository,
                    effect,
                    destination,
                    root,
                    tx_id(),
                    None,
                ))
                .unwrap();
                let state = CanonicalOutboxEffectState::committed(repository, key, tx_id(), root);
                let state_root = run(storage::stage_body(
                    &self.store,
                    &(),
                    repository,
                    delivery::EFFECT_NAMESPACE,
                    &state,
                ))
                .unwrap();
                CanonicalOutboxStateEntry::new(
                    key,
                    effect,
                    destination,
                    root,
                    tx_id(),
                    None,
                    state_root,
                    None,
                )
            })
            .collect();
        let outbox = CanonicalOutboxState::try_new(repository, entries).unwrap();
        let outbox_root = run(storage::stage_body(
            &self.store,
            &(),
            repository,
            delivery::OUTBOX_NAMESPACE,
            &outbox,
        ))
        .unwrap();
        let key = Self::key();
        let HeadRead::Present(receipt) = self.store.backend.read_head(&key).unwrap() else {
            panic!("fixture head absent")
        };
        let witness = collect_cumulative_outcomes(&self.store.backend, &key).unwrap();
        let mut record = fgit_codec::harness::commit_record();
        let mut bytes = [0x72; 32];
        bytes[..8].copy_from_slice(&self.basis.generation().get().to_be_bytes());
        record.tx_id = TxId::from_digest(
            tx_id().as_internal_object_id().algorithm(),
            CANONICAL_CODEC_VERSION,
            DigestBytes::try_new(&bytes).unwrap(),
        );
        record.repository_id = repository;
        record.resulting_ref_root = self.basis.body().ref_root;
        record.forge_event_batch_root = event_root;
        record.resulting_forge_position_root = forge_root;
        record.outbox_effect_root = outbox_root;
        record.policy_epoch = self.basis.body().policy_epoch;
        let mut plan = PublicationPlan::open(self.basis.clone()).unwrap();
        plan.commit(record);
        let mut roots = ResultingRoots::carried_forward(&self.basis);
        roots.forge_position_root = forge_root;
        roots.outbox_root = outbox_root;
        let publication = plan
            .seal(&CryptoBodyIdentity, roots, &witness, receipt.token())
            .unwrap();
        assert!(matches!(
            publish_decisions(
                &self.store.backend,
                &key,
                receipt.token(),
                publication.batch(),
                publication.head(),
                TenantId::from_bytes([0x73; 16]),
            )
            .unwrap(),
            PublicationOutcome::Published(_),
        ));
        self.basis = run(crate::read_basis_async(&self.store, &(), &key))
            .unwrap()
            .0;
        assert_eq!(self.basis.body(), publication.head());
        self.forge = forge;
        self.outbox = outbox;
        body_key_for_id(
            self.basis
                .body()
                .decision_tail_id
                .unwrap()
                .as_internal_object_id(),
        )
        .unwrap()
    }

    fn checkpoint(&mut self) {
        let key = Self::key();
        let HeadRead::Present(receipt) = self.store.backend.read_head(&key).unwrap() else {
            panic!("fixture head absent")
        };
        let (next, _) =
            storage::checkpoint_test_support::stage_checkpoint(&self.store.backend, &self.basis);
        assert!(matches!(
            self.store
                .backend
                .compare_exchange_head(
                    &key,
                    receipt.token(),
                    next.generation(),
                    &encode_body(next.body()).unwrap(),
                )
                .unwrap(),
            CasOutcome::Committed(_),
        ));
        self.basis = run(crate::read_basis_async(&self.store, &(), &key))
            .unwrap()
            .0;
        assert_eq!(self.basis.id(), next.id());
        assert_eq!(self.basis.body(), next.body());
    }

    fn indexed_result(
        &self,
        numbers: &[u64],
        prior: &VerifiedAggregateHistory,
        cancelled: &(impl Fn() -> bool + Sync),
    ) -> Result<(HistoryReadSummary, Option<VerifiedAggregateHistory>), AdmissionError> {
        run(visit_selected_indexed_at(
            &self.store,
            &(),
            &self.basis,
            &self.forge,
            &self.outbox,
            &self.selected(numbers),
            HistoryReadLimits::DEFAULT,
            Some(prior),
            INDEX_BYTES,
            &mut |_, _| Ok(()),
            cancelled,
        ))
    }
}

#[test]
fn changed_issue_and_new_aggregate_match_replay_without_old_unrelated_payload_reads() {
    for unrelated_bound in [12, 60] {
        let mut active: Vec<_> = (1..=unrelated_bound)
            .map(|number| batch(vec![event(number, 1)]))
            .collect();
        let mut f = Fixture::new(&active, &active);
        let prior = f.read(&[1], None, INDEX_BYTES).2.unwrap();
        let original_head = f.basis.id();
        let edit = batch(vec![event(1, 2)]);
        active.push(edit.clone());
        f.append(&edit, &active);

        let (extended, _, replacement) = f.read(&[1], Some(&prior), INDEX_BYTES);
        let reads = f.store.count();
        let replacement = replacement.unwrap();
        let (ordinary, _, _) = f.read(&[1], None, 0);
        assert_eq!(extended, ordinary);
        assert_eq!(extended.len(), 2);
        assert!(reads < 10, "changed issue read {reads} immutable bodies");
        assert_eq!(f.store.count(), active.len());
        assert_eq!(prior.source_head(), original_head);
        assert_eq!(prior.source_generation(), HeadGeneration::FIRST);
        assert_eq!(replacement.source_head(), f.basis.id());

        let new_issue = batch(vec![event(100, 1)]);
        active.push(new_issue.clone());
        f.append(&new_issue, &active);
        let (expanded, _, next) = f.read(&[1, 100], Some(&replacement), INDEX_BYTES);
        let reads = f.store.count();
        let (ordinary, _, _) = f.read(&[1, 100], None, 0);
        assert_eq!(expanded, ordinary);
        assert_eq!(expanded.len(), 3);
        assert!(
            reads < 12,
            "new selected issue read {reads} immutable bodies"
        );
        assert_eq!(f.store.count(), active.len());
        assert_eq!(next.unwrap().source_head(), f.basis.id());
    }
}

#[test]
fn selected_history_survives_delivery_retirement_and_checkpoint_edges() {
    let initial = batch(vec![event(1, 1)]);
    let edit = batch(vec![event(1, 2)]);
    let mut f = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    f.append(&edit, &[initial, edit.clone()]);
    let prior = f.read(&[1], None, INDEX_BYTES).2.unwrap();
    let original_head = prior.source_head();
    f.checkpoint();
    f.append(&batch(vec![event(1, 3)]), &[]);
    f.checkpoint();

    let (extended, _, replacement) = f.read(&[1], Some(&prior), INDEX_BYTES);
    let (ordinary, _, _) = f.read(&[1], None, 0);
    assert_eq!(extended, ordinary);
    assert_eq!(extended.len(), 3);
    assert_eq!(replacement.unwrap().source_head(), f.basis.id());
    assert_eq!(prior.source_head(), original_head);
    assert!(f.outbox.entries().is_empty());
}

#[test]
fn new_conflicting_active_payload_is_not_hidden_by_an_unchanged_frontier() {
    let original = batch(vec![event(1, 1)]);
    let mut f = Fixture::new(
        std::slice::from_ref(&original),
        std::slice::from_ref(&original),
    );
    let prior = f.read(&[1], None, INDEX_BYTES).2.unwrap();
    let original_head = prior.source_head();
    let mut changed = event(1, 1);
    let fgit_forge::ForgeEventPayload::IssueChangedNative(change) = &mut changed.payload else {
        unreachable!()
    };
    let IssueAction::Open { body, .. } = &mut change.action else {
        unreachable!()
    };
    *body = "conflicting active payload".into();
    f.append(&batch(Vec::new()), &[batch(vec![changed])]);
    refuses(
        f.indexed_result(&[1], &prior, &|| false),
        RefusalCode::EvidenceInvalid,
    );
    assert_eq!(prior.source_head(), original_head);

    f.append(&batch(Vec::new()), std::slice::from_ref(&original));
    let (events, _, replacement) = f.read(&[1], Some(&prior), INDEX_BYTES);
    assert_eq!(events.len(), 1);
    assert_eq!(replacement.unwrap().source_head(), f.basis.id());
}

#[test]
fn unrelated_forge_removal_or_regression_cannot_hide_invalid_old_active_payloads() {
    let history = [
        batch(vec![event(1, 1)]),
        batch(vec![event(2, 1)]),
        batch(vec![event(2, 2)]),
    ];
    let unrelated =
        storage::aggregate_label(AggregateId::Issue(IssueNumber::try_new(2).unwrap())).unwrap();
    for regress in [false, true] {
        let mut fixture = Fixture::new(&history, &history);
        let prior = fixture.read(&[1], None, INDEX_BYTES).2.unwrap();
        let original_head = prior.source_head();
        let mut entries: Vec<_> = fixture
            .forge
            .entries()
            .iter()
            .filter(|entry| entry.stream() != unrelated)
            .copied()
            .collect();
        if regress {
            entries.push(
                ForgePositionStateEntry::try_new(
                    unrelated,
                    0,
                    1,
                    storage::root(&history[1]).unwrap(),
                )
                .unwrap(),
            );
        }
        let malformed =
            CanonicalForgePositionState::try_new(fixture.basis.body().repository_id, entries)
                .unwrap();
        fixture.append_with_forge(&batch(Vec::new()), &history, Some(malformed));
        assert_ne!(fixture.basis.id(), original_head);
        // The head and publication edges are authentic. Its forge map no
        // longer admits a still-active payload for an unselected stream.
        refuses(
            fixture.indexed_result(&[1], &prior, &|| false),
            RefusalCode::EvidenceInvalid,
        );
        refuses(
            run(visit_selected_indexed_at(
                &fixture.store,
                &(),
                &fixture.basis,
                &fixture.forge,
                &fixture.outbox,
                &fixture.selected(&[1]),
                HistoryReadLimits::DEFAULT,
                None,
                0,
                &mut |_, _| Ok(()),
                &|| false,
            )),
            RefusalCode::EvidenceInvalid,
        );
        assert_eq!(prior.source_head(), original_head);
    }

    let mut permitted = Fixture::new(&history, &history);
    let prior = permitted.read(&[1], None, INDEX_BYTES).2.unwrap();
    permitted.append(&batch(Vec::new()), &history);
    let (extended, _, replacement) = permitted.read(&[1], Some(&prior), INDEX_BYTES);
    assert_eq!(extended, permitted.read(&[1], None, 0).0);
    assert_eq!(extended.len(), 1);
    assert!(replacement.is_some());
}

#[test]
fn changed_head_rechecks_old_selected_bytes_and_fails_closed_on_suffix_loss() {
    let initial = batch(vec![event(1, 1)]);
    let mut f = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    let prior = f.read(&[1], None, INDEX_BYTES).2.unwrap();
    let original_head = prior.source_head();
    let decision_key = f.append(&batch(vec![event(1, 2)]), &[]);
    for (corrupt, code) in [
        (false, RefusalCode::EvidenceMissing),
        (true, RefusalCode::EvidenceInvalid),
    ] {
        f.fault(&initial, corrupt);
        refuses(f.indexed_result(&[1], &prior, &|| false), code);
        assert_eq!(prior.source_head(), original_head);
    }
    for corrupt in [false, true] {
        *f.store.fault.lock().unwrap() = Some((decision_key.clone(), corrupt));
        assert!(f.indexed_result(&[1], &prior, &|| false).is_err());
        assert_eq!(prior.source_head(), original_head);
    }
    *f.store.fault.lock().unwrap() = None;
    let (events, _, replacement) = f.read(&[1], Some(&prior), INDEX_BYTES);
    assert_eq!(events.len(), 2);
    assert_eq!(replacement.unwrap().source_head(), f.basis.id());
}

#[test]
fn cancellation_during_verified_suffix_keeps_the_old_index_reusable() {
    let initial = batch(vec![event(1, 1)]);
    let mut f = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    let prior = f.read(&[1], None, INDEX_BYTES).2.unwrap();
    let original_head = prior.source_head();
    f.append(&batch(vec![event(1, 2)]), &[]);
    f.store.reset();
    // The first read is the current frontier; the second enters ancestry.
    refuses(
        f.indexed_result(&[1], &prior, &|| f.store.count() >= 2),
        RefusalCode::CancellationInProgress,
    );
    assert_eq!(prior.source_head(), original_head);
    assert_eq!(f.read(&[1], Some(&prior), INDEX_BYTES).0.len(), 2);
}

#[test]
fn valid_independent_fork_and_uncovered_old_aggregate_use_canonical_replay() {
    let initial = batch(vec![event(1, 1)]);
    let other = batch(vec![event(2, 1)]);
    let history = [initial, other];
    let mut original = Fixture::new(&history, &history);
    let common_head = original.basis.id();
    let left_edit = batch(vec![event(2, 2)]);
    let mut left_active = history.to_vec();
    left_active.push(left_edit.clone());
    original.append(&left_edit, &left_active);
    let prior = original.read(&[1], None, INDEX_BYTES).2.unwrap();

    let mut fork = Fixture::new(&history, &history);
    assert_eq!(fork.basis.id(), common_head);
    let right_edit = batch(vec![event(3, 1)]);
    let mut active = history.to_vec();
    active.push(right_edit.clone());
    fork.append(&right_edit, &active);
    assert_eq!(fork.basis.generation(), prior.source_generation());
    assert_ne!(fork.basis.id(), prior.source_head());
    let edit = batch(vec![event(1, 2)]);
    active.push(edit.clone());
    fork.append(&edit, &active);

    let (events, _, replacement) = fork.read(&[1], Some(&prior), INDEX_BYTES);
    let (ordinary, _, _) = fork.read(&[1], None, 0);
    assert_eq!(events, ordinary);
    assert_eq!(events.len(), 2);
    assert_eq!(replacement.unwrap().source_head(), fork.basis.id());
    assert_eq!(prior.source_head(), original.basis.id());

    // Both branches carried this unrelated root, but only a verified ancestor
    // may justify skipping it. A fork must perform ordinary active replay.
    fork.fault(&history[1], true);
    refuses(
        fork.indexed_result(&[1], &prior, &|| false),
        RefusalCode::EvidenceInvalid,
    );
    *fork.store.fault.lock().unwrap() = None;

    let prior = fork.read(&[1], None, INDEX_BYTES).2.unwrap();
    fork.append(&batch(vec![event(1, 3)]), &[]);
    let (expanded, _, replacement) = fork.read(&[1, 2], Some(&prior), INDEX_BYTES);
    let (ordinary, _, _) = fork.read(&[1, 2], None, 0);
    assert_eq!(expanded, ordinary);
    assert_eq!(expanded.len(), 4);
    assert_eq!(replacement.unwrap().source_head(), fork.basis.id());
}

#[test]
fn old_index_with_insufficient_retention_budget_keeps_the_canonical_result() {
    let initial = batch(vec![event(1, 1)]);
    let mut f = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    let prior = f.read(&[1], None, INDEX_BYTES).2.unwrap();
    f.append(&batch(vec![event(1, 2)]), &[]);
    let (ordinary, _, _) = f.read(&[1], None, 0);
    for maximum in [0, prior.retained_bytes() - 1] {
        let (events, _, replacement) = f.read(&[1], Some(&prior), maximum);
        assert_eq!(events, ordinary);
        assert!(replacement.is_none());
    }
    let (events, _, replacement) = f.read(&[1], Some(&prior), INDEX_BYTES);
    assert_eq!(events, ordinary);
    assert!(replacement.is_some());
}

#[test]
fn catch_up_and_fork_fallback_share_exact_scan_byte_budget() {
    type SelectedHistoryPage = (
        BTreeMap<(AggregateId, AggregateVersion), ForgeEvent>,
        HistoryReadSummary,
    );
    fn limited(
        fixture: &Fixture,
        prior: &VerifiedAggregateHistory,
        scan_bytes: usize,
    ) -> Result<SelectedHistoryPage, AdmissionError> {
        let mut events = BTreeMap::new();
        let (summary, _) = run(visit_selected_indexed_at(
            &fixture.store,
            &(),
            &fixture.basis,
            &fixture.forge,
            &fixture.outbox,
            &fixture.selected(&[1]),
            HistoryReadLimits {
                events: HistoryReadLimits::DEFAULT.events,
                scan_bytes,
            },
            Some(prior),
            INDEX_BYTES,
            &mut |event, _| {
                assert!(
                    events
                        .insert((event.aggregate, event.version), event.clone())
                        .is_none()
                );
                Ok(())
            },
            &|| false,
        ))?;
        Ok((events, summary))
    }

    let initial = batch(vec![event(1, 1)]);
    let mut descendant = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    let prior = descendant.read(&[1], None, INDEX_BYTES).2.unwrap();
    let edit = batch(vec![event(1, 2)]);
    descendant.append(&edit, &[initial.clone(), edit.clone()]);
    let (expected, summary, _) = descendant.read(&[1], Some(&prior), INDEX_BYTES);
    let (actual, exact) = limited(&descendant, &prior, summary.scanned_bytes).unwrap();
    assert_eq!(actual, expected);
    assert_eq!(exact.scanned_bytes, summary.scanned_bytes);
    refuses(
        limited(&descendant, &prior, summary.scanned_bytes - 1),
        RefusalCode::ResourceBudgetExceeded,
    );

    let mut left = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    let common_head = left.basis.id();
    let unrelated = batch(vec![event(2, 1)]);
    left.append(&unrelated, &[initial.clone(), unrelated.clone()]);
    let prior = left.read(&[1], None, INDEX_BYTES).2.unwrap();
    let mut fork = Fixture::new(
        std::slice::from_ref(&initial),
        std::slice::from_ref(&initial),
    );
    assert_eq!(fork.basis.id(), common_head);
    fork.append(&edit, &[]);
    assert_eq!(fork.basis.generation(), prior.source_generation());
    assert_ne!(fork.basis.id(), prior.source_head());
    let decision_key = fork.append(&batch(vec![event(1, 3)]), &[]);
    let ImmutableRead::Present(probed_decision) =
        fork.store.backend.read_immutable(&decision_key).unwrap()
    else {
        panic!("published decision absent")
    };
    let (ordinary, scalar, _) = fork.read(&[1], None, 0);
    let (expected, summary, _) = fork.read(&[1], Some(&prior), INDEX_BYTES);
    assert_eq!(expected, ordinary);
    assert_eq!(
        summary.scanned_bytes,
        scalar.scanned_bytes + probed_decision.len()
    );
    let (actual, exact) = limited(&fork, &prior, summary.scanned_bytes).unwrap();
    assert_eq!(actual, ordinary);
    assert_eq!(exact.scanned_bytes, summary.scanned_bytes);
    refuses(
        limited(&fork, &prior, summary.scanned_bytes - 1),
        RefusalCode::ResourceBudgetExceeded,
    );
    assert_eq!(prior.source_head(), left.basis.id());
}
