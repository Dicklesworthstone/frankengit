//! Rebase is a separately sealed method over the same atomic queue/PR fold.
use super::*;

fn rebase(command: &QueueCandidateLandingCommand) -> QueueRebaseLandingCommand {
    QueueRebaseLandingCommand {
        number: command.number,
        expected_version: command.expected_version,
        expected_policy_epoch: command.expected_policy_epoch,
        pull_request: command.pull_request,
        expected_pull_request_version: command.expected_pull_request_version,
        merge: command.merge.clone(),
    }
}

#[test]
fn rebase_shares_atomic_queue_effects_but_never_two_parent_or_squash_method_seals() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let (context, candidate, resolved, basis, closure) = fixture(format);
        let command = rebase(&candidate);
        let (merge_events, merge_seal) = candidate_landing_proposal(&context, &candidate).unwrap();
        let (events, seal) = rebase_landing_proposal(&context, &command).unwrap();
        assert_eq!(events, merge_events);
        assert_eq!(command.guards(), candidate.guards());
        assert_eq!(
            command.intent().unwrap().method(),
            NativeMergeMethod::Rebase
        );
        assert_eq!(
            candidate.intent().unwrap().method(),
            NativeMergeMethod::MergeCommit
        );
        assert_ne!(seal, merge_seal);
        let squash = QueueSquashLandingCommand {
            number: candidate.number,
            expected_version: candidate.expected_version,
            expected_policy_epoch: candidate.expected_policy_epoch,
            pull_request: candidate.pull_request,
            expected_pull_request_version: candidate.expected_pull_request_version,
            merge: candidate.merge.clone(),
        };
        let (squash_events, squash_seal) = squash_landing_proposal(&context, &squash).unwrap();
        assert_eq!(events, squash_events);
        assert_ne!(seal, squash_seal);
        assert_ne!(seal.derive().unwrap().0, squash_seal.derive().unwrap().0);
        assert_eq!(
            prepare_rebase_landing(
                &context,
                &command,
                &events,
                &closure,
                squash_seal.derive().unwrap().0,
                &squash_seal,
                &basis,
                &resolved,
            )
            .err(),
            Some(RefusalCode::EvidenceInvalid)
        );
        assert_ne!(seal.derive().unwrap().0, merge_seal.derive().unwrap().0);
        assert_ne!(
            seal.derive().unwrap().0,
            command
                .intent()
                .unwrap()
                .seal_attempt(&context)
                .unwrap()
                .derive()
                .unwrap()
                .0
        );
        let root = storage::root(&events).unwrap();
        for (actual, profile, method) in [
            (
                &merge_seal,
                b"two-parent-head/v1".as_slice(),
                b"merge-commit/v1".as_slice(),
            ),
            (&seal, b"rebase-head/v1".as_slice(), b"rebase/v1".as_slice()),
        ] {
            // Freeze the complete old two-parent envelope as well as the new
            // one. Adding rebase must not change any historical retry identity.
            let expected = SealAttempt {
                tenant_id: context.tenant_id,
                repository_id: context.repository_id,
                authenticated_principal_id: context.principal_id,
                idempotency_key: context.idempotency_key.clone(),
                request: SemanticRequest::build(
                    fgit_authority::RECEIVE_ADMISSION_SCHEMA,
                    format,
                    true,
                    vec![RefCommand {
                        name: command.merge.target_ref.clone(),
                        expected_old: ExpectedOld::Exactly(command.merge.target_tip_before),
                        proposed_new: ProposedNew::Update(command.merge.merge_commit),
                        force: false,
                    }],
                    vec![],
                    vec![
                        ScopedEntry::new(
                            AsciiSlug::from_static("forge"),
                            AsciiSlug::from_static("queue.landing-event-batch-root"),
                            root.bytes().as_bytes(),
                        )
                        .unwrap(),
                        ScopedEntry::new(
                            AsciiSlug::from_static("forge"),
                            AsciiSlug::from_static("queue.landing-policy-epoch"),
                            command.expected_policy_epoch.get().to_be_bytes(),
                        )
                        .unwrap(),
                        ScopedEntry::new(
                            AsciiSlug::from_static("forge"),
                            AsciiSlug::from_static("queue.landing-profile"),
                            profile,
                        )
                        .unwrap(),
                        ScopedEntry::new(
                            AsciiSlug::from_static("forge"),
                            AsciiSlug::from_static("queue.landing-method"),
                            method,
                        )
                        .unwrap(),
                    ],
                )
                .unwrap(),
            };
            assert_eq!(actual, &expected);
            assert_eq!(actual.derive().unwrap(), expected.derive().unwrap());
        }
        assert_eq!(
            prepare_rebase_landing(
                &context,
                &command,
                &events,
                &closure,
                merge_seal.derive().unwrap().0,
                &merge_seal,
                &basis,
                &resolved,
            )
            .err(),
            Some(RefusalCode::EvidenceInvalid)
        );
        assert_eq!(
            prepare_candidate_landing(
                &context,
                &candidate,
                &events,
                &closure,
                seal.derive().unwrap().0,
                &seal,
                &basis,
                &resolved,
            )
            .err(),
            Some(RefusalCode::EvidenceInvalid)
        );
        let prepared = prepare_rebase_landing(
            &context,
            &command,
            &events,
            &closure,
            seal.derive().unwrap().0,
            &seal,
            &basis,
            &resolved,
        )
        .unwrap();
        crate::merge::staging::validate_prepared(&prepared).unwrap();
        assert_eq!(
            prepared.fold.effects().unwrap().refs,
            BTreeMap::from([(
                command.merge.target_ref.clone(),
                RefEffect::Set(command.merge.merge_commit),
            )])
        );
        assert_eq!(prepared.fold.effects().unwrap().forge.len(), 2);
        assert_eq!(
            prepared.refs.refs().get(&command.merge.source_ref),
            Some(&command.merge.source_tip)
        );
        for (name, predecessor, count, successor) in
            [("queue/1", 5, 2, 7), ("pull-request/1", 3, 1, 4)]
        {
            let position = prepared.forge.entry(AsciiSlug::from_static(name)).unwrap();
            assert_eq!(position.predecessor_position(), predecessor);
            assert_eq!(position.event_count(), count);
            assert_eq!(position.successor_position(), successor);
            assert_eq!(position.event_batch_root(), root);
        }
        assert_eq!(prepared.outbox.entries().len(), 1);
        assert_eq!(
            prepared.outbox.entries()[0].tx_id(),
            seal.derive().unwrap().0
        );
        assert_eq!(prepared.outbox.entries()[0].payload_root(), root);
        assert_eq!(prepared.materialization.record.forge_event_batch_root, root);
    }
}

#[test]
fn rebase_fold_refuses_missing_changed_or_partially_substituted_method_seals() {
    let (context, candidate, resolved, basis, closure) = fixture(GitHashAlgorithm::Sha256);
    let command = rebase(&candidate);
    let (events, seal) = rebase_landing_proposal(&context, &command).unwrap();
    for index in 0..seal.request.scoped_entries().len() {
        for remove in [false, true] {
            let mut entries = seal.request.scoped_entries().to_vec();
            if remove {
                entries.remove(index);
            } else {
                entries[index].value.push(0);
            }
            let mut altered = seal.clone();
            altered.request = SemanticRequest::build(
                seal.request.request_schema(),
                context.object_format,
                true,
                seal.request.ref_commands().to_vec(),
                vec![],
                entries,
            )
            .unwrap();
            assert_eq!(
                prepare_rebase_landing(
                    &context,
                    &command,
                    &events,
                    &closure,
                    altered.derive().unwrap().0,
                    &altered,
                    &basis,
                    &resolved,
                )
                .err(),
                Some(RefusalCode::EvidenceInvalid)
            );
        }
    }
    let (_, two_parent) = candidate_landing_proposal(&context, &candidate).unwrap();
    for key in ["queue.landing-method", "queue.landing-profile"] {
        let mut entries = seal.request.scoped_entries().to_vec();
        let old = two_parent
            .request
            .scoped_entries()
            .iter()
            .find(|entry| entry.key.as_str() == key)
            .unwrap();
        *entries
            .iter_mut()
            .find(|entry| entry.key.as_str() == key)
            .unwrap() = old.clone();
        let mut altered = seal.clone();
        altered.request = SemanticRequest::build(
            seal.request.request_schema(),
            context.object_format,
            true,
            seal.request.ref_commands().to_vec(),
            vec![],
            entries,
        )
        .unwrap();
        assert_eq!(
            prepare_rebase_landing(
                &context,
                &command,
                &events,
                &closure,
                altered.derive().unwrap().0,
                &altered,
                &basis,
                &resolved,
            )
            .err(),
            Some(RefusalCode::EvidenceInvalid)
        );
    }
}
