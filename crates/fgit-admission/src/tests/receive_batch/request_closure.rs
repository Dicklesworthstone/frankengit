//! Closure ownership through repeated decisions, cancellation, and session retry.

use super::*;
use crate::microbatch::{BatchPreparation, SessionRequestClosure};

fn closure_oid(format: GitObjectFormat, value: u32) -> GitOid {
    match format {
        GitObjectFormat::Sha1 => {
            let mut bytes = [0; 20];
            bytes[16..].copy_from_slice(&value.to_be_bytes());
            GitOid::Sha1(fgit_types::GitOidSha1::from_bytes(bytes))
        }
        GitObjectFormat::Sha256 => {
            let mut bytes = [0; 32];
            bytes[28..].copy_from_slice(&value.to_be_bytes());
            GitOid::Sha256(fgit_types::GitOidSha256::from_bytes(bytes))
        }
    }
}

fn closure_fixture(format: GitObjectFormat, count: u32) -> ValidatedReceive {
    let commands = (0..130)
        .map(|index| {
            let hidden = index % 4 == 2;
            let prefix = if hidden { "refs/private" } else { "refs/heads" };
            ReceiveCommand {
                old: closure_oid(format, if index % 4 == 1 { 7 } else { 0 }),
                new: closure_oid(
                    format,
                    if count == 0 {
                        0
                    } else if index % 4 == 3 {
                        count + 1
                    } else {
                        1
                    },
                ),
                ref_name: format!("{prefix}/closure-{index:03}").into_bytes(),
            }
        })
        .collect();
    let mut receive = completion(commands, false);
    receive.receipt.object_format = format;
    receive.receipt.object_count = count;
    receive.receipt.delete_only = receive.request.deletes_only();
    if receive.receipt.delete_only {
        receive.receipt.pack_bytes = 0;
    }
    receive.closure.objects = (1..=count)
        .map(|value| closure_oid(format, value))
        .collect();
    receive.closure.object_closure_root = permitted_object_closure_root(
        &PermittedObjectClosure::new(receive.closure.objects.clone()),
    )
    .unwrap();
    receive
}

#[test]
fn one_request_closure_copy_matches_cold_preparation_across_commands_and_replans() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        for count in [0, 4096] {
            let context = AdmissionContext {
                object_format: format,
                ..context()
            };
            let receive = closure_fixture(format, count);
            let plan = plan_session(
                &context,
                &receive_input(&receive),
                AdmissionLimits::default(),
            )
            .unwrap();
            let mut snapshot = AdmissionSnapshot::default();
            snapshot
                .hidden_refs
                .push_rule(b"refs/private", &fgit_wire::WireLimits::default())
                .unwrap();
            let mut reused = SessionRequestClosure::new(&receive.closure);
            let mut committed = 0;
            let mut refused = 0;
            // Replanning uses the same immutable input closure with a new fold
            // basis. Include a changed ref map in the second pass.
            for replan in 0..2 {
                if replan == 1 {
                    snapshot.refs.insert(
                        RefName::try_new(b"refs/heads/closure-000").unwrap(),
                        closure_oid(format, 7),
                    );
                }
                for (lowered, tx_id) in plan.lowered.iter().zip(&plan.tx_ids) {
                    let expected = prepare_publication_from_snapshot(
                        &context,
                        lowered,
                        &receive.closure,
                        *tx_id,
                        &snapshot,
                    )
                    .unwrap();
                    let actual = reused
                        .prepare(&context, lowered, *tx_id, &snapshot)
                        .unwrap();
                    match (expected, actual) {
                        (
                            PublicationPreparation::Commit(expected),
                            BatchPreparation::Commit(actual),
                        ) => {
                            assert_eq!(actual.request, expected.request);
                            assert_eq!(actual.fold, expected.fold);
                            assert_eq!(actual.request.promised_closure, receive.closure.objects);
                            committed += 1;
                        }
                        (
                            PublicationPreparation::Refuse(expected),
                            BatchPreparation::Refuse(actual),
                        ) => {
                            assert_eq!(actual, expected);
                            refused += 1;
                        }
                        _ => panic!("shared closure preparation diverged from the cold oracle"),
                    }
                }
            }
            assert!(committed > 0);
            assert!(refused > 0);
            assert_eq!(
                reused.copies, 1,
                "the input set is copied once per invocation"
            );
            assert_eq!(receive.closure.objects.len(), count as usize);
        }
    }
}

#[test]
fn dropping_a_suspended_prepared_commit_restores_the_complete_request_closure() {
    for format in [GitObjectFormat::Sha1, GitObjectFormat::Sha256] {
        let context = AdmissionContext {
            object_format: format,
            ..context()
        };
        let receive = closure_fixture(format, 4096);
        let plan = plan_session(
            &context,
            &receive_input(&receive),
            AdmissionLimits::default(),
        )
        .unwrap();
        let snapshot = AdmissionSnapshot::default();
        let lowered = &plan.lowered[0];
        let tx_id = plan.tx_ids[0];
        let PublicationPreparation::Commit(expected) = prepare_publication_from_snapshot(
            &context,
            lowered,
            &receive.closure,
            tx_id,
            &snapshot,
        )
        .unwrap() else {
            panic!("the first command must prepare a committing request");
        };
        let mut reused = SessionRequestClosure::new(&receive.closure);
        let mut suspended = Box::pin(async {
            let BatchPreparation::Commit(prepared) =
                reused.prepare(&context, lowered, tx_id, &snapshot).unwrap()
            else {
                panic!("the first command must prepare a committing request");
            };
            assert_eq!(prepared.request.promised_closure, receive.closure.objects);
            std::future::pending::<()>().await;
            // Keep the owned guard alive across the awaited materializer.
            drop(prepared);
        });
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            suspended.as_mut().poll(&mut task),
            std::task::Poll::Pending
        ));
        drop(suspended);
        let BatchPreparation::Commit(retried) =
            reused.prepare(&context, lowered, tx_id, &snapshot).unwrap()
        else {
            panic!("cancellation must leave an exactly retryable request");
        };
        assert_eq!(retried.request, expected.request);
        assert_eq!(retried.fold, expected.fold);
        assert_eq!(retried.request.promised_closure, receive.closure.objects);
        drop(retried);
        assert_eq!(
            reused.copies, 1,
            "dropping the future returns the owned set"
        );
    }
}

#[test]
fn a_large_closure_survives_refusal_and_later_chunk_interruption_and_retry() {
    let (store, staging, mut projection) = setup(&[]);
    projection.protected = Some(RefName::try_new(b"refs/heads/closure-007").unwrap());
    projection.interrupt_at.store(65, Ordering::SeqCst);
    let mut receive = validated(
        &store,
        (0..130)
            .map(|index| command(&format!("refs/heads/closure-{index:03}"), 0, 1))
            .collect(),
        false,
    );
    receive
        .validated
        .closure
        .objects
        .extend((1..=4096).map(|value| closure_oid(GitObjectFormat::Sha1, value)));
    assert_eq!(receive.validated.closure.objects.len(), 4097);
    receive.validated.receipt.object_count = receive.validated.closure.objects.len() as u32;
    receive.validated.closure.object_closure_root = permitted_object_closure_root(
        &PermittedObjectClosure::new(receive.validated.closure.objects.clone()),
    )
    .unwrap();

    let interrupted = run(&store, &projection, &receive).unwrap_err();
    assert!(matches!(
        interrupted.admission_error(),
        AdmissionError::AsyncProjectionUnavailable(RefusalCode::CancellationInProgress)
    ));
    assert_eq!(interrupted.completed_commands().len(), 64);
    assert_eq!(current_refs(&store, &staging).len(), 63);
    assert_eq!(store.publications.load(Ordering::SeqCst), 1);

    let retried = run(&store, &projection, &receive).unwrap();
    assert_eq!(&retried.commands[..64], interrupted.completed_commands());
    assert_eq!(retried.commands.len(), 130);
    for (index, command) in retried.commands.iter().enumerate() {
        if index == 7 {
            assert!(matches!(
                command.terminal.outcome,
                DecisionOutcome::Refused {
                    code: RefusalCode::ProtectedRefTransitionDenied,
                    ..
                }
            ));
        } else {
            assert!(matches!(
                command.terminal.outcome,
                DecisionOutcome::Committed { .. }
            ));
        }
    }
    assert_eq!(current_refs(&store, &staging).len(), 129);
    assert_eq!(store.publications.load(Ordering::SeqCst), 3);
    assert_eq!(run(&store, &projection, &receive).unwrap(), retried);
    assert_eq!(store.publications.load(Ordering::SeqCst), 3);
}
