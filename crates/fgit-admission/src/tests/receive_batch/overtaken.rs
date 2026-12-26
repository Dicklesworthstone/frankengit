//! A push that another writer overtook, checked again at the new head
//! (frankengit-2i710). Real planner, seals, batches and head replacement over
//! the reference authority; the node owns the loop around these rounds.
use super::*;
use fgit_authority::{OutcomeLookup, resolve_outcome};

/// The push as its host checks it at the current head.
fn checked(
    store: &AsyncMemory,
    commands: Vec<ReceiveCommand>,
    atomic: bool,
) -> BasisBoundValidatedReceive {
    let mut receive = validated(store, commands, false).returning_a_moved_basis();
    if atomic {
        receive.validated.request.capabilities.push(Capability {
            name: b"atomic".to_vec(),
            value: None,
        });
    }
    receive
}

fn rival(
    store: &AsyncMemory,
    staging: &SharedCanonical,
    command: ReceiveCommand,
    after_publication: bool,
) -> Race {
    Race {
        context: AdmissionContext {
            idempotency_key: IdempotencyKey::new(b"another-server".to_vec()).unwrap(),
            ..context()
        },
        request: validated(store, vec![command], false).validated,
        staging: staging.clone(),
        after_publication,
    }
}

fn two_branches() -> Vec<ReceiveCommand> {
    vec![command("refs/heads/a", 0, 1), command("refs/heads/b", 0, 2)]
}

fn many_branches() -> Vec<ReceiveCommand> {
    (0..129)
        .map(|n| command(&format!("refs/heads/r{n:03}"), 0, 1))
        .collect()
}

fn undecided(store: &AsyncMemory, tx_ids: &[TxId]) -> usize {
    tx_ids
        .iter()
        .filter(|tx| {
            resolve_outcome(
                &store.inner,
                &context().head_key,
                context().tenant_id,
                context().repository_id,
                **tx,
            )
            .unwrap()
                == OutcomeLookup::Undecided
        })
        .count()
}

fn codes(result: &AdmissionResult) -> Vec<Option<RefusalCode>> {
    result
        .commands
        .iter()
        .map(|command| match command.terminal.outcome {
            DecisionOutcome::Refused { code, .. } => Some(code),
            _ => None,
        })
        .collect()
}

#[test]
fn a_push_overtaken_before_publication_keeps_its_identity_and_is_decided_once() {
    for atomic in [false, true] {
        let (store, staging, projection) = setup(&[]);
        *store.race.lock().unwrap() = Some(rival(
            &store,
            &staging,
            command("refs/heads/racer", 0, 3),
            false,
        ));
        let first = run(
            &store,
            &projection,
            &checked(&store, two_branches(), atomic),
        )
        .unwrap_err();
        assert!(first.is_overtaken());
        assert!(first.completed_commands().is_empty());
        let session = first.session().expect("the sealed request is bound");
        assert_eq!(undecided(&store, &session.tx_ids), session.tx_ids.len());
        assert_eq!(projection.refusals.load(Ordering::SeqCst), 0);
        assert_eq!(
            current_refs(&store, &staging)
                .into_keys()
                .collect::<Vec<_>>(),
            [RefName::try_new(b"refs/heads/racer").unwrap()]
        );

        let again = checked(&store, two_branches(), atomic);
        let second = run(&store, &projection, &again).unwrap();
        assert_eq!(&second.session, session);
        assert_eq!(codes(&second), [None, None]);
        assert_eq!(undecided(&store, &session.tx_ids), 0);
        assert_eq!(projection.refusals.load(Ordering::SeqCst), 0);
        assert_eq!(current_refs(&store, &staging).len(), 3);

        // Whoever sends or checks it once more finds the one decision.
        let publications = store.publications.load(Ordering::SeqCst);
        assert_eq!(run(&store, &projection, &again).unwrap(), second);
        assert_eq!(store.publications.load(Ordering::SeqCst), publications);
    }
}

#[test]
fn a_push_overtaken_between_chunks_keeps_the_decided_chunk_and_finishes_the_rest() {
    let (store, staging, projection) = setup(&[]);
    *store.race.lock().unwrap() = Some(rival(
        &store,
        &staging,
        command("refs/heads/racer", 0, 3),
        true,
    ));
    let first = run(
        &store,
        &projection,
        &checked(&store, many_branches(), false),
    )
    .unwrap_err();
    assert!(first.is_overtaken());
    assert_eq!(first.completed_commands().len(), 64);
    let session = first.session().unwrap();
    assert_eq!(undecided(&store, &session.tx_ids), 65);
    assert_eq!(current_refs(&store, &staging).len(), 65);

    let second = run(
        &store,
        &projection,
        &checked(&store, many_branches(), false),
    )
    .unwrap();
    assert_eq!(&second.session, session);
    assert_eq!(&second.commands[..64], first.completed_commands());
    assert_eq!(codes(&second), vec![None; 129]);
    assert_eq!(projection.refusals.load(Ordering::SeqCst), 0);
    assert_eq!(current_refs(&store, &staging).len(), 130);
}

#[test]
fn a_push_that_lost_its_branch_is_refused_for_the_branch() {
    for atomic in [false, true] {
        let (store, staging, projection) = setup(&[]);
        *store.race.lock().unwrap() = Some(rival(
            &store,
            &staging,
            command("refs/heads/a", 0, 3),
            false,
        ));
        let first = run(
            &store,
            &projection,
            &checked(&store, two_branches(), atomic),
        )
        .unwrap_err();
        assert!(first.is_overtaken());
        let second = run(
            &store,
            &projection,
            &checked(&store, two_branches(), atomic),
        )
        .unwrap();
        assert_eq!(first.session(), Some(&second.session));
        let moved = Some(RefusalCode::ExpectedOldRefMismatch);
        assert_eq!(codes(&second), [moved, moved.filter(|_| atomic)]);
        let refs = current_refs(&store, &staging);
        assert_eq!(
            refs[&RefName::try_new(b"refs/heads/a").unwrap()],
            oid(3),
            "the other writer's commit stays"
        );
        assert_eq!(refs.len(), if atomic { 1 } else { 2 });
    }
}

#[test]
fn a_push_that_meets_another_writer_in_every_round_never_stores_a_decision() {
    let (store, staging, projection) = setup(&[]);
    let mut session = None;
    for round in 0..3_u8 {
        let mut other = rival(
            &store,
            &staging,
            command(&format!("refs/heads/racer-{round}"), 0, 3),
            false,
        );
        other.context.idempotency_key = IdempotencyKey::new(vec![b'r', round]).unwrap();
        *store.race.lock().unwrap() = Some(other);
        let lost = run(&store, &projection, &checked(&store, two_branches(), false)).unwrap_err();
        assert!(lost.is_overtaken());
        assert!(lost.completed_commands().is_empty());
        let known = session.get_or_insert_with(|| lost.session().unwrap().clone());
        assert_eq!(lost.session(), Some(&*known));
        assert_eq!(undecided(&store, &known.tx_ids), 2);
    }
    assert_eq!(projection.refusals.load(Ordering::SeqCst), 0);
    let result = run(&store, &projection, &checked(&store, two_branches(), false)).unwrap();
    assert_eq!(Some(&result.session), session.as_ref());
    assert_eq!(codes(&result), [None, None]);
    assert_eq!(current_refs(&store, &staging).len(), 5);
}

/// The blocking admission answers a moved basis the same way.
#[test]
fn the_blocking_form_returns_a_moved_basis_too() {
    for atomic in [false, true] {
        let (store, staging, _) = setup(&[]);
        let projection =
            CanonicalAdmissionProjection::new(staging.clone(), CanonicalFixtureEvidence);
        let admit = |receive: &BasisBoundValidatedReceive| {
            admit_basis_bound_validated_receive(
                &store.inner,
                &context(),
                receive,
                AdmissionLimits::default(),
                &projection,
            )
        };
        let early = checked(&store, two_branches(), atomic);
        rival(&store, &staging, command("refs/heads/racer", 0, 3), false).publish(&store.inner);
        assert!(matches!(
            admit(&early),
            Err(AdmissionError::ValidationBasisMoved)
        ));
        assert_eq!(current_refs(&store, &staging).len(), 1);
        let result = admit(&checked(&store, two_branches(), atomic)).unwrap();
        assert_eq!(codes(&result), [None, None]);
        assert_eq!(current_refs(&store, &staging).len(), 3);
    }
}
