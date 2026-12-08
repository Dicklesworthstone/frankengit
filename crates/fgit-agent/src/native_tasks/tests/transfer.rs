use super::*;
use crate::{
    CrossHeadTaskTransferPersistenceOutcome, TaskProjectionAssignment,
    TaskProjectionStoreWriteDisposition,
};
use fgit_authority::{
    AuthorityStore, CasOutcome, HeadRead, PutOutcome, authority_head_identity, body_key,
    read_current_authority_head_descendant,
};
use fgit_codec::encode_body;
use fgit_crypto::IdentityDomain;

fn advance_authority_head(
    f: &Fixture,
) -> (
    AuthenticatedHead,
    AuthorityReadReceipt,
    fgit_authority::AuthorityHeadAncestryReceipt,
) {
    let predecessor_body = f.authenticated.body().unwrap();
    let predecessor_id = authority_head_identity(&predecessor_body).unwrap();
    let next_body = RepositoryAuthorityHeadBody {
        generation: HeadGeneration::try_new(2).unwrap(),
        predecessor_head_id: Some(predecessor_id),
        configuration_root: digest(b"native-task-test-configuration-v2"),
        ..predecessor_body
    };
    let bytes = encode_body(&next_body).unwrap();
    let immutable_key = body_key(IdentityDomain::RepositoryAuthorityHead, &next_body).unwrap();
    assert!(matches!(
        f.store.put_if_absent(&immutable_key, &bytes).unwrap(),
        PutOutcome::Created | PutOutcome::IdenticalRetry
    ));
    let HeadRead::Present(current_head) = f.store.read_head(&f.key).unwrap() else {
        panic!("initialized authority head must exist");
    };
    assert!(matches!(
        f.store
            .compare_exchange_head(&f.key, current_head.token(), next_body.generation, &bytes)
            .unwrap(),
        CasOutcome::Committed(_)
    ));
    let current = read_current_authority_head_descendant(
        &f.store,
        &f.key,
        f.authority.repository_id(),
        predecessor_id,
        HeadGeneration::FIRST,
        4,
    )
    .unwrap();
    let receiver_authority = AuthorityReadReceipt::from_authenticated_head(
        current.authenticated(),
        LogicalTime::new(40),
        [0x72; 32],
    )
    .unwrap();
    (
        current.authenticated().clone(),
        receiver_authority,
        current.ancestry(),
    )
}

#[test]
fn cross_head_transfer_persists_in_journal_requires_receiver_plan_and_recovers_history() {
    let f = Fixture::new();
    let now = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(now.load(Ordering::Relaxed)));
    let mut store = f.create(&clock);

    // 1. Source run R1 prepares and persists its claim at authority head H1.
    let source_run = f.run(101);
    let source_req = f.prepare(&mut store, &source_run);
    let source_claim = store.persist_claim(&source_req, &source_run).unwrap();
    assert!(matches!(
        source_claim.persistence,
        TaskClaimPersistenceOutcome::Persisted(_)
    ));
    assert!(source_claim.activation.is_some());
    drop(store);

    // 2. Authority head advances to strict descendant H2.
    let (receiver_auth, receiver_authority, ancestry) = advance_authority_head(&f);
    let receiver_run = IntentRun::new_authenticated(
        RunId::new(202),
        receiver_authority.clone(),
        ClassSet::from_classes(&[OperationClass::TreeFsWorkspace]),
        ResourceVector::from_grades(&[(Grade::Bytes, 8_192), (Grade::CpuMicros, 10_000)]),
        LogicalTime::new(75),
    )
    .unwrap();

    // 3. Refusal twin: capability escalation beyond source run is refused before write.
    now.store(45, Ordering::Relaxed);
    let mut receiver_store = NativeTaskStore::open(
        &f.path,
        &receiver_authority,
        f.sponsor,
        Some(source_claim.position),
        &clock,
    )
    .unwrap();
    let escalated_run = IntentRun::new_authenticated(
        RunId::new(203),
        receiver_authority.clone(),
        ClassSet::from_classes(&[
            OperationClass::TreeFsWorkspace,
            OperationClass::SubmitEvidence,
            OperationClass::ConsumeBudget,
            OperationClass::ReadCanonicalObject,
        ]),
        ResourceVector::from_grades(&[(Grade::Bytes, 32_768), (Grade::CpuMicros, 40_000)]),
        LogicalTime::new(90),
    )
    .unwrap();
    assert!(matches!(
        receiver_store.persist_cross_head_transfer(
            &source_req,
            &source_run,
            &escalated_run,
            ancestry,
            LogicalTime::new(45),
        ),
        Err(NativeTaskRefusal::Control("handoff capsule"))
    ));

    // 4. Permitted cross-head transfer persists through CrossHeadTaskTransferStore.
    let transferred = receiver_store
        .persist_cross_head_transfer(
            &source_req,
            &source_run,
            &receiver_run,
            ancestry,
            LogicalTime::new(45),
        )
        .unwrap();
    let CrossHeadTaskTransferPersistenceOutcome::Persisted(persisted_transfer) =
        transferred.persistence
    else {
        panic!("expected persisted cross-head transfer");
    };
    assert_eq!(
        persisted_transfer.write_disposition(),
        TaskProjectionStoreWriteDisposition::Applied
    );
    let transfer_gen = persisted_transfer.envelope().resulting_generation();
    let transfer_env_id = *persisted_transfer.envelope().envelope_id().as_bytes();
    let journal_bytes_after_transfer = fs::read(f.path.join(JOURNAL_NAME)).unwrap();

    // 5. Idempotent duplicate retry confirms without appending a second frame.
    let retry = receiver_store
        .persist_cross_head_transfer(
            &source_req,
            &source_run,
            &receiver_run,
            ancestry,
            LogicalTime::new(45),
        )
        .unwrap();
    assert!(matches!(
        retry.persistence,
        CrossHeadTaskTransferPersistenceOutcome::Persisted(_)
    ));
    assert_eq!(
        fs::read(f.path.join(JOURNAL_NAME)).unwrap(),
        journal_bytes_after_transfer
    );
    drop(receiver_store);

    // 6. Fresh-process reopen sees Assigned preference (no active lease yet) and full history.
    now.store(50, Ordering::Relaxed);
    let mut reopened = NativeTaskStore::open(
        &f.path,
        &receiver_authority,
        f.sponsor,
        Some(transferred.position),
        &clock,
    )
    .unwrap();
    let view = reopened.view().unwrap();
    assert!(view.snapshot.lease().is_none());
    assert_eq!(
        view.snapshot.assignment(),
        TaskProjectionAssignment::assigned(
            receiver_run.run_id(),
            receiver_run.commitment().unwrap()
        )
    );
    assert_eq!(*view.snapshot.generation(), transfer_gen);

    let history = reopened.history().unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].kind, NativeTaskHistoryKind::Claim);
    assert_eq!(history[1].kind, NativeTaskHistoryKind::CrossHeadTransfer);
    assert_eq!(history[1].envelope_id, transfer_env_id);

    let recovered = reopened
        .recover_cross_head_transfer(&transfer_env_id)
        .unwrap();
    assert!(recovered.transfer_is_current);
    assert_eq!(recovered.resulting_generation, transfer_gen);
    assert_eq!(recovered.receiver_run_id, receiver_run.run_id());

    // 7. Refusal twin: a different run R3 cannot claim the transferred task.
    let bystander = IntentRun::new_authenticated(
        RunId::new(303),
        receiver_authority.clone(),
        ClassSet::from_classes(&[OperationClass::TreeFsWorkspace]),
        ResourceVector::from_grades(&[(Grade::Bytes, 8_192), (Grade::CpuMicros, 10_000)]),
        LogicalTime::new(75),
    )
    .unwrap();
    assert_eq!(
        reopened.prepare_claim(
            &bystander,
            &receiver_auth,
            transfer_gen,
            digest(b"bystander-approval"),
            LogicalTime::new(70),
        ),
        Err(NativeTaskRefusal::Binding)
    );

    // 8. Permitted twin: receiver R2 constructs & persists its own fresh plan & claim.
    let receiver_req = reopened
        .prepare_claim(
            &receiver_run,
            &receiver_auth,
            transfer_gen,
            digest(b"receiver-approval"),
            LogicalTime::new(70),
        )
        .unwrap();
    let encoded_req = receiver_req.encode().unwrap();
    assert_eq!(&encoded_req[..8], b"FGTREQ02");
    assert_eq!(
        NativeTaskClaimRequest::decode(&encoded_req).unwrap(),
        receiver_req
    );

    now.store(55, Ordering::Relaxed);
    let receiver_claim = reopened
        .persist_claim(&receiver_req, &receiver_run)
        .unwrap();
    let activation_receipt = NativeTaskStore::admit_transfer_activation(
        &persisted_transfer,
        &receiver_run,
        &receiver_claim,
    )
    .unwrap();
    assert_eq!(
        activation_receipt.transfer_receipt_id(),
        persisted_transfer.receipt().receipt_id()
    );
    assert_eq!(activation_receipt.transfer_generation(), transfer_gen);
    assert_ne!(
        activation_receipt.transfer_generation(),
        activation_receipt.claimed_generation()
    );

    // 9. History retains [Claim(R1), CrossHeadTransfer, Claim(R2)] and historical
    //    transfer recovery still succeeds with transfer_is_current == false.
    let final_history = reopened.history().unwrap();
    assert_eq!(final_history.len(), 3);
    assert_eq!(final_history[0].kind, NativeTaskHistoryKind::Claim);
    assert_eq!(
        final_history[1].kind,
        NativeTaskHistoryKind::CrossHeadTransfer
    );
    assert_eq!(final_history[2].kind, NativeTaskHistoryKind::Claim);
    let post_claim_recovery = reopened
        .recover_cross_head_transfer(&transfer_env_id)
        .unwrap();
    assert!(!post_claim_recovery.transfer_is_current);
    drop(reopened);

    // 10. Source release recovery on a transferred claim reports NotObserved, not Corrupt.
    let mut source_reopen = f.open(Some(source_req.before_position()), &clock).unwrap();
    assert!(matches!(
        source_reopen.recover_release(
            &source_req,
            &source_run,
            &source_req.request_id(),
            &source_req.expected_run(),
            TaskReleaseDisposition::ReturnToOpen,
        ),
        Err(NativeTaskRefusal::NotObserved)
    ));
}

#[test]
fn row_from_snapshot_matches_decode_invariants_for_unleased_states() {
    use super::super::codec::{Input, Row};
    use crate::{AuthorityBoundTaskProjectionSnapshot, TaskPhase};

    let f = Fixture::new();
    let run = f.run(404);
    let task = crate::WorkTaskId::from_bytes([0x55; 32]);
    let assigned = TaskProjectionAssignment::assigned(run.run_id(), run.commitment().unwrap());

    // Invalid (InProgress, Unassigned, no lease) must refuse before encoding.
    let bad_in_progress = AuthorityBoundTaskProjectionSnapshot::observed(
        &f.authority,
        task,
        [0x11; 32],
        TaskPhase::InProgress,
        TaskProjectionAssignment::Unassigned,
        LogicalTime::new(20),
    )
    .unwrap();
    assert_eq!(
        Row::from_snapshot(&bad_in_progress),
        Err(NativeTaskRefusal::Binding)
    );

    // Invalid (VerificationPending, Assigned, no lease) must refuse before encoding.
    let bad_verification_pending = AuthorityBoundTaskProjectionSnapshot::observed(
        &f.authority,
        task,
        [0x22; 32],
        TaskPhase::VerificationPending,
        assigned,
        LogicalTime::new(20),
    )
    .unwrap();
    assert_eq!(
        Row::from_snapshot(&bad_verification_pending),
        Err(NativeTaskRefusal::Binding)
    );

    // Permitted (InProgress, Assigned, no lease) round-trips cleanly through Row codec.
    let valid_transferred = AuthorityBoundTaskProjectionSnapshot::observed(
        &f.authority,
        task,
        [0x33; 32],
        TaskPhase::InProgress,
        assigned,
        LogicalTime::new(20),
    )
    .unwrap();
    let row = Row::from_snapshot(&valid_transferred).unwrap();
    let mut encoded = Vec::new();
    row.encode(&mut encoded).unwrap();
    let mut input = Input(&encoded);
    let decoded = Row::decode(&mut input).unwrap();
    input.finish().unwrap();
    assert_eq!(decoded, row);
    assert_eq!(decoded.assignment, assigned);
    assert!(decoded.lease.is_none());
}
