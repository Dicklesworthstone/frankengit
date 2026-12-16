use super::*;
use crate::{ContextControl, ContextPacket, ContextSource, RetrievalChannel};

fn read_scope() -> ClassSet {
    ClassSet::from_classes(&[
        OperationClass::ReadCanonicalObject,
        OperationClass::ReadDerivedGeneration,
    ])
}
fn source_run(f: &Fixture, id: u128) -> IntentRun {
    IntentRun::new_authenticated(
        RunId::new(id),
        f.authority.clone(),
        ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::ReadDerivedGeneration,
            OperationClass::TreeFsWorkspace,
            OperationClass::SubmitEvidence,
            OperationClass::ConsumeBudget,
        ]),
        ResourceVector::from_grades(&[(Grade::Bytes, 16_384), (Grade::CpuMicros, 20_000)]),
        LogicalTime::new(100),
    )
    .unwrap()
}
fn evidence_root(evidence: &[u8]) -> [u8; 32] {
    let mut framed = b"frankengit/agent-context-evidence/v1\0".to_vec();
    framed.extend_from_slice(&(evidence.len() as u64).to_be_bytes());
    framed.extend_from_slice(evidence);
    sha256_digest(&framed)
}
fn packet(run: &IntentRun, body: &[u8], evidence: &[u8]) -> ContextPacket {
    packet_with(
        run.authority_read_receipt().unwrap().clone(),
        *run.commitment().unwrap().as_bytes(),
        read_scope(),
        body,
        evidence,
    )
}
fn packet_with(
    authority: AuthorityReadReceipt,
    intent: [u8; 32],
    scope: ClassSet,
    body: &[u8],
    evidence: &[u8],
) -> ContextPacket {
    ContextPacket::build(
        authority,
        ContextControl::new(
            intent,
            scope,
            sha256_digest(b"native-context-test-ranking"),
            vec![[0x21; 32]],
            vec![[0x22; 32], evidence_root(evidence)],
        ),
        vec![
            ContextSource::new(sha256_digest(body), RetrievalChannel::Exact, body.to_vec())
                .unwrap(),
        ],
    )
    .unwrap()
}
fn prepare(
    f: &Fixture,
    store: &mut NativeTaskStore<'_>,
    run: &IntentRun,
    packets: &[ContextPacket],
    evidence: &[Vec<u8>],
) -> Result<NativeTaskClaimRequest, NativeTaskRefusal> {
    let generation = *store.view().unwrap().snapshot.generation();
    store.prepare_claim_with_context(
        run,
        &f.authenticated,
        generation,
        digest(b"explicit operator approval"),
        LogicalTime::new(80),
        packets,
        evidence,
    )
}

#[test]
fn source_grounded_claim_retains_plan_and_original_context_through_reopen_and_cleanup() {
    let f = Fixture::new();
    let at = AtomicU64::new(20);
    let clock = || Ok(LogicalTime::new(at.load(Ordering::Relaxed)));
    let run = source_run(&f, 101);
    let evidence = br#"{"profile":"agent-context-evidence-v1","generation":"fixture","path_hex":"7372632f6c69622e7273","omissions":[]}"#.to_vec();
    let packet = packet(&run, b"source bytes are untrusted\0\xff", &evidence);
    let mut store = f.create(&clock);
    let legacy = f.prepare(&mut store, &run);
    let request = prepare(
        &f,
        &mut store,
        &run,
        std::slice::from_ref(&packet),
        std::slice::from_ref(&evidence),
    )
    .unwrap();
    assert_eq!(store.position(), request.before_position());
    let legacy_plan = super::super::control::build(&legacy, &run).unwrap().plan;
    let grounded_plan = super::super::control::build(&request, &run).unwrap().plan;
    assert!(legacy_plan.input_context_packets().is_empty());
    assert_eq!(grounded_plan.input_context_packets(), &[packet.packet_id()]);
    assert_ne!(legacy_plan.plan_id(), grounded_plan.plan_id());
    assert_ne!(legacy.claimed_position(), request.claimed_position());
    assert_ne!(legacy.request_id(), request.request_id());
    let bytes = request.encode().unwrap();
    assert_eq!(&bytes[..8], b"FGTREQ02");
    assert_eq!(request.context_packet_count(), 1);
    assert_eq!(
        request.context_packet_ids(),
        vec![*packet.packet_id().as_bytes()]
    );
    drop(store);

    at.store(30, Ordering::Relaxed);
    let decoded = NativeTaskClaimRequest::decode(&bytes).unwrap();
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert_eq!(decoded, request);
    let original = decoded
        .checkpoint()
        .restore(&f.store, &f.key, &request.expected_run())
        .unwrap();
    assert_eq!(original, run);
    assert_eq!(
        decoded.context_packets(&original).unwrap(),
        vec![packet.clone()]
    );
    assert_eq!(decoded.context_evidence(), vec![evidence.as_slice()]);
    let mut store = f.open(Some(request.before_position()), &clock).unwrap();
    let result = store.persist_claim(&decoded, &original).unwrap();
    assert!(matches!(
        result.persistence,
        TaskClaimPersistenceOutcome::Persisted(_)
    ));
    assert!(result.activation.is_some());
    assert_eq!(
        store.view().unwrap().snapshot.lease().unwrap().plan_id(),
        grounded_plan.plan_id()
    );
    let after = store.position();
    let retry = store.persist_claim(&decoded, &original).unwrap();
    assert_eq!(retry.position, after);
    drop(store);

    // Original context remains recoverable for cleanup after expiry; no source
    // or derived-index read is needed and the original budget is unchanged.
    at.store(200, Ordering::Relaxed);
    let original = decoded
        .checkpoint()
        .restore(&f.store, &f.key, &request.expected_run())
        .unwrap();
    assert_eq!(original.resource_budget(), run.resource_budget());
    assert_eq!(original.expiry(), run.expiry());
    assert_eq!(decoded.context_packets(&original).unwrap(), vec![packet]);
    let mut store = f.open(Some(request.claimed_position()), &clock).unwrap();
    let released = store
        .release_claim(&decoded, &original, TaskReleaseDisposition::ReturnToOpen)
        .unwrap();
    assert!(matches!(
        released.persistence,
        TaskProjectionStoreExecution::Confirmed { .. }
    ));
    let after_release = store.position();
    let history = store
        .recover_claim(
            &decoded,
            &original,
            &request.request_id(),
            &request.expected_run(),
        )
        .unwrap();
    assert_eq!(history.original.position, request.claimed_position());
    assert!(!history.claim_is_current);
    let history = store
        .recover_release(
            &decoded,
            &original,
            &request.request_id(),
            &request.expected_run(),
            TaskReleaseDisposition::ReturnToOpen,
        )
        .unwrap();
    assert_eq!(history.original.position, after_release);
    assert!(history.release_is_current);
    assert_eq!(store.position(), after_release);
}

#[test]
fn legacy_request_stays_v1_with_the_same_empty_context_plan_and_recovery() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = f.run(102); // Deliberately has no source-read grants.
    let mut store = f.create(&clock);
    let request = f.prepare(&mut store, &run);
    let original_plan = super::super::control::build(&request, &run).unwrap().plan;
    let bytes = request.encode().unwrap();
    assert_eq!(&bytes[..8], b"FGTREQ01");
    assert_eq!(request.context_packet_count(), 0);
    assert!(request.context_packet_ids().is_empty());
    assert!(request.context_evidence().is_empty());
    let decoded = NativeTaskClaimRequest::decode(&bytes).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(decoded.encode().unwrap(), bytes);
    assert!(decoded.context_packets(&run).unwrap().is_empty());
    assert_eq!(
        super::super::control::build(&decoded, &run).unwrap().plan,
        original_plan
    );
    assert!(
        store
            .persist_claim(&decoded, &run)
            .unwrap()
            .activation
            .is_some()
    );
    assert_eq!(store.position(), request.claimed_position());
}

#[test]
fn context_from_another_run_head_or_scope_never_prepares_a_claim() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = source_run(&f, 103);
    let other_run = source_run(&f, 104);
    let evidence = b"native lineage fixture".to_vec();
    let good = packet(&run, b"exact original source", &evidence);
    let foreign_run = packet(&other_run, b"exact original source", &evidence);
    let changed_receipt = AuthorityReadReceipt::from_authenticated_head(
        &f.authenticated,
        LogicalTime::new(11),
        [0x71; 32],
    )
    .unwrap();
    let foreign_receipt = packet_with(
        changed_receipt,
        *run.commitment().unwrap().as_bytes(),
        read_scope(),
        b"exact original source",
        &evidence,
    );
    let widened = packet_with(
        f.authority.clone(),
        *run.commitment().unwrap().as_bytes(),
        ClassSet::from_classes(&[
            OperationClass::ReadCanonicalObject,
            OperationClass::ReadDerivedGeneration,
            OperationClass::NetworkDestination,
        ]),
        b"exact original source",
        &evidence,
    );
    let missing_read = packet_with(
        f.authority.clone(),
        *run.commitment().unwrap().as_bytes(),
        ClassSet::from_classes(&[OperationClass::ReadCanonicalObject]),
        b"exact original source",
        &evidence,
    );
    let mut store = f.create(&clock);
    let before = store.position();
    for invalid in [foreign_run, foreign_receipt, widened, missing_read] {
        assert_eq!(
            prepare(
                &f,
                &mut store,
                &run,
                &[invalid],
                std::slice::from_ref(&evidence),
            ),
            Err(NativeTaskRefusal::Binding)
        );
        assert_eq!(store.position(), before);
    }
    let no_reads = f.run(105);
    let invalid = packet(&no_reads, b"no original read grant", &evidence);
    assert_eq!(
        prepare(
            &f,
            &mut store,
            &no_reads,
            &[invalid],
            std::slice::from_ref(&evidence),
        ),
        Err(NativeTaskRefusal::Binding)
    );
    let valid = prepare(&f, &mut store, &run, &[good], &[evidence]).unwrap();
    assert_eq!(
        valid.context_packets(&other_run),
        Err(NativeTaskRefusal::Binding)
    );
    assert!(
        store
            .persist_claim(&valid, &run)
            .unwrap()
            .activation
            .is_some()
    );
}

#[test]
fn changing_retained_source_evidence_or_whole_packet_cannot_borrow_the_original_claim() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = source_run(&f, 106);
    let evidence = b"lineage-evidence-original-106".to_vec();
    let source = b"retained-source-original-106";
    let one = packet(&run, source, &evidence);
    let two = packet(
        &run,
        b"different source with the same granted run",
        &evidence,
    );
    let mut store = f.create(&clock);
    let request = prepare(
        &f,
        &mut store,
        &run,
        &[one],
        std::slice::from_ref(&evidence),
    )
    .unwrap();
    let different = prepare(
        &f,
        &mut store,
        &run,
        &[two],
        std::slice::from_ref(&evidence),
    )
    .unwrap();
    let before = store.position();

    let mut changed_source = request.encode().unwrap();
    let start = changed_source
        .windows(source.len())
        .position(|value| value == source)
        .unwrap();
    changed_source[start] ^= 1;
    // Structurally valid transport is not authenticated context.
    let decoded = NativeTaskClaimRequest::decode(&changed_source).unwrap();
    assert_ne!(decoded.request_id(), request.request_id());
    assert_eq!(
        decoded.context_packets(&run),
        Err(NativeTaskRefusal::Binding)
    );
    assert!(matches!(
        store.persist_claim(&decoded, &run),
        Err(NativeTaskRefusal::Binding)
    ));
    assert_eq!(store.position(), before);

    let mut changed_evidence = request.encode().unwrap();
    let start = changed_evidence
        .windows(evidence.len())
        .position(|value| value == evidence.as_slice())
        .unwrap();
    changed_evidence[start] ^= 1;
    assert!(NativeTaskClaimRequest::decode(&changed_evidence).is_err());

    // Even a fully valid substitute packet under the same exact run changes
    // the plan and claim envelope. Recomputing the request checksum alone
    // cannot reuse the original claimed position or task transition.
    let mut substitution = request.clone();
    substitution.contexts = different.contexts.clone();
    let substituted = NativeTaskClaimRequest::decode(&substitution.encode().unwrap()).unwrap();
    assert_eq!(
        substituted.context_packets(&run).unwrap(),
        different.context_packets(&run).unwrap()
    );
    assert!(matches!(
        store.persist_claim(&substituted, &run),
        Err(NativeTaskRefusal::Binding)
    ));
    assert_eq!(store.position(), before);
    assert!(
        store
            .persist_claim(&request, &run)
            .unwrap()
            .activation
            .is_some()
    );
}

#[test]
fn context_codec_is_canonical_bounded_and_rejects_truncated_or_unpaired_custody() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = source_run(&f, 107);
    let first_evidence = b"first generation and omission evidence".to_vec();
    let second_evidence = b"second generation and omission evidence".to_vec();
    let first = packet(&run, b"first source", &first_evidence);
    let second = packet(&run, b"second source", &second_evidence);
    let mut store = f.create(&clock);
    let before = store.position();
    let forward = prepare(
        &f,
        &mut store,
        &run,
        &[first.clone(), second.clone()],
        &[first_evidence.clone(), second_evidence.clone()],
    )
    .unwrap();
    let reversed = prepare(
        &f,
        &mut store,
        &run,
        &[second, first.clone()],
        &[second_evidence.clone(), first_evidence.clone()],
    )
    .unwrap();
    assert_eq!(forward, reversed);
    let bytes = forward.encode().unwrap();
    for length in [0, 7, 8, bytes.len() / 2, bytes.len() - 1] {
        assert!(NativeTaskClaimRequest::decode(&bytes[..length]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(NativeTaskClaimRequest::decode(&trailing).is_err());
    let mut unsupported = bytes;
    unsupported[7] = b'3';
    assert!(NativeTaskClaimRequest::decode(&unsupported).is_err());
    assert!(prepare(&f, &mut store, &run, &[], &[]).is_err());
    assert!(prepare(&f, &mut store, &run, std::slice::from_ref(&first), &[]).is_err());
    assert!(
        prepare(
            &f,
            &mut store,
            &run,
            std::slice::from_ref(&first),
            std::slice::from_ref(&second_evidence),
        )
        .is_err()
    );
    assert!(
        prepare(
            &f,
            &mut store,
            &run,
            &[first.clone(), first.clone()],
            &[first_evidence.clone(), first_evidence.clone()]
        )
        .is_err()
    );
    assert!(matches!(
        prepare(
            &f,
            &mut store,
            &run,
            &vec![first.clone(); MAX_CLAIM_CONTEXT_PACKETS + 1],
            &vec![first_evidence.clone(); MAX_CLAIM_CONTEXT_PACKETS + 1]
        ),
        Err(NativeTaskRefusal::Limit)
    ));

    let too_large = vec![0x62; MAX_CLAIM_CONTEXT_BYTES];
    let oversized = packet(&run, &too_large, &first_evidence);
    assert!(matches!(
        prepare(
            &f,
            &mut store,
            &run,
            &[oversized],
            std::slice::from_ref(&first_evidence),
        ),
        Err(NativeTaskRefusal::Limit)
    ));
    let oversized_evidence = packet(&run, b"small excerpt", &too_large);
    assert!(matches!(
        prepare(&f, &mut store, &run, &[oversized_evidence], &[too_large]),
        Err(NativeTaskRefusal::Limit)
    ));
    assert_eq!(store.position(), before);

    let source = ContextSource::new([0x33; 32], RetrievalChannel::Exact, vec![1]).unwrap();
    let excessive_sources = ContextPacket::build(
        f.authority.clone(),
        first.control().clone(),
        vec![source; 65],
    )
    .unwrap();
    assert!(matches!(
        prepare(
            &f,
            &mut store,
            &run,
            &[excessive_sources],
            std::slice::from_ref(&first_evidence),
        ),
        Err(NativeTaskRefusal::Limit)
    ));
    let excessive_control = ContextPacket::build(
        f.authority.clone(),
        ContextControl::new(
            *run.commitment().unwrap().as_bytes(),
            read_scope(),
            [0x44; 32],
            vec![[0x55; 32]; 129],
            vec![evidence_root(&first_evidence)],
        ),
        Vec::new(),
    )
    .unwrap();
    assert!(matches!(
        prepare(
            &f,
            &mut store,
            &run,
            &[excessive_control],
            std::slice::from_ref(&first_evidence),
        ),
        Err(NativeTaskRefusal::Limit)
    ));
    assert_eq!(store.position(), before);

    // A control-only packet is valid: zero disclosed hits still retain exact
    // generation/coverage/omission evidence instead of fabricating source data.
    let no_hits =
        ContextPacket::build(f.authority.clone(), first.control().clone(), Vec::new()).unwrap();
    let valid = prepare(&f, &mut store, &run, &[no_hits], &[first_evidence]).unwrap();
    assert!(valid.context_packets(&run).unwrap()[0].sources().is_empty());
    assert!(
        store
            .persist_claim(&valid, &run)
            .unwrap()
            .activation
            .is_some()
    );
}

#[test]
fn decoder_rejects_unknown_channel_scope_bits_and_oversized_declared_context() {
    let f = Fixture::new();
    let clock = || Ok(LogicalTime::new(20));
    let run = source_run(&f, 108);
    let evidence = b"bounded source evidence".to_vec();
    let one = packet(&run, b"small source", &evidence);
    let mut store = f.create(&clock);
    let request = prepare(&f, &mut store, &run, &[one], &[evidence]).unwrap();
    let bytes = super::super::context::encode(&request.contexts).unwrap();
    assert_eq!(
        super::super::context::decode(&bytes).unwrap(),
        request.contexts
    );
    // count(1), packet(32), intent(32), scope(2), ranking(32), coverage count(2),
    // coverage(32), omission count(2), omissions(64), sources count(2), source id(32).
    let channel = 1 + 32 + 32 + 2 + 32 + 2 + 32 + 2 + 64 + 2 + 32;
    assert_eq!(bytes[channel], 1);
    let mut unknown_channel = bytes.clone();
    unknown_channel[channel] = 255;
    assert_eq!(
        super::super::context::decode(&unknown_channel),
        Err(NativeTaskRefusal::Corrupt)
    );
    let mut unknown_scope = bytes.clone();
    unknown_scope[1 + 32 + 32] |= 0x80;
    assert_eq!(
        super::super::context::decode(&unknown_scope),
        Err(NativeTaskRefusal::Corrupt)
    );
    let mut oversized = bytes.clone();
    oversized[channel + 1..channel + 5].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        super::super::context::decode(&oversized),
        Err(NativeTaskRefusal::Limit)
    );
    let mut empty = bytes;
    empty[0] = 0;
    assert_eq!(
        super::super::context::decode(&empty),
        Err(NativeTaskRefusal::Limit)
    );
    assert_eq!(store.position(), request.before_position());
    assert!(
        store
            .persist_claim(&request, &run)
            .unwrap()
            .activation
            .is_some()
    );
}
