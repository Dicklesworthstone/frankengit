//! Guarded successors preserve cold canonical bytes and restore local state.

use super::*;
use crate::ref_staging::RefStateInput;

const LAYOUTS: [RootLayoutVersion; 6] = [
    RootLayoutVersion::LegacyWholeBody,
    RootLayoutVersion::RefStateMerkleV1,
    RootLayoutVersion::RefStateAndObjectClosureMerkleV1,
    RootLayoutVersion::RefStateMerkleV2,
    RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
    RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2,
];

fn name(value: &str) -> RefName {
    RefName::try_new(value.as_bytes()).unwrap()
}

fn object(format: GitHashAlgorithm, byte: u8) -> GitOid {
    match format {
        GitHashAlgorithm::Sha1 => GitOid::Sha1(fgit_types::GitOidSha1::from_bytes([byte; 20])),
        GitHashAlgorithm::Sha256 => {
            GitOid::Sha256(fgit_types::GitOidSha256::from_bytes([byte; 32]))
        }
    }
}

fn initial(format: GitHashAlgorithm) -> CanonicalRefState {
    let mut refs: BTreeMap<_, _> = (0..1024)
        .map(|index| {
            (
                name(&format!("refs/tags/inherited-{index}")),
                object(format, 1),
            )
        })
        .collect();
    refs.insert(name("refs/heads/main"), object(format, 1));
    refs.insert(name("refs/heads/pivot"), object(format, 1));
    refs.insert(
        RefName::try_new(b"refs/tags/\xff").unwrap(),
        object(format, 1),
    );
    CanonicalRefState::new_with_head_target(refs, name("refs/heads/main")).unwrap()
}

fn input_closure(format: GitHashAlgorithm) -> ValidatedClosure {
    let closure = PermittedObjectClosure::new((1..=3).map(|byte| object(format, byte)).collect());
    ValidatedClosure {
        object_closure_root: permitted_object_closure_root(&closure).unwrap(),
        objects: closure.into_objects(),
    }
}

fn basis(
    context: &AdmissionContext,
    state: &CanonicalRefState,
    layout: RootLayoutVersion,
) -> PublicationBasis {
    let mut head = genesis(context);
    head.ref_root = ref_state_root(layout, state).unwrap();
    let store = MemoryAuthorityStore::new(StoreInstanceId::from_raw(91));
    initialize_repository(&store, &context.head_key, &head).unwrap();
    read_basis(&store, &context.head_key).unwrap().0
}

fn folded(
    context: &AdmissionContext,
    basis: &PublicationBasis,
    current: &CanonicalRefState,
    closure: &ValidatedClosure,
    changes: &[(&str, Option<u8>)],
    ordinal: u8,
) -> (TransactionRequest, TransactionFoldReport, CommitEvidence) {
    let commands = changes
        .iter()
        .map(|(reference, proposed)| {
            let name = name(reference);
            let expected_old = current.refs().get(&name).copied().map_or(
                fgit_authority::ExpectedOld::Absent,
                fgit_authority::ExpectedOld::Exactly,
            );
            fgit_authority::RefCommand {
                name,
                expected_old,
                proposed_new: proposed.map_or(fgit_authority::ProposedNew::Delete, |byte| {
                    fgit_authority::ProposedNew::Update(object(context.object_format, byte))
                }),
                force: true,
            }
        })
        .collect();
    let lowered = LoweredRequest {
        semantic: fgit_authority::SemanticRequest::build(
            RECEIVE_ADMISSION_SCHEMA,
            context.object_format,
            changes.len() > 1,
            commands,
            Vec::new(),
            Vec::new(),
        )
        .unwrap(),
        idempotency_key: IdempotencyKey::new(vec![ordinal]).unwrap(),
        pre_fold_refusal: None,
    };
    let request = model_request(
        context,
        &lowered.semantic,
        derive_tx_id(context, &lowered).unwrap(),
        closure,
    )
    .unwrap();
    let snapshot = AdmissionSnapshot {
        refs: current.refs().clone(),
        head_target: current.head_target().cloned(),
        ..AdmissionSnapshot::default()
    };
    let fold = IntentEvaluator::new().evaluate(snapshot.as_fold_basis(), &request);
    assert!(
        fold.effects().is_some(),
        "the fixture must reach canonical ref validation"
    );
    let mut evidence = CanonicalFixtureEvidence
        .commit_evidence(basis, &request, &fold)
        .unwrap();
    evidence.policy_decision_root = digest(ordinal);
    (request, fold, evidence)
}

#[test]
fn borrowed_successors_match_cold_frames_roots_and_records_under_every_layout() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let context = AdmissionContext {
            object_format: format,
            ..context()
        };
        let closure = input_closure(format);
        let inherited =
            PermittedObjectClosure::new(BTreeSet::from([object(format, 1), object(format, 4)]));
        for layout in LAYOUTS {
            let mut current = initial(format);
            let mut preparation_open = false;
            let basis = basis(&context, &current, layout);
            let mut reusable = None;
            let cases = [
                (vec![("refs/tags/repeated", Some(2))], None),
                (vec![("refs/tags/repeated", Some(3))], None),
                (vec![("refs/tags/repeated", None)], None),
                (vec![("refs/tags/repeated", Some(2))], None),
                (
                    vec![
                        ("refs/heads/pivot", None),
                        ("refs/heads/pivot/child", Some(2)),
                    ],
                    None,
                ),
                (
                    vec![
                        ("refs/heads/pivot/child", None),
                        ("refs/heads/pivot", Some(3)),
                    ],
                    None,
                ),
                (
                    vec![("refs/heads/pivot/child", Some(2))],
                    Some(RefusalCode::RefNameConflict),
                ),
                (
                    vec![("refs/heads/main", None)],
                    Some(RefusalCode::ProtectedRefTransitionDenied),
                ),
                (vec![("refs/tags/absent", None)], None),
                (vec![("refs/tags/after-refusal", Some(3))], None),
            ];
            for (index, (changes, refusal)) in cases.into_iter().enumerate() {
                let (request, fold, evidence) = folded(
                    &context,
                    &basis,
                    &current,
                    &closure,
                    &changes,
                    u8::try_from(index + 1).unwrap(),
                );
                let before = encode_body(&current).unwrap();
                let cold = prepare_canonical_commit_for_layout_reusing_closure(
                    &basis,
                    &request,
                    &fold,
                    &closure,
                    current.clone(),
                    layout,
                    Some(&inherited),
                    evidence,
                    None,
                );
                let warm = prepare_canonical_commit_from_ref_state(
                    &basis,
                    &request,
                    &fold,
                    &closure,
                    RefStateInput::Borrowed(&mut current, Some(&mut preparation_open)),
                    layout,
                    Some(&inherited),
                    evidence,
                    reusable.take(),
                );
                let next = match (cold, warm) {
                    (Ok(mut cold), Ok(mut warm)) => {
                        assert_eq!(refusal, None);
                        assert_eq!(warm.next_ref_state(), cold.next_ref_state());
                        assert_eq!(warm.ref_root(), cold.ref_root());
                        assert_eq!(
                            warm.ref_state_frame().unwrap(),
                            cold.ref_state_frame().unwrap()
                        );
                        assert_eq!(warm.object_closure_root(), cold.object_closure_root());
                        assert_eq!(
                            warm.object_closure_frame().unwrap(),
                            cold.object_closure_frame().unwrap()
                        );
                        let next = cold.next_ref_state().clone();
                        let expected = cold.into_materialization();
                        let (actual, closure) = warm.into_materialization_and_closure();
                        assert_eq!(actual.roots, expected.roots);
                        assert_eq!(
                            encode_body(&actual.record).unwrap(),
                            encode_body(&expected.record).unwrap()
                        );
                        reusable = Some(closure);
                        Some(next)
                    }
                    (Err(expected), Err(actual)) => {
                        assert_eq!(actual, expected);
                        assert_eq!(Some(actual), refusal);
                        None
                    }
                    _ => panic!("borrowed preparation diverged from the cold owned oracle"),
                };
                assert!(!preparation_open);
                assert_eq!(
                    encode_body(&current).unwrap(),
                    before,
                    "preparation must restore its basis"
                );
                // Only accepted effects advance the next command's state.
                if let Some(next) = next {
                    current = next;
                }
            }
        }
    }
}

#[test]
fn a_refusal_after_ref_mutation_restores_exact_state_and_allows_retry() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let context = AdmissionContext {
            object_format: format,
            ..context()
        };
        let valid = input_closure(format);
        for layout in LAYOUTS {
            let mut current = initial(format);
            let mut preparation_open = false;
            let basis = basis(&context, &current, layout);
            let (request, fold, evidence) = folded(
                &context,
                &basis,
                &current,
                &valid,
                &[
                    ("refs/heads/pivot", None),
                    ("refs/heads/pivot/child", Some(2)),
                    ("refs/tags/inherited-500", Some(3)),
                ],
                99,
            );
            let before = encode_body(&current).unwrap();
            let mut invalid = valid.clone();
            invalid.object_closure_root = digest(99);
            assert_eq!(
                prepare_canonical_commit_from_ref_state(
                    &basis,
                    &request,
                    &fold,
                    &invalid,
                    RefStateInput::Borrowed(&mut current, Some(&mut preparation_open)),
                    layout,
                    None,
                    evidence,
                    None,
                )
                .unwrap_err(),
                RefusalCode::ObjectClosureIncomplete,
            );
            assert!(!preparation_open);
            assert_eq!(encode_body(&current).unwrap(), before);
            let expected = prepare_canonical_commit_for_layout_reusing_closure(
                &basis,
                &request,
                &fold,
                &valid,
                current.clone(),
                layout,
                None,
                evidence,
                None,
            )
            .unwrap();
            let retried = prepare_canonical_commit_from_ref_state(
                &basis,
                &request,
                &fold,
                &valid,
                RefStateInput::Borrowed(&mut current, Some(&mut preparation_open)),
                layout,
                None,
                evidence,
                None,
            )
            .unwrap();
            assert_eq!(
                retried.ref_state_frame().unwrap(),
                expected.ref_state_frame().unwrap()
            );
            assert_eq!(
                retried.into_materialization(),
                expected.into_materialization()
            );
            assert!(!preparation_open);
            assert_eq!(encode_body(&current).unwrap(), before);
        }
    }
}

#[test]
fn dropping_a_suspended_materializer_restores_the_borrowed_map() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let context = AdmissionContext {
            object_format: format,
            ..context()
        };
        let closure = input_closure(format);
        let layout = RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2;
        let mut current = initial(format);
        let mut preparation_open = false;
        let basis = basis(&context, &current, layout);
        let (request, fold, evidence) = folded(
            &context,
            &basis,
            &current,
            &closure,
            &[
                ("refs/heads/pivot", None),
                ("refs/heads/pivot/child", Some(2)),
                ("refs/tags/inherited-500", Some(3)),
            ],
            100,
        );
        let before = encode_body(&current).unwrap();
        let expected = prepare_canonical_commit_for_layout_reusing_closure(
            &basis,
            &request,
            &fold,
            &closure,
            current.clone(),
            layout,
            None,
            evidence,
            None,
        )
        .unwrap();
        let mut suspended = Box::pin(async {
            let prepared = prepare_canonical_commit_from_ref_state(
                &basis,
                &request,
                &fold,
                &closure,
                RefStateInput::Borrowed(&mut current, Some(&mut preparation_open)),
                layout,
                None,
                evidence,
                None,
            )
            .unwrap();
            assert_eq!(
                prepared.ref_state_frame().unwrap(),
                expected.ref_state_frame().unwrap()
            );
            // Retain the real preparation across a pending storage future. This
            // exercises local restoration only; no storage abort is inferred.
            std::future::pending::<()>().await;
            drop(prepared);
        });
        let mut task = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            suspended.as_mut().poll(&mut task),
            std::task::Poll::Pending
        ));
        drop(suspended);
        assert!(!preparation_open);
        assert_eq!(encode_body(&current).unwrap(), before);
        let retried = prepare_canonical_commit_from_ref_state(
            &basis,
            &request,
            &fold,
            &closure,
            RefStateInput::Borrowed(&mut current, Some(&mut preparation_open)),
            layout,
            None,
            evidence,
            None,
        )
        .unwrap();
        assert_eq!(
            retried.into_materialization(),
            expected.into_materialization()
        );
        assert!(!preparation_open);
        assert_eq!(encode_body(&current).unwrap(), before);
    }
}
