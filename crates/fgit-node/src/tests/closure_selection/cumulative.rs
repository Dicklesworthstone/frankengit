//! Layout 6 commits cumulative admission membership in its latest RCR. These
//! counters isolate that projection from independent delivery/outcome replay.

use super::*;

const CUMULATIVE: RootLayoutVersion = RootLayoutVersion::AuthorityBoundObjectClosureMerkleV2;

fn config(scratch: &ScratchDirectory, format: GitHashAlgorithm) -> NodeConfig {
    test_config(scratch.path().to_path_buf())
        .with_object_format(format)
        .with_root_layout(CUMULATIVE)
}

fn batch_key(selected: &MaterializedAdmission) -> ImmutableKey {
    body_key_for_id(
        selected
            .basis()
            .body()
            .decision_tail_id
            .unwrap()
            .as_internal_object_id(),
    )
    .unwrap()
}

fn configuration_key(root: Digest) -> ImmutableKey {
    body_key_for_id(&fgit_types::InternalObjectId::new(
        root.algorithm(),
        IdentityDomain::RepositoryConfiguration.domain_tag(),
        fgit_types::CANONICAL_CODEC_VERSION,
        *root.bytes(),
    ))
    .unwrap()
}

fn try_project(
    materializer: &DurableAdmissionMaterializer,
    node: &OneNode,
    current: &MaterializedAdmission,
    store: &Observe<'_>,
) -> Result<AuthoritySelectedClosure, AdmissionMaterializationRefusal> {
    let request = node.request_context();
    let prefix = materializer.closure_prefix_for(
        store.instance_id(),
        current.authenticated(),
        current.basis(),
    )?;
    let refs = CanonicalRefState::new(current.snapshot().refs.clone());
    node.runtime().block_on(async {
        let cancelled = || request.authority().checkpoint().is_err();
        let selection = crate::closure_selection::select_in(
            store,
            request.authority(),
            current.basis(),
            &refs,
            prefix,
            Some(current.root_layout()),
            &cancelled,
        )
        .await?;
        selection
            .materialize_in(
                store,
                request.authority(),
                node.repository_id(),
                current.root_layout(),
                &cancelled,
            )
            .await
            .map(|(closure, _, _)| closure)
    })
}

fn assert_membership(actual: &AuthoritySelectedClosure, expected: &AuthoritySelectedClosure) {
    assert_eq!(actual.root(), expected.root());
    assert_eq!(actual.closure(), expected.closure());
}

#[test]
fn cold_cumulative_selection_reads_one_committed_set_as_history_grows_and_after_reopen() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let node_config = config(&scratch, format);
        let (node, _) = OneNode::init(node_config.clone()).unwrap();
        let mut objects = BTreeSet::new();
        let mut prior_batch = None;
        let warm = cache();
        for index in 0..12 {
            objects.insert(add(&node, index));
            if ![0, 3, 11].contains(&index) {
                continue;
            }
            let current = selected(&cache(), &node, &node.authority).unwrap();
            let oracle = original_walk(&node, &current);
            let reads = Observe {
                target: prior_batch.clone(),
                fault: Fault::Missing,
                ..Observe::new(&node)
            };
            let cold = try_project(&cache(), &node, &current, &reads).unwrap();
            assert_membership(&cold, &oracle);
            assert_eq!(cold.closure().objects(), &objects);
            assert_eq!(reads.history_reads(), 1, "one latest committed batch");
            assert_eq!(reads.closure_reads(), 1, "one cumulative closure frame");
            assert_eq!(
                cold.source(),
                ClosureSelectionSource::RepositoryCommit(
                    current.basis().body().latest_committed_rcr_id.unwrap()
                ),
                "provenance counts the selected body, not historical transactions"
            );
            if let Some(old) = &prior_batch {
                assert!(!reads.reads.lock().unwrap().contains(old));
                assert!(matches!(
                    oracle.source(),
                    ClosureSelectionSource::CumulativeHistory { united_roots, .. }
                        if united_roots == index + 1
                ));
            }
            let warm_reads = Observe::new(&node);
            assert_eq!(project(&warm, &node, &current, &warm_reads), cold);
            assert_eq!(warm_reads.history_reads(), 1);
            assert_eq!(warm_reads.closure_reads(), 1);
            selected(&warm, &node, &node.authority).unwrap();
            prior_batch = Some(batch_key(&current));
        }
        let expected = selected(&cache(), &node, &node.authority).unwrap();
        let expected = expected.selected_closure().clone();
        node.shutdown().unwrap();

        let reopened = OneNode::open_existing(node_config).unwrap();
        let current = selected(&cache(), &reopened, &reopened.authority).unwrap();
        let reads = Observe::new(&reopened);
        assert_eq!(project(&cache(), &reopened, &current, &reads), expected);
        assert_eq!(reads.history_reads(), 1);
        assert_eq!(reads.closure_reads(), 1);
        reopened.shutdown().unwrap();
    }
}

#[test]
fn cumulative_anchor_retains_deleted_objects_and_excludes_staged_uncommitted_records() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(config(&scratch, GitHashAlgorithm::Sha256)).unwrap();
    let first = add(&node, 0);
    let second = add(&node, 1);
    assert!(matches!(
        update(
            &node,
            "delete-first",
            "refs/tags/closure-0",
            first,
            zero(&node)
        ),
        DecisionOutcome::Committed { .. }
    ));
    let current = selected(&cache(), &node, &node.authority).unwrap();
    let uncommitted = put_object(
        &node,
        fgit_git_object::ObjectType::Blob,
        b"staging is not publication".to_vec(),
    );
    let request = node.request_context();
    let closure = PermittedObjectClosure::new(BTreeSet::from([first, second, uncommitted]));
    let root = node
        .runtime()
        .block_on(
            node.admission_materializer
                .stage_permitted_object_closure_for_layout_in(
                    &node.authority,
                    request.authority(),
                    node.repository_id(),
                    CUMULATIVE,
                    closure,
                ),
        )
        .unwrap();
    let mut candidate = current.latest_committed_rcr().unwrap().clone();
    candidate.object_closure_root = root;
    let key = body_key(IdentityDomain::RepositoryCommitRecord, &candidate).unwrap();
    node.runtime()
        .block_on(AsyncAuthorityStore::put_if_absent(
            &node.authority,
            request.authority(),
            &key,
            &fgit_codec::encode_body(&candidate).unwrap(),
        ))
        .unwrap();
    let reads = Observe::new(&node);
    let actual = project(&cache(), &node, &current, &reads);
    assert_membership(&actual, &original_walk(&node, &current));
    assert_eq!(actual.closure().objects(), &BTreeSet::from([first, second]));
    assert!(!reads.reads.lock().unwrap().contains(&key));
    assert!(!reads.reads.lock().unwrap().contains(
        &admission_immutable_key(ADMISSION_CLOSURE_KEY_PREFIX, node.repository_id(), root).unwrap()
    ));
    node.shutdown().unwrap();
}

#[test]
fn refusal_and_checkpoint_suffixes_remain_authenticated_before_the_cumulative_anchor() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(config(&scratch, GitHashAlgorithm::Sha1)).unwrap();
    let first = add(&node, 0);
    let old = selected(&cache(), &node, &node.authority).unwrap();
    add(&node, 1);
    let committed = selected(&cache(), &node, &node.authority).unwrap();
    for name in ["refusal-before", "refusal-after"] {
        assert!(matches!(
            update(&node, name, "refs/tags/closure-0", zero(&node), first),
            DecisionOutcome::Refused { .. }
        ));
        if name == "refusal-before" {
            let current = selected(&cache(), &node, &node.authority).unwrap();
            let request = node.request_context();
            let frozen = node
                .runtime()
                .block_on(freeze_capsule_async(
                    &node.authority,
                    request.authority(),
                    &CryptoBodyIdentity,
                    current.authenticated().receipt(),
                    None,
                    CapsuleClosure {
                        object_closure_root: current.selected_closure().root(),
                        segment_manifest_root: digest_of(0xc4),
                        backup_profile: BackupProfile::DecisionHistoryOnly,
                    },
                ))
                .unwrap();
            node.runtime()
                .block_on(activate_frozen_capsule_async(
                    &node.authority,
                    request.authority(),
                    current.authenticated().receipt(),
                    &frozen,
                ))
                .unwrap();
        }
    }
    let current = selected(&cache(), &node, &node.authority).unwrap();
    let capsule = body_key_for_id(
        current
            .basis()
            .body()
            .last_checkpoint_id
            .unwrap()
            .as_internal_object_id(),
    )
    .unwrap();
    let reads = Observe {
        target: Some(batch_key(&old)),
        fault: Fault::Corrupt,
        ..Observe::new(&node)
    };
    let actual = try_project(&cache(), &node, &current, &reads).unwrap();
    assert_membership(&actual, &original_walk(&node, &current));
    assert_eq!(
        reads.history_reads(),
        3,
        "two refusals and the latest commit"
    );
    assert_eq!(reads.closure_reads(), 1);
    assert!(reads.reads.lock().unwrap().contains(&capsule));
    for key in [batch_key(&current), capsule, batch_key(&committed)] {
        for fault in [Fault::Missing, Fault::Corrupt, Fault::Cancel] {
            let faulty = Observe {
                target: Some(key.clone()),
                fault,
                ..Observe::new(&node)
            };
            assert!(try_project(&cache(), &node, &current, &faulty).is_err());
            assert_eq!(
                faulty.closure_reads(),
                0,
                "suffix verification precedes body reads"
            );
        }
    }
    node.shutdown().unwrap();
}

#[test]
fn bad_latest_cumulative_evidence_never_falls_back_or_replaces_a_verified_cache() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(config(&scratch, GitHashAlgorithm::Sha1)).unwrap();
    add(&node, 0);
    let request = node.request_context();
    node.runtime()
        .block_on(node.checkpoint_outcomes_in(
            &request,
            crate::outcome_checkpoint::OutcomeCheckpointLimits::default(),
        ))
        .unwrap();
    let materializer = cache();
    let before = selected(&materializer, &node, &node.authority).unwrap();
    add(&node, 1);
    let current = selected(&cache(), &node, &node.authority).unwrap();
    let key = admission_immutable_key(
        ADMISSION_CLOSURE_KEY_PREFIX,
        node.repository_id(),
        current.latest_committed_rcr().unwrap().object_closure_root,
    )
    .unwrap();
    for fault in [
        Fault::Missing,
        Fault::Corrupt,
        Fault::WrongClosure,
        Fault::Cancel,
    ] {
        let faulty = Observe {
            target: Some(key.clone()),
            fault,
            ..Observe::new(&node)
        };
        assert!(selected(&materializer, &node, &faulty).is_err());
        assert_eq!(
            faulty.closure_reads(),
            1,
            "no fallback to the older capsule or prefix"
        );
        assert_eq!(
            materializer
                .materialized
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .basis,
            *before.basis()
        );
    }
    let tampered_record = Observe {
        target: Some(batch_key(&current)),
        fault: Fault::WrongBatch,
        ..Observe::new(&node)
    };
    assert!(matches!(
        try_project(&cache(), &node, &current, &tampered_record),
        Err(AdmissionMaterializationRefusal::DecisionHistory(_))
    ));
    assert_eq!(tampered_record.closure_reads(), 0);
    assert_eq!(
        selected(&materializer, &node, &node.authority)
            .unwrap()
            .selected_closure(),
        current.selected_closure()
    );
    node.shutdown().unwrap();
}

#[test]
fn pre_cumulative_layouts_keep_the_complete_per_decision_union() {
    for layout in [
        RootLayoutVersion::LegacyWholeBody,
        RootLayoutVersion::RefStateMerkleV2,
        RootLayoutVersion::RefStateAndObjectClosureMerkleV2,
    ] {
        let scratch = ScratchDirectory::new();
        let (node, _) =
            OneNode::init(test_config(scratch.path().to_path_buf()).with_root_layout(layout))
                .unwrap();
        for index in 0..4 {
            add(&node, index);
        }
        let current = selected(&cache(), &node, &node.authority).unwrap();
        let reads = Observe::new(&node);
        assert_eq!(
            project(&cache(), &node, &current, &reads),
            original_walk(&node, &current)
        );
        assert_eq!(reads.history_reads(), 4);
        assert_eq!(reads.closure_reads(), 4);
        node.shutdown().unwrap();
    }
}

#[test]
fn current_ref_and_configuration_authentication_still_precede_closure_reads() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(config(&scratch, GitHashAlgorithm::Sha1)).unwrap();
    add(&node, 0);
    let old = selected(&cache(), &node, &node.authority).unwrap();
    add(&node, 1);
    let current = selected(&cache(), &node, &node.authority).unwrap();
    let refs = Observe {
        target: Some(
            admission_immutable_key(
                ADMISSION_REF_STATE_KEY_PREFIX,
                node.repository_id(),
                current.basis().body().ref_root,
            )
            .unwrap(),
        ),
        fault: Fault::WrongRefState,
        ..Observe::new(&node)
    };
    assert!(matches!(
        selected(&cache(), &node, &refs),
        Err(AdmissionMaterializationRefusal::CanonicalRoot(_))
    ));
    assert_eq!(refs.closure_reads(), 0);
    for fault in [Fault::Missing, Fault::WrongConfiguration] {
        let bad_config = Observe {
            target: Some(configuration_key(current.basis().body().configuration_root)),
            fault,
            ..Observe::new(&node)
        };
        let error = selected(&cache(), &node, &bad_config).unwrap_err();
        match fault {
            Fault::Missing => assert!(matches!(
                error,
                AdmissionMaterializationRefusal::DecisionHistory(_)
            )),
            Fault::WrongConfiguration => assert!(matches!(
                error,
                AdmissionMaterializationRefusal::SelectedCommitStateMismatch {
                    field: "configuration_root"
                }
            )),
            _ => unreachable!(),
        }
        assert_eq!(
            bad_config.history_reads(),
            2,
            "unverified layout cannot shorten replay"
        );
        assert_eq!(bad_config.closure_reads(), 0);
        let bad_history_and_config = Observe {
            target: Some(configuration_key(current.basis().body().configuration_root)),
            fault,
            second_target: Some(batch_key(&old)),
            second_fault: Fault::Corrupt,
            ..Observe::new(&node)
        };
        assert!(
            matches!(
                selected(&cache(), &node, &bad_history_and_config),
                Err(AdmissionMaterializationRefusal::DecisionHistory(error))
                    if matches!(*error, fgit_authority::OutcomeFailure::Codec(_))
            ),
            "older structural history failure retains precedence over configuration failure"
        );
    }
    node.shutdown().unwrap();
}

#[test]
fn publication_basis_layout_is_resolved_by_exact_identity_without_reinterpreting_older_roots() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(config(&scratch, GitHashAlgorithm::Sha1)).unwrap();
    for layout in [RootLayoutVersion::LegacyWholeBody, CUMULATIVE] {
        let request = node.request_context();
        let root = node
            .runtime()
            .block_on(fgit_authority::stage_repository_configuration_async(
                &node.authority,
                request.authority(),
                &fgit_codec::RepositoryConfigurationBody {
                    root_layout: layout,
                    object_format: node.object_format(),
                    hidden_ref_rules: Vec::new(),
                },
            ))
            .unwrap();
        let reads = Observe::new(&node);
        let selected_layout = node
            .runtime()
            .block_on(crate::closure_selection::read_publication_layout_in(
                &reads,
                request.authority(),
                &root,
                &|| false,
            ))
            .unwrap();
        assert_eq!(selected_layout, layout);
        assert_eq!(
            selected_layout.commits_authority_object_closure_merkle(),
            layout == CUMULATIVE
        );
        assert_eq!(reads.reads.lock().unwrap().len(), 1);
        for fault in [Fault::Missing, Fault::WrongConfiguration, Fault::Cancel] {
            let request = node.request_context();
            let reads = Observe {
                target: Some(configuration_key(root)),
                fault,
                ..Observe::new(&node)
            };
            assert!(
                node.runtime()
                    .block_on(crate::closure_selection::read_publication_layout_in(
                        &reads,
                        request.authority(),
                        &root,
                        &|| request.authority().checkpoint().is_err(),
                    ))
                    .is_err()
            );
        }
    }
    node.shutdown().unwrap();
}

#[test]
fn suffix_replay_keeps_the_existing_edge_bound_and_cancellation_before_io() {
    let scratch = ScratchDirectory::new();
    let (node, _) = OneNode::init(config(&scratch, GitHashAlgorithm::Sha1)).unwrap();
    let first = add(&node, 0);
    assert!(matches!(
        update(
            &node,
            "bounded-refusal",
            "refs/tags/closure-0",
            zero(&node),
            first
        ),
        DecisionOutcome::Refused { .. }
    ));
    let current = selected(&cache(), &node, &node.authority).unwrap();
    let request = node.request_context();
    let reads = Observe::new(&node);
    let mut walked = fgit_authority::MAX_REPLAY_BATCHES;
    assert!(matches!(
        node.runtime().block_on(crate::capsule_history::predecessor_in(
            &reads, request.authority(), current.basis().body(), &mut walked, &|| false,
        )),
        Err(AdmissionMaterializationRefusal::DecisionHistory(error))
            if matches!(*error, fgit_authority::OutcomeFailure::ReplayBoundExceeded { limit }
                if limit == fgit_authority::MAX_REPLAY_BATCHES)
    ));
    assert!(reads.reads.lock().unwrap().is_empty());
    walked -= 1;
    let predecessor = match node
        .runtime()
        .block_on(crate::capsule_history::predecessor_in(
            &reads,
            request.authority(),
            current.basis().body(),
            &mut walked,
            &|| false,
        ))
        .unwrap()
    {
        crate::capsule_history::HistoryStep::Decision { predecessor, batch } => {
            assert!(batch.committed_rcrs.is_empty());
            predecessor
        }
        _ => panic!("the suffix is a real refusal-only decision"),
    };
    assert_eq!(walked, fgit_authority::MAX_REPLAY_BATCHES);
    let count = reads.reads.lock().unwrap().len();
    assert!(
        node.runtime()
            .block_on(crate::capsule_history::predecessor_in(
                &reads,
                request.authority(),
                predecessor.body(),
                &mut walked,
                &|| false,
            ))
            .is_err()
    );
    assert_eq!(reads.reads.lock().unwrap().len(), count);
    walked = 0;
    assert!(matches!(
        node.runtime()
            .block_on(crate::capsule_history::predecessor_in(
                &reads,
                request.authority(),
                current.basis().body(),
                &mut walked,
                &|| true,
            )),
        Err(AdmissionMaterializationRefusal::Cancelled)
    ));
    assert_eq!(reads.reads.lock().unwrap().len(), count);
    node.shutdown().unwrap();
}
