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

#[test]
fn uxo2_exceeding_65536_decision_batches_refuses_legacy_walk_and_selects_in_o1_under_layout6() {
    use std::time::Instant;

    struct SyntheticHistoryOverlay<'a> {
        node: &'a OneNode,
        overlay: BTreeMap<ImmutableKey, Vec<u8>>,
        reads: Mutex<Vec<ImmutableKey>>,
    }

    impl<'a> SyntheticHistoryOverlay<'a> {
        const fn new(node: &'a OneNode) -> Self {
            Self {
                node,
                overlay: BTreeMap::new(),
                reads: Mutex::new(Vec::new()),
            }
        }

        fn reset_reads(&self) {
            self.reads.lock().unwrap().clear();
        }

        fn count_domain(&self, domain: &[u8]) -> usize {
            self.reads
                .lock()
                .unwrap()
                .iter()
                .filter(|key| {
                    key.as_bytes()
                        .windows(domain.len())
                        .any(|window| window == domain)
                })
                .count()
        }

        fn history_reads(&self) -> usize {
            self.count_domain(b"frankengit/decision-batch/v1")
        }

        fn closure_reads(&self) -> usize {
            self.count_domain(ADMISSION_CLOSURE_KEY_PREFIX)
        }
    }

    impl AsyncAuthorityStore for SyntheticHistoryOverlay<'_> {
        type Context = FsqliteCx;

        fn instance_id(&self) -> StoreInstanceId {
            AsyncAuthorityStore::instance_id(&self.node.authority)
        }

        fn limits(&self) -> AuthorityLimits {
            AsyncAuthorityStore::limits(&self.node.authority)
        }

        async fn read_immutable(
            &self,
            cx: &FsqliteCx,
            key: &ImmutableKey,
        ) -> Result<ImmutableRead, AuthorityFailure> {
            self.reads.lock().unwrap().push(key.clone());
            if let Some(bytes) = self.overlay.get(key) {
                return Ok(ImmutableRead::Present(bytes.clone()));
            }
            AsyncAuthorityStore::read_immutable(&self.node.authority, cx, key).await
        }

        async fn put_if_absent(
            &self,
            cx: &FsqliteCx,
            key: &ImmutableKey,
            body: &[u8],
        ) -> Result<PutOutcome, AuthorityFailure> {
            AsyncAuthorityStore::put_if_absent(&self.node.authority, cx, key, body).await
        }

        async fn initialize_head(
            &self,
            cx: &FsqliteCx,
            key: &HeadKey,
            generation: HeadGeneration,
            body: &[u8],
        ) -> Result<HeadInit, AuthorityFailure> {
            AsyncAuthorityStore::initialize_head(&self.node.authority, cx, key, generation, body)
                .await
        }

        async fn read_head(
            &self,
            cx: &FsqliteCx,
            key: &HeadKey,
        ) -> Result<HeadRead, AuthorityFailure> {
            AsyncAuthorityStore::read_head(&self.node.authority, cx, key).await
        }

        async fn compare_exchange_head(
            &self,
            cx: &FsqliteCx,
            key: &HeadKey,
            expected: AuthorityVersionToken,
            generation: HeadGeneration,
            body: &[u8],
        ) -> Result<CasOutcome, AuthorityFailure> {
            AsyncAuthorityStore::compare_exchange_head(
                &self.node.authority,
                cx,
                key,
                expected,
                generation,
                body,
            )
            .await
        }

        async fn authenticate_head_receipt(
            &self,
            cx: &FsqliteCx,
            receipt: &HeadReadReceipt,
        ) -> Result<AuthenticatedHead, AuthorityFailure> {
            AsyncAuthorityStore::authenticate_head_receipt(&self.node.authority, cx, receipt).await
        }
    }

    fn build_synthetic_chain<'a>(
        node: &'a OneNode,
        seed: &MaterializedAdmission,
        target_batches: usize,
    ) -> (
        SyntheticHistoryOverlay<'a>,
        BTreeMap<usize, PublicationBasis>,
    ) {
        let mut store = SyntheticHistoryOverlay::new(node);
        let request = node.request_context();
        let ImmutableRead::Present(seed_batch_bytes) = node
            .runtime()
            .block_on(AsyncAuthorityStore::read_immutable(
                &node.authority,
                request.authority(),
                &batch_key(seed),
            ))
            .unwrap()
        else {
            panic!("seed batch must exist");
        };
        let template_batch: fgit_codec::RepositoryDecisionBatchBody =
            decode_body(&seed_batch_bytes, fgit_codec::DecodeLimits::DEFAULT).unwrap();

        let mut prev_basis = seed.basis().clone();
        let mut prev_decision_seq = prev_basis.body().latest_decision_sequence.unwrap();
        let mut prev_repo_seq = prev_basis.body().latest_repository_sequence.unwrap();
        let mut prev_rcr_id = prev_basis.body().latest_committed_rcr_id;

        let mut milestones = BTreeMap::new();
        for step in 2..=target_batches {
            let next_decision_seq = prev_decision_seq.next().unwrap();
            let next_repo_seq = prev_repo_seq.next().unwrap();
            let tx_digest = fgit_crypto::sha256_digest(&u64::try_from(step).unwrap().to_be_bytes());
            let tx_id = TxId::from_digest(
                fgit_types::DigestAlgorithmId::try_new(2).unwrap(),
                fgit_types::CANONICAL_CODEC_VERSION,
                fgit_types::DigestBytes::try_new(&tx_digest).unwrap(),
            );

            let mut batch = template_batch.clone();
            batch.predecessor_head_id = prev_basis.id();
            batch.predecessor_head_generation = prev_basis.body().generation;
            batch.first_decision_sequence = next_decision_seq;
            batch.decisions[0].tx_id = tx_id;
            batch.decisions[0].decision_sequence = next_decision_seq;
            batch.committed_rcrs[0].tx_id = tx_id;
            batch.committed_rcrs[0].repository_sequence = next_repo_seq;
            batch.committed_rcrs[0].parent_rcr_id = prev_rcr_id;
            // The decision names the record that it committed, as in a real batch.
            let rcr_id = crate::repository_commit_id(&batch.committed_rcrs[0]).unwrap();
            batch.decisions[0].outcome = DecisionOutcome::Committed {
                repository_commit_id: rcr_id,
            };
            batch.batch_evidence_root = fgit_chronicle::batch_evidence_root(&batch).unwrap();

            let batch_id = fgit_authority::decision_batch_identity(&batch).unwrap();
            let batch_bytes = fgit_codec::encode_body(&batch).unwrap();
            store.overlay.insert(
                body_key_for_id(batch_id.as_internal_object_id()).unwrap(),
                batch_bytes,
            );

            let mut next_head = prev_basis.body().clone();
            next_head.generation = prev_basis.body().generation.next().unwrap();
            next_head.predecessor_head_id = Some(prev_basis.id());
            next_head.decision_tail_id = Some(batch_id);
            next_head.latest_decision_sequence = Some(next_decision_seq);
            next_head.latest_committed_rcr_id = Some(rcr_id);
            next_head.latest_repository_sequence = Some(next_repo_seq);
            let next_head_id = authority_head_id(&next_head).unwrap();
            let next_head_bytes = fgit_codec::encode_body(&next_head).unwrap();
            store.overlay.insert(
                body_key_for_id(next_head_id.as_internal_object_id()).unwrap(),
                next_head_bytes,
            );

            prev_basis = PublicationBasis::new(next_head_id, next_head);
            prev_decision_seq = next_decision_seq;
            prev_repo_seq = next_repo_seq;
            prev_rcr_id = Some(rcr_id);
            if matches!(step, 10 | 1_000 | 10_000 | 65_537 | 70_000) {
                milestones.insert(step, prev_basis.clone());
            }
        }
        (store, milestones)
    }

    // 1. Planted negative (AC 2): an uncheckpointed LegacyWholeBody history past
    //    65,536 decision batches MUST refuse with ReplayBoundExceeded { limit: 65_536 }.
    {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(
            test_config(scratch.path().to_path_buf())
                .with_root_layout(RootLayoutVersion::LegacyWholeBody),
        )
        .unwrap();
        let _ = add(&node, 0);
        let seed = selected(&cache(), &node, &node.authority).unwrap();
        let refs = CanonicalRefState::new(seed.snapshot().refs.clone());
        let (store, milestones) = build_synthetic_chain(&node, &seed, 65_537);
        let basis_over_cliff = &milestones[&65_537];
        // The limit of a command, as `fg` uses it: a debug build needs more than
        // the 15 s of a single database request to walk this history.
        let request = node.command_request_context(None);
        let err = match node.runtime().block_on(crate::closure_selection::select_in(
            &store,
            request.authority(),
            basis_over_cliff,
            &refs,
            None,
            Some(RootLayoutVersion::LegacyWholeBody),
            &|| false,
        )) {
            Ok(_) => panic!("expected ReplayBoundExceeded at 65,537 uncheckpointed legacy batches"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err,
                AdmissionMaterializationRefusal::DecisionHistory(ref inner)
                    if matches!(
                        **inner,
                        fgit_authority::OutcomeFailure::ReplayBoundExceeded { limit }
                            if limit == fgit_authority::MAX_REPLAY_BATCHES
                    )
            ),
            "expected ReplayBoundExceeded at 65,537 uncheckpointed legacy batches, got: {err:?}"
        );
        node.shutdown().unwrap();
    }

    // 2. Positive O(1) scaling + >65,536 acceptance (AC 1 & AC 2): under Layout 6
    //    (AuthorityBoundObjectClosureMerkleV2), cold closure selection stays strictly
    //    O(1) (1 history read, 1 closure read) across 10, 1,000, 10,000, and 70,000
    //    prior decision batches in BOTH SHA-1 and SHA-256!
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = ScratchDirectory::new();
        let (node, _) = OneNode::init(config(&scratch, format)).unwrap();
        let blob = add(&node, 0);
        let seed = selected(&cache(), &node, &node.authority).unwrap();
        let refs = CanonicalRefState::new(seed.snapshot().refs.clone());
        let (store, milestones) = build_synthetic_chain(&node, &seed, 70_000);
        let request = node.request_context();

        for depth in [10_usize, 1_000, 10_000, 70_000] {
            let basis = &milestones[&depth];
            store.reset_reads();
            let started = Instant::now();
            let closure = node
                .runtime()
                .block_on(async {
                    let selection = crate::closure_selection::select_in(
                        &store,
                        request.authority(),
                        basis,
                        &refs,
                        None,
                        Some(CUMULATIVE),
                        &|| false,
                    )
                    .await?;
                    selection
                        .materialize_in(
                            &store,
                            request.authority(),
                            node.repository_id(),
                            CUMULATIVE,
                            &|| false,
                        )
                        .await
                        .map(|(selected_closure, _, _)| selected_closure)
                })
                .unwrap();
            let elapsed = started.elapsed();
            assert_eq!(
                store.history_reads(),
                1,
                "Layout 6 must read exactly 1 decision batch at depth {depth}"
            );
            assert_eq!(
                store.closure_reads(),
                1,
                "Layout 6 must read exactly 1 cumulative closure frame at depth {depth}"
            );
            assert_eq!(closure.closure().objects(), &BTreeSet::from([blob]));
            assert_eq!(closure.root(), seed.selected_closure().root());
            assert!(
                elapsed.as_millis() < 500,
                "O(1) closure selection at depth {depth} took {}ms",
                elapsed.as_millis()
            );
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn uxo2_corpus_pushes_deletes_merges_pr_events_and_imports_match_walk_oracle() {
    use crate::LoopbackReceiveSession;
    use fgit_authority::IdempotencyKey;
    use fgit_forge::event::pull_request::{PullRequestAction, PullRequestCommand, PullRequestData};
    use fgit_forge::{ExpectedVersion, PullRequestNumber};

    fn admit_objects_ref(
        node: &OneNode,
        key: &str,
        ref_name: &str,
        old: GitOid,
        new: GitOid,
        objects: BTreeSet<GitOid>,
    ) {
        let receipt = SourceImportReceipt {
            object_format: node.object_format(),
            object_count: u32::try_from(objects.len()).unwrap(),
            delete_only: new.is_zero(),
            origin: SourceImportOrigin::LocalGitDirectory,
        };
        let validated = validate_source_import(
            &[SourceRefUpdate {
                old,
                new,
                ref_name: ref_name.as_bytes().to_vec(),
            }],
            &receipt,
            ValidatedClosure {
                object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                    objects.clone(),
                ))
                .unwrap(),
                objects,
            },
        )
        .unwrap();
        let (mut context, _, _) = evidence_request(node);
        context.object_format = node.object_format();
        context.idempotency_key =
            fgit_authority::IdempotencyKey::new(key.as_bytes().to_vec()).unwrap();
        let request = node.request_context();
        let admitted = node
            .runtime()
            .block_on(node.admit_validated_source_import_durable_in(
                &request,
                &context,
                &validated,
                AdmissionLimits::default(),
            ))
            .unwrap();
        assert!(matches!(
            admitted.commands[0].terminal.outcome,
            DecisionOutcome::Committed { .. }
        ));
    }

    fn make_tree(node: &OneNode, name: &str, blob: GitOid) -> GitOid {
        let mut body = format!("100644 {name}\0").into_bytes();
        body.extend_from_slice(blob.as_bytes());
        put_object(node, fgit_git_object::ObjectType::Tree, body)
    }

    fn make_commit(node: &OneNode, tree: GitOid, parents: &[GitOid], msg: &str) -> GitOid {
        let mut body = format!("tree {tree}\n").into_bytes();
        for parent in parents {
            body.extend_from_slice(format!("parent {parent}\n").as_bytes());
        }
        body.extend_from_slice(
            format!(
                "author Test <t@example.invalid> 1700000000 +0000\n\
                 committer Test <t@example.invalid> 1700000000 +0000\n\n{msg}\n"
            )
            .as_bytes(),
        );
        put_object(node, fgit_git_object::ObjectType::Commit, body)
    }

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        for layout in [CUMULATIVE, RootLayoutVersion::LegacyWholeBody] {
            let scratch = ScratchDirectory::new();
            let node_config = test_config(scratch.path().to_path_buf())
                .with_object_format(format)
                .with_root_layout(layout);
            let (mut node, _) = OneNode::init(node_config.clone()).unwrap();
            // Pull requests are admitted only by a repository that is in service.
            node.bring_into_service(HeadGeneration::FIRST).unwrap();

            // 1. Initial push on refs/heads/main.
            let b_main = put_object(
                &node,
                fgit_git_object::ObjectType::Blob,
                b"main v1\n".to_vec(),
            );
            let t_main = make_tree(&node, "main.txt", b_main);
            let c_main = make_commit(&node, t_main, &[], "initial main");
            admit_objects_ref(
                &node,
                "corpus-push-main",
                "refs/heads/main",
                zero(&node),
                c_main,
                BTreeSet::from([b_main, t_main, c_main]),
            );

            // 2. Topic branch push.
            let b_topic = put_object(
                &node,
                fgit_git_object::ObjectType::Blob,
                b"topic v1\n".to_vec(),
            );
            let t_topic = make_tree(&node, "topic.txt", b_topic);
            let c_topic = make_commit(&node, t_topic, &[c_main], "topic commit");
            admit_objects_ref(
                &node,
                "corpus-push-topic",
                "refs/heads/topic",
                zero(&node),
                c_topic,
                BTreeSet::from([b_topic, t_topic, c_topic]),
            );

            // 3. Real canonical Pull Request open forge event.
            let pr_command = PullRequestCommand {
                number: PullRequestNumber::try_new(1).unwrap(),
                expected_version: ExpectedVersion::NewStream,
                action: PullRequestAction::Open,
                data: PullRequestData {
                    source_ref: RefName::try_new(b"refs/heads/topic").unwrap(),
                    target_ref: RefName::try_new(b"refs/heads/main").unwrap(),
                    source_tip: c_topic,
                    target_tip: c_main,
                    title: "Corpus PR event".into(),
                    body: "Exercises forge event closure parity.".into(),
                },
            };
            let req = node.request_context();
            let session = LoopbackReceiveSession::authenticated(
                PrincipalId::from_bytes([0x44; 16]),
                IdempotencyKey::new(b"corpus-open-pr".to_vec()).unwrap(),
            );
            let (_, pr_outcome) = node
                .runtime()
                .block_on(node.admit_pull_request_durable_in(
                    &req,
                    &session,
                    &pr_command,
                    AdmissionLimits::default(),
                ))
                .unwrap();
            assert!(matches!(
                pr_outcome.outcome,
                DecisionOutcome::Committed { .. }
            ));

            // Checkpoint mid-stream on legacy layout to exercise Profile-4 capsule prefix too.
            if layout == RootLayoutVersion::LegacyWholeBody {
                node.runtime()
                    .block_on(node.checkpoint_outcomes_in(
                        &req,
                        crate::outcome_checkpoint::OutcomeCheckpointLimits::default(),
                    ))
                    .unwrap();
            }

            // 4. Two-parent merge commit on refs/heads/main.
            let b_merge = put_object(
                &node,
                fgit_git_object::ObjectType::Blob,
                b"merged v2\n".to_vec(),
            );
            let t_merge = make_tree(&node, "merged.txt", b_merge);
            let c_merge = make_commit(&node, t_merge, &[c_main, c_topic], "merge topic into main");
            admit_objects_ref(
                &node,
                "corpus-merge-main",
                "refs/heads/main",
                c_main,
                c_merge,
                BTreeSet::from([b_merge, t_merge, c_merge]),
            );

            // 5. Branch delete of refs/heads/topic (must retain previously admitted objects!).
            admit_objects_ref(
                &node,
                "corpus-delete-topic",
                "refs/heads/topic",
                c_topic,
                zero(&node),
                BTreeSet::new(),
            );

            // 6. Additional source import on refs/tags/v1.0.
            let b_import = put_object(
                &node,
                fgit_git_object::ObjectType::Blob,
                b"imported release note\n".to_vec(),
            );
            admit_objects_ref(
                &node,
                "corpus-import-tag",
                "refs/tags/v1.0",
                zero(&node),
                b_import,
                BTreeSet::from([b_import]),
            );

            // Compare cold selection against full-history walk oracle, then reopen cold!
            let current = selected(&cache(), &node, &node.authority).unwrap();
            let oracle = original_walk(&node, &current);
            let reads = Observe::new(&node);
            let actual = project(&cache(), &node, &current, &reads);
            assert_membership(&actual, &oracle);
            assert_eq!(
                actual.closure().objects(),
                &BTreeSet::from([
                    b_main, t_main, c_main, b_topic, t_topic, c_topic, b_merge, t_merge, c_merge,
                    b_import,
                ])
            );
            if layout == CUMULATIVE {
                assert_eq!(reads.history_reads(), 1);
                assert_eq!(reads.closure_reads(), 1);
            }
            node.shutdown().unwrap();

            let reopened = OneNode::open_existing(node_config).unwrap();
            let reopened_selected = selected(&cache(), &reopened, &reopened.authority).unwrap();
            let reopened_oracle = original_walk(&reopened, &reopened_selected);
            let reopened_reads = Observe::new(&reopened);
            let reopened_actual = project(&cache(), &reopened, &reopened_selected, &reopened_reads);
            assert_membership(&reopened_actual, &reopened_oracle);
            assert_membership(&reopened_actual, &actual);
            if layout == CUMULATIVE {
                assert_eq!(reopened_reads.history_reads(), 1);
                assert_eq!(reopened_reads.closure_reads(), 1);
            }
            reopened.shutdown().unwrap();
        }
    }
}
