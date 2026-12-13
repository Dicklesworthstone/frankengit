//! Differential, persistence, and adversarial tests for persistent and
//! incremental upload-pack visible projections (frankengit-ij46).
use super::*;

fn persistent_config(root: &Path, format: GitHashAlgorithm) -> NodeConfig {
    independent_config(root, format).with_persistent_upload_visibility(true)
}

fn zero_oid(format: GitHashAlgorithm) -> GitOid {
    GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap()
}

fn pack_object_header(kind: u8, size: usize) -> Vec<u8> {
    let mut remaining = size >> 4;
    let mut first = (kind << 4) | (size & 15) as u8;
    if remaining != 0 {
        first |= 128;
    }
    let mut header = vec![first];
    while remaining != 0 {
        let mut byte = (remaining & 127) as u8;
        remaining >>= 7;
        if remaining != 0 {
            byte |= 128;
        }
        header.push(byte);
    }
    header
}

fn stored_zlib(body: &[u8]) -> Vec<u8> {
    let length = u16::try_from(body.len()).unwrap();
    let mut out = vec![0x78, 0x01, 0x01];
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&(!length).to_le_bytes());
    out.extend_from_slice(body);
    let (a, b) = body.iter().fold((1_u32, 0_u32), |(a, b), byte| {
        let a = (a + u32::from(*byte)) % 65521;
        (a, (b + a) % 65521)
    });
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

fn build_stored_pack(format: GitHashAlgorithm, objects: &[(ObjectType, Vec<u8>)]) -> Vec<u8> {
    let mut sorted: Vec<(GitOid, ObjectType, Vec<u8>)> = objects
        .iter()
        .map(|(kind, body)| {
            let id = git_object_id(format, crypto_object_kind(*kind), body);
            (id, *kind, body.clone())
        })
        .collect();
    sorted.sort_by_key(|(id, _, _)| *id);
    sorted.dedup_by_key(|(id, _, _)| *id);
    let count = u32::try_from(sorted.len()).unwrap();
    let mut pack = b"PACK\0\0\0\x02".to_vec();
    pack.extend_from_slice(&count.to_be_bytes());
    for (_, kind, body) in &sorted {
        let kind_num = match kind {
            ObjectType::Commit => 1_u8,
            ObjectType::Tree => 2,
            ObjectType::Blob => 3,
            ObjectType::Tag => 4,
        };
        pack.extend_from_slice(&pack_object_header(kind_num, body.len()));
        pack.extend_from_slice(&stored_zlib(body));
    }
    let checksum = match format {
        GitHashAlgorithm::Sha1 => fgit_crypto::sha1_digest(&pack).to_vec(),
        GitHashAlgorithm::Sha256 => fgit_crypto::sha256_digest(&pack).to_vec(),
    };
    pack.extend_from_slice(&checksum);
    pack
}

fn push_ref_with_objects(
    node: &OneNode,
    old: GitOid,
    new: GitOid,
    ref_name: &[u8],
    objects: &[(ObjectType, Vec<u8>)],
    retry_key: &[u8],
) {
    let format = node.object_format;
    let request = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    let caps = format!(
        "report-status delete-refs object-format={}",
        format.as_str()
    );
    let receive_limits = ReceiveLimits::default();
    let context = ReceiveContext::new(
        format,
        Capabilities::parse_v1(caps.as_bytes(), &receive_limits.wire).unwrap(),
        receive_limits.clone(),
        SignedPushProfile::Refuse,
    )
    .unwrap();
    let mut input = encode_packets(
        &[
            Packet::Data(
                format!(
                    "{old} {new} {}\0{caps}\n",
                    String::from_utf8_lossy(ref_name)
                )
                .into_bytes(),
            ),
            Packet::Flush,
        ],
        &receive_limits.wire,
    )
    .unwrap();
    if !new.is_zero() {
        input.extend_from_slice(&build_stored_pack(format, objects));
    }
    let session = LoopbackReceiveSession::authenticated(
        PrincipalId::from_bytes([0x64; 16]),
        IdempotencyKey::new(retry_key.to_vec()).unwrap(),
    );
    let outcome = node
        .runtime()
        .block_on(node.receive_loopback_pack_durable_in(
            &request,
            &session,
            &materialized,
            context,
            &input,
            ParseLimits {
                tree_reference_bytes: format.digest_len(),
                ..ParseLimits::default()
            },
            AdmissionLimits::default(),
            &mut || true,
        ))
        .unwrap();
    assert!(
        outcome.commands.iter().all(|command| matches!(
            command.terminal.outcome,
            fgit_types::DecisionOutcome::Committed { .. }
        )),
        "expected all push commands committed: {outcome:?}"
    );
}

fn assert_bit_identical_to_fresh_oracle(
    root: &Path,
    format: GitHashAlgorithm,
    actual: &VisibleUploadPack,
    step: &str,
) {
    let oracle_node = OneNode::open_existing(independent_config(root, format)).unwrap();
    let oracle = prepare(&oracle_node).unwrap();
    assert_eq!(
        oracle_node.upload_visibility_persistence_stats(),
        VisibleProjectionPersistenceStats {
            persisted_hits: 0,
            persisted_seeds: 0,
            persisted_writes: 0,
            incremental_deltas: 0,
            full_walks: 1,
        },
        "oracle must run a clean unpersisted full walk at step {step}"
    );
    assert_eq!(
        actual.closure.objects(),
        oracle.closure.objects(),
        "closure mismatch at step {step}"
    );
    assert_eq!(
        *actual.objects, *oracle.objects,
        "objects mismatch at step {step}"
    );
    assert_eq!(
        *actual.path_hashes, *oracle.path_hashes,
        "path_hashes mismatch at step {step}"
    );
    assert_eq!(
        *actual.facts, *oracle.facts,
        "facts mismatch at step {step}"
    );
    assert_eq!(
        actual.tags.peels, oracle.tags.peels,
        "tag peels mismatch at step {step}"
    );
    assert_eq!(
        actual.repository().advertised_refs(),
        oracle.repository().advertised_refs(),
        "advertised refs mismatch at step {step}"
    );
    oracle_node.shutdown().unwrap();
}

fn assert_interruptible_checkpoint_read(node: &OneNode, root: &Path, format: GitHashAlgorithm) {
    let current = node
        .service_config
        .upload_visibility_cache
        .entry
        .read()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    let key = current.key.as_ref().unwrap();
    let probe = |stop: usize| {
        let count = Cell::new(0);
        let result = persistence::load_persisted_projection(
            root,
            persistence::PersistenceScope {
                tenant_id: node.tenant_id(),
                repository_id: node.repository_id(),
                incarnation_id: node.repository_incarnation_id(),
            },
            &ProjectionKey {
                binding: key.binding,
                format,
                limits: &key.limits,
                maximum_object_bytes: key.maximum_object_bytes,
                max_edges: key.max_edges,
                roots: &key.roots,
            },
            &current.closure,
            &|| {
                count.set(count.get() + 1);
                if count.get() == stop {
                    return Err(PackWriteError::from(PackError::DeadlineExceeded).into());
                }
                Ok(())
            },
        );
        (count.get(), result)
    };
    let (polls, loaded) = probe(usize::MAX);
    assert!(matches!(
        loaded,
        Ok(persistence::PersistedLoad::ExactHit(_))
    ));
    // Both file chunks, checksum and decoded adjacency lists must
    // observe a stop. It must propagate, never trigger a second walk.
    assert!(polls >= 2 * (65_536 / 4096) + 5);
    for stop in [1, 3, 5, polls / 2, polls] {
        let (count, stopped) = probe(stop);
        assert_eq!(count, stop);
        assert!(matches!(stopped, Err(error) if error.ended_at_deadline()));
    }
}

#[test]
fn current_admission_is_exact_and_interruptible_across_sparse_history() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let oid = |n: u32| {
            let width = format.digest_len() * 2;
            GitOid::from_hex(format, &format!("{n:0width$x}")).unwrap()
        };
        let admitted = PermittedObjectClosure::new((1..=16_384).map(|n| oid(2 * n)).collect());
        let source = MemorySource::new(format);
        let check = |ids: &[GitOid]| {
            persistence::sorted_oids_subset_of(ids.iter(), &admitted, &|| source.checkpoint())
        };
        let last = oid(32_768);
        // The first two IDs have a long historical gap between them. A
        // checkpoint only on every 4096th requested ID cannot interrupt it.
        let sparse = [oid(2), last];
        source.stop_at.set(2);
        assert!(matches!(check(&sparse), Err(error) if error.ended_at_deadline()));
        source.stop_at.set(usize::MAX);
        assert!(check(&sparse).unwrap());
        let sha1 = GitOid::from_hex(GitHashAlgorithm::Sha1, &"01".repeat(20)).unwrap();
        let sha256 = GitOid::from_hex(GitHashAlgorithm::Sha256, &"01".repeat(32)).unwrap();
        let (native, foreign) = match format {
            GitHashAlgorithm::Sha1 => (sha1, sha256),
            GitHashAlgorithm::Sha256 => (sha256, sha1),
        };
        let single = PermittedObjectClosure::new(BTreeSet::from([native]));
        for id in [native, foreign] {
            assert_eq!(
                persistence::sorted_oids_subset_of([id].iter(), &single, &|| Ok(())).unwrap(),
                id == native
            );
        }
        for ids in [
            vec![],
            vec![oid(1)],
            vec![oid(2), oid(32_767), last],
            vec![oid(2), oid(32_770)],
            vec![oid(16_384), last],
            vec![foreign],
            admitted.objects().iter().copied().collect(),
            (1..=16_385).map(|n| oid(n * 2)).collect(),
        ] {
            let expected = ids.iter().all(|id| admitted.objects().contains(id));
            assert_eq!(check(&ids).unwrap(), expected);
            let set: BTreeSet<_> = ids.iter().copied().collect();
            assert_eq!(
                persistence::sorted_oids_subset_of(set.iter(), &admitted, &|| source.checkpoint())
                    .unwrap(),
                expected
            );
        }

        // The retained side fits in one poll interval, but the merge
        // visits twice as many admitted entries, with no long gap.
        let alternating: Vec<_> = (1..=4096).map(|n| oid(n * 4)).collect();
        source.polls.set(0);
        source.stop_at.set(2);
        assert!(matches!(check(&alternating), Err(error) if error.ended_at_deadline()));
        source.stop_at.set(usize::MAX);
        assert!(check(&alternating).unwrap());
    }
}

#[test]
fn cached_ancestry_follows_merge_parents_and_tags_with_a_hard_stop() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = MemorySource::new(format);
        let tree = source.tree(&[]);
        let base = source.commit(tree, &[]);
        let side = source.commit(tree, &[base]);
        let other = source.commit(tree, &[side]);
        let merge = source.commit(tree, &[base, side]);
        let tag = source.put(ObjectType::Tag, tag_bytes(merge, "commit"));
        let graph = project_visible_graph(
            &source,
            &source.admitted(),
            [tag, other],
            &PackLimits::default(),
        )
        .unwrap();
        source.reads.borrow_mut().clear();
        let prove = |roots: &[GitOid], boundary: &[GitOid]| {
            previous_roots_reachable(
                &source,
                &graph.objects,
                roots,
                boundary.iter().copied().collect(),
            )
        };
        let roots = [tag, base, side, side];
        source.polls.set(0);
        assert!(prove(&roots, &[tag]).unwrap());
        let polls = source.polls.get();
        assert!(polls > 1);
        for stop in 1..=polls {
            source.polls.set(0);
            source.stop_at.set(stop);
            assert!(matches!(prove(&roots, &[tag]), Err(e) if e.ended_at_deadline()));
            assert_eq!(source.polls.get(), stop);
        }
        source.stop_at.set(usize::MAX);
        // A sibling with the very same tree and a tag's target provide
        // no path to the sibling or to the tag itself.
        assert!(!prove(&[side, other], &[tag]).unwrap());
        assert!(!prove(&[tag], &[merge]).unwrap());
        assert!(!prove(&[side], &[]).unwrap());
        assert!(source.reads.borrow().is_empty());
        assert!(source.header_reads.borrow().is_empty());

        // Each non-root commit contributes its tree and one parent.
        let mut chain = vec![base];
        for _ in 0..=MAX_RETAINED_ANCESTRY_EDGES / 2 {
            chain.push(source.commit(tree, &[*chain.last().unwrap()]));
        }
        let tip = *chain.last().unwrap();
        let history =
            project_visible_graph(&source, &source.admitted(), [tip], &PackLimits::default())
                .unwrap();
        let retained = |old| {
            previous_roots_reachable(&source, &history.objects, &[old], BTreeSet::from([tip]))
                .unwrap()
        };
        assert!(retained(chain[1]));
        assert!(!retained(base));
        assert!(history.closure.objects().contains(&base));
    }
}

fn select(
    view: &VisibleUploadPack,
    req: &PackRequest,
    limits: &PackLimits,
    mut live: &mut dyn FnMut() -> bool,
) -> Result<(Vec<PackOrderKey>, BTreeSet<GitOid>, usize), NodePackMaterializationRefusal> {
    view.prepare_selection(
        req,
        limits,
        usize::MAX,
        &mut |_, _| panic!("no pattern"),
        &mut live,
    )
}

fn check_learned_tip_advance(
    root: &Path,
    reopened: OneNode,
    restored: VisibleUploadPack,
    clone_request: PackRequest,
    tree_id: GitOid,
) {
    let format = reopened.object_format;
    let limits = &reopened.selected_pack_limits;
    let tip = clone_request.wants[0];
    let clone_expected = select(&restored, &clone_request, limits, &mut || true).unwrap();
    // Only a checked advance can carry the learned result forward.
    // A session pinned on the earlier view must keep its original tip.
    let next_body = commit_bytes(tree_id, &[tip]);
    let next = git_object_id(format, crypto_object_kind(ObjectType::Commit), &next_body);
    push_ref_with_objects(
        &reopened,
        tip,
        next,
        b"refs/heads/public",
        &[(ObjectType::Commit, next_body)],
        b"advance-restored",
    );
    let advanced = prepare(&reopened).unwrap();
    let incremental = PackRequest {
        wants: vec![next],
        haves: vec![tip],
        ..clone_request.clone()
    };
    let mut advanced_polls = 0;
    let sent = select(&advanced, &incremental, limits, &mut || {
        advanced_polls += 1;
        true
    })
    .unwrap();
    assert_eq!(sent.0.len(), 1);
    assert_eq!(sent.0[0].id, next);
    assert_eq!(sent.1, *restored.closure.objects());
    assert!(advanced_polls < 256);
    assert_eq!(
        select(&restored, &clone_request, limits, &mut || true).unwrap(),
        clone_expected
    );
    reopened.shutdown().unwrap();
    let again = OneNode::open_existing(persistent_config(root, format)).unwrap();
    let cold = prepare(&again).unwrap();
    assert!(cold.single_tip.get().is_none());
    assert_eq!(
        select(
            &cold,
            &incremental,
            &again.selected_pack_limits,
            &mut || true
        )
        .unwrap(),
        sent
    );
    again.shutdown().unwrap();
}

#[test]
fn exact_tip_fetch_reuses_only_a_walked_base_and_matches_both_closures() {
    use fgit_wire::{ObjectFilter, PackOptions};
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            private,
            ancestor,
            ..
        } = super::super::fixture_with_configuration(format, b"old".to_vec(), |config| {
            config.with_persistent_upload_visibility(true)
        });
        delete_private(&node, private);
        let id = |kind, body: &[u8]| git_object_id(format, crypto_object_kind(kind), body);
        let blob = b"shared".to_vec();
        let shared = id(ObjectType::Blob, &blob);
        // The stored-pack fixture writes one u16-sized DEFLATE block per
        // object. Keep the full 2,048 edges in two native subtrees.
        let mut initial = vec![(ObjectType::Blob, blob)];
        let mut tree = Vec::new();
        for group in 0..2 {
            let mut entries = Vec::new();
            for n in 0..1024 {
                entries.extend_from_slice(format!("100644 name{group}-{n:04}\0").as_bytes());
                entries.extend_from_slice(shared.as_bytes());
            }
            tree.extend_from_slice(format!("40000 group{group}\0").as_bytes());
            tree.extend_from_slice(id(ObjectType::Tree, &entries).as_bytes());
            initial.push((ObjectType::Tree, entries));
        }
        let body = commit_bytes(id(ObjectType::Tree, &tree), &[public]);
        let base = id(ObjectType::Commit, &body);
        let branch = b"refs/heads/public";
        initial.push((ObjectType::Tree, tree));
        initial.push((ObjectType::Commit, body));
        push_ref_with_objects(&node, public, base, branch, &initial, b"wide-base");
        let old = prepare(&node).unwrap();
        let edges = old.single_tip.get().unwrap().edge_bound;
        assert!(edges >= 2048);
        assert!(SingleTip::walked([base, base].into_iter(), edges).is_some());
        assert!(SingleTip::walked([base, public].into_iter(), edges).is_none());
        assert!(
            SingleTip::walked(
                std::iter::repeat_n(base, INDEX_CHECKPOINT_STRIDE + 1),
                edges
            )
            .is_none()
        );
        let tree = tree_bytes(&[(b"100644", b"again", shared)]);
        let tree_id = id(ObjectType::Tree, &tree);
        let body = commit_bytes(tree_id, &[base]);
        let tip = id(ObjectType::Commit, &body);
        push_ref_with_objects(
            &node,
            base,
            tip,
            branch,
            &[(ObjectType::Tree, tree), (ObjectType::Commit, body)],
            b"advance",
        );
        let mut scope = prepare(&node).unwrap();
        let proof = scope.single_tip.get().unwrap().change.as_ref().unwrap();
        assert_eq!(proof.base, base);
        assert_eq!(proof.added.len(), 2);
        let reference = OneNode::open_existing(independent_config(&scratch.0, format)).unwrap();
        let mut fresh = prepare(&reference).unwrap();
        let request = PackRequest {
            version: UploadPackVersion::V2,
            wants: vec![tip],
            // Duplicate, deleted and earlier haves add no held IDs.
            haves: vec![ancestor, base, private, base],
            shallows: vec![],
            deepen: None,
            deepen_since: None,
            deepen_not: vec![],
            filter: None,
            options: PackOptions::NONE,
        };
        let limits = &node.selected_pack_limits;
        let clone_request = PackRequest {
            haves: vec![],
            ..request.clone()
        };
        // A full walk and a checked advance must give the same result. Remove
        // the proof on the independent node to force the ordinary reference
        // walks even for a fresh client.
        let mut walked_polls = 0;
        let walked = select(&fresh, &clone_request, limits, &mut || {
            walked_polls += 1;
            true
        })
        .unwrap();
        assert!(std::mem::take(&mut fresh.single_tip).get().is_some());
        let mut clone_full_polls = 0;
        let clone_expected = select(&fresh, &clone_request, limits, &mut || {
            clone_full_polls += 1;
            true
        })
        .unwrap();
        assert_eq!(walked, clone_expected);
        // Pinned Git 2.54.0 rev-list and cat-file on the same stored packs.
        assert_eq!(clone_expected.0.len(), 13);
        assert_eq!(
            clone_expected.2,
            match format {
                GitHashAlgorithm::Sha1 => 78_761,
                GitHashAlgorithm::Sha256 => 103_577,
            }
        );
        assert!(clone_expected.1.is_empty());
        assert_eq!(
            clone_expected
                .0
                .iter()
                .map(|k| k.id)
                .collect::<BTreeSet<_>>(),
            *scope.closure.objects()
        );
        assert!(!scope.closure.objects().contains(&private));
        assert!(clone_full_polls >= 2048 && walked_polls < 256);
        let short_bytes = PackLimits {
            max_total_expanded_bytes: clone_expected.2 - 1,
            ..limits.clone()
        };
        assert!(matches!(
            select(&scope, &clone_request, &short_bytes, &mut || true),
            Err(NodePackMaterializationRefusal::Pack(error)) if matches!(
                error.as_ref(), PackWriteError::Pack(PackError::TotalExpandedLimit { actual, limit })
                if *actual == clone_expected.2 && *limit == clone_expected.2 - 1)
        ));
        let mut full_polls = 0;
        let expected = select(&fresh, &request, limits, &mut || {
            full_polls += 1;
            true
        })
        .unwrap();
        let mut polls = 0;
        let actual = select(&scope, &request, limits, &mut || {
            polls += 1;
            true
        })
        .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.1, *old.closure.objects());
        assert_eq!(
            actual.0.iter().map(|k| k.id).collect::<BTreeSet<_>>(),
            BTreeSet::from([tip, tree_id])
        );
        assert!(!actual.1.contains(&private));
        assert!(full_polls >= 4096 && polls < 256, "{full_polls} vs {polls}");
        for (req, result, count) in [
            (&request, &expected, polls),
            (&clone_request, &clone_expected, walked_polls),
        ] {
            for stop in 1..=count {
                let mut seen = 0;
                let err = select(&scope, req, limits, &mut || {
                    seen += 1;
                    seen < stop
                })
                .unwrap_err();
                assert!(err.ended_at_deadline());
                assert_eq!(seen, stop);
            }
            let mut retry_polls = 0;
            let retry = select(&scope, req, limits, &mut || {
                retry_polls += 1;
                true
            })
            .unwrap();
            assert_eq!(&retry, result);
            assert_eq!(retry_polls, count);
        }
        for haves in [vec![ancestor], vec![base, tree_id], vec![base, tip]] {
            let other = PackRequest {
                haves,
                ..request.clone()
            };
            assert_eq!(
                select(&scope, &other, limits, &mut || true).unwrap(),
                select(&fresh, &other, limits, &mut || true).unwrap()
            );
        }
        for other in [
            PackRequest {
                wants: vec![],
                ..clone_request.clone()
            },
            PackRequest {
                wants: vec![base],
                ..clone_request.clone()
            },
            PackRequest {
                filter: Some(ObjectFilter::BlobNone),
                ..clone_request.clone()
            },
            PackRequest {
                wants: vec![base],
                ..request.clone()
            },
            PackRequest {
                wants: vec![tip, shared],
                ..request.clone()
            },
            PackRequest {
                filter: Some(ObjectFilter::BlobNone),
                ..request.clone()
            },
        ] {
            assert_eq!(
                select(&scope, &other, limits, &mut || true).unwrap(),
                select(&fresh, &other, limits, &mut || true).unwrap()
            );
        }
        let tight = PackLimits {
            max_entries: 2,
            ..limits.clone()
        };
        for req in [&request, &clone_request] {
            let forbidden = PackRequest {
                wants: vec![private],
                ..req.clone()
            };
            assert!(matches!(select(&scope, &forbidden, limits, &mut || true),
                Err(NodePackMaterializationRefusal::RequestedWantOutsideClosure(oid)) if oid == private));
            assert!(matches!(
                select(&scope, req, &tight, &mut || true),
                Err(NodePackMaterializationRefusal::Pack(error)) if matches!(
                    error.as_ref(), PackWriteError::Pack(PackError::EntryCountLimit { actual: 3, limit: 2 }))
            ));
        }
        scope.max_edges = 2047;
        for req in [&request, &clone_request] {
            assert!(matches!(
                select(&scope, req, limits, &mut || true),
                Err(NodePackMaterializationRefusal::Pack(error)) if matches!(
                    error.as_ref(), PackWriteError::Pack(PackError::EntryCountLimit { actual: 2048, limit: 2047 }))
            ));
        }
        reference.shutdown().unwrap();
        node.shutdown().unwrap();

        let mut reopened = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        reopened.bring_into_service_at_current_head().unwrap();
        let limits = &reopened.selected_pack_limits;
        let restored = prepare(&reopened).unwrap();
        assert!(restored.single_tip.get().is_none());
        assert_eq!(
            reopened
                .upload_visibility_persistence_stats()
                .persisted_hits,
            1
        );
        // An incomplete selection cannot establish reachability. Even if
        // all wanted objects are present, an extra disconnected member must
        // keep the shortcut disabled for this projection.
        let mut excess = prepare(&reopened).unwrap();
        let mut members = excess.closure.objects().clone();
        assert!(members.insert(private));
        excess.closure = Arc::new(PermittedObjectClosure::new(members));
        assert_eq!(
            select(&excess, &clone_request, limits, &mut || true).unwrap(),
            clone_expected
        );
        assert!(restored.single_tip.get().is_none());
        let filtered = PackRequest {
            filter: Some(ObjectFilter::BlobNone),
            ..clone_request.clone()
        };
        let subset = select(&restored, &filtered, limits, &mut || true).unwrap();
        assert!(subset.0.len() < clone_expected.0.len());
        assert!(select(&restored, &clone_request, &short_bytes, &mut || true).is_err());
        let mut seen = 0;
        let stopped = select(&restored, &clone_request, limits, &mut || {
            seen += 1;
            seen < clone_full_polls
        })
        .unwrap_err();
        assert!(stopped.ended_at_deadline());
        assert_eq!(seen, clone_full_polls);
        for (req, result, count) in [
            (&request, &expected, full_polls),
            (&clone_request, &clone_expected, clone_full_polls),
        ] {
            assert!(restored.single_tip.get().is_none());
            let mut restored_polls = 0;
            let selected = select(&restored, req, &reopened.selected_pack_limits, &mut || {
                restored_polls += 1;
                true
            })
            .unwrap();
            assert_eq!(&selected, result);
            assert_eq!(restored_polls, count);
        }
        let another = prepare(&reopened).unwrap();
        assert_eq!(another.single_tip.get().unwrap().tip, tip);
        let mut warm_polls = 0;
        assert_eq!(
            select(&another, &clone_request, limits, &mut || {
                warm_polls += 1;
                true
            })
            .unwrap(),
            clone_expected
        );
        assert_eq!(warm_polls, walked_polls);

        check_learned_tip_advance(&scratch.0, reopened, restored, clone_request, tree_id);
    }
}

#[test]
fn roots_keep_their_observed_kind_before_and_after_a_later_edge() {
    use fgit_types::{
        CANONICAL_CODEC_VERSION, DigestAlgorithmId, DigestBytes, RepositoryAuthorityHeadId,
    };

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let mut source = MemorySource::new(format);
        let blob = source.put(ObjectType::Blob, b"shared".to_vec());
        let base = source.tree(&[(b"100644", b"original", blob)]);
        let child = source.tree(&[]);
        let limits = PackLimits {
            max_entries: 4,
            ..PackLimits::default()
        };
        let binding = |generation, byte| {
            CacheBinding::new(
                RepositoryId::from_bytes([1; 16]),
                RepositoryAuthorityHeadId::from_digest(
                    DigestAlgorithmId::try_new(1).unwrap(),
                    CANONICAL_CODEC_VERSION,
                    DigestBytes::try_new(&[byte; 32]).unwrap(),
                ),
                generation,
                CacheScope::new(OpaqueHandle::new(VISIBLE_PROJECTION_CACHE_SCOPE).unwrap()),
            )
        };
        let original = ProjectionKey {
            binding: binding(HeadGeneration::FIRST, 1),
            format,
            limits: &limits,
            maximum_object_bytes: limits.max_object_bytes,
            max_edges: MAX_DISCLOSURE_EDGES,
            roots: &[base],
        };
        let seed = Arc::new(VisibleProjection::new(
            Some(&original),
            project_visible_graph(&source, &source.admitted(), [base], &limits).unwrap(),
        ));
        let earlier =
            project_visible_graph(&source, &source.admitted(), [base, child], &limits).unwrap();
        let memo = ProjectionMemo {
            objects: &earlier.objects,
            facts: &earlier.facts,
        };
        for child_first in [true, false] {
            for valid in [true, false] {
                // Order the roots by their real native IDs. With child first,
                // its actual kind is the only constraint when the edge arrives.
                let mode: &[u8] = if valid { b"40000" } else { b"100644" };
                let parent = (0..256)
                    .map(|n| source.tree(&[(mode, format!("child{n}").as_bytes(), child)]))
                    .find(|&id| (child < id) == child_first)
                    .unwrap();
                let roots = [base, parent, child, child];
                let key = ProjectionKey {
                    binding: binding(HeadGeneration::FIRST.next().unwrap(), 2),
                    roots: &roots,
                    ..original
                };
                let admitted = source.admitted();
                let full = |memo| {
                    walk_visible_graph(
                        &source,
                        &admitted,
                        roots,
                        &limits,
                        MAX_DISCLOSURE_EDGES,
                        memo,
                    )
                };
                let delta = || try_incremental_delta_walk(&source, &admitted, &key, &seed);
                if !valid {
                    assert!(delta().unwrap().is_none());
                    expect_code(full(None), RefusalCode::EvidenceInvalid);
                    expect_code(full(Some(&memo)), RefusalCode::EvidenceInvalid);
                    continue;
                }
                let fresh = full(None).unwrap();
                assert_eq!(full(Some(&memo)).unwrap(), fresh);
                assert_eq!(
                    fresh.closure.objects(),
                    &BTreeSet::from([base, blob, parent, child])
                );
                assert_eq!(fresh.totals.total_edges, 2);
                source.polls.set(0);
                source.reads.borrow_mut().clear();
                source.header_reads.borrow_mut().clear();
                let additions = delta().unwrap().unwrap();
                let polls = source.polls.get();
                let mut expected = [child, parent];
                expected.sort();
                assert_eq!(*source.reads.borrow(), expected);
                assert!(source.header_reads.borrow().is_empty());
                let next = additions
                    .apply(
                        &source,
                        &key,
                        Arc::clone(&seed),
                        &VisibleProjectionCache::default(),
                    )
                    .unwrap();
                assert_eq!(*next.objects, fresh.objects);
                assert_eq!(*next.closure, fresh.closure);
                assert_eq!(*next.facts, fresh.facts);
                assert_eq!(*next.path_hashes, fresh.path_hashes);
                assert_eq!(next.totals, fresh.totals);
                for stop in [1, polls / 2, polls] {
                    source.polls.set(0);
                    source.stop_at.set(stop);
                    assert!(matches!(delta(), Err(error) if error.ended_at_deadline()));
                    source.stop_at.set(usize::MAX);
                    assert!(delta().unwrap().is_some());
                }
            }
        }
        // Streaming bundle selection can resolve a direct blob root from
        // its header alone. A later tree edge still has to agree with it.
        for valid in [true, false] {
            let mode: &[u8] = if valid { b"100644" } else { b"40000" };
            let parent = (0..1024)
                .map(|n| source.tree(&[(mode, format!("entry{n}").as_bytes(), blob)]))
                .find(|&id| blob < id)
                .unwrap();
            source.reads.borrow_mut().clear();
            source.header_reads.borrow_mut().clear();
            let result = walk_within_edge_budget_and_root_blobs(
                &source,
                &source.admitted(),
                [parent, blob],
                &limits,
                1,
                None,
                true,
            );
            if valid {
                assert_eq!(
                    result.unwrap().closure.objects(),
                    &BTreeSet::from([blob, parent])
                );
            } else {
                expect_code(result, RefusalCode::EvidenceInvalid);
            }
            assert_eq!(*source.reads.borrow(), [parent]);
            assert_eq!(*source.header_reads.borrow(), [blob, parent]);
        }
    }
}

// The real persisted checkpoint predates the marker commit. Supply only the
// new bodies so the delta cannot accidentally reread anything in the base.
fn check_decoded_seed_merge(root: &Path, node: &OneNode, source: &MemorySource) {
    let current = node
        .service_config
        .upload_visibility_cache
        .entry
        .read()
        .unwrap()
        .as_ref()
        .unwrap()
        .clone();
    let stored = current.key.as_ref().unwrap();
    let key = ProjectionKey {
        binding: stored.binding,
        format: stored.format,
        limits: &stored.limits,
        maximum_object_bytes: stored.maximum_object_bytes,
        max_edges: stored.max_edges,
        roots: &stored.roots,
    };
    let decode = || {
        let loaded = persistence::load_persisted_projection(
            root,
            persistence::PersistenceScope {
                tenant_id: node.tenant_id(),
                repository_id: node.repository_id(),
                incarnation_id: node.repository_incarnation_id(),
            },
            &key,
            &current.closure,
            &|| Ok(()),
        )
        .unwrap();
        let persistence::PersistedLoad::Seed(seed) = loaded else {
            panic!("expected the older, verified checkpoint");
        };
        assert!(seed.checkpoint.get().is_some());
        seed
    };
    let cache = VisibleProjectionCache::default();
    let advance = |seed: Arc<VisibleProjection>, stop| {
        let delta = try_incremental_delta_walk(source, &current.closure, &key, &seed)
            .unwrap()
            .expect("marker is a monotone advance");
        source.polls.set(0);
        source.stop_at.set(stop);
        let result = delta.apply(source, &key, seed, &cache);
        source.stop_at.set(usize::MAX);
        result
    };
    for shared in [false, true] {
        let seed = decode();
        let before = shared.then(|| Arc::clone(&seed));
        let objects = Arc::as_ptr(&seed.objects);
        let facts = Arc::as_ptr(&seed.facts);
        let old_len = seed.objects.len();
        let next = advance(seed, usize::MAX).unwrap();
        assert!(next.single_tip.get().is_none());
        assert_eq!(objects == Arc::as_ptr(&next.objects), !shared);
        assert_eq!(facts == Arc::as_ptr(&next.facts), !shared);
        assert_eq!(next.objects.len(), old_len + source.objects.len());
        assert_eq!(next.key, current.key);
        assert_eq!(next.closure, current.closure);
        assert_eq!(next.objects, current.objects);
        assert_eq!(next.facts, current.facts);
        assert_eq!(next.path_hashes, current.path_hashes);
        assert_eq!(next.tag_targets, current.tag_targets);
        assert_eq!(next.totals, current.totals);
        assert!(next.checkpoint.get().is_none());
        if let Some(before) = before {
            assert_eq!(before.objects.len(), old_len);
            assert!(
                source
                    .objects
                    .keys()
                    .all(|id| !before.closure.objects().contains(id))
            );
            assert!(before.checkpoint.get().is_some());
            assert!(Arc::ptr_eq(&before.tag_targets, &next.tag_targets));
        }
    }
    let polls = source.polls.get();
    assert!(polls >= 3);
    for stop in [1, polls / 2, polls] {
        let stopped = advance(decode(), stop);
        assert!(matches!(stopped, Err(error) if error.ended_at_deadline()));
        assert_eq!(source.polls.get(), stop);
        assert_eq!(
            advance(decode(), usize::MAX).unwrap().objects,
            current.objects
        );
    }
    for stop in [1, polls / 2, polls] {
        let seed = decode();
        cache.publish(Arc::clone(&seed));
        let stopped = advance(seed, stop);
        assert!(matches!(stopped, Err(error) if error.ended_at_deadline()));
        assert_eq!(source.polls.get(), stop);
        assert!(cache.lookup_cached(&key).is_none());
        // Before handoff we still have the old view. After handoff even
        // a cancellation on the very last poll leaves no partial seed.
        assert_eq!(cache.seed(&key).is_some(), stop == 1);
        let retry = cache.seed(&key).unwrap_or_else(decode);
        assert_eq!(advance(retry, usize::MAX).unwrap().objects, current.objects);
    }

    // Publish a real marker advance. A late walk at the previous basis
    // must not take the slot or overwrite disk while the tables are out.
    let older = decode();
    let first = Arc::new(advance(decode(), usize::MAX).unwrap());
    let generation = first.generation().unwrap();
    let later = generation.next().unwrap();
    cache.publish(Arc::clone(&first));
    cache.retire_idle_seed(&first, generation);
    assert!(cache.lookup_cached(&key).is_some());
    let pinned = Arc::clone(&first);
    cache.retire_idle_seed(&first, later);
    assert!(cache.lookup_cached(&key).is_some());
    drop(pinned);
    let membership = Arc::clone(&first.closure);
    cache.retire_idle_seed(&first, later);
    assert!(cache.lookup_cached(&key).is_some());
    drop(membership);
    let objects = Arc::clone(&first.objects);
    cache.retire_idle_seed(&first, later);
    assert!(cache.lookup_cached(&key).is_some());
    drop(objects);
    let reader = cache.entry.read().unwrap();
    cache.retire_idle_seed(&first, later);
    assert!(reader.as_ref().is_some());
    drop(reader);
    // Two references alone are insufficient. A different walk may have
    // replaced the entry since we first obtained the seed.
    let other = Arc::clone(&older);
    cache.retire_idle_seed(&other, later);
    assert!(cache.lookup_cached(&key).is_some());
    drop(other);
    cache.retire_idle_seed(&first, later);
    assert_eq!(Arc::strong_count(&first), 1);
    assert!(!cache.is_current_generation(older.generation().unwrap()));
    cache.publish(older);
    assert!(cache.seed(&key).is_none());
    assert!(cache.is_current_generation(generation));
    cache.publish(Arc::clone(&first));
    assert!(Arc::ptr_eq(&cache.lookup_cached(&key).unwrap(), &first));
    assert_eq!(first.objects, current.objects);
}

#[test]
fn large_checkpoint_survives_small_advances_and_restart_but_never_a_reversal() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            ancestor,
            ..
        } = super::super::fixture_with_configuration(format, b"old".to_vec(), |cfg| {
            cfg.with_persistent_upload_visibility(true)
        });
        let path = persistence::persisted_projection_path(
            &scratch.0,
            node.repository_id(),
            node.repository_incarnation_id,
        );
        // Distinct, bounded trees sharing a blob. The tiny pushes below must
        // not serialize these 65,536 edges again on either side of restart.
        let id = |kind, body: &[u8]| git_object_id(format, crypto_object_kind(kind), body);
        let blob = b"shared".to_vec();
        let shared = id(ObjectType::Blob, &blob);
        let mut initial = vec![(ObjectType::Blob, blob)];
        let mut root = Vec::new();
        for group in 0..64 {
            let mut tree = Vec::new();
            for file in 0..1024 {
                tree.extend_from_slice(format!("100644 entry-{group:02}-{file:04}\0").as_bytes());
                tree.extend_from_slice(shared.as_bytes());
            }
            root.extend_from_slice(format!("40000 tree-{group:02}\0").as_bytes());
            root.extend_from_slice(id(ObjectType::Tree, &tree).as_bytes());
            initial.push((ObjectType::Tree, tree));
        }
        let root_id = id(ObjectType::Tree, &root);
        let base_commit = commit_bytes(root_id, &[public]);
        let base = id(ObjectType::Commit, &base_commit);
        initial.push((ObjectType::Tree, root));
        initial.push((ObjectType::Commit, base_commit));
        let branch = b"refs/heads/public";
        push_ref_with_objects(&node, public, base, branch, &initial, b"checkpoint-base");
        let original = prepare(&node).unwrap();
        assert!(original.closure.objects().contains(&shared));
        let saved = std::fs::read(&path).unwrap();
        assert!(saved.len() > 1024 * 1024);
        assert_interruptible_checkpoint_read(&node, &scratch.0, format);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        assert_eq!(
            node.upload_visibility_persistence_stats().persisted_writes,
            1
        );

        let advance = |owner: &OneNode, before, key: &[u8]| {
            let blob = id(ObjectType::Blob, key);
            let tree = tree_bytes(&[(b"100644", b"marker", blob)]);
            let body = commit_bytes(id(ObjectType::Tree, &tree), &[before]);
            let after = id(ObjectType::Commit, &body);
            push_ref_with_objects(
                owner,
                before,
                after,
                branch,
                &[
                    (ObjectType::Blob, key.to_vec()),
                    (ObjectType::Tree, tree),
                    (ObjectType::Commit, body),
                ],
                key,
            );
            after
        };
        let first = advance(&node, base, b"small-first");
        let selected = prepare(&node).unwrap();
        assert_distinct_projection(&original, &selected);
        assert!(!original.repository().contains_want(first));
        assert!(!original.closure.objects().contains(&first));
        assert!(selected.closure.objects().contains(&first));
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &selected, "first delta");
        let mut delta = MemorySource::new(format);
        let marker = delta.put(ObjectType::Blob, b"small-first".to_vec());
        let tree = delta.tree(&[(b"100644", b"marker", marker)]);
        assert_eq!(delta.commit(tree, &[base]), first);
        check_decoded_seed_merge(&scratch.0, &node, &delta);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        // This time the service cache is the sole remaining owner.
        // A real warm advance should keep the three changed map allocations.
        let objects = Arc::as_ptr(&selected.objects);
        let facts = Arc::as_ptr(&selected.facts);
        let hints = Arc::as_ptr(&selected.path_hashes);
        drop(selected);
        let second = advance(&node, first, b"small-second");
        let warm = prepare(&node).unwrap();
        assert_eq!(objects, Arc::as_ptr(&warm.objects));
        assert_eq!(facts, Arc::as_ptr(&warm.facts));
        assert_eq!(hints, Arc::as_ptr(&warm.path_hashes));
        assert!(warm.closure.objects().contains(&second));
        assert!(!original.closure.objects().contains(&second));
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &warm, "idle cache advance");
        assert_eq!(
            node.upload_visibility_persistence_stats()
                .incremental_deltas,
            2
        );
        assert_eq!(
            node.upload_visibility_persistence_stats().persisted_writes,
            1
        );
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        // Rediscovering an old root through two parents after removing
        // its branch must preserve the saved checkpoint and all indexes.
        let alias = b"refs/heads/merged";
        push_ref_with_objects(&node, zero_oid(format), base, alias, &[], b"add-merged");
        let with_alias = prepare(&node).unwrap();
        assert_rebound_projection(&node, &warm, &with_alias);
        delete_named_ref(&node, base, alias, b"remove-merged");
        let removed = prepare(&node).unwrap();
        assert_rebound_projection(&node, &with_alias, &removed);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &removed, "merged branch removed");
        let stats = node.upload_visibility_persistence_stats();
        assert_eq!(stats.incremental_deltas, 4);
        assert_eq!(stats.full_walks, 1);
        assert_eq!(stats.persisted_writes, 1);
        assert_eq!(std::fs::read(&path).unwrap(), saved);
        node.shutdown().unwrap();

        let mut restarted = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        restarted.bring_into_service_at_current_head().unwrap();
        let hidden = Hidden::object(&scratch.0, ancestor);
        let cold = prepare(&restarted).unwrap();
        drop(hidden);
        assert_same_projection(&warm, &cold);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &cold, "two deltas after restart");
        assert_eq!(
            restarted.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 0,
                persisted_seeds: 1,
                incremental_deltas: 1,
                persisted_writes: 0,
                full_walks: 0,
            }
        );
        assert_eq!(std::fs::read(&path).unwrap(), saved);

        // A disappearing seed must not prevent a new checkpoint. With the
        // old file absent, the next tiny push pays the full replacement.
        std::fs::rename(&path, path.with_extension("absent")).unwrap();
        let third = advance(&restarted, second, b"small-third");
        let recovered = prepare(&restarted).unwrap();
        assert!(recovered.closure.objects().contains(&third));
        assert_eq!(
            restarted
                .upload_visibility_persistence_stats()
                .persisted_writes,
            1
        );
        assert_ne!(std::fs::read(&path).unwrap(), saved);
        // A divergent commit removes the entire large tree from visibility.
        let final_blob = b"replaced".to_vec();
        let final_tree = tree_bytes(&[(b"100644", b"new", id(ObjectType::Blob, &final_blob))]);
        let replacement = commit_bytes(id(ObjectType::Tree, &final_tree), &[public]);
        let rewritten = id(ObjectType::Commit, &replacement);
        push_ref_with_objects(
            &restarted,
            third,
            rewritten,
            branch,
            &[
                (ObjectType::Blob, final_blob),
                (ObjectType::Tree, final_tree),
                (ObjectType::Commit, replacement),
            ],
            b"rewrite-branch",
        );
        let pruned = prepare(&restarted).unwrap();
        for old in [shared, root_id, base, first, second, third] {
            assert!(!pruned.closure.objects().contains(&old));
        }
        assert_eq!(
            restarted.upload_visibility_persistence_stats().full_walks,
            1
        );
        assert_eq!(
            restarted
                .upload_visibility_persistence_stats()
                .persisted_writes,
            2
        );
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &pruned, "reversal");
        restarted.shutdown().unwrap();
        let check = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        assert_same_projection(&pruned, &prepare(&check).unwrap());
        assert_eq!(
            check.upload_visibility_persistence_stats().persisted_hits,
            1
        );
        check.shutdown().unwrap();
    }
}

#[test]
fn adding_an_existing_ancestor_as_a_root_shares_indexes_and_saves_the_new_binding() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            ancestor,
            ..
        } = super::super::fixture_with_configuration(format, b"old".to_vec(), |cfg| {
            cfg.with_persistent_upload_visibility(true)
        });
        let first = prepare(&node).unwrap();
        let cache = &node.service_config.upload_visibility_cache;
        let before = cache.entry.read().unwrap().as_ref().unwrap().clone();
        push_ref_with_objects(
            &node,
            zero_oid(format),
            ancestor,
            b"refs/tags/baseline",
            &[],
            b"visibility-existing-ancestor",
        );
        let next = prepare(&node).unwrap();
        let after = cache.entry.read().unwrap().as_ref().unwrap().clone();
        assert!(!Arc::ptr_eq(&before, &after));
        assert!(Arc::ptr_eq(&before.tag_targets, &after.tag_targets));
        assert_ne!(
            before.key.as_ref().unwrap().roots,
            after.key.as_ref().unwrap().roots
        );
        assert_rebound_projection(&node, &first, &next);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &next, "existing ancestor");
        assert_eq!(
            node.upload_visibility_persistence_stats()
                .incremental_deltas,
            1
        );
        node.shutdown().unwrap();

        let cold = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let restored = prepare(&cold).unwrap();
        assert_eq!(cold.upload_visibility_persistence_stats().persisted_hits, 1);
        assert_same_projection(&next, &restored);
        assert_eq!(
            next.repository().advertised_refs(),
            restored.repository().advertised_refs()
        );
        cold.shutdown().unwrap();
    }
}

#[test]
fn differential_push_sequence_including_force_push_and_ref_deletions() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            private,
            ancestor,
            ..
        } = super::super::fixture_with_configuration(
            format,
            b"initial public body\n".to_vec(),
            |config| config.with_persistent_upload_visibility(true),
        );
        let derived_path = persistence::persisted_projection_path(
            &scratch.0,
            node.repository_id(),
            node.repository_incarnation_id,
        );
        assert!(
            !derived_path.exists(),
            "no persisted projection exists before the first walk"
        );

        // Step 1: Cold initial projection walks from authority and persists .fguv1.
        let step1 = prepare(&node).unwrap();
        assert!(derived_path.is_file());
        assert_eq!(
            node.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 0,
                persisted_seeds: 0,
                persisted_writes: 1,
                incremental_deltas: 0,
                full_walks: 1,
            }
        );
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step1, "1-initial");

        // Step 2: Fast-forward push on refs/heads/public -> O(|delta|) incremental
        // update without touching `ancestor` on disk.
        let blob2 = b"second version payload\n".to_vec();
        let blob2_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &blob2);
        let tree2 = tree_bytes(&[(b"100644", b"z_file.txt", blob2_id)]);
        let tree2_id = git_object_id(format, crypto_object_kind(ObjectType::Tree), &tree2);
        let commit2 = commit_bytes(tree2_id, &[public]);
        let commit2_id = git_object_id(format, crypto_object_kind(ObjectType::Commit), &commit2);
        push_ref_with_objects(
            &node,
            public,
            commit2_id,
            b"refs/heads/public",
            &[
                (ObjectType::Blob, blob2.clone()),
                (ObjectType::Tree, tree2.clone()),
                (ObjectType::Commit, commit2.clone()),
            ],
            b"ij46-step2-ff",
        );
        let hidden = Hidden::object(&scratch.0, ancestor);
        let step2 = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 0,
                persisted_seeds: 0,
                persisted_writes: 2,
                incremental_deltas: 1,
                full_walks: 1,
            }
        );
        assert_distinct_projection(&step1, &step2);
        drop(hidden);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step2, "2-fast-forward");

        // Step 3: Create feature branch referencing an existing blob under a
        // lexicographically smaller basename (`a.txt` vs `z_file.txt`) ->
        // verifies path-hash min merge on already-present blob + incremental delta.
        let feat_blob = b"feature only payload\n".to_vec();
        let feat_blob_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &feat_blob);
        let tree3 = tree_bytes(&[
            (b"100644", b"a.txt", blob2_id),
            (b"100644", b"feat.txt", feat_blob_id),
        ]);
        let tree3_id = git_object_id(format, crypto_object_kind(ObjectType::Tree), &tree3);
        let commit3 = commit_bytes(tree3_id, &[commit2_id]);
        let commit3_id = git_object_id(format, crypto_object_kind(ObjectType::Commit), &commit3);
        push_ref_with_objects(
            &node,
            zero_oid(format),
            commit3_id,
            b"refs/heads/feature",
            &[
                (ObjectType::Blob, feat_blob),
                (ObjectType::Tree, tree3),
                (ObjectType::Commit, commit3),
            ],
            b"ij46-step3-branch",
        );
        let hidden = Hidden::object(&scratch.0, ancestor);
        let step3 = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_persistence_stats()
                .incremental_deltas,
            2
        );
        assert_eq!(node.upload_visibility_persistence_stats().full_walks, 1);
        drop(hidden);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step3, "3-feature-branch");

        // Step 4: Annotated tag pointing to feature commit -> incremental delta.
        let tag_body = tag_bytes(commit3_id, "commit");
        let tag_id = git_object_id(format, crypto_object_kind(ObjectType::Tag), &tag_body);
        push_ref_with_objects(
            &node,
            zero_oid(format),
            tag_id,
            b"refs/tags/v1.0",
            &[(ObjectType::Tag, tag_body)],
            b"ij46-step4-tag",
        );
        let hidden = Hidden::object(&scratch.0, ancestor);
        let step4 = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_persistence_stats()
                .incremental_deltas,
            3
        );
        assert_eq!(step4.tags.peels.get(&tag_id), Some(&commit3_id));
        assert!(!step3.objects.contains_key(&tag_id));
        assert!(!Arc::ptr_eq(&step3.objects, &step4.objects));
        assert!(Arc::ptr_eq(&step3.path_hashes, &step4.path_hashes));
        drop(hidden);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step4, "4-annotated-tag");

        // Step 5: Cold restart at the EXACT same head -> loads directly from
        // persisted .fguv1 without touching `ancestor` on disk and with zero walks.
        let hidden = Hidden::object(&scratch.0, ancestor);
        let restarted = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let step5 = prepare(&restarted).unwrap();
        assert_eq!(
            restarted.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 1,
                persisted_seeds: 0,
                persisted_writes: 0,
                incremental_deltas: 0,
                full_walks: 0,
            }
        );
        assert_same_projection(&step4, &step5);
        assert_eq!(*step4.facts, *step5.facts);
        assert_eq!(step4.tags.peels, step5.tags.peels);
        restarted.shutdown().unwrap();
        drop(hidden);

        // Step 6: Delete tag v1.0, then force-push refs/heads/feature to a
        // divergent commit off `public` (dropping `commit3_id` and `feat_blob_id`).
        delete_named_ref(&node, tag_id, b"refs/tags/v1.0", b"ij46-step6a-deltag");
        let step6a = prepare(&node).unwrap();
        assert!(!step6a.closure.objects().contains(&tag_id));
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step6a, "6a-delete-tag");

        let rewrite_blob = b"force pushed replacement\n".to_vec();
        let rewrite_blob_id =
            git_object_id(format, crypto_object_kind(ObjectType::Blob), &rewrite_blob);
        let rewrite_tree = tree_bytes(&[(b"100644", b"rewritten.txt", rewrite_blob_id)]);
        let rewrite_tree_id =
            git_object_id(format, crypto_object_kind(ObjectType::Tree), &rewrite_tree);
        let rewrite_commit = commit_bytes(rewrite_tree_id, &[public]);
        let rewrite_commit_id = git_object_id(
            format,
            crypto_object_kind(ObjectType::Commit),
            &rewrite_commit,
        );
        push_ref_with_objects(
            &node,
            commit3_id,
            rewrite_commit_id,
            b"refs/heads/feature",
            &[
                (ObjectType::Blob, rewrite_blob),
                (ObjectType::Tree, rewrite_tree),
                (ObjectType::Commit, rewrite_commit),
            ],
            b"ij46-step6b-force-push",
        );
        // Even on force-push, `ancestor` is seeded from memory and never re-read!
        let hidden = Hidden::object(&scratch.0, ancestor);
        let step6b = prepare(&node).unwrap();
        assert!(!step6b.closure.objects().contains(&commit3_id));
        assert!(!step6b.closure.objects().contains(&feat_blob_id));
        assert!(step6b.closure.objects().contains(&rewrite_commit_id));
        assert!(step6b.closure.objects().contains(&rewrite_blob_id));
        drop(hidden);
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step6b, "6b-force-push");

        // Step 7: Delete refs/heads/feature and refs/heads/private -> prunes all
        // now-unreachable objects cleanly.
        delete_named_ref(
            &node,
            rewrite_commit_id,
            b"refs/heads/feature",
            b"ij46-step7a-del-feat",
        );
        delete_named_ref(
            &node,
            private,
            b"refs/heads/private",
            b"ij46-step7b-del-priv",
        );
        let step7 = prepare(&node).unwrap();
        assert!(!step7.closure.objects().contains(&rewrite_commit_id));
        assert!(!step7.closure.objects().contains(&private));
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &step7, "7-ref-deletions");

        // Step 8: Push a new commit WITHOUT running `prepare(&node)` so the on-disk
        // .fguv1 stays at step 7's head, then open a brand-new cold process/node!
        // The cold node must hydrate step 7's .fguv1 as a seed, run O(|delta|)
        // incremental update without reading `ancestor`, and persist step 8.
        let blob8 = b"post-restart external push\n".to_vec();
        let blob8_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &blob8);
        let tree8 = tree_bytes(&[(b"100644", b"step8.txt", blob8_id)]);
        let tree8_id = git_object_id(format, crypto_object_kind(ObjectType::Tree), &tree8);
        let commit8 = commit_bytes(tree8_id, &[commit2_id]);
        let commit8_id = git_object_id(format, crypto_object_kind(ObjectType::Commit), &commit8);
        push_ref_with_objects(
            &node,
            commit2_id,
            commit8_id,
            b"refs/heads/public",
            &[
                (ObjectType::Blob, blob8),
                (ObjectType::Tree, tree8),
                (ObjectType::Commit, commit8),
            ],
            b"ij46-step8-external-push",
        );
        node.shutdown().unwrap();

        let hidden = Hidden::object(&scratch.0, ancestor);
        let cold_after_push =
            OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let step8 = prepare(&cold_after_push).unwrap();
        assert_eq!(
            cold_after_push.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 0,
                persisted_seeds: 1,
                persisted_writes: 1,
                incremental_deltas: 1,
                full_walks: 0,
            },
            "cold restart after push must hydrate persisted seed and take O(|delta|) fast path"
        );
        assert!(step8.closure.objects().contains(&commit8_id));
        cold_after_push.shutdown().unwrap();
        drop(hidden);
        assert_bit_identical_to_fresh_oracle(
            &scratch.0,
            format,
            &step8,
            "8-cold-restart-after-push",
        );

        drop(scratch);
    }
}

#[test]
fn persisted_projection_corrupt_truncated_symlink_and_stricter_limits_fail_closed() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture { scratch, node, .. } = super::super::fixture_with_configuration(
            format,
            b"integrity test body\n".to_vec(),
            |config| config.with_persistent_upload_visibility(true),
        );
        let derived_path = persistence::persisted_projection_path(
            &scratch.0,
            node.repository_id(),
            node.repository_incarnation_id,
        );
        let baseline = prepare(&node).unwrap();
        assert!(derived_path.is_file());
        let valid_bytes = std::fs::read(&derived_path).unwrap();
        node.shutdown().unwrap();

        // 1. Truncated derived file -> ignored, rebuilt cleanly from authority.
        std::fs::write(&derived_path, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
        let after_trunc = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let rebuilt = prepare(&after_trunc).unwrap();
        assert_same_projection(&baseline, &rebuilt);
        assert_eq!(
            after_trunc.upload_visibility_persistence_stats(),
            VisibleProjectionPersistenceStats {
                persisted_hits: 0,
                persisted_seeds: 0,
                persisted_writes: 1,
                incremental_deltas: 0,
                full_walks: 1,
            }
        );
        after_trunc.shutdown().unwrap();

        // 2. Single-bit flip in payload -> SHA-256 mismatch -> ignored & rebuilt.
        let mut flipped = valid_bytes.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        std::fs::write(&derived_path, &flipped).unwrap();
        let after_flip = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let rebuilt = prepare(&after_flip).unwrap();
        assert_same_projection(&baseline, &rebuilt);
        assert_eq!(
            after_flip
                .upload_visibility_persistence_stats()
                .persisted_hits,
            0
        );
        assert_eq!(
            after_flip.upload_visibility_persistence_stats().full_walks,
            1
        );
        after_flip.shutdown().unwrap();

        // 3. Trailing garbage byte -> ignored & rebuilt.
        let mut trailing = valid_bytes.clone();
        trailing.push(0x42);
        std::fs::write(&derived_path, &trailing).unwrap();
        let after_trailing = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let rebuilt = prepare(&after_trailing).unwrap();
        assert_same_projection(&baseline, &rebuilt);
        assert_eq!(
            after_trailing
                .upload_visibility_persistence_stats()
                .persisted_hits,
            0
        );
        after_trailing.shutdown().unwrap();

        // 4. Symlink replacement -> O_NOFOLLOW refuses load and rebuilds cleanly.
        #[cfg(unix)]
        {
            let decoy = scratch.0.join("decoy.fguv1");
            std::fs::write(&decoy, &valid_bytes).unwrap();
            std::fs::remove_file(&derived_path).unwrap();
            std::os::unix::fs::symlink(&decoy, &derived_path).unwrap();
            let after_symlink =
                OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
            let rebuilt = prepare(&after_symlink).unwrap();
            assert_same_projection(&baseline, &rebuilt);
            assert_eq!(
                after_symlink
                    .upload_visibility_persistence_stats()
                    .persisted_hits,
                0
            );
            assert_eq!(
                after_symlink
                    .upload_visibility_persistence_stats()
                    .full_walks,
                1
            );
            after_symlink.shutdown().unwrap();
        }

        // 5. Stricter limits MUST NEVER reuse the looser persisted file.
        std::fs::write(&derived_path, &valid_bytes).unwrap();
        let strict_edges = OneNode::open_existing(
            persistent_config(&scratch.0, format)
                .with_upload_visible_graph_edges(1)
                .unwrap(),
        )
        .unwrap();
        assert!(prepare(&strict_edges).is_err());
        assert_eq!(
            strict_edges
                .upload_visibility_persistence_stats()
                .persisted_hits,
            0
        );
        assert_eq!(
            strict_edges
                .upload_visibility_persistence_stats()
                .persisted_writes,
            0
        );
        strict_edges.shutdown().unwrap();

        let strict_bytes = OneNode::open_existing(
            persistent_config(&scratch.0, format).with_selected_pack_byte_envelope(1),
        )
        .unwrap();
        assert!(prepare(&strict_bytes).is_err());
        assert_eq!(
            strict_bytes
                .upload_visibility_persistence_stats()
                .persisted_hits,
            0
        );
        strict_bytes.shutdown().unwrap();

        // 6. Paired permitted twin with original limits still hits persisted file.
        let permitted = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let reused = prepare(&permitted).unwrap();
        assert_same_projection(&baseline, &reused);
        assert_eq!(
            permitted
                .upload_visibility_persistence_stats()
                .persisted_hits,
            1
        );
        permitted.shutdown().unwrap();

        // 7. Refused or deadline-expired walk on a clean storage root writes NO file.
        std::fs::remove_file(&derived_path).unwrap();
        let expired_node = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let request = expired_node.request_context();
        let materialized = expired_node
            .runtime()
            .block_on(expired_node.materialize_admission_in(&request))
            .unwrap();
        let mut expired = session_deadline();
        expired.started -= Duration::from_secs(3600);
        assert!(
            expired_node
                .prepare_visible_upload_pack(
                    &request,
                    &materialized,
                    &WireLimits::default(),
                    &expired,
                )
                .is_err()
        );
        assert!(
            !derived_path.exists(),
            "deadline-refused walk must never write a persisted projection"
        );
        expired_node.shutdown().unwrap();

        drop(scratch);
    }
}

#[test]
fn incremental_delta_falls_back_cleanly_when_force_push_shrinks_within_tight_edge_budget() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            private,
            ..
        } = super::super::fixture_with_configuration(
            format,
            b"tight budget payload\n".to_vec(),
            |config| config.with_persistent_upload_visibility(true),
        );
        let initial = prepare(&node).unwrap();
        let initial_edges: usize = initial.facts.values().map(|f| f.charged).sum();
        node.shutdown().unwrap();

        // Open a service whose edge ceiling is EXACTLY `initial_edges`: adding
        // a new commit without deleting `private` would exceed the ceiling,
        // whereas deleting `private` and pushing a 1-file commit stays within it!
        let mut tight = OneNode::open_existing(
            persistent_config(&scratch.0, format)
                .with_upload_visible_graph_edges(initial_edges)
                .unwrap(),
        )
        .unwrap();
        tight.bring_into_service_at_current_head().unwrap();
        let before = prepare(&tight).unwrap();
        assert_same_projection(&initial, &before);

        delete_named_ref(&tight, private, b"refs/heads/private", b"ij46-tight-del");
        let new_blob = b"small replacement\n".to_vec();
        let new_blob_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &new_blob);
        let new_tree = tree_bytes(&[(b"100644", b"tiny.txt", new_blob_id)]);
        let new_tree_id = git_object_id(format, crypto_object_kind(ObjectType::Tree), &new_tree);
        let new_commit = commit_bytes(new_tree_id, &[public]);
        let new_commit_id =
            git_object_id(format, crypto_object_kind(ObjectType::Commit), &new_commit);
        push_ref_with_objects(
            &tight,
            public,
            new_commit_id,
            b"refs/heads/public",
            &[
                (ObjectType::Blob, new_blob),
                (ObjectType::Tree, new_tree),
                (ObjectType::Commit, new_commit),
            ],
            b"ij46-tight-push",
        );

        let after = prepare(&tight).unwrap();
        assert!(after.closure.objects().contains(&new_commit_id));
        assert!(!after.closure.objects().contains(&private));
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &after, "tight-budget-shrink");
        tight.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn promoting_existing_blob_to_ref_root_matches_fresh_oracle_and_enforces_byte_budget() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Choose a payload whose OID begins with 0x00 so it sorts before every
        // commit and tree in the repository and the canonical walk pops it
        // untyped when promoted to a direct ref root.
        let mut chosen_payload = None;
        for attempt in 0_u32..4096 {
            let candidate = format!("existing-blob-promoted-to-root-payload-{attempt:04}\n")
                .repeat(8)
                .into_bytes();
            let blob_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &candidate);
            if blob_id.as_bytes()[0] == 0x00 {
                chosen_payload = Some((candidate, blob_id));
                break;
            }
        }
        let (payload, blob_id) = chosen_payload.expect("found 0x00-prefixed low-OID blob payload");
        let Fixture { scratch, node, .. } =
            super::super::fixture_with_configuration(format, payload.clone(), |config| {
                config.with_persistent_upload_visibility(true)
            });
        let initial = prepare(&node).unwrap();
        assert_eq!(
            initial.objects.keys().next(),
            Some(&blob_id),
            "blob must sort first so canonical walk pops it untyped once promoted to a root"
        );
        assert!(
            !initial.facts.contains_key(&blob_id),
            "typed blob reached only via tree has no whole-body WalkFacts"
        );
        let non_blob_bytes: usize = initial
            .objects
            .iter()
            .filter(|(oid, _)| initial.facts.contains_key(oid))
            .map(|(_, obj)| obj.size)
            .sum();

        // Warm a tight-budget service BEFORE promoting the blob so its cache
        // holds the gen-2 projection (`prev`) where the blob was typed-only.
        let tight_budget = non_blob_bytes + 16;
        assert!(non_blob_bytes + payload.len() > tight_budget);
        let tight_persist = OneNode::open_existing(
            persistent_config(&scratch.0, format).with_selected_pack_byte_envelope(tight_budget),
        )
        .unwrap();
        let tight_before = prepare(&tight_persist).unwrap();
        assert_same_projection(&initial, &tight_before);

        // Promote the already-visible blob directly to a ref root without
        // introducing any new objects.
        push_ref_with_objects(
            &node,
            zero_oid(format),
            blob_id,
            b"refs/tags/pinned-blob",
            &[],
            b"ij46-promote-existing-blob",
        );

        let before_walks = node.upload_visibility_persistence_stats().full_walks;
        let promoted = prepare(&node).unwrap();
        let after_stats = node.upload_visibility_persistence_stats();
        assert_eq!(
            after_stats.full_walks,
            before_walks + 1,
            "promoting an existing blob to a root must fall back from fast incremental delta"
        );
        assert_eq!(after_stats.incremental_deltas, 0);
        assert!(
            promoted.facts.contains_key(&blob_id),
            "canonical walk must record whole-body WalkFacts for untyped promoted blob root"
        );
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &promoted, "promoted-blob-root");
        node.shutdown().unwrap();

        // Now probe the already-warmed tight-budget service at gen-3: before
        // the existing-blob-root fallback fix, try_incremental_delta_walk
        // skipped the blob via boundary_hits and falsely accepted this!
        let tight_oracle = OneNode::open_existing(
            independent_config(&scratch.0, format).with_selected_pack_byte_envelope(tight_budget),
        )
        .unwrap();
        assert!(
            prepare(&tight_oracle).is_err(),
            "fresh oracle refuses untyped blob root exceeding expanded-byte budget"
        );
        assert!(
            prepare(&tight_persist).is_err(),
            "warmed incremental service must also refuse over-budget promoted blob root"
        );
        tight_oracle.shutdown().unwrap();
        tight_persist.shutdown().unwrap();

        // Cold restart at normal limits hits the persisted projection with
        // identical untyped-blob-root facts.
        let restarted = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let reloaded = prepare(&restarted).unwrap();
        assert_same_projection(&promoted, &reloaded);
        assert_eq!(
            restarted
                .upload_visibility_persistence_stats()
                .persisted_hits,
            1
        );
        restarted.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn warmup_drain_after_memory_publication_skips_disk_and_preserves_the_visible_set() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture { scratch, node, .. } =
            super::super::fixture_with_configuration(format, b"late drain".to_vec(), |cfg| {
                cfg.with_persistent_upload_visibility(true)
            });
        let path = persistence::persisted_projection_path(
            &scratch.0,
            node.repository_id(),
            node.repository_incarnation_id(),
        );
        let request = node.request_context();
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        let drained = Cell::new(false);
        let outcome = node
            .warm_visible_upload_pack_while(
                &request,
                &materialized,
                &WireLimits::default(),
                &session_deadline(),
                &|| {
                    // The listener starts draining immediately after the walk.
                    // Its probe must never run under the shared rename lock.
                    let cache = &node.service_config.upload_visibility_cache;
                    assert!(cache.persist_write_lock.try_lock().is_ok());
                    if cache.detailed_stats().warmed == 1 {
                        drained.set(true);
                    }
                    !drained.get()
                },
            )
            .unwrap();
        assert!(matches!(outcome, WarmupOutcome::Warmed { .. }));
        assert!(drained.get());
        assert!(!path.try_exists().unwrap());
        let visible = prepare(&node).unwrap();
        assert_eq!(node.upload_visibility_cache_detailed_stats().reused, 1);
        assert_eq!(
            node.upload_visibility_persistence_stats().persisted_writes,
            0
        );
        assert_bit_identical_to_fresh_oracle(&scratch.0, format, &visible, "drained warmup");
        node.shutdown().unwrap();

        // A new service can persist normally after the abandoned optimization.
        let retry = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let next = prepare(&retry).unwrap();
        assert_eq!(next.closure.objects(), visible.closure.objects());
        assert_eq!(
            retry.upload_visibility_persistence_stats().persisted_writes,
            1
        );
        assert!(path.is_file());
        retry.shutdown().unwrap();
    }
}

#[test]
fn superseded_writers_stop_before_staging_during_writes_and_under_the_rename_lock() {
    use std::cell::Cell;

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            ..
        } = super::super::fixture_with_configuration(format, b"checkpoint body".to_vec(), |cfg| {
            cfg.with_persistent_upload_visibility(true)
        });
        // Few objects and many edges. A checkpoint per 4096 *objects*
        // would finish this entire encode without looking for a successor.
        let blob = b"shared payload".to_vec();
        let id = |kind, bytes: &[u8]| git_object_id(format, crypto_object_kind(kind), bytes);
        let blob_id = id(ObjectType::Blob, &blob);
        let mut objects = vec![(ObjectType::Blob, blob)];
        let mut root = Vec::new();
        for subtree in 0..5 {
            let mut body = Vec::new();
            for i in 0..1024 {
                body.extend_from_slice(format!("100644 f{subtree}-{i:04}\0").as_bytes());
                body.extend_from_slice(blob_id.as_bytes());
            }
            root.extend_from_slice(format!("40000 d{subtree}\0").as_bytes());
            root.extend_from_slice(id(ObjectType::Tree, &body).as_bytes());
            objects.push((ObjectType::Tree, body));
        }
        let commit = commit_bytes(id(ObjectType::Tree, &root), &[public]);
        let tip = id(ObjectType::Commit, &commit);
        objects.push((ObjectType::Tree, root));
        objects.push((ObjectType::Commit, commit));
        push_ref_with_objects(
            &node,
            public,
            tip,
            b"refs/heads/public",
            &objects,
            b"cr3p-checkpoints",
        );
        let _ = prepare(&node).unwrap();
        let projection = node
            .service_config
            .upload_visibility_cache
            .entry
            .read()
            .unwrap()
            .as_ref()
            .unwrap()
            .clone();
        let scope = persistence::PersistenceScope {
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            incarnation_id: node.repository_incarnation_id(),
        };
        let path = persistence::persisted_projection_path(
            &scratch.0,
            scope.repository_id,
            scope.incarnation_id,
        );
        let reference = std::fs::read(&path).unwrap();
        let (body, trailer) = reference.split_at(reference.len() - 32);
        assert_eq!(fgit_crypto::sha256_digest(body).as_slice(), trailer);
        let lock = Mutex::new(());
        let staged = || {
            std::fs::read_dir(path.parent().unwrap())
                .unwrap()
                .any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .ends_with(".tmp")
                })
        };
        let save = |live: &dyn Fn() -> bool| {
            persistence::store_persisted_projection(
                &scratch.0,
                scope,
                &projection,
                &lock,
                &|| {
                    assert!(lock.try_lock().is_ok());
                    true
                },
                live,
            )
            .unwrap()
        };
        // Observe checkpoints on a successful write. Interrupt at every
        // corresponding boundary, including the last check under the lock.
        let calls = Cell::new(0);
        let before_stage = Cell::new(0);
        let before_sync = Cell::new(0);
        let under_lock = Cell::new(0);
        assert!(save(&|| {
            calls.set(calls.get() + 1);
            if lock.try_lock().is_err() {
                assert!(staged());
                under_lock.set(calls.get());
            } else if staged() {
                before_sync.set(before_sync.get() + 1);
            } else {
                before_stage.set(before_stage.get() + 1);
            }
            true
        }));
        // Start, at least one stride inside the graph, checksum, pre-stage.
        assert!(before_stage.get() >= 4);
        assert!(before_sync.get() >= 2);
        assert_eq!(under_lock.get(), calls.get());
        assert_eq!(std::fs::read(&path).unwrap(), reference);
        for stop in 1..=calls.get() {
            let count = Cell::new(0);
            let canary = format!("newer contents at checkpoint {stop}");
            std::fs::write(&path, &canary).unwrap();
            assert!(!save(&|| {
                count.set(count.get() + 1);
                count.get() != stop
            }));
            assert_eq!(count.get(), stop);
            assert_eq!(std::fs::read(&path).unwrap(), canary.as_bytes());
            assert!(!staged());
        }
        assert!(save(&|| true));
        assert_eq!(std::fs::read(&path).unwrap(), reference);
        node.shutdown().unwrap();
    }
}

#[test]
fn stale_generation_persistence_gate_refuses_to_overwrite_newer_file_and_cleans_temp() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            ..
        } = super::super::fixture_with_configuration(
            format,
            b"stale gate test body\n".to_vec(),
            |config| config.with_persistent_upload_visibility(true),
        );
        let derived_path = persistence::persisted_projection_path(
            &scratch.0,
            node.repository_id(),
            node.repository_incarnation_id(),
        );
        let _ = prepare(&node).unwrap();
        let older_projection = node
            .service_config
            .upload_visibility_cache
            .entry
            .read()
            .unwrap()
            .as_ref()
            .expect("cached gen-2 projection")
            .clone();

        // Advance head and persist the newer generation.
        let blob2 = b"newer generation body\n".to_vec();
        let blob2_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &blob2);
        let tree2 = tree_bytes(&[(b"100644", b"file.txt", blob2_id)]);
        let tree2_id = git_object_id(format, crypto_object_kind(ObjectType::Tree), &tree2);
        let commit2 = commit_bytes(tree2_id, &[public]);
        let commit2_id = git_object_id(format, crypto_object_kind(ObjectType::Commit), &commit2);
        push_ref_with_objects(
            &node,
            public,
            commit2_id,
            b"refs/heads/public",
            &[
                (ObjectType::Blob, blob2),
                (ObjectType::Tree, tree2),
                (ObjectType::Commit, commit2),
            ],
            b"ij46-stale-gate-push",
        );
        let _ = prepare(&node).unwrap();
        let newer_bytes = std::fs::read(&derived_path).unwrap();

        let scope = persistence::PersistenceScope {
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            incarnation_id: node.repository_incarnation_id(),
        };
        let lock = Mutex::new(());
        let committed = persistence::store_persisted_projection(
            &scratch.0,
            scope,
            &older_projection,
            &lock,
            &|| true,
            || false,
        )
        .unwrap();
        assert!(
            !committed,
            "stale generation must not commit when can_commit() is false"
        );
        assert_eq!(
            std::fs::read(&derived_path).unwrap(),
            newer_bytes,
            "newer persisted projection file must remain untouched"
        );
        let leftover_temps: Vec<_> = std::fs::read_dir(derived_path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftover_temps.is_empty(),
            "stale write must clean up its temp file: {leftover_temps:?}"
        );

        // Paired permitted twin: can_commit() == true succeeds and replaces cleanly.
        let allowed = persistence::store_persisted_projection(
            &scratch.0,
            scope,
            &older_projection,
            &lock,
            &|| true,
            || true,
        )
        .unwrap();
        assert!(allowed);
        assert_ne!(std::fs::read(&derived_path).unwrap(), newer_bytes);
        node.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn corrupted_structural_invariants_with_valid_sha256_trailer_fail_closed() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let payload = b"short blob\n".to_vec();
        let blob_id = git_object_id(format, crypto_object_kind(ObjectType::Blob), &payload);
        let Fixture { scratch, node, .. } =
            super::super::fixture_with_configuration(format, payload, |config| {
                config.with_persistent_upload_visibility(true)
            });
        let derived_path = persistence::persisted_projection_path(
            &scratch.0,
            node.repository_id(),
            node.repository_incarnation_id(),
        );
        let baseline = prepare(&node).unwrap();
        node.shutdown().unwrap();

        // Craft a structurally invalid file WITH a valid trailing SHA-256:
        // set has_commit_time (0x04) on a Blob entry in Pass 1 and splice an
        // 8-byte commit_time immediately after its 1-byte size varint.
        let raw = std::fs::read(&derived_path).unwrap();
        let payload_len = raw.len() - 32;
        let orig_payload = &raw[..payload_len];
        let oid_bytes = blob_id.as_bytes();
        let oid_pos = orig_payload
            .windows(oid_bytes.len())
            .rposition(|window| window == oid_bytes)
            .expect("blob OID present in Pass 1 metadata");
        let flags_pos = oid_pos + oid_bytes.len();
        assert_eq!(orig_payload[flags_pos], 0x02, "expected plain Blob flags");
        assert!(orig_payload[flags_pos + 1] < 0x80, "1-byte size varint");

        let mut mutated = Vec::with_capacity(orig_payload.len() + 8 + 32);
        mutated.extend_from_slice(&orig_payload[..flags_pos]);
        mutated.push(0x06); // Blob + illegal has_commit_time
        mutated.push(orig_payload[flags_pos + 1]);
        mutated.extend_from_slice(&0_i64.to_le_bytes());
        mutated.extend_from_slice(&orig_payload[flags_pos + 2..]);
        let new_digest = fgit_crypto::sha256_digest(&mutated);
        mutated.extend_from_slice(&new_digest);
        std::fs::write(&derived_path, &mutated).unwrap();

        let recovered = OneNode::open_existing(persistent_config(&scratch.0, format)).unwrap();
        let rebuilt = prepare(&recovered).unwrap();
        assert_same_projection(&baseline, &rebuilt);
        let stats = recovered.upload_visibility_persistence_stats();
        assert_eq!(stats.persisted_hits, 0);
        assert_eq!(stats.persisted_seeds, 0);
        assert_eq!(stats.full_walks, 1);
        assert_eq!(stats.persisted_writes, 1);
        recovered.shutdown().unwrap();
        drop(scratch);
    }
}
