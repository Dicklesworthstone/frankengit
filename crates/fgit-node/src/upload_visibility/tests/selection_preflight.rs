//! Selected-work admission uses the verified graph before opening pack bodies.
use super::*;
use fgit_wire::{ObjectFilter, PackOptions};

fn fetch(want: GitOid) -> PackRequest {
    PackRequest {
        version: UploadPackVersion::V2,
        wants: vec![want],
        haves: Vec::new(),
        shallows: Vec::new(),
        deepen: None,
        deepen_since: None,
        deepen_not: Vec::new(),
        filter: None,
        options: PackOptions::NONE,
    }
}

fn selected_ids(keys: &[PackOrderKey]) -> BTreeSet<GitOid> {
    keys.iter().map(|key| key.id).collect()
}

#[test]
fn disclosure_credits_actual_verified_bodies_once_and_no_header_or_projection_bytes() {
    for (format, keep_private) in [
        (GitHashAlgorithm::Sha1, true),
        (GitHashAlgorithm::Sha1, false),
        (GitHashAlgorithm::Sha256, true),
        (GitHashAlgorithm::Sha256, false),
    ] {
        let public_body = vec![b'x'; 4096];
        let mut expected_blobs = BTreeSet::from([
            git_object_id(format, GitObjectKind::Blob, b"common ancestor body"),
            git_object_id(format, GitObjectKind::Blob, &public_body),
        ]);
        let Fixture {
            scratch: _scratch,
            node,
            private,
            private_blob,
            ..
        } = fixture_with_public_body(format, public_body);
        // The fixture publishes both branches. Their common ancestor counts
        // once. After deletion the remaining gitlink must not retain a blob.
        let expected_headers = if keep_private {
            assert!(expected_blobs.insert(private_blob));
            3
        } else {
            delete_private(&node, private);
            2
        };
        let deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::DEFAULT,
        );
        let context = node.upload_request_context(&deadline);
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&context))
            .unwrap();
        let first = node
            .prepare_visible_upload_pack(&context, &materialized, &WireLimits::default(), &deadline)
            .unwrap();
        assert_eq!(
            first
                .objects
                .iter()
                .filter_map(|(id, object)| (object.kind == ObjectType::Blob).then_some(*id))
                .collect::<BTreeSet<_>>(),
            expected_blobs
        );
        let structured: usize = first
            .objects
            .values()
            .filter(|object| object.kind != ObjectType::Blob)
            .map(|object| object.size)
            .sum();
        let blobs: usize = first
            .objects
            .values()
            .filter(|object| object.kind == ObjectType::Blob)
            .map(|object| object.size)
            .sum();
        assert!(structured > 0 && blobs >= 4096);
        assert_eq!(
            deadline.shared.disclosure_headers.load(Ordering::Relaxed),
            expected_headers
        );
        assert_eq!(
            deadline.fabric_extension(),
            Duration::from_nanos(953 * (structured as u64 + expected_headers * 1024))
        );
        assert_eq!(
            deadline
                .shared
                .verified_fabric_bytes
                .load(Ordering::Relaxed),
            structured as u64
        );
        let resumed = node
            .prepare_visible_upload_pack(&context, &materialized, &WireLimits::default(), &deadline)
            .unwrap();
        assert!(Arc::ptr_eq(&first.objects, &resumed.objects));
        assert_eq!(
            deadline.shared.disclosure_headers.load(Ordering::Relaxed),
            expected_headers
        );
        assert_eq!(
            deadline
                .shared
                .verified_fabric_bytes
                .load(Ordering::Relaxed),
            structured as u64
        );

        let other = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::DEFAULT,
        );
        let other_request = node.upload_request_context(&other);
        let cached = node
            .prepare_visible_upload_pack(
                &other_request,
                &materialized,
                &WireLimits::default(),
                &other,
            )
            .unwrap();
        assert!(Arc::ptr_eq(&first.objects, &cached.objects));
        assert_eq!(other.fabric_extension(), Duration::ZERO);
        assert_eq!(other.shared.disclosure_headers.load(Ordering::Relaxed), 0);
        assert_eq!(
            other.shared.verified_fabric_bytes.load(Ordering::Relaxed),
            0
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn slow_blob_headers_fund_the_next_read_but_stalled_and_repeated_walks_do_not() {
    use crate::Exhaustion;

    let Fixture {
        scratch: _scratch,
        node,
        ..
    } = fixture(GitHashAlgorithm::Sha1);
    let ids = (*b"abc").map(|byte| {
        node.put_git_object(ObjectType::Blob, vec![byte])
            .unwrap()
            .identity()
    });
    let start = || {
        let mut deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::try_new(Duration::from_millis(1), Duration::from_secs(3))
                .unwrap(),
        );
        // Leave one second of the real class budget after the greeting.
        let base = node
            .service_config
            .runtime_budgets
            .limits_for(BudgetClass::Database)
            .timeout
            .unwrap();
        deadline.started = deadline
            .started
            .checked_sub(base.checked_sub(Duration::from_secs(1)).unwrap())
            .unwrap();
        deadline
    };
    let running = start();
    let idle = start();
    let request = node.upload_request_context(&running);
    let stalled = node.upload_request_context(&idle);
    let exhaustion = Cell::new(None);
    let source = VerifiedFabricPackSource {
        fabric: &node.fabric,
        object_format: node.object_format,
        maximum_object_bytes: 1,
        database_context: request.authority(),
        database_exhaustion: &exhaustion,
        session_is_live: None,
    };
    let ceiling = FabricReadCeiling::for_upload(&node, request.authority(), &running).unwrap();
    let reads = CeiledFabricSource {
        inner: &source,
        ceiling: Some(&ceiling),
    };
    let absent = git_object_id(node.object_format, GitObjectKind::Blob, b"absent");
    assert!(reads.load_header(absent).is_err());
    assert_eq!(running.fabric_extension(), Duration::ZERO);
    for (i, id) in ids.into_iter().enumerate() {
        if i != 0 {
            std::thread::sleep(Duration::from_millis(550));
        }
        assert_eq!(reads.load_header(id).unwrap(), (ObjectType::Blob, 1));
    }
    // The third read crossed the original deadline. The same class that
    // waited without delivering anything can no longer start its first read.
    let idle_ceiling = FabricReadCeiling::for_upload(&node, stalled.authority(), &idle);
    let idle_stop = Cell::new(None);
    let idle_source = VerifiedFabricPackSource {
        database_context: stalled.authority(),
        database_exhaustion: &idle_stop,
        ..source
    };
    let idle_reads = CeiledFabricSource {
        inner: &idle_source,
        ceiling: idle_ceiling.as_ref(),
    };
    assert!(idle_reads.load_header(ids[0]).is_err());
    assert_eq!(idle_stop.get(), Some(Exhaustion::Deadline));
    assert_eq!(exhaustion.get(), None);
    assert_eq!(idle.fabric_extension(), Duration::ZERO);
    assert_eq!(running.fabric_extension(), Duration::from_secs(3));
    assert_eq!(
        running.shared.verified_fabric_bytes.load(Ordering::Relaxed),
        0
    );
    let resumed = node.upload_request_context(&running);
    assert!(
        resumed
            .authority()
            .attached_native_cx()
            .unwrap()
            .budget()
            .remaining_time(node.runtime.now())
            .unwrap()
            > Duration::from_secs(1)
    );
    // A failed delta and its fallback may visit the same IDs.
    ceiling.visibility.restart_walk();
    for id in ids {
        assert_eq!(reads.load_header(id).unwrap(), (ObjectType::Blob, 1));
    }
    assert_eq!(running.shared.disclosure_headers.load(Ordering::Relaxed), 3);
    assert_eq!(ceiling.visibility.headers.get(), 6);
    assert_eq!(
        running.budget(),
        GitDaemonSessionTimeout::DEFAULT.duration()
    );
    node.shutdown().unwrap();
}

#[test]
fn preflight_reports_the_complete_selected_total_before_any_body_read() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch: _scratch,
            mut node,
            public,
            private,
            ..
        } = fixture_with_public_body(format, vec![b'x'; 4096]);
        let context = node.request_context();
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&context))
            .unwrap();
        let deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::DEFAULT,
        );
        let scope = node
            .prepare_visible_upload_pack(&context, &materialized, &WireLimits::default(), &deadline)
            .unwrap();
        let request = fetch(public);
        let (keys, _, exact) = scope
            .prepare_selection(
                &request,
                &node.selected_pack_limits,
                usize::MAX,
                &mut |_, _| panic!("ordinary filters never read a pattern blob"),
                &mut || true,
            )
            .unwrap();
        assert!(exact > 4096);
        // Losing the body store after the proof makes any accidental fabric
        // read observable. Metadata preparation must still complete/refuse.
        let objects = node.storage_root().join("objects");
        let parked = node.storage_root().join("objects-preflight-test");
        std::fs::rename(&objects, &parked).unwrap();
        let pack_context = node.session_pack_materialization_context(&deadline);
        node.selected_pack_limits.max_total_expanded_bytes = exact - 1;
        let refusal = node
            .prepare_upload_pack_selection(
                &materialized,
                &scope,
                &request,
                &deadline,
                &pack_context,
                node.request_context().authority(),
                &Cell::new(None),
                &mut || true,
            )
            .unwrap_err();
        assert!(
            matches!(
                &refusal,
                NodePackMaterializationRefusal::Pack(error)
                    if matches!(error.as_ref(), PackWriteError::Pack(PackError::TotalExpandedLimit {
                        actual, limit,
                    }) if *actual == exact && *limit == exact - 1)
            ),
            "{refusal:?}"
        );
        assert!(refusal.to_string().contains("--pack-max-expanded-mib"));
        assert_eq!(
            deadline
                .shared
                .selected_upload_bytes
                .load(Ordering::Relaxed),
            0
        );

        node.selected_pack_limits.max_total_expanded_bytes = exact;
        node.selected_pack_limits.max_object_bytes = 4095;
        assert!(matches!(
            node.prepare_upload_pack_selection(
                &materialized, &scope, &request, &deadline, &pack_context, node.request_context().authority(), &Cell::new(None), &mut || true,
            ),
            Err(NodePackMaterializationRefusal::Pack(error))
                if matches!(error.as_ref(), PackWriteError::Pack(PackError::ObjectSizeLimit {
                    actual: 4096, limit: 4095,
                }))
        ));
        assert_eq!(
            deadline
                .shared
                .selected_upload_bytes
                .load(Ordering::Relaxed),
            0
        );

        node.selected_pack_limits.max_object_bytes = 4096;
        let prepared = node
            .prepare_upload_pack_selection(
                &materialized,
                &scope,
                &request,
                &deadline,
                &pack_context,
                node.request_context().authority(),
                &Cell::new(None),
                &mut || true,
            )
            .unwrap();
        assert_eq!(selected_ids(&prepared.keys), selected_ids(&keys));
        assert_eq!(
            deadline
                .shared
                .selected_upload_bytes
                .load(Ordering::Relaxed),
            exact as u64
        );
        assert!(
            node.materialize_prepared_upload_pack(
                &materialized,
                &prepared,
                context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            )
            .is_err(),
            "body verification is still required before publication"
        );
        std::fs::rename(&parked, &objects).unwrap();
        let actual = node
            .materialize_prepared_upload_pack(
                &materialized,
                &prepared,
                context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            )
            .unwrap()
            .into_bytes()
            .unwrap();
        let prior = node
            .materialize_selected_pack_in_scope(
                &materialized,
                scope.closure_for(&materialized).unwrap(),
                Some((&scope, &request)),
                Some(&request.wants),
                &request.haves,
                crate::selected_fetch_write_profile(&request),
                context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            )
            .unwrap()
            .into_bytes()
            .unwrap();
        assert_eq!(
            actual, prior,
            "preflight preserves deterministic pack bytes"
        );
        delete_private(&node, private);
        let changed = node
            .runtime()
            .block_on(node.materialize_admission())
            .unwrap();
        expect_code(
            node.materialize_prepared_upload_pack(
                &changed,
                &prepared,
                context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            ),
            RefusalCode::AuthorityReceiptStale,
        );
        let fresh_deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::DEFAULT,
        );
        expect_code(
            node.prepare_upload_pack_selection(
                &changed,
                &scope,
                &request,
                &fresh_deadline,
                &pack_context,
                node.request_context().authority(),
                &Cell::new(None),
                &mut || true,
            ),
            RefusalCode::AuthorityReceiptStale,
        );
        assert_eq!(
            fresh_deadline
                .shared
                .selected_upload_bytes
                .load(Ordering::Relaxed),
            0
        );
        node.shutdown().unwrap();
    }
}

#[test]
fn selected_work_follows_have_subtraction_filters_shallow_and_explicit_lazy_wants() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch: _scratch,
            node,
            public,
            private,
            private_blob,
            ancestor,
            visible,
            ..
        } = fixture(format);
        delete_private(&node, private);
        let (inner_tag, outer_tag, deleted_tag) = publish_tag_fixture(&node, public);
        let context = node.request_context();
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&context))
            .unwrap();
        let deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::DEFAULT,
        );
        let mut scope = node
            .prepare_visible_upload_pack(&context, &materialized, &WireLimits::default(), &deadline)
            .unwrap();
        assert!(!scope.path_hashes.contains_key(&private));
        assert!(!scope.path_hashes.contains_key(&private_blob));
        assert!(!scope.path_hashes.contains_key(&deleted_tag));
        assert!(
            scope
                .path_hashes
                .keys()
                .all(|id| scope.objects.contains_key(id))
        );
        let base = fetch(public);
        let mut requests = vec![base.clone()];
        for filter in [
            ObjectFilter::BlobNone,
            ObjectFilter::TreeDepth(0),
            ObjectFilter::Combine(vec![
                ObjectFilter::BlobLimit(22),
                ObjectFilter::TreeDepth(1),
            ]),
        ] {
            let mut filtered = base.clone();
            filtered.filter = Some(filter);
            requests.push(filtered);
        }
        let mut incremental = base.clone();
        incremental.haves = vec![ancestor];
        requests.push(incremental);
        let mut shallow = base.clone();
        shallow.deepen = Some(1);
        requests.push(shallow);
        let blob = visible
            .iter()
            .find(|id| scope.kind_of(id) == Some(ObjectType::Blob))
            .copied()
            .unwrap();
        let mut lazy = fetch(blob);
        lazy.filter = Some(ObjectFilter::BlobNone);
        lazy.haves = vec![public];
        requests.push(lazy);
        let mut noop = base.clone();
        noop.haves = vec![public];
        requests.push(noop);
        // Obtain the actual negotiated include-tag option from the v2 machine;
        // PackOptions deliberately exposes no arbitrary bit constructor.
        let capabilities = Capabilities::parse_v1(
            format!("fetch object-format={}", format.as_str()).as_bytes(),
            &WireLimits::default(),
        )
        .unwrap();
        let mut machine = V2UploadPack::new(capabilities, WireLimits::default()).unwrap();
        let transition = machine
            .push_bytes(
                &encode_packets(
                    &[
                        Packet::Data(b"command=fetch\n".to_vec()),
                        Packet::Delimiter,
                        Packet::Data(format!("want {public}\n").into_bytes()),
                        Packet::Data(b"include-tag\n".to_vec()),
                        Packet::Data(b"done\n".to_vec()),
                        Packet::Flush,
                    ],
                    &WireLimits::default(),
                )
                .unwrap(),
                scope.repository(),
            )
            .unwrap();
        let tagged = transition
            .events
            .into_iter()
            .find_map(|event| match event {
                crate::WireEvent::PackRequested(request) => Some(request),
                _ => None,
            })
            .unwrap();
        requests.push(tagged);
        for request in requests {
            let pack_context = node.session_pack_materialization_context(&deadline);
            let prepared = node
                .prepare_upload_pack_selection(
                    &materialized,
                    &scope,
                    &request,
                    &deadline,
                    &pack_context,
                    node.request_context().authority(),
                    &Cell::new(None),
                    &mut || true,
                )
                .unwrap();
            let ids = selected_ids(&prepared.keys);
            assert!(!ids.contains(&private_blob) && !ids.contains(&deleted_tag));
            assert!(prepared.keys.windows(2).all(|pair| pair[0].id < pair[1].id));
            for key in &prepared.keys {
                assert_eq!(key.recency, 0);
                assert_eq!(key.path_hash, scope.path_hash_of(&key.id));
            }
            let exact: usize = ids.iter().map(|id| scope.objects[id].size).sum();
            let (_, _, admitted) = scope
                .prepare_selection(
                    &request,
                    &node.selected_pack_limits,
                    usize::MAX,
                    &mut |_, _| panic!("ordinary filters never read a pattern blob"),
                    &mut || true,
                )
                .unwrap();
            assert_eq!(admitted, exact);
            // Packing hints cannot alter membership, have evidence or admitted
            // work under any of these filter/shallow/include-tag selections.
            let hints = std::mem::take(&mut scope.path_hashes);
            let unhinted = scope.prepare_selection(
                &request,
                &node.selected_pack_limits,
                usize::MAX,
                &mut |_, _| panic!("ordinary filters never read a pattern blob"),
                &mut || true,
            );
            scope.path_hashes = hints;
            let (unhinted, held, bytes) = unhinted.unwrap();
            assert_eq!(selected_ids(&unhinted), ids);
            assert_eq!(held, prepared.held);
            assert_eq!(bytes, exact);
            assert!(unhinted.iter().all(|key| key.path_hash == 0));
            if request.wants == [blob] {
                assert_eq!(ids, BTreeSet::from([blob]));
            }
            if request.haves == [public] && request.wants == [public] {
                assert!(ids.is_empty());
            }
            if request.deepen == Some(1) {
                assert!(!ids.contains(&ancestor));
            }
            if request.filter == Some(ObjectFilter::BlobNone) && request.wants == [public] {
                assert!(
                    prepared
                        .keys
                        .iter()
                        .all(|key| key.object_type != ObjectType::Blob)
                );
            }
            if request.options.include_tag() {
                assert!(ids.contains(&inner_tag) && ids.contains(&outer_tag));
            }
            let actual = node
                .materialize_prepared_upload_pack(
                    &materialized,
                    &prepared,
                    context.authority(),
                    &Cell::new(None),
                    None,
                    &mut || true,
                )
                .unwrap()
                .into_bytes()
                .unwrap();
            let prior = node
                .materialize_selected_pack_in_scope(
                    &materialized,
                    scope.closure_for(&materialized).unwrap(),
                    Some((&scope, &request)),
                    Some(&request.wants),
                    &request.haves,
                    crate::selected_fetch_write_profile(&request),
                    context.authority(),
                    &Cell::new(None),
                    None,
                    &mut || true,
                )
                .unwrap()
                .into_bytes()
                .unwrap();
            assert_eq!(actual, prior);
        }
        node.shutdown().unwrap();
    }
}

#[test]
fn disclosure_and_authority_export_keep_the_buffered_limit_separate_from_blobs() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch: _scratch,
            mut node,
            ..
        } = fixture_with_configuration(format, b"small blob".to_vec(), |config| {
            config.with_selected_pack_blob_limit(128 * 1024 * 1024)
        });
        // Keep the real stored files and stream allowance. Reduce only the
        // in-process reader bound so the first metadata body exceeds it.
        let original = node.max_object_bytes;
        node.max_object_bytes = 1;
        let context = node.request_context();
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&context))
            .unwrap();
        let discover = |node: &OneNode| {
            let deadline = GitDaemonSessionDeadline::new(
                GitDaemonSessionTimeout::DEFAULT,
                GitDaemonSessionWorkScaling::FLAT,
            );
            node.prepare_visible_upload_pack(
                &context,
                &materialized,
                &WireLimits::default(),
                &deadline,
            )
            .map(|_| ())
        };
        let Err(crate::NodeGitDaemonServeRefusal::Pack(served)) = discover(&node) else {
            panic!("discovery must refuse the buffered commit")
        };
        let Err(exported) = node
            .runtime()
            .block_on(node.authority_selected_pack_payload())
        else {
            panic!("export must refuse oversized metadata before emitting a pack")
        };
        for refusal in [served.as_ref(), &exported] {
            let NodePackMaterializationRefusal::BufferedObjectLimit { actual, limit } = refusal
            else {
                panic!("unexpected metadata refusal {refusal:?}");
            };
            assert_eq!(*limit, 1);
            assert!(*actual > *limit);
            assert!(!refusal.to_string().contains("--pack-max-blob-mib"));
        }
        node.max_object_bytes = original;
        discover(&node).unwrap();
        node.runtime()
            .block_on(node.authority_selected_pack_payload())
            .unwrap();
        node.shutdown().unwrap();
    }
}

#[test]
fn preflight_allows_streamed_blob_metadata_above_the_buffered_body_cap() {
    let Fixture {
        scratch: _scratch,
        node,
        public,
        ..
    } = fixture(GitHashAlgorithm::Sha256);
    let context = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&context))
        .unwrap();
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::DEFAULT,
    );
    let mut scope = node
        .prepare_visible_upload_pack(&context, &materialized, &WireLimits::default(), &deadline)
        .unwrap();
    let large = 64 * 1024 * 1024;
    let blob = scope
        .objects
        .iter()
        .find(|(_, object)| object.kind == ObjectType::Blob)
        .map(|(id, _)| *id)
        .unwrap();
    // Header-only fixture: no allocation or body read is needed for admission.
    // The node's projection cache shares the map, so forge on a private copy.
    scope.repository.shallow_proof = None;
    Arc::make_mut(&mut scope.objects)
        .get_mut(&blob)
        .unwrap()
        .size = large;
    let limits = PackLimits {
        max_object_bytes: large,
        max_total_expanded_bytes: large,
        ..PackLimits::default()
    };
    let (keys, _, bytes) = scope
        .prepare_selection(
            &fetch(blob),
            &limits,
            32 * 1024 * 1024,
            &mut |_, _| panic!("ordinary filters never read a pattern blob"),
            &mut || true,
        )
        .unwrap();
    assert_eq!(selected_ids(&keys), BTreeSet::from([blob]));
    assert_eq!(keys[0].path_hash, scope.path_hash_of(&blob));
    assert_ne!(keys[0].path_hash, 0);
    assert_eq!(bytes, large);
    Arc::make_mut(&mut scope.objects)
        .get_mut(&public)
        .unwrap()
        .size = large;
    assert!(
        matches!(scope.prepare_selection(&fetch(public), &limits, 32 * 1024 * 1024, &mut |_, _| panic!("ordinary filters never read a pattern blob"), &mut || true),
            Err(NodePackMaterializationRefusal::BufferedObjectLimit { actual, limit })
                if actual == large && limit == 32 * 1024 * 1024
        )
    );
    node.shutdown().unwrap();
}

#[test]
fn selection_honors_configured_graph_edge_budget_above_pack_entry_cap_with_refusal_twin() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let base_config = NodeConfig::new(
            scratch.0.clone(),
            TenantId::from_bytes([0x71; 16]),
            RepositoryId::from_bytes([0x72; 16]),
        )
        .with_object_format(format);
        let allowed_config = base_config
            .clone()
            .with_upload_visible_graph_edges(9)
            .unwrap();
        let (mut node, _) = OneNode::init(allowed_config).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();
        let blob = node
            .put_git_object(ObjectType::Blob, b"shared-edge-dense-leaf".to_vec())
            .unwrap()
            .identity();
        let tree_entries: Vec<(&[u8], Vec<u8>, GitOid)> = (0..8)
            .map(|index| (b"100644".as_slice(), format!("f{index}").into_bytes(), blob))
            .collect();
        let entry_refs: Vec<(&[u8], &[u8], GitOid)> = tree_entries
            .iter()
            .map(|(mode, name, id)| (*mode, name.as_slice(), *id))
            .collect();
        let tree = node
            .put_git_object(ObjectType::Tree, tree_bytes(&entry_refs))
            .unwrap()
            .identity();
        let commit = node
            .put_git_object(ObjectType::Commit, commit_bytes(tree, &[]))
            .unwrap()
            .identity();
        let objects = BTreeSet::from([blob, tree, commit]);
        let zero = GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap();
        let updates = [SourceRefUpdate {
            old: zero,
            new: commit,
            ref_name: b"refs/heads/main".to_vec(),
        }];
        let closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))
            .unwrap(),
            objects: objects.clone(),
        };
        let receipt = SourceImportReceipt {
            object_format: format,
            object_count: u32::try_from(closure.objects.len()).unwrap(),
            delete_only: false,
            origin: SourceImportOrigin::LocalGitDirectory,
        };
        let validated = validate_source_import(&updates, &receipt, closure).unwrap();
        let admission_context = AdmissionContext {
            head_key: node.head_key.clone(),
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            principal_id: PrincipalId::from_bytes([0x73; 16]),
            idempotency_key: IdempotencyKey::new(b"edge-dense-fixture-import".to_vec()).unwrap(),
            object_format: format,
        };
        let request_context = node.request_context();
        node.runtime()
            .block_on(node.admit_validated_source_import_durable_in(
                &request_context,
                &admission_context,
                &validated,
                AdmissionLimits::default(),
            ))
            .unwrap();

        // 3 unique objects, 9 graph edges (commit -> tree plus 8 tree -> blob).
        // PackLimits::max_entries = 3 is strictly below the 9-edge graph while
        // --upload-max-graph-edges = 9 admits it.
        node.selected_pack_limits.max_entries = 3;
        let materialized = node
            .runtime()
            .block_on(node.materialize_admission_in(&request_context))
            .unwrap();
        let deadline = GitDaemonSessionDeadline::new(
            GitDaemonSessionTimeout::DEFAULT,
            GitDaemonSessionWorkScaling::DEFAULT,
        );
        let mut scope = node
            .prepare_visible_upload_pack(
                &request_context,
                &materialized,
                &WireLimits::default(),
                &deadline,
            )
            .unwrap();
        assert_eq!(scope.max_edges(), 9);
        let request = fetch(commit);
        let pack_context = node.session_pack_materialization_context(&deadline);
        let prepared = node
            .prepare_upload_pack_selection(
                &materialized,
                &scope,
                &request,
                &deadline,
                &pack_context,
                request_context.authority(),
                &Cell::new(None),
                &mut || true,
            )
            .unwrap();
        assert_eq!(selected_ids(&prepared.keys), objects);
        let actual = node
            .materialize_prepared_upload_pack(
                &materialized,
                &prepared,
                request_context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            )
            .unwrap()
            .into_bytes()
            .unwrap();
        let prior = node
            .materialize_selected_pack_in_scope(
                &materialized,
                scope.closure_for(&materialized).unwrap(),
                Some((&scope, &request)),
                Some(&request.wants),
                &request.haves,
                crate::selected_fetch_write_profile(&request),
                request_context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            )
            .unwrap()
            .into_bytes()
            .unwrap();
        assert_eq!(actual, prior);

        // Both want and have walks visit the same eight tree entries. A
        // repeated child consumes an edge and a poll but only one held ID.
        // The foreign have must not widen that set.
        let mut incremental = fetch(commit);
        incremental.haves = vec![git_object_id(format, GitObjectKind::Blob, b"foreign"), tree];
        let select = |mut live: &mut dyn FnMut() -> bool| {
            scope.prepare_selection(
                &incremental,
                &node.selected_pack_limits,
                usize::MAX,
                &mut |_, _| panic!("unfiltered fetch"),
                &mut live,
            )
        };
        let mut polls = 0;
        let (keys, held, expanded) = select(&mut || {
            polls += 1;
            true
        })
        .unwrap();
        assert_eq!(selected_ids(&keys), BTreeSet::from([commit]));
        assert_eq!(held, BTreeSet::from([tree, blob]));
        assert_eq!(expanded, scope.objects[&commit].size);
        assert!(polls >= 9 + 8);
        for stop in 1..=polls {
            let mut seen = 0;
            let result = select(&mut || {
                seen += 1;
                seen < stop
            });
            assert!(
                matches!(result, Err(NodePackMaterializationRefusal::Pack(error))
                if matches!(error.as_ref(), PackWriteError::Pack(PackError::DeadlineExceeded)))
            );
            assert_eq!(seen, stop);
        }
        let (retry, retry_held, retry_bytes) = select(&mut || true).unwrap();
        assert_eq!(retry, keys);
        assert_eq!(retry_held, held);
        assert_eq!(retry_bytes, expanded);

        // Paired refusal twin at exact - 1 edges: both selection paths refuse
        // with the true configured edge ceiling rather than max_entries.
        scope.max_edges = 8;
        let preflight_refusal = scope
            .prepare_selection(
                &request,
                &node.selected_pack_limits,
                usize::MAX,
                &mut |_, _| panic!("ordinary filters never read a pattern blob"),
                &mut || true,
            )
            .unwrap_err();
        assert!(
            matches!(
                &preflight_refusal,
                NodePackMaterializationRefusal::Pack(error)
                    if matches!(error.as_ref(), PackWriteError::Pack(PackError::EntryCountLimit { actual: 9, limit: 8 }))
            ),
            "{preflight_refusal:?}"
        );
        let scope_refusal = node
            .materialize_selected_pack_in_scope(
                &materialized,
                scope.closure_for(&materialized).unwrap(),
                Some((&scope, &request)),
                Some(&request.wants),
                &request.haves,
                crate::selected_fetch_write_profile(&request),
                request_context.authority(),
                &Cell::new(None),
                None,
                &mut || true,
            )
            .unwrap_err();
        assert!(
            matches!(
                &scope_refusal,
                NodePackMaterializationRefusal::Pack(error)
                    if matches!(error.as_ref(), PackWriteError::Pack(PackError::EntryCountLimit { actual: 9, limit: 8 }))
            ),
            "{scope_refusal:?}"
        );
        node.shutdown().unwrap();

        // Disclosure walk with the same exact - 1 budget refuses consistently.
        let narrowed =
            OneNode::open_existing(base_config.with_upload_visible_graph_edges(8).unwrap())
                .unwrap();
        let narrowed_context = narrowed.request_context();
        let narrowed_materialized = narrowed
            .runtime()
            .block_on(narrowed.materialize_admission_in(&narrowed_context))
            .unwrap();
        let disclosure_refusal = narrowed
            .prepare_visible_upload_pack(
                &narrowed_context,
                &narrowed_materialized,
                &WireLimits::default(),
                &deadline,
            )
            .err()
            .expect("disclosure walk at edge budget - 1 must refuse");
        assert!(
            matches!(
                &disclosure_refusal,
                crate::NodeGitDaemonServeRefusal::Pack(error)
                    if matches!(
                        error.as_ref(),
                        NodePackMaterializationRefusal::DisclosureGraph(
                            RefusalCode::ResourceBudgetExceeded
                        )
                    )
            ),
            "{disclosure_refusal:?}"
        );
        narrowed.shutdown().unwrap();
    }
}

#[test]
fn default_pack_limits_allow_over_one_million_edges_within_default_upload_graph_budget() {
    let Fixture {
        scratch: _scratch,
        node,
        ..
    } = fixture(GitHashAlgorithm::Sha1);
    let context = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&context))
        .unwrap();
    let deadline = GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::DEFAULT,
    );
    let mut scope = node
        .prepare_visible_upload_pack(&context, &materialized, &WireLimits::default(), &deadline)
        .unwrap();
    scope.repository.shallow_proof = None;
    assert_eq!(scope.max_edges(), crate::DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES);

    // Mirrors a history with >1,000,000 tree/commit edges across far fewer
    // unique objects (frankengit-s1sk): 1,000 blobs, 1,050 trees referencing
    // all 1,000 blobs, and a 1,050-commit linear chain (3,100 objects,
    // 1,052,099 inspected edges).
    let mut objects = BTreeMap::new();
    let mut blob_edges = Vec::with_capacity(1_000);
    for index in 0..1_000_u32 {
        let id = git_object_id(
            GitHashAlgorithm::Sha1,
            crypto_object_kind(ObjectType::Blob),
            format!("blob-{index}").as_bytes(),
        );
        objects.insert(
            id,
            crate::upload_visibility::partial_clone::FilterObject {
                kind: ObjectType::Blob,
                commit_time: None,
                size: 8,
                edges: Vec::new().into(),
            },
        );
        blob_edges.push((id, ObjectType::Blob));
    }
    let mut previous_commit: Option<GitOid> = None;
    for index in 0..1_050_u32 {
        let tree_id = git_object_id(
            GitHashAlgorithm::Sha1,
            crypto_object_kind(ObjectType::Tree),
            format!("tree-{index}").as_bytes(),
        );
        objects.insert(
            tree_id,
            crate::upload_visibility::partial_clone::FilterObject {
                kind: ObjectType::Tree,
                commit_time: None,
                size: 64,
                edges: blob_edges.clone().into(),
            },
        );
        let mut commit_edges = vec![(tree_id, ObjectType::Tree)];
        if let Some(parent) = previous_commit {
            commit_edges.push((parent, ObjectType::Commit));
        }
        let commit_id = git_object_id(
            GitHashAlgorithm::Sha1,
            crypto_object_kind(ObjectType::Commit),
            format!("commit-{index}").as_bytes(),
        );
        objects.insert(
            commit_id,
            crate::upload_visibility::partial_clone::FilterObject {
                kind: ObjectType::Commit,
                commit_time: Some(i64::from(index)),
                size: 128,
                edges: commit_edges.into(),
            },
        );
        previous_commit = Some(commit_id);
    }
    let tip = previous_commit.unwrap();
    let all_ids: BTreeSet<GitOid> = objects.keys().copied().collect();
    assert_eq!(all_ids.len(), 3_100);
    scope.closure = Arc::new(PermittedObjectClosure::new(all_ids.clone()));
    scope.objects = Arc::new(objects);
    scope.path_hashes = Arc::new(BTreeMap::new());

    let default_limits = PackLimits::default();
    assert_eq!(default_limits.max_entries, 1_000_000);
    let (keys, held, _) = scope
        .prepare_selection(
            &fetch(tip),
            &default_limits,
            usize::MAX,
            &mut |_, _| panic!("ordinary filters never read a pattern blob"),
            &mut || true,
        )
        .unwrap();
    assert_eq!(selected_ids(&keys), all_ids);
    assert!(held.is_empty());

    // Paired refusal twin: the pre-fix 1,000,000 edge cap refuses at edge
    // 1,000,001 on the exact same graph and request.
    scope.max_edges = usize::try_from(default_limits.max_entries).unwrap();
    let refusal = scope
        .prepare_selection(
            &fetch(tip),
            &default_limits,
            usize::MAX,
            &mut |_, _| panic!("ordinary filters never read a pattern blob"),
            &mut || true,
        )
        .unwrap_err();
    assert!(
        matches!(
            &refusal,
            NodePackMaterializationRefusal::Pack(error)
                if matches!(error.as_ref(), PackWriteError::Pack(PackError::EntryCountLimit {
                    actual: 1_000_001,
                    limit: 1_000_000,
                }))
        ),
        "{refusal:?}"
    );
    node.shutdown().unwrap();
}

#[test]
fn authority_export_groups_repeated_file_versions_by_basename_for_delta_packing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = NodeConfig::new(
            scratch.0.clone(),
            TenantId::from_bytes([0x74; 16]),
            RepositoryId::from_bytes([0x75; 16]),
        )
        .with_object_format(format);
        let (mut node, _) = OneNode::init(config).unwrap();
        node.bring_into_service(HeadGeneration::FIRST).unwrap();

        let mut objects = BTreeSet::new();
        // 48 distinct unrelated blobs ensure random OID order scatters the
        // repeated `issues.jsonl` versions across the 32-entry delta window
        // unless export derives basename_path_hash hints from admitted trees.
        let mut noise_entries: Vec<(&[u8], Vec<u8>, GitOid)> = Vec::new();
        for index in 0..48_u32 {
            let mut body = Vec::with_capacity(2048);
            let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ u64::from(index + 1);
            for _ in 0..256 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                body.extend_from_slice(&state.to_le_bytes());
            }
            let blob = node
                .put_git_object(ObjectType::Blob, body)
                .unwrap()
                .identity();
            objects.insert(blob);
            noise_entries.push((
                b"100644".as_slice(),
                format!("z-noise-{index:02}.bin").into_bytes(),
                blob,
            ));
        }

        // 8 versions of a 16 KiB pseudo-random base `issues.jsonl`, each
        // differing by one trailing record (128 KiB total expanded).
        let mut base_issues = Vec::with_capacity(16 * 1024);
        let mut state = 0x517c_c1b7_2722_0a95_u64;
        for _ in 0..2048 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            base_issues.extend_from_slice(&state.to_le_bytes());
        }
        let mut previous_commit: Option<GitOid> = None;
        for rev in 0..8_u32 {
            let mut body = base_issues.clone();
            body.extend_from_slice(format!("\nrev-{rev:02}\n").as_bytes());
            let issues_blob = node
                .put_git_object(ObjectType::Blob, body)
                .unwrap()
                .identity();
            objects.insert(issues_blob);
            let mut entries: Vec<(&[u8], &[u8], GitOid)> = Vec::with_capacity(49);
            entries.push((
                b"100644".as_slice(),
                b"issues.jsonl".as_slice(),
                issues_blob,
            ));
            for (mode, name, id) in &noise_entries {
                entries.push((*mode, name.as_slice(), *id));
            }
            let tree = node
                .put_git_object(ObjectType::Tree, tree_bytes(&entries))
                .unwrap()
                .identity();
            objects.insert(tree);
            let parents: Vec<GitOid> = previous_commit.into_iter().collect();
            let commit = node
                .put_git_object(ObjectType::Commit, commit_bytes(tree, &parents))
                .unwrap()
                .identity();
            objects.insert(commit);
            previous_commit = Some(commit);
        }
        let tip = previous_commit.unwrap();
        let zero = GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap();
        let updates = [SourceRefUpdate {
            old: zero,
            new: tip,
            ref_name: b"refs/heads/main".to_vec(),
        }];
        let closure = ValidatedClosure {
            object_closure_root: permitted_object_closure_root(&PermittedObjectClosure::new(
                objects.clone(),
            ))
            .unwrap(),
            objects: objects.clone(),
        };
        let receipt = SourceImportReceipt {
            object_format: format,
            object_count: u32::try_from(closure.objects.len()).unwrap(),
            delete_only: false,
            origin: SourceImportOrigin::LocalGitDirectory,
        };
        let validated = validate_source_import(&updates, &receipt, closure).unwrap();
        let admission_context = AdmissionContext {
            head_key: node.head_key.clone(),
            tenant_id: node.tenant_id(),
            repository_id: node.repository_id(),
            principal_id: PrincipalId::from_bytes([0x76; 16]),
            idempotency_key: IdempotencyKey::new(b"export-delta-fixture-import".to_vec()).unwrap(),
            object_format: format,
        };
        let request = node.request_context();
        node.runtime()
            .block_on(node.admit_validated_source_import_durable_in(
                &request,
                &admission_context,
                &validated,
                AdmissionLimits::default(),
            ))
            .unwrap();

        let payload = node
            .runtime()
            .block_on(node.authority_selected_pack_payload_in(&request))
            .unwrap();
        let writer = payload.receipt().writer().unwrap().clone();
        assert_eq!(writer.object_count as usize, objects.len());
        assert!(
            writer.delta_count >= 7,
            "{format:?}: expected >= 7 deltas across 8 versions of issues.jsonl, got {}",
            writer.delta_count
        );
        let bytes = payload.into_bytes().unwrap();
        assert_eq!(bytes.len(), writer.output_bytes);
        // 48 * 2 KiB incompressible noise (~96 KiB) + 1 full 16 KiB base +
        // 7 tiny deltas + trees/commits must stay far below the ~224 KiB
        // full-base size that results when issues.jsonl versions miss the window.
        assert!(
            bytes.len() < 140 * 1024,
            "{format:?}: expected compact delta-packed export (<140 KiB), got {} bytes",
            bytes.len()
        );
        let body = fgit_pack::validate_pack_trailer(
            &bytes,
            format,
            &node.selected_pack_limits,
            &fgit_pack::NativeChecksumVerifier,
        )
        .unwrap();
        assert_eq!(
            fgit_pack::parse_pack_header(body, &node.selected_pack_limits)
                .unwrap()
                .object_count as usize,
            objects.len()
        );
        node.shutdown().unwrap();
    }
}
