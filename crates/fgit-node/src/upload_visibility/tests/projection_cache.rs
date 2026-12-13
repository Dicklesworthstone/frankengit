//! A visible projection is reused across sessions only at its exact basis,
//! roots and limits, and reuse reads no object (frankengit-8g42). Reusing or
//! cloning an adapter must also share its complete immutable graph indexes,
//! without sharing another connection's deadline or replacement proof.
use super::*;
use std::path::Path;
mod incremental;
mod shared;
mod warmup;

fn session_deadline() -> GitDaemonSessionDeadline {
    GitDaemonSessionDeadline::new(
        GitDaemonSessionTimeout::DEFAULT,
        GitDaemonSessionWorkScaling::FLAT,
    )
}

fn prepare(node: &OneNode) -> Result<VisibleUploadPack, NodeGitDaemonServeRefusal> {
    let request = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    node.prepare_visible_upload_pack(
        &request,
        &materialized,
        &WireLimits::default(),
        &session_deadline(),
    )
}

/// The fixture's configuration, rebuilt: a new service with its own empty
/// projection cache over the same stored repository.
fn independent_config(root: &Path, format: GitHashAlgorithm) -> NodeConfig {
    NodeConfig::new(
        root.to_path_buf(),
        TenantId::from_bytes([0x62; 16]),
        RepositoryId::from_bytes([0x63; 16]),
    )
    .with_object_format(format)
}

/// One stored object moved aside (the fabric names each file by its object
/// id) and put back on drop.
struct Hidden {
    stored: PathBuf,
    aside: PathBuf,
}

impl Hidden {
    fn object(root: &Path, id: GitOid) -> Self {
        let name = id.to_string();
        let stored = find_file(root, &name).expect("the fabric stores the object by id");
        let aside = stored.with_extension("hidden");
        std::fs::rename(&stored, &aside).unwrap();
        Self { stored, aside }
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        std::fs::rename(&self.aside, &self.stored).unwrap();
    }
}

fn find_file(directory: &Path, name: &str) -> Option<PathBuf> {
    for entry in std::fs::read_dir(directory).ok()? {
        let path = entry.ok()?.path();
        if path.is_dir() {
            if let Some(found) = find_file(&path, name) {
                return Some(found);
            }
        } else if path.file_name().and_then(|file| file.to_str()) == Some(name) {
            return Some(path);
        }
    }
    None
}

/// Imports one new ref at an existing commit whose reachable `objects` are
/// already stored, as the fixture imports its own refs.
fn create_named_ref(
    node: &OneNode,
    tip: GitOid,
    objects: &BTreeSet<GitOid>,
    ref_name: &[u8],
    retry_key: &[u8],
) {
    let format = node.object_format;
    let zero = GitOid::from_hex(format, &"0".repeat(format.digest_len() * 2)).unwrap();
    let updates = [SourceRefUpdate {
        old: zero,
        new: tip,
        ref_name: ref_name.to_vec(),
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
    let context = AdmissionContext {
        head_key: node.head_key.clone(),
        tenant_id: node.tenant_id(),
        repository_id: node.repository_id(),
        principal_id: PrincipalId::from_bytes([0x64; 16]),
        idempotency_key: IdempotencyKey::new(retry_key.to_vec()).unwrap(),
        object_format: format,
    };
    let request = node.request_context();
    let imported = node
        .runtime()
        .block_on(node.admit_validated_source_import_durable_in(
            &request,
            &context,
            &validated,
            AdmissionLimits::default(),
        ))
        .unwrap();
    assert!(imported.commands.iter().all(|command| matches!(
        command.terminal.outcome,
        fgit_types::DecisionOutcome::Committed { .. }
    )));
}

fn assert_same_projection(left: &VisibleUploadPack, right: &VisibleUploadPack) {
    assert_eq!(left.closure, right.closure);
    assert_eq!(*left.objects, *right.objects);
    assert_eq!(left.path_hashes, right.path_hashes);
}

fn assert_shared_projection(left: &VisibleUploadPack, right: &VisibleUploadPack) {
    assert_same_projection(left, right);
    assert!(Arc::ptr_eq(&left.closure, &right.closure));
    assert!(Arc::ptr_eq(&left.path_hashes, &right.path_hashes));
    assert!(Arc::ptr_eq(&left.objects, &right.objects));
    assert!(Arc::ptr_eq(&left.facts, &right.facts));
    for selected in [left, right] {
        assert!(Arc::ptr_eq(
            &selected.closure,
            &selected.repository().closure_objects
        ));
    }
}

fn assert_distinct_projection(left: &VisibleUploadPack, right: &VisibleUploadPack) {
    assert!(!Arc::ptr_eq(&left.closure, &right.closure));
    assert!(!Arc::ptr_eq(&left.path_hashes, &right.path_hashes));
    assert!(!Arc::ptr_eq(&left.objects, &right.objects));
    assert!(!Arc::ptr_eq(&left.facts, &right.facts));
}

// A newly proved projection may share indexes. Only the freshly bound
// session can authorize a pack against the new materialization.
fn assert_rebound_projection(node: &OneNode, old: &VisibleUploadPack, next: &VisibleUploadPack) {
    assert_shared_projection(old, next);
    let request = node.request_context();
    let current = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    assert!(matches!(
        old.closure_for(&current),
        Err(NodePackMaterializationRefusal::DisclosureGraph(
            RefusalCode::AuthorityReceiptStale
        ))
    ));
    assert_eq!(next.closure_for(&current).unwrap(), next.closure.as_ref());
}

#[test]
fn a_session_at_an_unchanged_basis_reuses_the_projection_without_reading_objects() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            public,
            private,
            ancestor,
            ..
        } = fixture(format);
        let first = prepare(&node).unwrap();
        assert_eq!(node.upload_visibility_cache_stats(), (0, 1));
        let second = prepare(&node).unwrap();
        assert_eq!(node.upload_visibility_cache_stats(), (1, 1));
        assert_shared_projection(&first, &second);
        assert!(second.repository().contains_want(public));
        assert!(second.repository().contains_want(private));

        // With a visible commit unreadable, only reuse can still answer.
        let hidden = Hidden::object(&scratch.0, ancestor);
        let reused = prepare(&node).unwrap();
        assert_eq!(node.upload_visibility_cache_stats(), (2, 1));
        assert_shared_projection(&first, &reused);
        node.shutdown().unwrap();

        // Its twin: a service with its own empty cache must read the object.
        let cold = OneNode::open_existing(independent_config(&scratch.0, format)).unwrap();
        assert!(
            prepare(&cold).is_err(),
            "a recomputation reads every visible commit, so a missing one refuses"
        );
        assert_eq!(cold.upload_visibility_cache_stats(), (0, 1));
        drop(hidden);
        let recomputed = prepare(&cold).unwrap();
        assert_eq!(cold.upload_visibility_cache_stats(), (0, 2));
        assert_same_projection(&first, &recomputed);
        assert_distinct_projection(&first, &recomputed);
        cold.shutdown().unwrap();

        // A child reopened from the original configuration shares its entry.
        let child = OneNode::open_existing(config).unwrap();
        assert_shared_projection(&first, &prepare(&child).unwrap());
        assert_eq!(child.upload_visibility_cache_stats(), (3, 1));
        child.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn a_new_basis_recomputes_instead_of_serving_the_previous_projection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            private,
            private_blob,
            visible,
            ..
        } = fixture(format);
        let before = prepare(&node).unwrap();
        assert!(before.repository().contains_want(private));
        let (reused, computed) = node.upload_visibility_cache_stats();

        delete_private(&node, private);
        let after = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_cache_stats(),
            (reused, computed + 1),
            "the deletion moved the head, so the previous entry must not match"
        );
        assert_eq!(after.closure.objects(), &visible);
        assert!(after.repository().contains_want(public));
        assert!(!after.repository().contains_want(private));
        assert!(!after.repository().is_common(private_blob));
        assert_distinct_projection(&before, &after);
        // A previously selected transfer pins its immutable graph. Advancing
        // the cache must neither mutate that graph nor let it satisfy a new
        // authority basis after the private ref has been deleted.
        assert!(before.repository().contains_want(private));
        assert!(before.repository().is_common(private_blob));
        let request = node.request_context();
        let current = node
            .runtime()
            .block_on(node.materialize_admission_in(&request))
            .unwrap();
        assert!(before.closure_for(&current).is_err());
        assert_eq!(after.closure_for(&current).unwrap().objects(), &visible);

        // The new basis is now the one that is reused.
        let again = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_cache_stats(),
            (reused + 1, computed + 1)
        );
        assert_shared_projection(&after, &again);
        node.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn a_service_with_tighter_limits_never_reuses_a_looser_projection() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            ..
        } = fixture(format);
        let loose = prepare(&node).unwrap();
        node.shutdown().unwrap();

        // A clone of the configuration shares its cache; a one-byte disclosure
        // envelope refuses the first commit it reads.
        let strict =
            OneNode::open_existing(config.clone().with_selected_pack_byte_envelope(1)).unwrap();
        let refused = prepare(&strict);
        assert!(
            refused.is_err(),
            "the stricter limits must be applied, not the looser entry"
        );
        assert_eq!(strict.upload_visibility_cache_stats(), (0, 2));
        strict.shutdown().unwrap();

        // Its permitted twin: the original limits still reuse that entry.
        let twin = OneNode::open_existing(config).unwrap();
        assert_shared_projection(&loose, &prepare(&twin).unwrap());
        assert_eq!(twin.upload_visibility_cache_stats(), (1, 2));
        twin.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn an_equal_ref_view_at_a_later_generation_is_recomputed_not_reused() {
    // CacheBinding's rule: an entry is never reused merely because an equal
    // view reappears at a different authenticated generation.
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            visible,
            ..
        } = fixture(format);
        let first = prepare(&node).unwrap();
        create_named_ref(
            &node,
            public,
            &visible,
            b"refs/heads/extra",
            b"extra-create",
        );
        delete_named_ref(&node, public, b"refs/heads/extra", b"extra-delete");
        let (reused, computed) = node.upload_visibility_cache_stats();
        let later = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_cache_stats(),
            (reused, computed + 1),
            "two decisions later the refs are equal, but the basis is not"
        );
        assert_rebound_projection(&node, &first, &later);
        assert_eq!(
            first.repository().advertised_refs(),
            later.repository().advertised_refs()
        );
        node.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn a_new_basis_reads_only_objects_the_previous_projection_never_read() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            public,
            ancestor,
            visible,
            ..
        } = fixture(format);
        let first = prepare(&node).unwrap();
        create_named_ref(
            &node,
            public,
            &visible,
            b"refs/heads/extra",
            b"extra-seeded",
        );
        // The new basis needs `ancestor` again, but the previous projection
        // already read it: with its file gone, only the seeded walk answers.
        let hidden = Hidden::object(&scratch.0, ancestor);
        let seeded = prepare(&node).unwrap();
        assert_eq!(node.upload_visibility_cache_stats(), (0, 2));
        assert_rebound_projection(&node, &first, &seeded);
        assert_ne!(
            first.repository().advertised_refs(),
            seeded.repository().advertised_refs()
        );
        assert!(seeded.repository().contains_want(public));
        node.shutdown().unwrap();

        // Its twin: an independent service has nothing to seed from.
        let cold = OneNode::open_existing(independent_config(&scratch.0, format)).unwrap();
        assert!(prepare(&cold).is_err());
        drop(hidden);
        assert_same_projection(&seeded, &prepare(&cold).unwrap());
        cold.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn the_graph_edge_ceiling_is_exact_operator_selected_and_part_of_the_reuse_key() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            ..
        } = fixture(format);
        assert_eq!(
            config.upload_visible_graph_edges(),
            crate::DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES
        );
        let default = prepare(&node).unwrap();
        node.shutdown().unwrap();

        // Each probe is a fresh service with its own empty cache, so nothing
        // is reused. The smallest sufficient ceiling is the proof's exact edge
        // count; one less refuses, and anything at or above it proves the same
        // graph as the default.
        let probe = |edges: usize| {
            let service = OneNode::open_existing(
                independent_config(&scratch.0, format)
                    .with_upload_visible_graph_edges(edges)
                    .unwrap(),
            )
            .unwrap();
            let answer = prepare(&service);
            assert_eq!(service.upload_visibility_cache_stats(), (0, 1));
            service.shutdown().unwrap();
            answer
        };
        assert!(probe(1).is_err());
        let (mut refused, mut served) = (1, 4096);
        assert_same_projection(&default, &probe(served).unwrap());
        while served - refused > 1 {
            let middle = usize::midpoint(refused, served);
            if probe(middle).is_ok() {
                served = middle;
            } else {
                refused = middle;
            }
        }
        let exact = served;
        assert!(probe(exact - 1).is_err());
        assert_same_projection(&default, &probe(exact).unwrap());

        // The ceiling is part of the reuse key. A configuration clone shares
        // the default service's cache, yet one edge too few still refuses
        // instead of reusing the projection proven under the larger ceiling,
        // and exactly enough recomputes rather than reusing it.
        let tight = OneNode::open_existing(
            config
                .clone()
                .with_upload_visible_graph_edges(exact - 1)
                .unwrap(),
        )
        .unwrap();
        assert!(prepare(&tight).is_err());
        assert_eq!(tight.upload_visibility_cache_stats(), (0, 2));
        tight.shutdown().unwrap();
        let enough = OneNode::open_existing(
            config
                .clone()
                .with_upload_visible_graph_edges(exact)
                .unwrap(),
        )
        .unwrap();
        let recomputed = prepare(&enough).unwrap();
        assert_eq!(enough.upload_visibility_cache_stats(), (0, 3));
        assert_same_projection(&default, &recomputed);
        enough.shutdown().unwrap();

        // Out-of-range selections are refused and leave the default in place.
        for rejected in [0, crate::MAX_UPLOAD_VISIBLE_GRAPH_EDGES + 1] {
            assert_eq!(
                config
                    .clone()
                    .with_upload_visible_graph_edges(rejected)
                    .err(),
                Some(rejected)
            );
        }
        assert_eq!(
            config
                .clone()
                .with_upload_visible_graph_edges(crate::MAX_UPLOAD_VISIBLE_GRAPH_EDGES)
                .unwrap()
                .upload_visible_graph_edges(),
            crate::MAX_UPLOAD_VISIBLE_GRAPH_EDGES
        );
        drop(scratch);
    }
}
