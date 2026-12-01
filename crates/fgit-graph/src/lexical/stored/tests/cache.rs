//! Cold/warm equivalence and physical read accounting over the real lexical
//! codecs and reference authority adapter; no wall-clock performance claim.
use super::*;
use crate::lexical::stored::scoped::{
    LexicalScope, PreparedScopedLexicalIndex, ScopedLexicalIndexStore,
};
use std::sync::Arc;

fn cached<'a>(
    store: &'a Store,
    format: GitHashAlgorithm,
    cache: &Arc<LexicalReadCache>,
    scope: &'a [u8],
) -> LexicalIndexStore<'a, Store> {
    index(store, format).with_read_cache(Arc::clone(cache), scope)
}

fn reads(store: &Store) -> (usize, usize) {
    let operations = std::mem::take(&mut *store.operations.lock().unwrap());
    (
        operations.iter().filter(|&&op| op == "read").count(),
        operations.iter().filter(|&&op| op == "head").count(),
    )
}

fn select(index: &LexicalIndexStore<'_, Store>) -> LexicalSelection {
    index
        .select(None, None, Default::default(), &mut || true)
        .unwrap()
}

#[test]
fn warm_sync_async_and_ranked_results_preserve_all_logical_evidence() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let store = Store::new(980);
        let cache = Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES));
        let idx = cached(&store, format, &cache, b"endpoint-a");
        idx.publish(
            &prepared(format, 1, &[b"alpha beta", b"alpha", b"beta"]),
            None,
            &mut || true,
        )
        .unwrap();
        reads(&store);
        let cold = search(&idx, &select(&idx), b"alpha");
        let cold_reads = reads(&store);
        let warm = search(&idx, &select(&idx), b"alpha");
        let warm_reads = reads(&store);
        assert_eq!(format!("{cold:?}"), format!("{warm:?}"));
        assert_eq!(cold_reads.0 - warm_reads.0, 7); // four metadata bodies + three segments
        assert_eq!(cold_reads.1, warm_reads.1);
        assert!(warm_reads.1 > 0); // the root was freshly selected

        store.contexts.lock().unwrap().clear();
        store.suspend.store(true, Ordering::SeqCst);
        let selected =
            drive(idx.select_async(&77, None, None, Default::default(), &mut || true)).unwrap();
        let asynchronous = drive(idx.search_async(
            &77,
            &selected,
            &q(b"alpha"),
            None,
            Default::default(),
            Default::default(),
            &mut || true,
        ))
        .unwrap();
        assert_eq!(format!("{cold:?}"), format!("{asynchronous:?}"));
        assert_eq!(reads(&store), warm_reads);
        assert!(!store.contexts.lock().unwrap().is_empty());
        assert!(store.contexts.lock().unwrap().iter().all(|cx| *cx == 77));

        let query = LexicalQuery::new(
            LexicalChannel::Content,
            &[b"alpha".to_vec(), b"beta".to_vec()],
            &[],
        )
        .unwrap();
        let oracle = index(&store, format)
            .search_ranked(
                &selected,
                &query,
                Default::default(),
                Default::default(),
                &mut || true,
            )
            .unwrap();
        reads(&store);
        let ranked = drive(idx.search_ranked_async(
            &78,
            &selected,
            &query,
            Default::default(),
            Default::default(),
            &mut || true,
        ))
        .unwrap();
        assert_eq!(format!("{oracle:?}"), format!("{ranked:?}"));
        assert_eq!(reads(&store).0, 0);
    }
}

#[test]
fn warmed_queries_keep_payload_segment_work_and_cancellation_refusals() {
    let store = Store::new(981);
    let cache = Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES));
    let idx = cached(&store, GitHashAlgorithm::Sha1, &cache, b"endpoint-a");
    idx.publish(
        &prepared(GitHashAlgorithm::Sha1, 1, &[b"alpha", b"alpha", b"alpha"]),
        None,
        &mut || true,
    )
    .unwrap();
    let selected = select(&idx);
    let full = search(&idx, &selected, b"alpha");
    let uncached = index(&store, GitHashAlgorithm::Sha1);
    for reader in [&idx, &uncached] {
        for limit in [1, selected.payload_bytes - 1] {
            assert!(matches!(
                reader.select(
                    None,
                    None,
                    LexicalReadLimits {
                        max_payload_bytes: limit,
                        ..Default::default()
                    },
                    &mut || true
                ),
                Err(IndexError::Lexical(LexicalError::Limit("index read bytes")))
            ));
        }
        for (reads, queries) in [
            (
                LexicalReadLimits {
                    max_payload_bytes: full.payload_bytes_read - 1,
                    ..Default::default()
                },
                LexicalQueryLimits::default(),
            ),
            (
                LexicalReadLimits {
                    max_segments: 2,
                    ..Default::default()
                },
                LexicalQueryLimits::default(),
            ),
            (
                LexicalReadLimits::default(),
                LexicalQueryLimits {
                    max_work: 1,
                    ..Default::default()
                },
            ),
        ] {
            assert!(matches!(
                reader.search(&selected, &q(b"alpha"), None, reads, queries, &mut || true),
                Err(IndexError::Lexical(LexicalError::Limit(_)))
            ));
        }
        assert!(matches!(
            reader.select(None, None, Default::default(), &mut || false),
            Err(IndexError::Lexical(LexicalError::Cancelled))
        ));
        assert!(matches!(
            reader.search(
                &selected,
                &q(b"alpha"),
                None,
                Default::default(),
                Default::default(),
                &mut || false
            ),
            Err(IndexError::Lexical(LexicalError::Cancelled))
        ));
    }
    let mut checks = 0;
    idx.search(
        &selected,
        &q(b"alpha"),
        None,
        Default::default(),
        Default::default(),
        &mut || {
            checks += 1;
            true
        },
    )
    .unwrap();
    let mut calls = 0;
    assert!(matches!(
        idx.search(
            &selected,
            &q(b"alpha"),
            None,
            Default::default(),
            Default::default(),
            &mut || {
                calls += 1;
                calls < checks
            }
        ),
        Err(IndexError::Lexical(LexicalError::Cancelled))
    ));
}

#[test]
fn fresh_heads_missing_generation_and_generation_changes_never_use_cached_authority() {
    let store = Store::new(982);
    let cache = Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES));
    let idx = cached(&store, GitHashAlgorithm::Sha1, &cache, b"endpoint-a");
    let old = idx
        .publish(
            &prepared(GitHashAlgorithm::Sha1, 1, &[b"old"]),
            None,
            &mut || true,
        )
        .unwrap();
    search(&idx, &select(&idx), b"old");
    store.fail_head.store(true, Ordering::SeqCst);
    assert!(
        idx.select(None, None, Default::default(), &mut || true)
            .is_err()
    );
    store.fail_head.store(false, Ordering::SeqCst);
    let mut key = b"fgit-graph/generation/".to_vec();
    key.extend_from_slice(
        old.generation_id
            .as_internal_object_id()
            .digest()
            .as_bytes(),
    );
    *store.missing.lock().unwrap() = Some(ImmutableKey::new(key).unwrap());
    assert!(
        idx.select(None, None, Default::default(), &mut || true)
            .is_err()
    );
    *store.missing.lock().unwrap() = None;
    let new = idx
        .publish(
            &prepared(GitHashAlgorithm::Sha1, 2, &[b"new"]),
            Some(old.generation_id),
            &mut || true,
        )
        .unwrap();
    let current = select(&idx);
    assert_eq!(current.activation(), &new);
    assert!(search(&idx, &current, b"old").results.hits.is_empty());
    assert_eq!(search(&idx, &current, b"new").results.hits.len(), 1);
    let historical = idx
        .select(Some(&old), Some(&new), Default::default(), &mut || true)
        .unwrap();
    assert_eq!(historical.activation(), &old);
    assert_eq!(historical.selected_head(), &new);
    assert_eq!(search(&idx, &historical, b"old").results.hits.len(), 1);
    let p = prepared(GitHashAlgorithm::Sha1, 3, &[b"new"]);
    let good = idx.generation(&p, Some(new.generation_id)).unwrap();
    let wrong = GraphGenerationBody::new(
        good.graph_view_id(),
        good.graph_schema_id(),
        GraphAuthorityClass::Statistical,
        good.source().clone(),
        *good.vertices_root(),
        *good.edges_root(),
        *good.index_manifest_root(),
        *good.evidence_root(),
        Some(new.generation_id),
    );
    GenerationAuthority::new(&store, idx.head_key.clone())
        .stage_and_activate(&wrong)
        .unwrap();
    assert!(
        idx.select(None, None, Default::default(), &mut || true)
            .is_err()
    );
}

#[test]
fn stores_reusing_an_instance_number_and_different_store_instances_cannot_hit() {
    let cache = Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES));
    let format = GitHashAlgorithm::Sha256;
    let first = Store::new(983);
    let p = prepared(format, 1, &[b"alpha"]);
    let idx = cached(&first, format, &cache, b"endpoint-a");
    idx.publish(&p, None, &mut || true).unwrap();
    search(&idx, &select(&idx), b"alpha");
    for (id, scope) in [
        (983, b"endpoint-b".as_slice()),
        (984, b"endpoint-a".as_slice()),
    ] {
        let other = Store::new(id);
        let other_index = cached(&other, format, &cache, scope);
        other_index.publish(&p, None, &mut || true).unwrap();
        let manifest = p
            .metadata
            .iter()
            .find(|payload| payload.kind == "manifest")
            .unwrap();
        *other.missing.lock().unwrap() =
            Some(payload_key(p.source().namespace, manifest.kind, manifest.root).unwrap());
        assert!(matches!(
            other_index.select(None, None, Default::default(), &mut || true),
            Err(IndexError::MissingPayload(_))
        ));
    }
}

#[test]
fn disabled_and_tiny_caches_retain_nothing_and_repeat_original_reads() {
    let format = GitHashAlgorithm::Sha1;
    for capacity in [0, 1] {
        let store = Store::new(985);
        let cache = Arc::new(LexicalReadCache::new(capacity));
        let idx = cached(&store, format, &cache, b"endpoint-a");
        idx.publish(
            &prepared(format, 1, &[b"alpha", b"alpha", b"alpha"]),
            None,
            &mut || true,
        )
        .unwrap();
        reads(&store);
        let cold = search(&idx, &select(&idx), b"alpha");
        assert_eq!(reads(&store), (8, 1));
        let warm = search(&idx, &select(&idx), b"alpha");
        assert_eq!(format!("{cold:?}"), format!("{warm:?}"));
        assert_eq!(reads(&store), (8, 1));
        assert_eq!(cache.custody(), (0, 0));
    }
}

#[test]
fn metadata_only_capacity_retains_four_read_savings_and_no_postings() {
    let store = Store::new(985);
    let cache = Arc::new(LexicalReadCache::new(10_000));
    let idx = cached(&store, GitHashAlgorithm::Sha1, &cache, b"endpoint-a");
    idx.publish(
        &prepared(GitHashAlgorithm::Sha1, 1, &[b"alpha", b"alpha", b"alpha"]),
        None,
        &mut || true,
    )
    .unwrap();
    reads(&store);
    let cold = search(&idx, &select(&idx), b"alpha");
    assert_eq!(reads(&store), (8, 1));
    let warm = search(&idx, &select(&idx), b"alpha");
    assert_eq!(format!("{cold:?}"), format!("{warm:?}"));
    assert_eq!(reads(&store), (4, 1)); // three cold segments and fresh generation
    let (entries, retained) = cache.custody();
    assert_eq!(entries, 1);
    assert!(retained <= 10_000);
}

#[test]
fn one_entry_capacity_evicts_metadata_and_old_segments_before_new_retention() {
    let store = Store::new(985);
    let cache = Arc::new(LexicalReadCache::new(14_000));
    let idx = cached(&store, GitHashAlgorithm::Sha1, &cache, b"endpoint-a");
    idx.publish(
        &prepared(GitHashAlgorithm::Sha1, 1, &[b"alpha", b"alpha", b"alpha"]),
        None,
        &mut || true,
    )
    .unwrap();
    reads(&store);
    let selected = select(&idx);
    let cold = search(&idx, &selected, b"alpha");
    assert_eq!(reads(&store), (8, 1));
    assert_eq!(cache.custody().0, 1);
    assert!(cache.custody().1 <= 14_000);
    // The final segment is present, while the first has really been evicted.
    // Exercise actual query pruning/loading rather than inspecting cache keys.
    for (path, id, expected_reads) in [
        (b"src/002.rs".as_slice(), 3, 0),
        (b"src/000.rs".as_slice(), 1, 1),
    ] {
        let query = LexicalQuery::new(
            LexicalChannel::Content,
            &[b"alpha".to_vec()],
            &[path.to_vec()],
        )
        .unwrap();
        let result = idx
            .search(
                &selected,
                &query,
                None,
                Default::default(),
                Default::default(),
                &mut || true,
            )
            .unwrap();
        assert_eq!(result.results.hits.len(), 1);
        assert_eq!(result.results.hits[0].document_id, id);
        assert_eq!(reads(&store), (expected_reads, 0));
    }
    let repeated = search(&idx, &select(&idx), b"alpha");
    assert_eq!(format!("{cold:?}"), format!("{repeated:?}"));
    assert_eq!(reads(&store), (8, 1));
    assert_eq!(cache.custody().0, 1);
    assert!(cache.custody().1 <= 14_000);
}

#[test]
fn corrupted_or_absent_cold_payload_is_never_promoted() {
    let store = Store::new(986);
    let cache = Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES));
    let idx = cached(&store, GitHashAlgorithm::Sha1, &cache, b"endpoint-a");
    let p = prepared(GitHashAlgorithm::Sha1, 1, &[b"alpha", b"beta"]);
    idx.publish(&p, None, &mut || true).unwrap();
    let metadata = p.metadata.iter().find(|p| p.kind == "evidence").unwrap();
    let key = payload_key(p.source().namespace, metadata.kind, metadata.root).unwrap();
    let mut broken = metadata.bytes.clone();
    *broken.last_mut().unwrap() ^= 1;
    *store.changed.lock().unwrap() = Some((key, broken));
    assert!(
        idx.select(None, None, Default::default(), &mut || true)
            .is_err()
    );
    assert_eq!(cache.custody().0, 0);
    *store.changed.lock().unwrap() = None;
    let selected = select(&idx);
    let payload = &p.segments[0];
    let key = payload_key(p.source().namespace, payload.kind, payload.root).unwrap();
    *store.changed.lock().unwrap() = Some((key.clone(), p.segments[1].bytes.clone()));
    assert!(
        idx.search(
            &selected,
            &q(b"alpha"),
            None,
            Default::default(),
            Default::default(),
            &mut || true
        )
        .is_err()
    );
    *store.changed.lock().unwrap() = None;
    *store.missing.lock().unwrap() = Some(key);
    assert!(matches!(
        idx.search(
            &selected,
            &q(b"alpha"),
            None,
            Default::default(),
            Default::default(),
            &mut || true
        ),
        Err(IndexError::MissingPayload(_))
    ));
    *store.missing.lock().unwrap() = None;
    assert_eq!(search(&idx, &selected, b"alpha").results.hits.len(), 1);
}

#[test]
fn full_and_scoped_generations_share_capacity_without_sharing_selection() {
    let store = Store::new(987);
    let cache = Arc::new(LexicalReadCache::new(DEFAULT_LEXICAL_CACHE_BYTES));
    let format = GitHashAlgorithm::Sha256;
    let scope = LexicalScope::new(&[b"src".to_vec()]).unwrap();
    let source = source(format, 1);
    let scoped = ScopedLexicalIndexStore::new(
        &store,
        source.namespace,
        source.reference.clone(),
        scope.clone(),
    )
    .unwrap()
    .with_read_cache(Arc::clone(&cache), b"endpoint-a");
    let prepared = PreparedScopedLexicalIndex::new(
        source,
        scope,
        segments(format, 1, &[b"alpha", b"beta"]),
        0,
        &mut || true,
    )
    .unwrap();
    scoped.publish(&prepared, None, &mut || true).unwrap();
    let full = cached(&store, format, &cache, b"endpoint-a");
    assert!(matches!(
        full.select(None, None, Default::default(), &mut || true),
        Err(IndexError::Uninitialized)
    ));
    let selected = scoped
        .select(None, None, Default::default(), &mut || true)
        .unwrap();
    let cold = scoped
        .search(
            &selected,
            &q(b"alpha"),
            None,
            Default::default(),
            Default::default(),
            &mut || true,
        )
        .unwrap();
    reads(&store);
    let selected =
        drive(scoped.select_async(&79, None, None, Default::default(), &mut || true)).unwrap();
    let warm = drive(scoped.search_async(
        &79,
        &selected,
        &q(b"alpha"),
        None,
        Default::default(),
        Default::default(),
        &mut || true,
    ))
    .unwrap();
    assert_eq!(format!("{cold:?}"), format!("{warm:?}"));
    assert_eq!(reads(&store).0, 1); // fresh immutable generation body only
}
