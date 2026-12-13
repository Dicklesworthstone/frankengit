#![forbid(unsafe_code)]
//! Integration and concurrency race tests for retention-root-backed GC of
//! superseded derived lexical and symbol index generations
//! (frankengit-root-doctrine-x2mv.4.19 AC3).

#[path = "source_http/support.rs"]
mod support;

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use fgit_forge::patch::PatchLimits;
use fgit_forge::preparation::MergeMetadata;
use fgit_forge::source_browse::SourceBrowseError;
use fgit_forge::source_search::SearchLimits;
use fgit_forge::source_symbols::index as symbol_data;
use fgit_forge::source_symbols::{SymbolMatchMode, SymbolQuery};
use fgit_graph::lexical::scoped::LexicalScope;
use fgit_graph::lexical::{
    IndexError, LexicalChannel, LexicalQuery, LexicalQueryLimits, LexicalReadLimits,
};
use fgit_graph::{GenerationActivation, GenerationReadLimits, GenerationRecovery};
use fgit_node::source_retrieval::current_index::RevalidatedIndexRequest;
use fgit_node::storage_maintenance::{NodeGcOptions, StorageMaintenanceRefusal};
use fgit_node::{NodeWorkspaceRefusal, OneNode};
use fgit_object_fabric::StoreRefusal;
use fgit_repair::gc::GcRefusal;
use fgit_types::{DecisionOutcome, GitHashAlgorithm, GitOid, RefName};
use support::*;

fn reference() -> RefName {
    RefName::try_new(b"refs/heads/main").expect("valid ref")
}

fn lex_query(term: &[u8]) -> LexicalQuery {
    LexicalQuery::new(LexicalChannel::Content, &[term.to_vec()], &[]).expect("valid query")
}

fn sym_query(name: &[u8]) -> SymbolQuery {
    SymbolQuery::new(
        name,
        SymbolMatchMode::Exact,
        &[],
        &[],
        symbol_data::MAX_INDEX_BYTES as u64,
    )
    .expect("valid symbol query")
}

fn add_file(node: &OneNode, base: GitOid, name: &str, contents: &str, ordinal: u8) -> GitOid {
    let patch = format!(
        "diff --git a/{name} b/{name}\nnew file mode 100644\n--- /dev/null\n+++ b/{name}\n@@ -0,0 +1 @@\n+{contents}\n"
    );
    let metadata = MergeMetadata {
        author: "Fixture <fixture@example.invalid>".into(),
        committer: "Fixture <fixture@example.invalid>".into(),
        timestamp: u64::from(ordinal) + 10,
        message: format!("gc fixture commit {ordinal}\n").into_bytes(),
    };
    let ctx = node.request_context();
    let prepared = node
        .runtime()
        .block_on(node.prepare_trusted_patch_in(
            &ctx,
            &reference(),
            base,
            [ordinal; 16],
            patch.as_bytes(),
            &metadata,
            PatchLimits::default(),
        ))
        .expect("prepare patch");
    let key = format!("derived-index-gc-commit-{ordinal}");
    let result = node
        .runtime()
        .block_on(node.apply_workspace_bundle_durable_in(
            &ctx,
            OWNER,
            key.as_bytes(),
            &reference(),
            base,
            prepared.candidate_commit,
            prepared.bundle_bytes(),
        ))
        .expect("apply patch");
    assert!(
        result
            .commands
            .iter()
            .all(|cmd| matches!(cmd.terminal.outcome, DecisionOutcome::Committed { .. }))
    );
    prepared.candidate_commit
}

fn count_derived_body_files(storage_root: &Path) -> usize {
    let dir = storage_root.join("derived-index-store").join("bodies");
    let Ok(shards) = fs::read_dir(&dir) else {
        return 0;
    };
    let mut total = 0usize;
    for shard in shards.flatten() {
        if let Ok(files) = fs::read_dir(shard.path()) {
            for entry in files.flatten() {
                if entry.file_name().to_string_lossy().ends_with(".fgitidx") {
                    total += 1;
                }
            }
        }
    }
    total
}

fn search_lex_exact(
    node: &OneNode,
    gen_pin: Option<&GenerationActivation>,
    term: &[u8],
) -> Result<usize, NodeWorkspaceRefusal> {
    let q = lex_query(term);
    let report = node.runtime().block_on(node.search_source_index_local_in(
        &node.request_context(),
        &reference(),
        None,
        None,
        gen_pin,
        None,
        &q,
        None,
        LexicalQueryLimits::default(),
        LexicalReadLimits::default(),
    ))?;
    Ok(report.results.hits.len())
}

#[test]
fn superseded_lexical_and_symbol_generations_are_reclaimed_while_pinned_and_active_survive() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = scratch.config(format);
        let (node, c0) = fixture(&scratch, format);
        let storage_root = scratch.0.join("node");

        // Commit 1: shared file + gen1 file.
        let c1 = add_file(
            &node,
            c0,
            "src/shared_anchor.rs",
            "pub fn shared_anchor_fn() {}",
            1,
        );
        let c1b = add_file(
            &node,
            c1,
            "src/gen_one.rs",
            "pub fn gen_one_symbol() { let _ = \"genonetoken\"; }",
            2,
        );
        let (_, g1_lex) = node
            .runtime()
            .block_on(node.build_source_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(c1b),
                None,
                SearchLimits::default(),
            ))
            .expect("build lex g1");
        let (_, g1_sym) = node
            .runtime()
            .block_on(node.build_source_symbol_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(c1b),
                None,
                SearchLimits::default(),
            ))
            .expect("build sym g1");

        // Commit 2: add gen2 file, refresh both indexes (reusing shared_anchor.rs!).
        let c2 = add_file(
            &node,
            c1b,
            "src/gen_two.rs",
            "pub fn gen_two_symbol() { let _ = \"gentwotoken\"; }",
            3,
        );
        let (_, g2_lex, _) = node
            .runtime()
            .block_on(node.refresh_source_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(c2),
                g1_lex.generation_id,
                SearchLimits::default(),
                LexicalReadLimits::default(),
            ))
            .expect("refresh lex g2");
        let (_, g2_sym, _) = node
            .runtime()
            .block_on(node.refresh_source_symbol_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(c2),
                g1_sym.generation_id,
                SearchLimits::default(),
            ))
            .expect("refresh sym g2");

        // Commit 3: add gen3 file, refresh both indexes again so g1 & g2 are superseded.
        let c3 = add_file(
            &node,
            c2,
            "src/gen_three.rs",
            "pub fn gen_three_symbol() { let _ = \"genthreetoken\"; }",
            4,
        );
        let (_, g3_lex, _) = node
            .runtime()
            .block_on(node.refresh_source_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(c3),
                g2_lex.generation_id,
                SearchLimits::default(),
                LexicalReadLimits::default(),
            ))
            .expect("refresh lex g3");
        let (_, _g3_sym, _) = node
            .runtime()
            .block_on(node.refresh_source_symbol_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(c3),
                g2_sym.generation_id,
                SearchLimits::default(),
            ))
            .expect("refresh sym g3");

        let before_files = count_derived_body_files(&storage_root);
        assert!(
            before_files > 0,
            "derived index payloads must live in derived-index-store/bodies"
        );

        // 1. Dry-run GC reports reclaimable superseded bodies without deleting anything.
        let dry = node
            .runtime()
            .block_on(node.run_gc_in(&node.request_context(), NodeGcOptions::default()))
            .expect("dry-run gc");
        assert!(
            dry.superseded_index_bodies > 0,
            "dry-run must detect superseded index bodies"
        );
        assert!(dry.reclaimable_index_bytes > 0);
        assert_eq!(dry.deleted_index_bodies, 0);
        assert_eq!(dry.freed_index_bytes, 0);
        assert_eq!(count_derived_body_files(&storage_root), before_files);

        // 2. Pin superseded generation g2_lex while applying GC: g1 must be
        //    reclaimed, while pinned g2_lex AND active g3_lex/g3_sym survive!
        let g2_pin = node
            .pin_index_generation(g2_lex.generation_id)
            .expect("pin g2_lex");
        let apply_with_pin = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("apply gc with pin");
        assert!(
            apply_with_pin.deleted_index_bodies > 0,
            "gc --apply must reclaim unpinned g1 bodies"
        );
        assert!(apply_with_pin.freed_index_bytes > 0);
        let after_first_apply = count_derived_body_files(&storage_root);
        assert!(after_first_apply < before_files);

        // Unpinned g1_lex is genuinely gone on disk (verified on a freshly
        // reopened OneNode handle with lexical read cache disabled!).
        let cold_config = config.clone().with_lexical_read_cache_bytes(0);
        let fresh = reopen(&cold_config);
        let g1_err = search_lex_exact(&fresh, Some(&g1_lex), b"genonetoken").unwrap_err();
        assert!(
            matches!(
                g1_err,
                NodeWorkspaceRefusal::SourceIndex(ref e) if matches!(**e, IndexError::MissingPayload(_))
            ),
            "reclaimed g1_lex must fail with MissingPayload on cold read, got {g1_err:?}"
        );
        // Recovery still observes g1_lex as Superseded via lightweight authority descriptor.
        let recovery = fresh
            .runtime()
            .block_on(fresh.recover_source_index_local_in(
                &fresh.request_context(),
                &reference(),
                g1_lex.generation_id,
                None,
                GenerationReadLimits::default(),
            ))
            .expect("recover g1_lex");
        assert!(matches!(recovery, GenerationRecovery::Superseded { .. }));

        // Pinned g2_lex is still present on disk (protected across handles via
        // flock pin while `g2_pin` is held); its source commit is c2 (old) so
        // cold exact search decodes its manifest/catalogs from disk and returns
        // SourceIndexStale (NOT MissingPayload!).
        let g2_check = search_lex_exact(&fresh, Some(&g2_lex), b"gentwotoken").unwrap_err();
        assert!(
            matches!(g2_check, NodeWorkspaceRefusal::SourceIndexStale),
            "pinned g2_lex manifest/catalogs must remain intact on disk (Stale, not MissingPayload): {g2_check:?}"
        );

        // Active g3_lex and g3_sym (including reused shared_anchor.rs!) work cleanly on cold reopen.
        assert_eq!(
            search_lex_exact(&fresh, Some(&g3_lex), b"genthreetoken").expect("active g3 lex"),
            1
        );
        assert_eq!(
            search_lex_exact(&fresh, None, b"shared_anchor_fn").expect("active shared lex"),
            1
        );
        let (_, sym_report) = fresh
            .runtime()
            .block_on(fresh.search_source_symbols_index_revalidated_local_in(
                &fresh.request_context(),
                &reference(),
                None,
                None,
                None,
                &sym_query(b"shared_anchor_fn"),
                SearchLimits::default(),
                symbol_data::MAX_INDEX_BYTES,
            ))
            .expect("active shared symbol");
        assert_eq!(sym_report.matches.len(), 1);
        let (_, sym3_report) = fresh
            .runtime()
            .block_on(fresh.search_source_symbols_index_revalidated_local_in(
                &fresh.request_context(),
                &reference(),
                None,
                None,
                None,
                &sym_query(b"gen_three_symbol"),
                SearchLimits::default(),
                symbol_data::MAX_INDEX_BYTES,
            ))
            .expect("active g3 symbol");
        assert_eq!(sym3_report.matches.len(), 1);
        fresh.shutdown().expect("shutdown fresh check handle");

        // 3. Drop g2_pin and run GC --apply again: g2_lex unshared payloads are now reclaimed!
        drop(g2_pin);
        let apply_after_unpin = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("apply gc after unpin");
        assert!(
            apply_after_unpin.deleted_index_bodies > 0,
            "releasing pin must allow gc --apply to reclaim g2_lex"
        );
        assert!(apply_after_unpin.freed_index_bytes > 0);
        assert!(count_derived_body_files(&storage_root) < after_first_apply);
        let fresh_after = reopen(&cold_config);
        let g2_gone = search_lex_exact(&fresh_after, Some(&g2_lex), b"gentwotoken").unwrap_err();
        assert!(
            matches!(
                g2_gone,
                NodeWorkspaceRefusal::SourceIndex(ref e) if matches!(**e, IndexError::MissingPayload(_))
            ),
            "unpinned g2_lex must now fail with MissingPayload on cold read, got {g2_gone:?}"
        );

        // Active g3_lex and g3_sym still work 100%, and steady-state GC is idempotent (0 work).
        assert_eq!(
            search_lex_exact(&fresh_after, Some(&g3_lex), b"shared_anchor_fn")
                .expect("g3 after unpin"),
            1
        );
        fresh_after.shutdown().expect("shutdown fresh_after");
        let steady = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("steady gc");
        assert_eq!(steady.superseded_index_bodies, 0);
        assert_eq!(steady.deleted_index_bodies, 0);
        assert_eq!(steady.freed_index_bytes, 0);

        node.shutdown().expect("shutdown");
    }
}

#[test]
fn concurrent_pinned_reads_survive_refreshes_and_gc_race() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let scratch = Scratch::new();
        let config = scratch.config(format);
        let (node, c0) = fixture(&scratch, format);
        let mut tip = add_file(
            &node,
            c0,
            "src/anchor.rs",
            "pub fn race_anchor_fn() { let _ = \"raceanchortoken\"; }",
            10,
        );
        let (_, mut lex_gen) = node
            .runtime()
            .block_on(node.build_source_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(tip),
                None,
                SearchLimits::default(),
            ))
            .expect("initial lex build");
        let (_, mut sym_gen) = node
            .runtime()
            .block_on(node.build_source_symbol_index_local_in(
                &node.request_context(),
                &reference(),
                None,
                Some(tip),
                None,
                SearchLimits::default(),
            ))
            .expect("initial sym build");

        let done = Arc::new(AtomicBool::new(false));
        let lex_ok = Arc::new(AtomicUsize::new(0));
        let sym_ok = Arc::new(AtomicUsize::new(0));
        let reader_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        // Reader thread 1: continuously queries active lexical index (revalidated)
        // while commits, refreshes, and GC --apply race concurrently.
        let r1_cfg = config.clone();
        let r1_done = Arc::clone(&done);
        let r1_ok = Arc::clone(&lex_ok);
        let r1_err = Arc::clone(&reader_errors);
        let lex_reader = thread::spawn(move || {
            let reader = reopen(&r1_cfg);
            let q = lex_query(b"raceanchortoken");
            let r = reference();
            while !r1_done.load(Ordering::Acquire) {
                let res =
                    reader
                        .runtime()
                        .block_on(reader.search_source_index_revalidated_local_in(
                            &reader.request_context(),
                            RevalidatedIndexRequest {
                                reference: &r,
                                expected_head: None,
                                expected_commit: None,
                                generation: None,
                                minimum: None,
                                query: &q,
                                after: None,
                                query_limits: LexicalQueryLimits::default(),
                                read_limits: LexicalReadLimits::default(),
                            },
                        ));
                match res {
                    Ok(report) => {
                        assert_eq!(report.index().results.hits.len(), 1);
                        r1_ok.fetch_add(1, Ordering::Relaxed);
                    }
                    // Stale or SnapshotMoved/CommitMoved are legitimate during
                    // concurrent commits before refresh completes; MissingPayload
                    // or corruption is a bug!
                    Err(NodeWorkspaceRefusal::SourceIndexStale) => {}
                    Err(NodeWorkspaceRefusal::SourceBrowse(err))
                        if matches!(
                            *err,
                            SourceBrowseError::SnapshotMoved | SourceBrowseError::CommitMoved
                        ) => {}
                    Err(err) => {
                        r1_err
                            .lock()
                            .unwrap()
                            .push(format!("lex reader unexpected error: {err:?}"));
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
            reader.shutdown().expect("shutdown lex reader");
        });

        // Reader thread 2: continuously queries active symbol index (revalidated).
        let r2_cfg = config.clone();
        let r2_done = Arc::clone(&done);
        let r2_ok = Arc::clone(&sym_ok);
        let r2_err = Arc::clone(&reader_errors);
        let sym_reader = thread::spawn(move || {
            let reader = reopen(&r2_cfg);
            let q = sym_query(b"race_anchor_fn");
            let r = reference();
            while !r2_done.load(Ordering::Acquire) {
                let res = reader.runtime().block_on(
                    reader.search_source_symbols_index_revalidated_local_in(
                        &reader.request_context(),
                        &r,
                        None,
                        None,
                        None,
                        &q,
                        SearchLimits::default(),
                        symbol_data::MAX_INDEX_BYTES,
                    ),
                );
                match res {
                    Ok((_, report)) => {
                        assert_eq!(report.matches.len(), 1);
                        r2_ok.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(fgit_forge::source_symbols::index::AccessError::Stale) => {}
                    Err(fgit_forge::source_symbols::index::AccessError::Source(
                        NodeWorkspaceRefusal::SourceBrowse(err),
                    )) if matches!(
                        *err,
                        SourceBrowseError::SnapshotMoved | SourceBrowseError::CommitMoved
                    ) => {}
                    Err(err) => {
                        r2_err
                            .lock()
                            .unwrap()
                            .push(format!("sym reader unexpected error: {err:?}"));
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
            reader.shutdown().expect("shutdown sym reader");
        });

        // GC thread: continuously runs GC --apply concurrently across another OneNode handle!
        let gc_cfg = config.clone();
        let gc_done = Arc::clone(&done);
        let gc_deleted = Arc::new(AtomicUsize::new(0));
        let gc_deleted_ref = Arc::clone(&gc_deleted);
        let gc_errors = Arc::clone(&reader_errors);
        let gc_worker = thread::spawn(move || {
            let gc_node = reopen(&gc_cfg);
            while !gc_done.load(Ordering::Acquire) {
                match gc_node.runtime().block_on(gc_node.run_gc_in(
                    &gc_node.request_context(),
                    NodeGcOptions {
                        apply: true,
                        grace_generations: 1,
                        ..NodeGcOptions::default()
                    },
                )) {
                    Ok(report) => {
                        gc_deleted_ref.fetch_add(report.deleted_index_bodies, Ordering::Relaxed);
                    }
                    // Invariant 21 root revalidation legitimately refuses when
                    // the repository authority head advances mid-GC pass
                    // (either before retention-root publication or during apply).
                    Err(StorageMaintenanceRefusal::Gc(GcRefusal::RootRevalidation(
                        StoreRefusal::RetentionRevalidationFailed,
                    ))) => {}
                    Err(StorageMaintenanceRefusal::Fabric(err))
                        if matches!(*err, StoreRefusal::RetentionRevalidationFailed) => {}
                    Err(err) => {
                        gc_errors
                            .lock()
                            .unwrap()
                            .push(format!("gc worker error: {err:?}"));
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(15));
            }
            gc_node.shutdown().expect("shutdown gc node");
        });

        // Main thread: advance 5 commits and refresh both indexes, letting
        // readers and GC race continuously.
        for step in 1..=5u8 {
            tip = add_file(
                &node,
                tip,
                &format!("src/step_{step}.rs"),
                &format!("pub fn step_{step}_fn() {{ let _ = \"steptoken{step}\"; }}"),
                20 + step,
            );
            let (_, next_lex, _) = node
                .runtime()
                .block_on(node.refresh_source_index_local_in(
                    &node.request_context(),
                    &reference(),
                    None,
                    Some(tip),
                    lex_gen.generation_id,
                    SearchLimits::default(),
                    LexicalReadLimits::default(),
                ))
                .expect("refresh lex step");
            lex_gen = next_lex;
            let (_, next_sym, _) = node
                .runtime()
                .block_on(node.refresh_source_symbol_index_local_in(
                    &node.request_context(),
                    &reference(),
                    None,
                    Some(tip),
                    sym_gen.generation_id,
                    SearchLimits::default(),
                ))
                .expect("refresh sym step");
            sym_gen = next_sym;
            thread::sleep(Duration::from_millis(40));
        }

        done.store(true, Ordering::Release);
        lex_reader.join().expect("join lex reader");
        sym_reader.join().expect("join sym reader");
        gc_worker.join().expect("join gc worker");

        let errs = reader_errors.lock().unwrap();
        assert!(errs.is_empty(), "concurrent race errors: {errs:?}");
        assert!(
            lex_ok.load(Ordering::Relaxed) >= 5,
            "expected concurrent lexical reads during race, got {}",
            lex_ok.load(Ordering::Relaxed)
        );
        assert!(
            sym_ok.load(Ordering::Relaxed) >= 5,
            "expected concurrent symbol reads during race, got {}",
            sym_ok.load(Ordering::Relaxed)
        );

        // Final GC pass sweeps any remaining superseded bodies cleanly.
        let final_gc = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("final gc");
        let total_deleted = gc_deleted.load(Ordering::Relaxed) + final_gc.deleted_index_bodies;
        assert!(
            total_deleted > 0,
            "GC must have reclaimed superseded generations across 5 refreshes"
        );
        assert_eq!(
            search_lex_exact(&node, Some(&lex_gen), b"raceanchortoken").expect("final active lex"),
            1
        );
        node.shutdown().expect("shutdown main node");
    }
}

#[test]
fn corrupt_active_index_manifest_fails_closed_without_deleting_derived_bodies() {
    let scratch = Scratch::new();
    let (node, c0) = fixture(&scratch, GitHashAlgorithm::Sha1);
    let storage_root = scratch.0.join("node");

    let c1 = add_file(&node, c0, "src/a.rs", "pub fn alpha_fn() {}", 50);
    let (_, g1) = node
        .runtime()
        .block_on(node.build_source_index_local_in(
            &node.request_context(),
            &reference(),
            None,
            Some(c1),
            None,
            SearchLimits::default(),
        ))
        .expect("build g1");
    let c2 = add_file(&node, c1, "src/b.rs", "pub fn beta_fn() {}", 51);
    let (_, _g2, _) = node
        .runtime()
        .block_on(node.refresh_source_index_local_in(
            &node.request_context(),
            &reference(),
            None,
            Some(c2),
            g1.generation_id,
            SearchLimits::default(),
            LexicalReadLimits::default(),
        ))
        .expect("refresh g2");

    // Flip a byte in every .fgitidx body file to simulate corrupt active manifest.
    let before = count_derived_body_files(&storage_root);
    assert!(before > 0);
    let bodies_root = storage_root.join("derived-index-store").join("bodies");
    for shard in fs::read_dir(&bodies_root).unwrap().flatten() {
        for file in fs::read_dir(shard.path()).unwrap().flatten() {
            if file.file_name().to_string_lossy().ends_with(".fgitidx") {
                let mut bytes = fs::read(file.path()).unwrap();
                let last = bytes.len() - 1;
                bytes[last] ^= 0xff;
                fs::write(file.path(), &bytes).unwrap();
            }
        }
    }

    let err = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .unwrap_err();
    assert!(
        err.to_string().contains("manifest") || err.to_string().contains("unavailable"),
        "expected fail-closed refusal on corrupt active manifest, got: {err}"
    );
    assert_eq!(
        count_derived_body_files(&storage_root),
        before,
        "fail-closed GC must delete zero derived index bodies"
    );
    node.shutdown().expect("shutdown");
}

#[test]
fn pinned_superseded_scoped_lexical_generation_survives_gc_until_unpinned() {
    let scratch = Scratch::new();
    let config = scratch.config(GitHashAlgorithm::Sha1);
    let (node, c0) = fixture(&scratch, GitHashAlgorithm::Sha1);
    let storage_root = scratch.0.join("node");
    let scope = LexicalScope::new(&[b"scoped".to_vec()]).expect("valid scope");

    let c1 = add_file(
        &node,
        c0,
        "scoped/one.rs",
        "pub fn scoped_one_fn() { let _ = \"scopedonetoken\"; }",
        60,
    );
    let (_, g1) = node
        .runtime()
        .block_on(node.build_scoped_source_index_local_in(
            &node.request_context(),
            &reference(),
            &scope,
            None,
            Some(c1),
            None,
            SearchLimits::default(),
        ))
        .expect("build scoped g1");

    let c2 = add_file(
        &node,
        c1,
        "scoped/two.rs",
        "pub fn scoped_two_fn() { let _ = \"scopedtwotoken\"; }",
        61,
    );
    let (_, g2, _) = node
        .runtime()
        .block_on(node.refresh_scoped_source_index_local_in(
            &node.request_context(),
            &reference(),
            &scope,
            None,
            Some(c2),
            g1.generation_id,
            SearchLimits::default(),
            LexicalReadLimits::default(),
        ))
        .expect("refresh scoped g2");

    // Pin superseded scoped generation g1 (whose GraphViewId has `lx-...` prefix).
    let g1_pin = node.pin_index_generation(g1.generation_id).expect("pin g1");
    let with_pin = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .expect("gc while scoped g1 pinned");
    assert_eq!(
        with_pin.deleted_index_bodies, 0,
        "pinned superseded scoped generation (lx- view) must not be reclaimed: {with_pin:?}"
    );

    let cold_cfg = config.clone().with_lexical_read_cache_bytes(0);
    let cold = reopen(&cold_cfg);
    let pinned_err = cold
        .runtime()
        .block_on(cold.search_scoped_source_index_local_in(
            &cold.request_context(),
            &reference(),
            &scope,
            None,
            None,
            Some(&g1),
            None,
            &lex_query(b"scopedonetoken"),
            None,
            LexicalQueryLimits::default(),
            LexicalReadLimits::default(),
        ))
        .unwrap_err();
    assert!(
        matches!(pinned_err, NodeWorkspaceRefusal::SourceIndexStale),
        "pinned scoped g1 manifest must survive on cold disk (Stale, not MissingPayload): {pinned_err:?}"
    );
    cold.shutdown().expect("shutdown cold handle");

    // Drop the pin and sweep: g1's unshared payloads must now be reclaimed while g2 works.
    drop(g1_pin);
    let after_unpin = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .expect("gc after unpinning scoped g1");
    assert!(
        after_unpin.deleted_index_bodies > 0,
        "unpinned superseded scoped generation must be reclaimed"
    );

    let cold2 = reopen(&cold_cfg);
    let gone_err = cold2
        .runtime()
        .block_on(cold2.search_scoped_source_index_local_in(
            &cold2.request_context(),
            &reference(),
            &scope,
            None,
            None,
            Some(&g1),
            None,
            &lex_query(b"scopedonetoken"),
            None,
            LexicalQueryLimits::default(),
            LexicalReadLimits::default(),
        ))
        .unwrap_err();
    assert!(
        matches!(
            gone_err,
            NodeWorkspaceRefusal::SourceIndex(ref e) if matches!(**e, IndexError::MissingPayload(_))
        ),
        "unpinned scoped g1 must fail with MissingPayload on cold read, got {gone_err:?}"
    );
    let live = cold2
        .runtime()
        .block_on(cold2.search_scoped_source_index_local_in(
            &cold2.request_context(),
            &reference(),
            &scope,
            None,
            None,
            Some(&g2),
            None,
            &lex_query(b"scopedtwotoken"),
            None,
            LexicalQueryLimits::default(),
            LexicalReadLimits::default(),
        ))
        .expect("active scoped g2 survives GC");
    assert_eq!(live.index.results.hits.len(), 1);
    cold2.shutdown().expect("shutdown cold2");
    assert!(count_derived_body_files(&storage_root) > 0);
    node.shutdown().expect("shutdown");
}

#[test]
fn abandoned_tmp_crash_residue_is_reclaimed_and_symlink_lock_fails_closed() {
    let scratch = Scratch::new();
    let (node, c0) = fixture(&scratch, GitHashAlgorithm::Sha1);
    let storage_root = scratch.0.join("node");

    let c1 = add_file(&node, c0, "src/tmp_case.rs", "pub fn tmp_case_fn() {}", 70);
    let (_, g1) = node
        .runtime()
        .block_on(node.build_source_index_local_in(
            &node.request_context(),
            &reference(),
            None,
            Some(c1),
            None,
            SearchLimits::default(),
        ))
        .expect("build g1");

    // Plant an abandoned `.tmp-*` crash-residue file inside a shard directory.
    let shard = storage_root
        .join("derived-index-store")
        .join("bodies")
        .join("00");
    fs::create_dir_all(&shard).expect("create shard");
    let residue = shard.join(".tmp-999999-1-deadbeef");
    fs::write(&residue, b"partial-crashed-frame").expect("write crash residue");
    assert!(residue.exists());

    let before_fgitidx = count_derived_body_files(&storage_root);
    let report = node
        .runtime()
        .block_on(node.run_gc_in(
            &node.request_context(),
            NodeGcOptions {
                apply: true,
                ..NodeGcOptions::default()
            },
        ))
        .expect("gc sweeps abandoned tmp residue");
    assert!(
        !residue.exists(),
        "abandoned .tmp-* residue must be unlinked"
    );
    assert_eq!(report.deleted_index_bodies, 1);
    assert_eq!(report.freed_index_bytes, 21);
    assert_eq!(report.superseded_index_bodies, 1);
    assert_eq!(report.reclaimable_index_bytes, 21);
    assert_eq!(count_derived_body_files(&storage_root), before_fgitidx);
    assert_eq!(
        search_lex_exact(&node, Some(&g1), b"tmp_case_fn").expect("active g1 intact"),
        1
    );

    // On Unix, replacing `.build.lock` with a symlink MUST fail closed via O_NOFOLLOW.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let lock_path = storage_root.join("derived-index-store").join(".build.lock");
        let _ = fs::remove_file(&lock_path);
        let decoy = scratch.0.join("decoy-target");
        fs::write(&decoy, b"do-not-touch").expect("write decoy");
        symlink(&decoy, &lock_path).expect("create symlink at build lock");

        let err = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    ..NodeGcOptions::default()
                },
            ))
            .unwrap_err();
        assert!(
            matches!(err, StorageMaintenanceRefusal::InvalidQuery(_)),
            "symlink at .build.lock must fail closed with InvalidQuery, got: {err:?}"
        );
        assert_eq!(count_derived_body_files(&storage_root), before_fgitidx);
        let _ = fs::remove_file(&lock_path);
    }

    node.shutdown().expect("shutdown");
}

#[test]
fn durable_apply_races_gc_apply_with_real_orphan_candidates_and_no_orphan_twin() {
    use fgit_git_object::ObjectType;
    use fgit_node::StoredObject;

    fn run_race(format: GitHashAlgorithm, orphan_count: usize) {
        let scratch = Scratch::new();
        let config = scratch.config(format);
        let (node, mut tip) = fixture(&scratch, format);

        let mut orphan_oids = Vec::with_capacity(orphan_count);
        for idx in 0..orphan_count {
            let payload = format!("real-unretained-orphan-payload-{format:?}-{idx}").into_bytes();
            let oid = match node
                .put_git_object(ObjectType::Blob, payload)
                .expect("seed orphan blob")
            {
                StoredObject::Created(id) | StoredObject::AlreadyPresent(id) => id,
            };
            orphan_oids.push(oid);
        }
        for oid in &orphan_oids {
            assert!(
                node.read_git_object(*oid).is_ok(),
                "seeded orphan {oid} must exist before GC race"
            );
        }

        let done = Arc::new(AtomicBool::new(false));
        let deleted_objects = Arc::new(AtomicUsize::new(0));
        let gc_attempts = Arc::new(AtomicUsize::new(0));
        let gc_stale_basis_retries = Arc::new(AtomicUsize::new(0));
        let gc_errors = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let gc_cfg = config.clone();
        let gc_done = Arc::clone(&done);
        let gc_deleted_ref = Arc::clone(&deleted_objects);
        let gc_attempts_ref = Arc::clone(&gc_attempts);
        let gc_stale_ref = Arc::clone(&gc_stale_basis_retries);
        let gc_err_ref = Arc::clone(&gc_errors);
        let gc_worker = thread::spawn(move || {
            let gc_node = reopen(&gc_cfg);
            while !gc_done.load(Ordering::Acquire) {
                gc_attempts_ref.fetch_add(1, Ordering::Relaxed);
                match gc_node.runtime().block_on(gc_node.run_gc_in(
                    &gc_node.request_context(),
                    NodeGcOptions {
                        apply: true,
                        grace_generations: 0,
                        // Small page size forces multiple real LOCK_EX revalidation
                        // + unlink pages across the orphan set while writers apply.
                        max_candidates: 2,
                        ..NodeGcOptions::default()
                    },
                )) {
                    Ok(report) => {
                        gc_deleted_ref
                            .fetch_add(report.physically_deleted_objects, Ordering::Relaxed);
                    }
                    Err(StorageMaintenanceRefusal::StaleAuthorityBasis { .. }) => {
                        // Typed, retryable refusal if concurrent writers advance the
                        // authority head past GC's internal basis-refresh retry cap.
                        gc_stale_ref.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(StorageMaintenanceRefusal::Gc(GcRefusal::RootRevalidation(
                        StoreRefusal::RetentionRevalidationFailed,
                    )))
                    | Err(StorageMaintenanceRefusal::Gc(GcRefusal::PhysicalDeletion(
                        StoreRefusal::DeletionRetained,
                    ))) => {}
                    Err(StorageMaintenanceRefusal::Fabric(err))
                        if matches!(
                            *err,
                            StoreRefusal::RetentionRevalidationFailed
                                | StoreRefusal::DeletionRetained
                        ) => {}
                    Err(err) => {
                        gc_err_ref.lock().unwrap().push(format!(
                            "unexpected gc error (orphans={orphan_count}): {err:?}"
                        ));
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(2));
            }
            gc_node.shutdown().expect("shutdown gc worker");
        });

        // Apply 10 durable patches while GC --apply races across real orphan pages
        // (or the near-identical zero-orphan twin). Every apply must succeed without
        // DurabilityProfileUnavailable.
        let mut applied_tips = Vec::with_capacity(10);
        for step in 1..=10u8 {
            tip = add_file(
                &node,
                tip,
                &format!("src/orphan_race_{orphan_count}_{step}.rs"),
                &format!("pub const STEP_{step}: u8 = {step};"),
                100 + step,
            );
            applied_tips.push(tip);
            thread::sleep(Duration::from_millis(5));
        }

        done.store(true, Ordering::Release);
        gc_worker.join().expect("join gc worker");

        let errs = gc_errors.lock().unwrap();
        assert!(
            errs.is_empty(),
            "concurrent gc errors (format={format:?}, orphans={orphan_count}): {errs:?}"
        );

        // Final GC pass sweeps any orphans whose unlink was deferred by an active writer.
        let final_gc = node
            .runtime()
            .block_on(node.run_gc_in(
                &node.request_context(),
                NodeGcOptions {
                    apply: true,
                    grace_generations: 0,
                    ..NodeGcOptions::default()
                },
            ))
            .expect("final gc pass");
        // Note: a multi-page concurrent `run_gc_in` that unlinks earlier pages and
        // then defers a later page on an active writer returns `DeletionRetained`
        // without reporting the earlier pages' count, so exact physical absence of
        // every orphan + bounded deletion count + retained-commit readability is the
        // ground-truth invariant.
        let reported_deleted =
            deleted_objects.load(Ordering::Relaxed) + final_gc.physically_deleted_objects;
        assert!(
            reported_deleted <= orphan_count,
            "format={format:?} orphans={orphan_count}: reported_deleted ({reported_deleted}) must never exceed seeded orphans"
        );
        if orphan_count == 0 {
            assert_eq!(
                reported_deleted, 0,
                "format={format:?}: zero-orphan twin must delete zero objects"
            );
            assert_eq!(
                final_gc.physically_deleted_objects, 0,
                "format={format:?}: final gc on zero-orphan twin must delete zero objects"
            );
        }
        for oid in &orphan_oids {
            let read = node.read_git_object(*oid);
            assert!(
                matches!(
                    read,
                    Err(fgit_node::NodeRefusal::Fabric(ref err))
                        if **err == StoreRefusal::ObjectAbsent
                ),
                "deleted orphan {oid} must be physically ObjectAbsent, got {read:?}"
            );
        }
        for committed in &applied_tips {
            assert!(
                node.read_git_object(*committed).is_ok(),
                "format={format:?} orphans={orphan_count}: applied commit {committed} must remain intact after GC"
            );
        }
        let total_attempts = gc_attempts.load(Ordering::Relaxed);
        let stale_retries = gc_stale_basis_retries.load(Ordering::Relaxed);
        assert!(
            total_attempts >= 1 && stale_retries <= total_attempts,
            "gc worker must execute during race (format={format:?}, orphans={orphan_count}, attempts={total_attempts}, stale_retries={stale_retries})"
        );
        node.shutdown().expect("shutdown main node");
    }

    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        // Real orphan candidates racing durable applies (exercises LOCK_EX fence + cooperative wait).
        run_race(format, 16);
        // Near-identical zero-orphan twin.
        run_race(format, 0);
    }
}
