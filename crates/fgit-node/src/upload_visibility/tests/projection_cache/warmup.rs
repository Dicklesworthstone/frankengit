//! Deterministic single-flight, seeded head-change re-walk, budget-refusal,
//! and listener-drain cancellation proofs for `VisibleProjectionCache` warm-up
//! (`frankengit-bwhf`).
use super::*;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

fn wait_for_warmed(node: &OneNode, expected: u64) -> VisibleProjectionCacheStats {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let stats = node.upload_visibility_cache_detailed_stats();
        if stats.warmed >= expected {
            return stats;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for warmed >= {expected}, observed {stats:?}"
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn single_flight_waiter_reuses_seeded_head_change_walk_while_different_basis_computes_independently()
 {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            public,
            private,
            ancestor,
            visible,
            ..
        } = fixture(format);

        // Step 1: Warm initial basis B1.
        let request_b1 = node.request_context();
        let mat_b1 = node
            .runtime()
            .block_on(node.materialize_admission_in(&request_b1))
            .unwrap();
        let outcome_b1 = node
            .warm_visible_upload_pack_while(
                &request_b1,
                &mat_b1,
                &WireLimits::default(),
                &session_deadline(),
                &|| true,
            )
            .unwrap();
        assert!(matches!(outcome_b1, WarmupOutcome::Warmed { .. }));
        assert_eq!(
            node.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 0,
                computed: 0,
                warmed: 1,
                single_flight_waits: 0,
            }
        );

        // Step 2: Advance the head to B2 by deleting the private ref.
        delete_private(&node, private);

        // Hide the unchanged ancestor commit on disk: B2's warm-up can only
        // succeed by seeding from B1's cached object facts without re-reading
        // `ancestor`.
        let hidden_ancestor = Hidden::object(&scratch.0, ancestor);

        // Pause the B2 warm-up walk deterministically on its first checkpoint.
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let armed = Arc::new(AtomicBool::new(true));
        config
            .upload_visibility_cache()
            .set_walk_hook(Some(Arc::new({
                let armed = Arc::clone(&armed);
                let release_rx = Arc::clone(&release_rx);
                move || {
                    if armed.swap(false, Ordering::AcqRel) {
                        let _ = entered_tx.send(());
                        let _ = release_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10));
                    }
                }
            })));

        let warm_config = config.clone();
        let warmer = thread::spawn(move || {
            let child = OneNode::open_existing(warm_config).unwrap();
            let req = child.request_context();
            let mat = child
                .runtime()
                .block_on(child.materialize_admission_in(&req))
                .unwrap();
            let res = child.warm_visible_upload_pack_while(
                &req,
                &mat,
                &WireLimits::default(),
                &session_deadline(),
                &|| true,
            );
            child.shutdown().unwrap();
            res
        });

        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("warmer entered walk_visible_graph");

        // Concurrent client session arriving for the EXACT SAME basis B2 must
        // wait on the in-flight warm-up rather than starting a second walk.
        let (wait_b2_tx, wait_b2_rx) = mpsc::channel();
        config
            .upload_visibility_cache()
            .set_wait_entered_hook(Some(Arc::new(move || {
                let _ = wait_b2_tx.send(());
            })));
        let waiter_config = config.clone();
        let waiter = thread::spawn(move || {
            let child = OneNode::open_existing(waiter_config).unwrap();
            let req = child.request_context();
            let mat = child
                .runtime()
                .block_on(child.materialize_admission_in(&req))
                .unwrap();
            let prepared = child
                .prepare_visible_upload_pack(
                    &req,
                    &mat,
                    &WireLimits::default(),
                    &session_deadline(),
                )
                .unwrap();
            let objects = prepared.closure.objects().clone();
            let ptr = Arc::as_ptr(&prepared.closure) as usize;
            child.shutdown().unwrap();
            (objects, ptr)
        });

        // Wait deterministically until the B2 waiter actually enters the
        // single-flight slot before verifying it stays blocked until release.
        wait_b2_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("exact-basis B2 waiter entered single-flight wait");
        assert!(
            !waiter.is_finished(),
            "exact-basis waiter must wait for the in-flight warm-up walk"
        );

        // Phase A: while B2 warm-up is paused with `ancestor` STILL HIDDEN on
        // disk, verify:
        //   1. an exact-basis B2 waiter blocks on B2's single-flight slot;
        //   2. a different-basis (B1) session completes immediately without
        //      blocking on B2's slot;
        //   3. releasing B2 warm-up completes and publishes WITH `ancestor`
        //      still hidden (physical proof that B2 seeded from B1's cached
        //      facts without re-reading `ancestor`), and the waiter reuses it.
        let b1_session = node
            .prepare_visible_upload_pack(
                &request_b1,
                &mat_b1,
                &WireLimits::default(),
                &session_deadline(),
            )
            .unwrap();
        assert!(b1_session.repository().contains_want(private));
        assert!(
            !waiter.is_finished(),
            "B1 session completed independently while exact-basis B2 waiter still waits"
        );

        release_tx.send(()).unwrap();
        let warm_res = warmer.join().unwrap().unwrap();
        assert!(matches!(warm_res, WarmupOutcome::Warmed { .. }));
        let (waiter_objects, waiter_ptr) = waiter.join().unwrap();
        assert_eq!(waiter_objects, visible);
        // Drop hidden_ancestor ONLY AFTER B2's seeded warm-up finished cleanly.
        drop(hidden_ancestor);
        config.upload_visibility_cache().set_walk_hook(None);
        config.upload_visibility_cache().set_wait_entered_hook(None);

        // Next session on B2 pins the exact same Arc allocation published by
        // the warmer and reused by the single-flight waiter.
        let cached_b2 = prepare(&node).unwrap();
        assert_eq!(Arc::as_ptr(&cached_b2.closure) as usize, waiter_ptr);
        assert!(cached_b2.repository().contains_want(public));
        assert!(!cached_b2.repository().contains_want(private));

        // Phase B: advance head to B3 (a new ref pointing at `public`), pause
        // B3's warm-up walk at the barrier, and prove an uncached session with
        // different terms (`max_edges - 1`, distinct StoredKey on the SAME
        // shared VisibleProjectionCache) computes its own immediately while
        // the exact-basis B3 waiter remains blocked on B3's single-flight slot.
        create_named_ref(&node, public, &visible, b"refs/heads/release", b"b3-ref");
        let request_b3 = node.request_context();
        let mat_b3 = node
            .runtime()
            .block_on(node.materialize_admission_in(&request_b3))
            .unwrap();
        let (entered_b3_tx, entered_b3_rx) = mpsc::channel();
        let (release_b3_tx, release_b3_rx) = mpsc::channel();
        let release_b3_rx = Arc::new(Mutex::new(release_b3_rx));
        let armed_b3 = Arc::new(AtomicBool::new(true));
        config
            .upload_visibility_cache()
            .set_walk_hook(Some(Arc::new({
                let armed_b3 = Arc::clone(&armed_b3);
                let release_b3_rx = Arc::clone(&release_b3_rx);
                move || {
                    if armed_b3.swap(false, Ordering::AcqRel) {
                        let _ = entered_b3_tx.send(());
                        let _ = release_b3_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10));
                    }
                }
            })));

        let warm_b3_config = config.clone();
        let warmer_b3 = thread::spawn(move || {
            let child = OneNode::open_existing(warm_b3_config).unwrap();
            let req = child.request_context();
            let mat = child
                .runtime()
                .block_on(child.materialize_admission_in(&req))
                .unwrap();
            let res = child.warm_visible_upload_pack_while(
                &req,
                &mat,
                &WireLimits::default(),
                &session_deadline(),
                &|| true,
            );
            child.shutdown().unwrap();
            res
        });
        entered_b3_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("B3 warmer entered walk_visible_graph");

        let (wait_b3_tx, wait_b3_rx) = mpsc::channel();
        config
            .upload_visibility_cache()
            .set_wait_entered_hook(Some(Arc::new(move || {
                let _ = wait_b3_tx.send(());
            })));
        let waiter_b3_config = config.clone();
        let waiter_b3 = thread::spawn(move || {
            let child = OneNode::open_existing(waiter_b3_config).unwrap();
            let req = child.request_context();
            let mat = child
                .runtime()
                .block_on(child.materialize_admission_in(&req))
                .unwrap();
            let prepared = child
                .prepare_visible_upload_pack(
                    &req,
                    &mat,
                    &WireLimits::default(),
                    &session_deadline(),
                )
                .unwrap();
            let objects = prepared.closure.objects().clone();
            child.shutdown().unwrap();
            objects
        });
        wait_b3_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("exact-basis B3 waiter entered single-flight wait");
        assert!(
            !waiter_b3.is_finished(),
            "exact-basis B3 waiter must wait for the in-flight B3 warm-up"
        );

        let different_terms = OneNode::open_existing(
            config
                .clone()
                .with_upload_visible_graph_edges(DEFAULT_UPLOAD_VISIBLE_GRAPH_EDGES - 1)
                .unwrap(),
        )
        .unwrap();
        let diff_req = different_terms.request_context();
        let diff_prepared = different_terms
            .prepare_visible_upload_pack(
                &diff_req,
                &mat_b3,
                &WireLimits::default(),
                &session_deadline(),
            )
            .unwrap();
        assert_eq!(diff_prepared.closure.objects(), &visible);
        different_terms.shutdown().unwrap();
        assert!(
            !waiter_b3.is_finished(),
            "different-terms session computed independently while exact-basis B3 waiter still waits"
        );

        release_b3_tx.send(()).unwrap();
        let warm_b3_res = warmer_b3.join().unwrap().unwrap();
        assert!(matches!(warm_b3_res, WarmupOutcome::Warmed { .. }));
        assert_eq!(waiter_b3.join().unwrap(), visible);
        config.upload_visibility_cache().set_walk_hook(None);
        config.upload_visibility_cache().set_wait_entered_hook(None);

        let stats = node.upload_visibility_cache_detailed_stats();
        assert_eq!(
            stats,
            VisibleProjectionCacheStats {
                // 1: b1_session hit cached B1
                // 2: waiter reused B2 via single-flight
                // 3: cached_b2 hit cached B2
                // 4: waiter_b3 reused B3 via single-flight
                reused: 4,
                // 1: only `different_terms` computed on its own
                computed: 1,
                // 3: B1 warm-up + seeded B2 + seeded B3 head-change warm-ups
                warmed: 3,
                // 2: exact-basis waiters on B2 and B3
                single_flight_waits: 2,
            }
        );

        node.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn single_flight_waiter_honors_its_own_deadline_without_aborting_leader() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            ..
        } = fixture(format);

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let armed = Arc::new(AtomicBool::new(true));
        config
            .upload_visibility_cache()
            .set_walk_hook(Some(Arc::new({
                let armed = Arc::clone(&armed);
                let release_rx = Arc::clone(&release_rx);
                move || {
                    if armed.swap(false, Ordering::AcqRel) {
                        let _ = entered_tx.send(());
                        let _ = release_rx
                            .lock()
                            .unwrap()
                            .recv_timeout(Duration::from_secs(10));
                    }
                }
            })));

        let warm_config = config.clone();
        let warmer = thread::spawn(move || {
            let child = OneNode::open_existing(warm_config).unwrap();
            let req = child.request_context();
            let mat = child
                .runtime()
                .block_on(child.materialize_admission_in(&req))
                .unwrap();
            let res = child.warm_visible_upload_pack_while(
                &req,
                &mat,
                &WireLimits::default(),
                &session_deadline(),
                &|| true,
            );
            child.shutdown().unwrap();
            res
        });

        entered_rx.recv_timeout(Duration::from_secs(10)).unwrap();

        // A waiter whose own deadline expires while waiting fails closed
        // without incrementing reused/computed and without aborting the leader.
        let (wait_tx, wait_rx) = mpsc::channel();
        config
            .upload_visibility_cache()
            .set_wait_entered_hook(Some(Arc::new(move || {
                let _ = wait_tx.send(());
            })));
        let req = node.request_context();
        let mat = node
            .runtime()
            .block_on(node.materialize_admission_in(&req))
            .unwrap();
        let mut short_deadline = session_deadline();
        short_deadline.timeout = GitDaemonSessionTimeout(Duration::from_millis(40));
        let err =
            node.prepare_visible_upload_pack(&req, &mat, &WireLimits::default(), &short_deadline);
        assert!(err.is_err());
        assert!(
            wait_rx.try_recv().is_ok(),
            "short-deadline waiter must have entered the single-flight wait before expiring"
        );
        assert_eq!(
            node.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats::default()
        );

        release_tx.send(()).unwrap();
        let warm_res = warmer.join().unwrap().unwrap();
        assert!(matches!(warm_res, WarmupOutcome::Warmed { .. }));
        config.upload_visibility_cache().set_walk_hook(None);
        config.upload_visibility_cache().set_wait_entered_hook(None);

        let after = prepare(&node).unwrap();
        assert!(!after.closure.objects().is_empty());
        assert_eq!(
            node.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 1,
                computed: 0,
                warmed: 1,
                single_flight_waits: 0,
            }
        );

        node.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn warmup_exceeding_budget_publishes_nothing_and_next_session_computes_normally() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            ..
        } = fixture(format);

        // Warm-up under a 1-edge ceiling must refuse and publish nothing.
        let tight =
            OneNode::open_existing(config.clone().with_upload_visible_graph_edges(1).unwrap())
                .unwrap();
        let req = tight.request_context();
        let mat = tight
            .runtime()
            .block_on(tight.materialize_admission_in(&req))
            .unwrap();
        assert!(
            tight
                .warm_visible_upload_pack_while(
                    &req,
                    &mat,
                    &WireLimits::default(),
                    &session_deadline(),
                    &|| true,
                )
                .is_err()
        );
        tight.shutdown().unwrap();
        assert_eq!(
            node.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats::default(),
            "a refused warm-up must publish nothing and keep warmed=0"
        );

        // Next client session with normal limits computes normally and populates
        // the cache.
        let first = prepare(&node).unwrap();
        assert_eq!(
            node.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 0,
                computed: 1,
                warmed: 0,
                single_flight_waits: 0,
            }
        );
        let second = prepare(&node).unwrap();
        assert_shared_projection(&first, &second);
        assert_eq!(
            node.upload_visibility_cache_detailed_stats(),
            VisibleProjectionCacheStats {
                reused: 1,
                computed: 1,
                warmed: 0,
                single_flight_waits: 0,
            }
        );

        node.shutdown().unwrap();
        drop(scratch);
    }
}

#[test]
fn drain_during_active_warmup_cancels_promptly_and_publishes_nothing() {
    for format in [GitHashAlgorithm::Sha1, GitHashAlgorithm::Sha256] {
        let Fixture {
            scratch,
            node,
            config,
            ..
        } = fixture(format);
        node.shutdown().unwrap();

        let warmup_config = config.with_upload_visibility_warmup(true);
        let (entered_tx, entered_rx) = mpsc::channel();
        let signalled = Arc::new(AtomicBool::new(false));
        let hold_done = Arc::new(AtomicBool::new(false));
        warmup_config
            .upload_visibility_cache()
            .set_walk_hook(Some(Arc::new({
                let signalled = Arc::clone(&signalled);
                let hold_done = Arc::clone(&hold_done);
                move || {
                    if !signalled.swap(true, Ordering::AcqRel) {
                        let _ = entered_tx.send(());
                    }
                    // Pace checkpoints cleanly so the walk stays in flight
                    // until the listener signals drain.
                    if !hold_done.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            })));

        let mut serving = OneNode::open_existing(warmup_config.clone()).unwrap();
        serving.bring_into_service_at_current_head().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_child = Arc::clone(&stop);
        let server = thread::spawn(move || {
            let receipt = serving
                .serve_guarded_git_daemon_until_stopped(listener, 2, &|| {
                    Ok(stop_child.load(Ordering::Acquire))
                })
                .unwrap();
            let stats = serving.upload_visibility_cache_detailed_stats();
            serving.shutdown().unwrap();
            (receipt, stats)
        });

        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("background warm-up started after listener readiness");

        // Trigger listener drain while the warm-up walk is active.
        let drain_started = Instant::now();
        stop.store(true, Ordering::Release);
        let (receipt, stats) = server.join().unwrap();
        let drain_elapsed = drain_started.elapsed();
        hold_done.store(true, Ordering::Release);
        warmup_config.upload_visibility_cache().set_walk_hook(None);

        assert!(
            drain_elapsed < Duration::from_secs(2),
            "listener drain must cancel warm-up promptly (took {drain_elapsed:?})"
        );
        assert_eq!(receipt.accepted_sessions(), 0);
        assert_eq!(
            stats,
            VisibleProjectionCacheStats::default(),
            "cancelled warm-up must publish nothing"
        );

        // Twin check: a subsequent healthy start with warm-up enabled completes
        // and publishes warmed=1.
        let mut healthy = OneNode::open_existing(warmup_config).unwrap();
        healthy.bring_into_service_at_current_head().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stop_ok = Arc::new(AtomicBool::new(false));
        let stop_ok_child = Arc::clone(&stop_ok);
        let observer = OneNode::open_existing(healthy.service_config.clone()).unwrap();
        let server = thread::spawn(move || {
            let receipt = healthy
                .serve_guarded_git_daemon_until_stopped(listener, 2, &|| {
                    Ok(stop_ok_child.load(Ordering::Acquire))
                })
                .unwrap();
            healthy.shutdown().unwrap();
            receipt
        });
        let warmed = wait_for_warmed(&observer, 1);
        assert_eq!(warmed.warmed, 1);
        assert_eq!(warmed.computed, 0);
        stop_ok.store(true, Ordering::Release);
        server.join().unwrap();
        observer.shutdown().unwrap();
        drop(scratch);
    }
}
