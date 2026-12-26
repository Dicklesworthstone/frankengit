//! Real native publication/GC races at the shared node composition boundary.

use super::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fgit_admission::{AdmissionContext, CanonicalRefState};
use fgit_authority::{IdempotencyKey, collect_cumulative_outcomes_async};
use fgit_chronicle::{PublicationPlan, PublicationVerdict, ResultingRoots};
use fgit_git_object::ObjectType;
use fgit_types::{PrincipalId, RefName, RepositoryId, TenantId};

use crate::storage_maintenance::{NodeGcOptions, StorageMaintenanceRefusal};
use crate::{NodeConfig, StoredObject};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!(
            "fg-publication-custody-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open(root: &Scratch) -> (OneNode, NodeConfig) {
    let config = NodeConfig::new(
        root.0.clone(),
        TenantId::from_bytes([0xd1; 16]),
        RepositoryId::from_bytes([0xd2; 16]),
    )
    .with_worker_threads(2);
    let (mut node, _) = OneNode::init(config.clone()).unwrap();
    serving(&mut node);
    (node, config)
}

fn serving(node: &mut OneNode) {
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    node.bring_into_service(head.receipt().generation())
        .unwrap();
}

fn place(node: &OneNode, bytes: &[u8]) -> GitOid {
    match node
        .put_git_object(ObjectType::Blob, bytes.to_vec())
        .unwrap()
    {
        StoredObject::Created(id) | StoredObject::AlreadyPresent(id) => id,
    }
}

fn gc_options() -> NodeGcOptions {
    NodeGcOptions {
        apply: true,
        grace_generations: 0,
        ..NodeGcOptions::default()
    }
}

#[test]
fn projection_lease_defers_other_nodes_physical_gc_until_it_is_released() {
    let root = Scratch::new();
    let (node, config) = open(&root);
    let orphan = place(&node, b"uncommitted publication owns these bytes");
    let mut other = OneNode::open_existing(config).unwrap();
    serving(&mut other);
    let context = AdmissionContext {
        head_key: node.head_key.clone(),
        tenant_id: node.tenant_id,
        repository_id: node.repository_id,
        principal_id: PrincipalId::from_bytes([0xd3; 16]),
        idempotency_key: IdempotencyKey::new(b"publication-custody".to_vec()).unwrap(),
        object_format: node.object_format,
    };
    let projection = node.durable_admission_projection(&context).unwrap();
    let request = other.request_context();
    let blocked = other
        .runtime()
        .block_on(other.run_gc_in(&request, gc_options()));
    assert!(matches!(
        blocked,
        Err(StorageMaintenanceRefusal::Gc(
            fgit_repair::gc::GcRefusal::PhysicalDeletion(StoreRefusal::DeletionRetained)
        ))
    ));
    assert!(node.read_git_object(orphan).is_ok());
    drop(projection);
    let request = other.request_context();
    let collected = other
        .runtime()
        .block_on(other.run_gc_in(&request, gc_options()))
        .unwrap();
    assert_eq!(collected.physically_deleted_objects, 1);
    assert!(
        matches!(node.read_git_object(orphan), Err(NodeRefusal::Fabric(error))
        if *error == StoreRefusal::ObjectAbsent)
    );
    other.shutdown().unwrap();
    node.shutdown().unwrap();
}

#[test]
fn stale_verified_publication_refuses_missing_addition_then_same_request_recovers() {
    let root = Scratch::new();
    let (node, _) = open(&root);
    let payload = b"a real newly offered object";
    let identity = place(&node, payload);
    let request = node.request_context();
    let materialized = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    let refs = CanonicalRefState::new(BTreeMap::from([(
        RefName::try_new(b"refs/tags/publication-fence").unwrap(),
        identity,
    )]));
    let closure = PermittedObjectClosure::new(BTreeSet::from([identity]));
    let record = crate::tests::stage_fixture_ref_record(
        &node,
        &request,
        materialized.basis(),
        &refs,
        &closure,
    );
    let mut roots = ResultingRoots::carried_forward(materialized.basis());
    roots.ref_root = record.resulting_ref_root;
    let mut plan = PublicationPlan::open(materialized.basis().clone()).unwrap();
    plan.commit(record);
    let outcomes = node
        .runtime()
        .block_on(collect_cumulative_outcomes_async(
            &node.authority,
            request.authority(),
            &node.head_key,
        ))
        .unwrap();
    let publication = plan
        .seal(
            &crate::CryptoBodyIdentity,
            roots,
            &outcomes,
            materialized.authenticated().receipt().token(),
        )
        .unwrap();
    let before = materialized.basis().id();

    // A verified preparation has not published its RCR. Reclamation in the
    // gap is legal; consuming that old proof must re-establish custody.
    let collected = node
        .runtime()
        .block_on(node.run_gc_in(&request, gc_options()))
        .unwrap();
    assert_eq!(collected.physically_deleted_objects, 1);
    let result = node
        .runtime()
        .block_on(node.publish_decisions_in(&request, &publication));
    assert!(matches!(result, Err(NodeRefusal::Fabric(error))
        if *error == StoreRefusal::ObjectAbsent));
    let still = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    assert_eq!(still.basis().id(), before);

    // Identical semantics and the original CAS token still work once the
    // original bytes are restored. No terminal refusal was fabricated.
    assert_eq!(place(&node, payload), identity);
    let result = node
        .runtime()
        .block_on(node.publish_decisions_in(&request, &publication))
        .unwrap();
    assert!(matches!(result, PublicationVerdict::Published(_)));
    let selected = node
        .runtime()
        .block_on(node.materialize_admission_in(&request))
        .unwrap();
    assert!(
        selected
            .selected_closure()
            .closure()
            .objects()
            .contains(&identity)
    );
    node.shutdown().unwrap();
}

#[test]
fn repeated_additions_reuse_custody_but_still_observe_cancellation() {
    let root = Scratch::new();
    let (node, _) = open(&root);
    let identity = place(&node, b"one verified addition across a receive microbatch");
    let offered = BTreeSet::from([identity]);
    let custody = node.object_publication_custody().unwrap();
    let mut first_read_checks = 0;
    custody
        .verify_additions(&offered, None, &mut || {
            first_read_checks += 1;
            true
        })
        .unwrap();
    let mut repeated_checks = 0;
    custody
        .verify_additions(&offered, None, &mut || {
            repeated_checks += 1;
            true
        })
        .unwrap();
    assert!(
        repeated_checks < first_read_checks,
        "same leased object must not repeat the integrity scan"
    );
    assert_eq!(
        custody.verify_additions(&offered, None, &mut || false),
        Err(StoreRefusal::RuntimeCheckpointRejected),
    );
    drop(custody);
    node.shutdown().unwrap();
}

#[test]
fn a_paused_recheck_goes_on_after_the_last_object_it_read() {
    let root = Scratch::new();
    let (node, _) = open(&root);
    let offered: BTreeSet<_> = [&b"one"[..], b"two", b"three", b"four"]
        .into_iter()
        .map(|bytes| place(&node, bytes))
        .collect();
    let custody = node.object_publication_custody().unwrap();
    let mut seen = Vec::new();
    let mut after = None;
    while let Some(last) = custody
        .verify_additions_until(&offered, None, after, &mut || true, &mut || true)
        .unwrap()
    {
        seen.push(last);
        after = Some(last);
    }
    assert_eq!(seen, offered.iter().copied().collect::<Vec<_>>());

    // A stop between two steps ends the recheck there: the rest stays unread.
    drop(custody);
    let custody = node.object_publication_custody().unwrap();
    let first = custody
        .verify_additions_until(&offered, None, None, &mut || true, &mut || true)
        .unwrap();
    assert_eq!(first, offered.first().copied());
    assert_eq!(
        custody.verify_additions_until(&offered, None, first, &mut || false, &mut || true),
        Err(StoreRefusal::RuntimeCheckpointRejected),
    );
    assert_eq!(custody.verified_additions.lock().unwrap().len(), 1);
    drop(custody);
    node.shutdown().unwrap();
}

/// The owner of an admission sees a stop signal only when it is polled again.
#[test]
fn an_admission_gives_control_back_while_it_rechecks_its_objects() {
    use std::future::{Future, poll_fn};

    let root = Scratch::new();
    let (node, _) = open(&root);
    let offered: BTreeSet<_> = [&b"one"[..], b"two", b"three", b"four"]
        .into_iter()
        .map(|bytes| place(&node, bytes))
        .collect();
    let context = AdmissionContext {
        head_key: node.head_key.clone(),
        tenant_id: node.tenant_id,
        repository_id: node.repository_id,
        principal_id: PrincipalId::from_bytes([0xd5; 16]),
        idempotency_key: IdempotencyKey::new(b"recheck-in-slices".to_vec()).unwrap(),
        object_format: node.object_format,
    };
    let stopped = std::sync::atomic::AtomicBool::new(false);
    for (stop_at, polls_expected) in [(usize::MAX, offered.len() + 1), (3, 3)] {
        let projection = node.durable_admission_projection(&context).unwrap();
        let live_context = || stopped.load(Ordering::Relaxed);
        let mut recheck =
            std::pin::pin!(projection.recheck_additions_in(&offered, None, &live_context));
        let mut polls = 0;
        let result = node.runtime().block_on(poll_fn(|cx| {
            polls += 1;
            stopped.store(polls == stop_at, Ordering::Relaxed);
            recheck.as_mut().poll(cx)
        }));
        assert_eq!(polls, polls_expected);
        assert_eq!(result.is_ok(), stop_at == usize::MAX);
    }
    node.shutdown().unwrap();
}

/// Drop a real, already dispatched authority write. The state observation is
/// intentionally after dropping the future: mere lock ownership while a live
/// future is pending would not exercise abandoned-worker custody.
fn abandon_authority_write(node: &OneNode) {
    use std::future::{Future, poll_fn};
    use std::task::Poll;

    for attempt in 0..32 {
        let request = node.request_context();
        let key = fgit_authority::ImmutableKey::new(
            format!("publication-custody-abandon/{attempt}").into_bytes(),
        )
        .unwrap();
        let mut write = Box::pin(node.authority.put_if_absent(
            request.authority(),
            &key,
            b"a dispatched authority operation",
        ));
        let first = node
            .runtime()
            .block_on(poll_fn(|task| Poll::Ready(write.as_mut().poll(task))));
        drop(write);
        match first {
            Poll::Pending if node.authority.may_have_unfinalized_operation() => return,
            Poll::Ready(Err(error)) => panic!("authority write failed before abandonment: {error}"),
            Poll::Pending | Poll::Ready(Ok(_)) => {}
        }
    }
    panic!("no dispatched authority write was abandoned; boundary unexercised");
}

#[test]
fn abandoned_authority_future_keeps_custody_until_owner_worker_recovery() {
    let root = Scratch::new();
    let (node, config) = open(&root);
    let orphan = place(&node, b"bytes protected while COMMIT might still finish");
    let mut other = OneNode::open_existing(config).unwrap();
    serving(&mut other);
    let custody = node.object_publication_custody().unwrap();
    abandon_authority_write(&node);
    drop(custody);

    assert!(node.pending_object_publication.lock().unwrap().is_some());
    assert!(matches!(
        other.try_object_gc_lease(),
        Err(ObjectPublicationFenceRefusal::Busy)
    ));
    // Repeated failed work uses the same bounded quarantine slot.
    drop(node.object_publication_custody().unwrap());
    let cancelled = node.request_context();
    cancelled.authority().cancel();
    assert!(
        node.runtime()
            .block_on(node.read_authority_head_in(&cancelled))
            .is_err()
    );
    assert!(matches!(
        other.try_object_gc_lease(),
        Err(ObjectPublicationFenceRefusal::Busy)
    ));
    assert!(node.read_git_object(orphan).is_ok());

    // This live operation must pass the same authority worker's existing
    // recovery barrier. Only its finalized gate permits quarantine retirement.
    node.runtime().block_on(node.read_authority_head()).unwrap();
    assert!(node.pending_object_publication.lock().unwrap().is_none());
    let request = other.request_context();
    let collected = other
        .runtime()
        .block_on(other.run_gc_in(&request, gc_options()))
        .unwrap();
    assert_eq!(collected.physically_deleted_objects, 1);
    other.shutdown().unwrap();
    node.shutdown().unwrap();
}

#[test]
fn failed_authority_shutdown_returns_node_with_quarantined_custody() {
    let root = Scratch::new();
    let (node, _) = open(&root);
    let fabric_root = node.fabric.root().to_path_buf();
    let custody = node.object_publication_custody().unwrap();
    abandon_authority_write(&node);
    drop(custody);
    let cancelled = node.authority_context();
    cancelled.cancel();
    let NodeRefusal::AuthorityShutdownBlocked(blocked) = node
        .shutdown_authority_in(cancelled)
        .expect_err("cancelled authority close must retain the worker owner")
    else {
        panic!("failed authority close must return the complete node");
    };
    assert!(matches!(
        ObjectPublicationLease::deletion(&fabric_root),
        Err(ObjectPublicationFenceRefusal::Busy)
    ));
    let (node, _) = (*blocked).into_parts();
    node.shutdown()
        .expect("fresh context drains retained worker");
    ObjectPublicationLease::deletion(&fabric_root).unwrap();
}

#[test]
fn writer_waits_for_gc_lease_under_deadline_and_cancels_when_expired() {
    use fgit_admission::{AsyncAdmissionProjection, AsyncProjectionFailure};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    let root = Scratch::new();
    let (node, _) = open(&root);
    let fabric_root = node.fabric.root().to_path_buf();
    let context = AdmissionContext {
        head_key: node.head_key.clone(),
        tenant_id: node.tenant_id,
        repository_id: node.repository_id,
        principal_id: PrincipalId::from_bytes([0xd4; 16]),
        idempotency_key: IdempotencyKey::new(b"wait-gc-lease".to_vec()).unwrap(),
        object_format: node.object_format,
    };

    // 1. Permitted twin: GC holds the exclusive deletion lease for 60ms; a writer
    //    with a live deadline defers custody acquisition into async admission,
    //    waits cooperatively, acquires shared custody, and snapshots cleanly.
    let head = node
        .runtime()
        .block_on(node.authenticate_authority_head())
        .unwrap();
    let basis = node
        .runtime()
        .block_on(node.materialize_admission_in(&node.request_context()))
        .unwrap()
        .basis()
        .clone();

    let held = Arc::new(Barrier::new(2));
    let held_bg = Arc::clone(&held);
    let bg_root = fabric_root.clone();
    let gc_holder = thread::spawn(move || {
        let lease = ObjectPublicationLease::deletion(&bg_root).unwrap();
        held_bg.wait();
        thread::sleep(Duration::from_millis(60));
        drop(lease);
    });
    held.wait();

    // Construction succeeds while GC holds LOCK_EX instead of failing immediately
    // with DurabilityProfileUnavailable.
    let projection = node
        .durable_admission_projection(&context)
        .expect("busy GC lease defers into async wait");
    let live_request = node.request_context();
    let snapshot = node
        .runtime()
        .block_on(projection.snapshot_async(
            &node.authority,
            live_request.authority(),
            &basis,
            &head,
        ))
        .expect("writer waits for GC release and succeeds");
    assert!(snapshot.refs.is_empty());
    // Shared custody is now held by the projection, excluding a new GC lease.
    assert!(matches!(
        node.try_object_gc_lease(),
        Err(ObjectPublicationFenceRefusal::Busy)
    ));
    drop(projection);
    gc_holder.join().unwrap();

    // 2. Expired-deadline negative twin: GC holds LOCK_EX longer than the
    //    writer's bounded timeout -> writer returns CancellationInProgress
    //    without waiting past its own deadline.
    let held2 = Arc::new(Barrier::new(2));
    let held2_bg = Arc::clone(&held2);
    let bg_root2 = fabric_root.clone();
    let gc_long = thread::spawn(move || {
        let lease = ObjectPublicationLease::deletion(&bg_root2).unwrap();
        held2_bg.wait();
        thread::sleep(Duration::from_millis(250));
        drop(lease);
    });
    held2.wait();

    let started = Instant::now();
    let projection = node
        .durable_admission_projection(&context)
        .expect("busy GC lease defers into async wait");
    let short_request = node.session_request_context_with_timeout(Duration::from_millis(30));
    let expired = node.runtime().block_on(projection.snapshot_async(
        &node.authority,
        short_request.authority(),
        &basis,
        &head,
    ));
    let elapsed = started.elapsed();
    assert!(
        matches!(
            expired,
            Err(AsyncProjectionFailure::Unavailable(
                RefusalCode::CancellationInProgress
            ))
        ),
        "expired deadline while waiting for GC lease must return CancellationInProgress, got {expired:?}"
    );
    assert!(
        elapsed < Duration::from_millis(220),
        "writer must stop at its own deadline rather than outliving GC hold (elapsed={elapsed:?})"
    );
    drop(projection);
    gc_long.join().unwrap();

    // 3. Real non-busy custody I/O failure still fails closed immediately with
    //    DurabilityProfileUnavailable rather than spinning.
    #[cfg(unix)]
    {
        let lock_path = fabric_root.join("object-publication-v1.lock");
        let _ = fs::remove_file(&lock_path);
        let outside = root.0.join("decoy-lock-target");
        std::os::unix::fs::symlink(&outside, &lock_path).unwrap();
        let io_err = node.durable_admission_projection(&context).unwrap_err();
        assert!(
            matches!(
                io_err,
                AdmissionError::AsyncProjectionUnavailable(
                    RefusalCode::DurabilityProfileUnavailable
                )
            ),
            "symlink custody lock must fail closed immediately with DurabilityProfileUnavailable, got {io_err:?}"
        );
        let _ = fs::remove_file(&lock_path);
    }

    node.shutdown().unwrap();
}

#[test]
fn staging_custody_waits_for_gc_sweep_and_honors_cancellation_and_bounds() {
    use fgit_object_fabric::fabric::StorageOperation;
    use std::fs::OpenOptions;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    let root = Scratch::new();
    let (node, _) = open(&root);
    let fabric_root = node.fabric.root().to_path_buf();
    // Initialize the canonical 0o600 staging-owner-v1.lock anchor.
    node.fabric
        .sweep_abandoned_staging_controlled(true, 16, &mut || true)
        .expect("initial staging sweep initializes custody anchor");
    let staging_lock = fabric_root.join("staging-owner-v1.lock");
    let verified = node
        .verified_git_object(ObjectType::Blob, b"staging-wait-payload".to_vec())
        .unwrap();

    // 1. Permitted twin: GC's abandoned-staging sweep holds LOCK_EX on
    //    staging-owner-v1.lock for 60ms; a concurrent writer waits
    //    cooperatively and stages cleanly without DurabilityProfileUnavailable.
    let held = Arc::new(Barrier::new(2));
    let held_bg = Arc::clone(&held);
    let lock_path1 = staging_lock.clone();
    let gc_sweep = thread::spawn(move || {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path1)
            .unwrap();
        file.lock().unwrap();
        held_bg.wait();
        thread::sleep(Duration::from_millis(60));
        file.unlock().unwrap();
    });
    held.wait();

    let (ledger, batch) = node
        .stage_synced_git_objects(std::slice::from_ref(&verified), &mut || true)
        .expect("writer waits cooperatively for bounded GC staging sweep");
    batch.abandon().unwrap();
    assert!(ledger.close().is_quiescent());
    gc_sweep.join().unwrap();

    // 2. Cancelled-deadline negative twin: live() turns false at 30ms while
    //    GC holds staging-owner-v1.lock for 250ms -> returns
    //    RuntimeCheckpointRejected promptly without waiting out GC.
    let held2 = Arc::new(Barrier::new(2));
    let held2_bg = Arc::clone(&held2);
    let lock_path2 = staging_lock.clone();
    let gc_long = thread::spawn(move || {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path2)
            .unwrap();
        file.lock().unwrap();
        held2_bg.wait();
        thread::sleep(Duration::from_millis(250));
        file.unlock().unwrap();
    });
    held2.wait();

    let started = Instant::now();
    let cancelled = node.stage_synced_git_objects(std::slice::from_ref(&verified), &mut || {
        started.elapsed() < Duration::from_millis(30)
    });
    let elapsed = started.elapsed();
    assert!(
        matches!(
            cancelled,
            Err(NodeRefusal::Fabric(ref error))
                if **error == StoreRefusal::RuntimeCheckpointRejected
        ),
        "cancelled writer waiting on staging custody must return RuntimeCheckpointRejected, got {cancelled:?}"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "cancelled writer must stop at its own deadline rather than outliving GC hold (elapsed={elapsed:?})"
    );

    // 3. Bounded fallback wait: even when live() remains true, the helper's
    //    ceiling returns the original WouldBlock refusal rather than hanging.
    let bounded_start = Instant::now();
    let mut always_live = || true;
    let bounded = crate::receive_staging::retry_while_staging_busy_within::<(), _>(
        &mut always_live,
        Duration::from_millis(25),
        |_| {
            Err(NodeRefusal::from(StoreRefusal::StorageIo {
                operation: StorageOperation::WriteStage,
                kind: std::io::ErrorKind::WouldBlock,
            }))
        },
    );
    let bounded_elapsed = bounded_start.elapsed();
    assert!(
        matches!(
            bounded,
            Err(NodeRefusal::Fabric(ref error))
                if matches!(
                    **error,
                    StoreRefusal::StorageIo {
                        operation: StorageOperation::WriteStage,
                        kind: std::io::ErrorKind::WouldBlock,
                    }
                )
        ),
        "bounded staging wait ceiling must return original WouldBlock refusal, got {bounded:?}"
    );
    assert!(
        bounded_elapsed < Duration::from_millis(150),
        "bounded staging wait must honor max_wait ceiling (elapsed={bounded_elapsed:?})"
    );
    gc_long.join().unwrap();

    // 4. Non-busy staging custody failure (symlink anchor) fails closed
    //    immediately without waiting.
    #[cfg(unix)]
    {
        let _ = fs::remove_file(&staging_lock);
        let outside = root.0.join("decoy-staging-lock-target");
        std::os::unix::fs::symlink(&outside, &staging_lock).unwrap();
        let io_start = Instant::now();
        let io_err = node.stage_synced_git_objects(std::slice::from_ref(&verified), &mut || true);
        let io_elapsed = io_start.elapsed();
        assert!(
            matches!(
                io_err,
                Err(NodeRefusal::Fabric(ref error))
                    if matches!(
                        **error,
                        StoreRefusal::StorageIo {
                            operation: StorageOperation::WriteStage,
                            kind: std::io::ErrorKind::InvalidInput,
                        }
                    )
            ),
            "symlink staging lock must fail closed immediately with InvalidInput, got {io_err:?}"
        );
        assert!(
            io_elapsed < Duration::from_millis(100),
            "non-busy staging I/O failure must not spin (elapsed={io_elapsed:?})"
        );
        let _ = fs::remove_file(&staging_lock);
    }

    node.shutdown().unwrap();
}
