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
